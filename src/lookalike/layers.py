"""Compressed, encrypted and archived input.

A file's name is its layer stack, outermost last: ``orders.csv.gz.gpg`` is a
CSV file, gzip-compressed, then encrypted. Archives (``.zip``, ``.tar``) and
directories hold members that are each read the same way, to any depth.

What the output looks like:

- compression is mirrored: a member that came in as ``.gz`` goes out as ``.gz``;
- encryption is not: anonymized output is written unencrypted (the ``.gpg``
  suffix is dropped) unless an output key or passphrase is named, and that one
  must differ from the input's;
- a member that is not a data file stops the run unless it is named by
  ``copy`` (passed through byte for byte) or ``skip`` (left out);
- every data file is verified in memory before any of the output is written;
  the output is then read back from disk, taken apart again by separate code
  and must hold exactly the verified content, or it never appears.

Everything is held in memory: decrypted or decompressed originals are never
written to disk.
"""

from __future__ import annotations

import bz2
import dataclasses
import fnmatch
import gzip
import hashlib
import hmac
import io
import lzma
import os
import posixpath
import secrets
import shutil
import stat
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import secretref
from .core import Options, anonymize, make_plans, null_test, selector
from .gpg import Gpg, GpgError, key_ids
from .io import EXTENSIONS, FORMATS, Dataset, dumps, guess_format, loads
from .verify import verify

COMPRESSION = {".gz": "gz", ".bz2": "bz2", ".xz": "xz"}
ENCRYPTION = {".gpg": False, ".pgp": False, ".asc": True}  # suffix -> ASCII-armored
TAR_SHORTHAND = {".tgz": "gz", ".tbz2": "bz2", ".txz": "xz"}
ARCHIVES = {".zip": "zip", ".tar": "tar"}
MAX_DEPTH = 8
MAX_MEMBERS = 100_000  # archive members inside one input file, nested archives included
DEFAULT_MAX_BYTES = 1 << 30
CHUNK = 1 << 20

Loc = tuple  # member names from the top down; () for a single file
Opener = Callable[[bytes, str, "int | None"], bytes]  # (ciphertext, label, size limit) -> plaintext


@dataclass
class Access:
    """How to get into the input, and what to do with the parts that are not data.

    The four secrets are references (``env:VAR``, ``file:PATH``, ...; see
    ``lookalike.secretref``), never the secret itself.
    """

    passphrase: str | None = None
    key: str | None = None
    encrypt_passphrase: str | None = None
    encrypt_key: str | None = None
    copy: list[str] = field(default_factory=list)
    skip: list[str] = field(default_factory=list)
    max_bytes: int = DEFAULT_MAX_BYTES


# --------------------------------------------------------------------------
# names


@dataclass(frozen=True)
class Layer:
    suffix: str  # as written, e.g. ".GZ"
    kind: str  # "gz" | "bz2" | "xz" | "gpg"
    armor: bool = False

    @property
    def encrypted(self) -> bool:
        return self.kind == "gpg"


def peel(name: str) -> tuple[str, list[Layer], str | None]:
    """Split a name into (base name, layers outermost first, implied archive kind).

    ``a/b.csv.gz.gpg`` -> (``a/b.csv``, [gpg, gz], None); ``x.tgz`` -> (``x``, [gz], ``tar``).
    """
    head, sep, tail = name.rpartition("/")
    layers: list[Layer] = []
    implied = None
    while True:
        stem, dot, ext = tail.rpartition(".")
        suffix = "." + ext.lower()
        if not stem:
            break
        if suffix in COMPRESSION:
            layers.append(Layer(dot + ext, COMPRESSION[suffix]))
        elif suffix in ENCRYPTION:
            layers.append(Layer(dot + ext, "gpg", ENCRYPTION[suffix]))
        elif suffix in TAR_SHORTHAND:
            layers.append(Layer(dot + ext, TAR_SHORTHAND[suffix]))
            implied, tail = "tar", stem
            break
        else:
            break
        tail = stem
    return head + sep + tail, layers, implied


def kind_of(base: str, implied: str | None, fmt: str | None = None) -> str | None:
    """``zip``, ``tar``, a data format, or None for anything else."""
    ext = os.path.splitext(base.rpartition("/")[2])[1].lower()
    return implied or ARCHIVES.get(ext) or fmt or EXTENSIONS.get(ext)


def unencrypted_name(name: str) -> str:
    """The name a member has once its encryption suffixes are dropped."""
    base, layers, _ = peel(name)
    return base + "".join(x.suffix for x in reversed(layers) if not x.encrypted)


def show(loc: Loc) -> str:
    return "/".join(n[2:] if n.startswith("./") else n for n in loc)


def matcher(patterns: list[str]) -> Callable[[Loc], bool]:
    """Match a member (its path inside the input, or just its file name) against globs."""

    def match(loc: Loc) -> bool:
        path = show(loc)
        return any(fnmatch.fnmatchcase(path, p) or fnmatch.fnmatchcase(path.rpartition("/")[2], p) for p in patterns)

    return match


def _unknown(label: str) -> ValueError:
    return ValueError(
        f"{label}: not a file type lookalike can anonymize ({', '.join(EXTENSIONS)}, optionally compressed "
        "or encrypted). Pass it through unchanged with --copy PATTERN or leave it out with --skip PATTERN"
    )


def _unsupported(loc: Loc, problem: str) -> ValueError:
    return ValueError(f"{show(loc)}: {problem} is not supported; leave it out with --skip PATTERN")


def _refuse_mac_metadata(loc: Loc) -> None:
    """Archives made on macOS carry ``._name`` and ``__MACOSX/`` entries holding
    extended attributes. They look like data files by name and are not."""
    path = show(loc)
    if path.rpartition("/")[2].startswith("._") or "__MACOSX" in path.split("/"):
        raise ValueError(f"{path}: a macOS metadata entry, not data; leave these out with --skip '._*'")


def _put(files: dict[str, dict], label: str, report: dict) -> None:
    """File a report under its label; two members may show the same label (``a`` and ``./a``)."""
    key, n = label, 1
    while key in files:
        n += 1
        key = f"{label} ({n})"
    files[key] = report


# --------------------------------------------------------------------------
# size, compression and archives


class Budget:
    """How many more bytes may be read or produced while one input file is taken apart.

    Every layer and every archive member draws on the same budget, so nesting
    does not multiply what a small file can expand to. ``None`` is no limit.
    """

    def __init__(self, limit: int | None):
        self.limit = self.left = limit
        self.members = 0

    def member(self, label: str) -> None:
        """Count one archive member: entries cost time and memory even when they are empty."""
        self.members += 1
        if self.limit is not None and self.members > MAX_MEMBERS:
            raise ValueError(f"{label}: holds more than {MAX_MEMBERS} archive members")

    def spend(self, n: int, label: str) -> None:
        if self.left is not None:
            self.left -= n
            if self.left < 0:
                raise ValueError(
                    f"{label}: needs more than the {self.limit >> 20} MiB that --max-size allows "
                    "(the file plus everything it expands to); raise --max-size if that is expected"
                )


def _read(f, budget: Budget, label: str) -> bytes:
    out = bytearray()
    while chunk := f.read(CHUNK):
        budget.spend(len(chunk), label)
        out += chunk
    return bytes(out)


def inflate(kind: str, data: bytes, budget: Budget, label: str) -> bytes:
    opener = {"gz": lambda b: gzip.GzipFile(fileobj=b), "bz2": bz2.BZ2File, "xz": lzma.LZMAFile}[kind]
    try:
        with opener(io.BytesIO(data)) as f:
            return _read(f, budget, label)
    except (OSError, EOFError, lzma.LZMAError, zlib.error):
        # the decoder's own message can quote the first bytes of the (decrypted) data
        raise ValueError(f"{label}: not valid {kind} data") from None


def deflate(kind: str, data: bytes) -> bytes:
    if kind == "gz":
        return gzip.compress(data, mtime=0)  # no file name or time in the header
    return bz2.compress(data) if kind == "bz2" else lzma.compress(data)


@dataclass
class Member:
    name: str
    data: bytes | None = None  # None: a directory entry, or a member that was not read
    problem: str | None = None  # why it cannot be read
    skipped: bool = False  # the caller did not want it; its content was not touched
    method: int = zipfile.ZIP_DEFLATED


def _check_name(name: str, label: str) -> None:
    parts = name.replace("\\", "/").split("/")
    if not name or name.startswith(("/", "\\")) or ".." in parts or name[1:2] == ":":
        raise ValueError(f"{label}: member name {name!r} points outside the archive")


def read_archive(
    kind: str, data: bytes, budget: Budget, label: str, skip: Callable[[str], bool] = lambda name: False
) -> list[Member]:
    """Every member of a zip or tar archive. A member ``skip`` names is listed but not opened."""
    out: list[Member] = []
    try:
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    budget.member(label)
                    _check_name(info.filename, label)
                    if skip(info.filename):
                        out.append(Member(info.filename, skipped=True))
                    elif info.is_dir():
                        problem = "a directory entry that has content" if info.file_size else None
                        out.append(Member(info.filename, problem=problem))
                    elif info.flag_bits & 0x1:
                        out.append(Member(info.filename, problem="zip password protection"))
                    elif stat.S_ISLNK(info.external_attr >> 16):
                        out.append(Member(info.filename, problem="a symbolic link"))
                    else:
                        with zf.open(info) as f:
                            blob = _read(f, budget, label)
                        known = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)
                        method = info.compress_type if info.compress_type in known else zipfile.ZIP_DEFLATED
                        out.append(Member(info.filename, blob, method=method))
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                for m in tf:
                    budget.member(label)
                    _check_name(m.name, label)
                    if skip(m.name):
                        out.append(Member(m.name, skipped=True))
                    elif m.isdir():
                        out.append(Member(m.name))
                    elif m.isreg():
                        out.append(Member(m.name, _read(tf.extractfile(m), budget, label)))
                    else:
                        what = "a symbolic link" if m.issym() else "a hard link" if m.islnk() else "a special file"
                        out.append(Member(m.name, problem=what))
    except (zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, EOFError, OSError) as e:
        raise ValueError(f"{label}: not a readable {kind} archive: {e}") from None
    except NotImplementedError as e:  # a zip compression method Python cannot read
        raise ValueError(f"{label}: {e}") from None
    return out


def write_archive(kind: str, members: list[Member]) -> bytes:
    """A new archive holding ``members``. Only names and contents are carried
    over: times, owners, permissions and comments of the original are not."""
    buf = io.BytesIO()
    now = time.time()
    if kind == "zip":
        stamp = time.localtime(now)[:6]
        with zipfile.ZipFile(buf, "w") as zf:
            for m in members:
                if m.data is None:
                    info = zipfile.ZipInfo(m.name if m.name.endswith("/") else m.name + "/", stamp)
                    info.external_attr = (0o40755 << 16) | 0x10
                    zf.writestr(info, b"")
                else:
                    info = zipfile.ZipInfo(m.name, stamp)
                    info.compress_type = m.method
                    info.external_attr = 0o100644 << 16
                    zf.writestr(info, m.data)
    else:
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
            for m in members:
                info = tarfile.TarInfo(m.name)
                info.mtime = int(now)
                if m.data is None:
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tf.addfile(info)
                else:
                    info.size, info.mode = len(m.data), 0o644
                    tf.addfile(info, io.BytesIO(m.data))
    return buf.getvalue()


# --------------------------------------------------------------------------
# encryption

_DIFFERENT = (
    "Anonymized output must not be readable with the key that protects the original: "
    "encrypt it with a different key or passphrase, or leave it unencrypted"
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Crypto:
    """Decrypts input layers and, when an output key or passphrase is named, encrypts output layers.

    Every secret is fetched, and every key imported and compared, in the
    constructor, so that a missing secret or a shared key stops the run before
    any data is read.
    """

    def __init__(self, access: Access):
        a = access
        if a.encrypt_passphrase and a.encrypt_key:
            raise ValueError("give either --encrypt-passphrase or --encrypt-key, not both")
        self.passphrase = secretref.passphrase(a.passphrase, "--passphrase") if a.passphrase else None
        key = secretref.resolve(a.key, "--key") if a.key else None
        self.out_passphrase = (
            secretref.passphrase(a.encrypt_passphrase, "--encrypt-passphrase") if a.encrypt_passphrase else None
        )
        out_key = secretref.resolve(a.encrypt_key, "--encrypt-key") if a.encrypt_key else None
        if self.passphrase and self.out_passphrase and hmac.compare_digest(self.passphrase, self.out_passphrase):
            raise ValueError(f"--encrypt-passphrase is the same passphrase as --passphrase. {_DIFFERENT}")
        self.encrypting = bool(self.out_passphrase or out_key)
        self.sealed_count = 0
        self.opened_output = 0  # encrypted layers of an earlier run's output that were opened (verify)
        self._sealed: dict[str, bytes] = {}  # ciphertext digest -> what was encrypted (public-key output)
        self._gpg: Gpg | None = None
        self._home: Path | None = None  # None: the user's own keyring
        self._out_home: Path | None = None
        self._empty_home: Path | None = None
        self._recipients: list[str] = []
        self._out_ids: set[str] = set()
        try:
            if key:
                self._home = self.gpg.new_home()
                self.gpg.import_key(self._home, key, "--key")
                if not self.gpg.fingerprints(self._home, secret=True):
                    raise ValueError("--key does not hold a private key")
            if out_key:
                self._out_home = self.gpg.new_home()
                self.gpg.import_key(self._out_home, out_key, "--encrypt-key")
                keys = self.gpg.fingerprints(self._out_home)
                if not keys:
                    raise ValueError("--encrypt-key does not hold a public key")
                self._recipients = sorted(keys)
                for fpr in set().union(*keys.values()):
                    self._out_ids |= key_ids(fpr)
                if self._home is not None:
                    mine = set().union(*self.gpg.fingerprints(self._home).values())
                    if mine & self._out_ids:
                        raise ValueError(f"--encrypt-key is the key given as --key. {_DIFFERENT}")
        except BaseException:
            self.close()
            raise

    @property
    def gpg(self) -> Gpg:
        if self._gpg is None:
            self._gpg = Gpg()
        return self._gpg

    def _empty(self) -> Path:
        """A keyring with no keys in it: only a passphrase can open anything here."""
        if self._empty_home is None:
            self._empty_home = self.gpg.new_home()
        return self._empty_home

    def read(self, data: bytes, label: str, limit: int | None) -> bytes:
        """Decrypt a layer of the input."""
        return self.gpg.decrypt(data, self.passphrase, self._home, limit, label).data

    def open(self, data: bytes, label: str, limit: int | None) -> bytes:
        """Decrypt a layer of the input, refusing to go on if the output key would open it too."""
        got = self.gpg.decrypt(data, self.passphrase, self._home, limit, label)
        if got.keys & self._out_ids:
            raise ValueError(f"{label}: is encrypted to the key given as --encrypt-key. {_DIFFERENT}")
        if got.hidden and self._out_ids:
            raise ValueError(
                f"{label}: has hidden recipients, so it cannot be shown that the key given as "
                f"--encrypt-key is not one of them. {_DIFFERENT}"
            )
        # Compare by what the passphrase does, not by where it came from: the
        # input's may have been typed into a prompt or cached by gpg-agent.
        if self.out_passphrase is not None and self.gpg.opens(data, self.out_passphrase, self._empty(), limit):
            raise ValueError(f"{label}: the --encrypt-passphrase also opens the input. {_DIFFERENT}")
        return got.data

    def seal(self, data: bytes, armor: bool) -> bytes:
        """Encrypt a layer of the output."""
        if self._recipients:
            out = self.gpg.encrypt(data, self._out_home, recipients=self._recipients, armor=armor)
            self._sealed[_sha(out)] = data
        else:
            out = self.gpg.encrypt(data, self._empty(), passphrase=self.out_passphrase, armor=armor)
        self.sealed_count += 1
        return out

    def reopen(self, data: bytes, label: str, limit: int | None) -> bytes:
        """Read back a layer this run encrypted. Output encrypted to a public
        key cannot be decrypted here (there is no private key), so the bytes
        on disk are matched against the ciphertext that was produced."""
        if self.out_passphrase is not None:
            return self.gpg.decrypt(data, self.out_passphrase, self._empty(), limit, label).data
        if _sha(data) not in self._sealed:
            raise ValueError(f"{label}: the encrypted data on disk is not what was written")
        return self._sealed[_sha(data)]

    def read_output(self, data: bytes, label: str, limit: int | None) -> bytes:
        """Decrypt a layer of an earlier run's output (for ``verify``), and insist
        that it is encrypted the way the options say: with the output passphrase,
        or to the output key and to no other."""
        if not self.encrypting:
            raise ValueError(
                f"{label}: the anonymized copy is encrypted; name what opens it with "
                "--encrypt-passphrase or --encrypt-key (the key that protects the original must not)"
            )
        self.opened_output += 1
        if self.out_passphrase is not None:
            return self.gpg.decrypt(data, self.out_passphrase, self._empty(), limit, label).data
        try:
            got = self.gpg.decrypt(data, self.passphrase, self._home, limit, label)
        except GpgError:
            if self._home is None:
                raise
            # Not something --key opens. The output key may be in the verifier's own
            # keyring, which gpg unlocks its usual way (--passphrase belongs to --key).
            got = self.gpg.decrypt(data, None, None, limit, label)
        if got.hidden or not (got.keys & self._out_ids) or got.keys - self._out_ids:
            raise ValueError(f"{label}: is not encrypted to the key given as --encrypt-key and to that key alone")
        return got.data

    def close(self) -> None:
        """Delete the temporary keyrings. Raises if one could not be deleted; may be called again."""
        self._sealed.clear()
        if self._gpg is not None:
            self._gpg.close()


# --------------------------------------------------------------------------
# reading: every leaf of a file, archive or directory


@dataclass
class Leaf:
    loc: Loc
    name: str  # its name without compression/encryption suffixes, e.g. "sub/a.tsv"
    fmt: str | None  # data format, or None when it is not a data file
    data: bytes
    raw: bool = False  # passed through unopened (copy)


def leaves(
    name: str,
    data: bytes,
    *,
    opener: Opener,
    budget: Budget,
    classify: Callable[[Loc], str | None] = lambda loc: None,
    loc: Loc = (),
    fmt: str | None = None,
    depth: int = 0,
) -> Iterator[Leaf]:
    """Take ``data`` apart as its ``name`` says and yield what is inside.

    ``classify`` is asked about each archive member and answers ``"skip"``,
    ``"copy"`` or None (open it).
    """
    label = show(loc) or name
    base, layers, implied = peel(name)
    for layer in layers:
        if layer.encrypted:
            data = opener(data, label, budget.left)
            budget.spend(len(data), label)
        else:
            data = inflate(layer.kind, data, budget, label)
    kind = kind_of(base, implied, fmt)
    if kind not in ("zip", "tar"):
        yield Leaf(loc, base, kind, data)
        return
    if depth >= MAX_DEPTH:
        raise ValueError(f"{label}: archives are nested more than {MAX_DEPTH} deep")
    for m in read_archive(kind, data, budget, label, lambda n: classify(loc + (n,)) == "skip"):
        mloc = loc + (m.name,)
        if m.skipped:
            continue
        if m.problem:
            raise _unsupported(mloc, m.problem)
        if m.data is None:
            continue
        if classify(mloc) == "copy":
            yield Leaf(mloc, m.name, None, m.data, raw=True)
        else:
            _refuse_mac_metadata(mloc)
            yield from leaves(
                m.name, m.data, opener=opener, budget=budget, classify=classify, loc=mloc, depth=depth + 1
            )


def _is_link(p: Path) -> bool:
    """A symbolic link, or a Windows directory junction: either can lead outside the tree."""
    if p.is_symlink():
        return True
    try:
        tag = getattr(os.lstat(p), "st_reparse_tag", 0)
    except OSError:
        return False
    return bool(tag & 0x20000000)  # Windows "name surrogate" reparse points: junctions and every other kind of link


def _dir_files(root: Path) -> Iterator[tuple[str, Path, str | None]]:
    """(relative POSIX path, path, problem) for every file under ``root``; links are not followed."""

    def unreadable(e: OSError) -> None:  # os.walk would otherwise pass over it in silence
        raise ValueError(f"{e.filename}: cannot be read: {e.strerror or e}")

    for here, dirs, files in os.walk(root, onerror=unreadable):
        dirs.sort()
        links = [d for d in dirs if _is_link(Path(here) / d)]
        dirs[:] = [d for d in dirs if d not in links]
        for name in sorted(files) + links:
            p = Path(here) / name
            problem = "a symbolic link" if _is_link(p) else None if p.is_file() else "a special file"
            yield p.relative_to(root).as_posix(), p, problem


def _read_file(p: Path, budget: Budget) -> bytes:
    with open(p, "rb") as f:  # charged as it is read: a file can grow, and a device has no size
        return _read(f, budget, str(p))


def stage_file(dst: Path) -> tuple[int, Path]:
    """Create a file beside ``dst`` under a name nothing else has, and return it open.

    It is created the ordinary way, so it has the permissions any new file gets."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for _ in range(100):
        tmp = dst.parent / f"{dst.name}.{secrets.token_hex(4)}.unverified"
        try:
            return os.open(tmp, flags, 0o666), tmp
        except FileExistsError:
            continue
    raise FileExistsError(f"cannot find an unused temporary name beside {dst}")


def tree_leaves(
    path: Path,
    *,
    opener: Opener,
    limit: int | None,
    classify: Callable[[Loc], str | None] = lambda loc: None,
    fmt: str | None = None,
) -> Iterator[Leaf]:
    """``leaves`` for a file, or for every file of a directory (each with its own size budget)."""
    if not path.is_dir():
        budget = Budget(limit)
        yield from leaves(path.name, _read_file(path, budget), opener=opener, budget=budget, classify=classify, fmt=fmt)
        return
    for rel, p, problem in _dir_files(path):
        what = classify((rel,))
        if what == "skip":
            continue
        if problem:
            raise _unsupported((rel,), problem)
        budget = Budget(limit)
        data = _read_file(p, budget)
        if what == "copy":
            yield Leaf((rel,), rel, None, data, raw=True)
        else:
            _refuse_mac_metadata((rel,))
            yield from leaves(rel, data, opener=opener, budget=budget, classify=classify, loc=(rel,), depth=1)


# --------------------------------------------------------------------------
# checking one data file against its original


def kept_names(ds: Dataset, dropped: Callable[[str], bool]) -> list[str] | None:
    """Internal CSV column names that survive --drop (None for other formats)."""
    if ds.fmt != "csv":
        return None
    return [n for n in ds.meta["names"] if not dropped(n)]


def header_issues(orig: Dataset, written: Dataset, dropped: Callable[[str], bool]) -> list[str]:
    """CSV header text must survive unchanged (minus dropped columns)."""
    if orig.fmt != "csv":
        return []
    want = [h for h, n in zip(orig.meta["header"], orig.meta["names"]) if not dropped(n)]
    return [] if written.meta["header"] == want else ["CSV header differs from the original"]


def check_data(
    ds: Dataset,
    data: bytes,
    plans: dict,
    opts: Options,
    order: list[int] | None = None,
    aligned: bool = True,
    label: str = "output",
    fmt: str | None = None,
    delimiter: str | None = None,
) -> dict:
    """Parse the bytes of an anonymized file and verify them against the original dataset."""
    dropped = selector(opts.drop)
    written = loads(
        data, fmt or ds.fmt, delimiter or ds.meta.get("delimiter"), kept_names(ds, dropped), label=label
    )
    return verify(
        ds.records, written.records, plans, null_test(opts.null_values), dropped, order,
        aligned=aligned, extra_issues=header_issues(ds, written, dropped),
    )  # fmt: skip


def _report(
    single: bool,
    files: dict[str, dict],
    issues: list[str],
    copied: list[str],
    skipped: list[str],
    exposed: Iterable[str] = (),
) -> dict:
    """One file: its verification report as it is. Several: one report per file under ``files``."""
    if single and len(files) == 1:
        rep = dict(next(iter(files.values())))
        rep["issues"] = rep["issues"] + issues
        rep["passed"] = not rep["issues"]
        return rep
    warnings = []
    if copied:
        warnings.append(f"files passed through unchanged at your request (--copy): {', '.join(copied)}")
    if exposed := list(exposed):
        warnings.append(
            "of those, these came out of an encrypted input and are in the output as they were, not anonymized: "
            + ", ".join(exposed)
        )
    if skipped:
        warnings.append(f"files left out at your request (--skip): {', '.join(skipped)}")
    if not files:
        warnings.append("no data files were found, so nothing was anonymized")
    return {
        "passed": not issues and all(f["passed"] for f in files.values()),
        "records": sum(f["records"] for f in files.values()),
        "issues": issues,
        "warnings": warnings,
        "copied": copied,
        "skipped": skipped,
        "files": files,
    }


# --------------------------------------------------------------------------
# anonymizing


class _Run:
    def __init__(self, opts: Options, access: Access, delimiter: str | None):
        self.opts, self.delimiter, self.limit = opts, delimiter, access.max_bytes
        self.copy, self.skip = matcher(access.copy), matcher(access.skip)
        self.crypto = Crypto(access)
        self.budget = Budget(self.limit)
        # What the read-back must find at each place in the output: (label, digest, copied as is).
        self.expect: dict[Loc, tuple[str, str, bool]] = {}
        self.seen: set[Loc] = set()
        self.files: dict[str, dict] = {}
        self.failures = 0  # data files whose anonymized form did not pass verification
        self.copied: list[str] = []
        self.exposed: list[str] = []
        self.skipped: list[str] = []
        self.issues: list[str] = []
        self.shuffled = False
        self.single = False

    # -- taking the input apart and building the output, all in memory -----

    def _member(self, name: str, data: bytes, src: Loc, dst: Loc, depth: int, secret: bool) -> tuple[str, bytes]:
        """One member of an archive or directory -> (output name, output bytes)."""
        here = src + (name,)
        if self.copy(here):
            self.copied.append(show(here))
            if secret:
                self.exposed.append(show(here))
            self.expect[dst + (name,)] = (show(here), _sha(data), True)
            return name, data
        _refuse_mac_metadata(here)
        base, layers, implied = peel(name)
        out_layers = [x for x in layers if not x.encrypted or self.crypto.encrypting]
        out_name = base + "".join(x.suffix for x in reversed(out_layers))
        if kind_of(base, implied) is None:
            raise _unknown(show(here))
        out = self._stack(base, implied, layers, out_layers, data, here, dst + (out_name,), None, depth, secret)
        return out_name, out

    def _stack(
        self,
        base: str,
        implied: str | None,
        layers: list[Layer],
        out_layers: list[Layer],
        data: bytes,
        src: Loc,
        dst: Loc,
        fmt: str | None,
        depth: int,
        secret: bool = False,
        label: str | None = None,
    ) -> bytes:
        label = label or show(src)
        for layer in layers:
            if layer.encrypted:
                data = self.crypto.open(data, label, self.budget.left)
                self.budget.spend(len(data), label)
                secret = True
            else:
                data = inflate(layer.kind, data, self.budget, label)
        kind = kind_of(base, implied, fmt)
        if kind in ("zip", "tar"):
            out = self._archive(kind, data, src, dst, depth, secret, label)
        else:
            out = self._data(kind, data, dst, base, label)
        for layer in reversed(out_layers):
            out = self.crypto.seal(out, layer.armor) if layer.encrypted else deflate(layer.kind, out)
        return out

    def _data(self, fmt: str, data: bytes, dst: Loc, base: str, label: str) -> bytes:
        ds = loads(data, fmt, self.delimiter, name=base, label=label)
        opts = dataclasses.replace(self.opts, int_limits=ds.meta.get("int_limits", {}))
        records, plans, order = anonymize(ds.records, opts)
        out = dumps(ds, records, selector(opts.drop))
        # Verified here, from the bytes that would be written, before any of them can reach the disk.
        report = check_data(ds, out, plans, opts, order, label=label)
        _put(self.files, label, report)
        self.failures += not report["passed"]
        self.shuffled = self.shuffled or order is not None
        self.expect[dst] = (label, _sha(out), False)
        return out

    def _archive(self, kind: str, data: bytes, src: Loc, dst: Loc, depth: int, secret: bool, label: str) -> bytes:
        if depth >= MAX_DEPTH:
            raise ValueError(f"{label}: archives are nested more than {MAX_DEPTH} deep")
        out: list[Member] = []
        names: dict[str, tuple[str, bool]] = {}
        for m in read_archive(kind, data, self.budget, label, lambda n: self.skip(src + (n,))):
            here = src + (m.name,)
            if m.skipped:
                self.skipped.append(show(here))
            elif m.problem:
                raise _unsupported(here, m.problem)
            elif m.data is None:
                self._claim(names, m.name, show(here), is_dir=True)
                out.append(m)
            else:
                out_name, blob = self._member(m.name, m.data, src, dst, depth + 1, secret)
                self._claim(names, out_name, show(here))
                out.append(dataclasses.replace(m, name=out_name, data=blob))
        return write_archive(kind, out)

    @staticmethod
    def _claim(names: dict[str, tuple[str, bool]], out_name: str, source: str, is_dir: bool = False) -> None:
        """Two members must not land on one path (``a.csv`` and ``a.csv.gpg``, ``a``
        and ``./a``, or a file and a directory entry). A directory may be listed twice."""
        key = posixpath.normpath(out_name)
        if key in names and not (is_dir and names[key][1]):
            raise ValueError(f"{names[key][0]} and {source} would both be written as {key}")
        names[key] = (source, is_dir)

    # -- reading the output back from disk ---------------------------------

    def _check(self, found: Iterable[Leaf]) -> None:
        for leaf in found:
            exp = self.expect.get(leaf.loc)
            if exp is None or leaf.loc in self.seen:
                self.issues.append(f"{show(leaf.loc) or 'output'}: not expected in the output")
                continue
            self.seen.add(leaf.loc)
            label, digest, raw = exp
            if leaf.raw != raw or not hmac.compare_digest(_sha(leaf.data), digest):
                self.issues.append(f"{label}: what was written is not what was verified")

    def _copied(self, loc: Loc) -> str | None:
        exp = self.expect.get(loc)
        return "copy" if exp is not None and exp[2] else None

    def _read_back(self, name: str, data: bytes, written: bytes, loc: Loc = ()) -> None:
        """``data`` is what the disk gave back for the ``written`` bytes."""
        if not hmac.compare_digest(_sha(data), _sha(written)):
            self.issues.append(f"{show(loc) or name}: the file on disk is not what was written")
        if loc and self._copied(loc):
            self._check([Leaf(loc, name, None, data, raw=True)])
        else:
            self._check(
                leaves(name, data, opener=self.crypto.reopen, budget=Budget(None), classify=self._copied, loc=loc,
                       depth=1 if loc else 0)
            )  # fmt: skip

    def _must_encrypt(self, encrypted: bool) -> None:
        """Naming an output key and getting unencrypted output would be a nasty surprise."""
        if self.crypto.encrypting and not encrypted:
            raise ValueError(
                "an output key or passphrase was given, but nothing in the output would be encrypted: "
                "end the output name in .gpg"
            )

    def _publishable(self) -> bool:
        """Everything expected was found on disk, and nothing else. Also does the
        last things that can fail, so that they fail before the output appears."""
        for loc, (label, _, _) in self.expect.items():
            if loc not in self.seen:
                self.issues.append(f"{label}: missing from the output")
        if self.issues:
            return False
        self.crypto.close()
        return True

    # -- the two kinds of input ---------------------------------------------

    def file(self, src: Path, dst: Path, fmt: str | None) -> None:
        if dst.is_dir():
            raise ValueError(f"{dst} is a directory; name an output file")
        base, layers, implied = peel(src.name)
        out_base, out_layers, out_implied = peel(dst.name)
        kind, out_kind = kind_of(base, implied, fmt), kind_of(out_base, out_implied)
        if kind is None:
            guess_format(base)  # raises: the format cannot be told from the name
        archives = ("zip", "tar")
        if (kind in archives or out_kind in archives) and kind != out_kind:
            was = f"a {kind} archive" if kind in archives else f"a {kind} file"
            raise ValueError(f"the input is {was}, so the output must be one too: name it like the input")
        if any(x.encrypted for x in out_layers) and not self.crypto.encrypting:
            raise ValueError(
                f"the output name ends in {next(x.suffix for x in out_layers if x.encrypted)}, but no "
                "--encrypt-passphrase or --encrypt-key was given. Anonymized output is written "
                "unencrypted unless you name a key for it: drop the suffix, or name one"
            )
        self.single = kind not in archives
        if self.single:
            self._must_encrypt(any(x.encrypted for x in out_layers))
        data = _read_file(src, self.budget)
        out = self._stack(base, implied, layers, out_layers, data, (), (), fmt, 0, label=src.name)
        del data
        self._must_encrypt(bool(self.crypto.sealed_count))
        if self.failures:
            return  # nothing is written, not even to a temporary file
        # Write beside the destination under a name nothing else has, read that file
        # back from disk and check it before it is allowed to take the output name.
        fd, tmp = stage_file(dst)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(out)
            self._read_back(dst.name, tmp.read_bytes(), out)
            del out
            if self._publishable():
                if dst.exists():
                    os.chmod(tmp, stat.S_IMODE(dst.stat().st_mode))
                os.replace(tmp, dst)
        finally:
            if os.path.lexists(tmp):
                os.unlink(tmp)

    def directory(self, src: Path, dst: Path) -> None:
        if dst.exists():
            raise ValueError(f"{dst} already exists; name an output directory that does not exist yet")
        s, d = src.resolve(), dst.resolve()
        if s == d or s in d.parents or d in s.parents:
            raise ValueError("the output directory must not be inside the input directory, or the other way round")
        tmp = dst.parent / f"{dst.name}.{secrets.token_hex(4)}.unverified"
        os.mkdir(tmp)  # fails if the name is taken; an ordinary directory, like the output it becomes
        try:
            names: dict[str, tuple[str, bool]] = {}
            written: set[str] = set()
            for rel, p, problem in _dir_files(src):
                if self.skip((rel,)):
                    self.skipped.append(rel)
                    continue
                if problem:
                    raise _unsupported((rel,), problem)
                self.budget = Budget(self.limit)  # each file of a directory is taken apart on its own
                failures = self.failures
                out_name, out = self._member(rel, _read_file(p, self.budget), (), (), 1, False)
                self._claim(names, out_name, rel)
                if self.failures > failures:
                    continue  # did not pass: it is not written, and the run will not publish anything
                target = tmp / out_name
                if target.exists():  # names that differ only in case, on a file system that does not tell them apart
                    raise ValueError(f"{rel} would overwrite another output file, {out_name}")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(out)
                where = target.relative_to(tmp).as_posix()
                written.add(where)
                self._read_back(target.name, target.read_bytes(), out, (where,))
                del out
            self._must_encrypt(bool(self.crypto.sealed_count))
            if {rel for rel, _, _ in _dir_files(tmp)} != written:
                self.issues.append("the output directory does not hold exactly the files that were written")
            if not self.failures and self._publishable():
                os.rename(tmp, dst)
        finally:
            if tmp.exists():
                shutil.rmtree(tmp)

    def report(self) -> dict:
        rep = _report(self.single, self.files, self.issues, self.copied, self.skipped, self.exposed)
        return {**rep, "rows_shuffled": self.shuffled}


def anonymize_path(
    src: str | Path,
    dst: str | Path,
    opts: Options,
    access: Access | None = None,
    fmt: str | None = None,
    delimiter: str | None = None,
) -> dict:
    """Anonymize a file, archive or directory into ``dst`` and return the verification report.

    ``dst`` is created only if ``report["passed"]``; on any failure or error
    nothing is left behind.
    """
    src, dst = Path(src), Path(dst)
    run = _Run(opts, access or Access(), delimiter)
    try:
        if src.is_dir():
            run.directory(src, dst)
        else:
            run.file(src, dst, fmt)
        return run.report()
    finally:
        run.crypto.close()


# --------------------------------------------------------------------------
# verify and inspect


def verify_paths(
    original: str | Path,
    anonymized: str | Path,
    opts: Options,
    access: Access | None = None,
    fmt: str | None = None,
    delimiter: str | None = None,
    aligned: bool = True,
) -> dict:
    """Re-check an anonymized file, archive or directory against its original.

    Members are paired by name: an anonymized member is expected under the name
    ``anonymize`` gives it with these options (without ``.gpg`` unless an output
    key or passphrase is named).
    """
    access = access or Access()
    copy, skip = matcher(access.copy), matcher(access.skip)
    crypto = Crypto(access)
    files: dict[str, dict] = {}
    issues: list[str] = []
    copied: list[str] = []
    try:

        def expected(loc: Loc, raw: bool) -> Loc:
            if crypto.encrypting:
                return loc
            out = tuple(unencrypted_name(n) for n in loc)
            return out[:-1] + loc[-1:] if raw else out

        # Where each part of the original belongs in the copy. --copy and --skip
        # are applied to the original's names; the copy is then read by these
        # decisions, not by matching the patterns again against its own names.
        mine: dict[Loc, Leaf] = {}
        single = True
        for leaf in tree_leaves(
            Path(original), opener=crypto.open, limit=access.max_bytes, fmt=fmt,
            classify=lambda loc: "skip" if skip(loc) else "copy" if copy(loc) else None,
        ):  # fmt: skip
            single = single and not leaf.loc
            label = show(leaf.loc) or Path(original).name
            if not leaf.raw and leaf.fmt is None:
                if leaf.loc:
                    raise _unknown(label)
                guess_format(leaf.name)  # raises: the format cannot be told from the name
            want = expected(leaf.loc, leaf.raw)
            if want in mine:
                raise ValueError(f"{show(mine[want].loc)} and {label} would both be written as {show(want)}")
            mine[want] = leaf

        def name_of(want: Loc) -> str:
            return show(mine[want].loc) or Path(original).name

        found: set[Loc] = set()
        for other in tree_leaves(
            Path(anonymized), opener=crypto.read_output, limit=access.max_bytes,
            classify=lambda loc: "copy" if loc in mine and mine[loc].raw else None,
        ):  # fmt: skip
            leaf = mine.get(other.loc)
            if leaf is None:
                issues.append(f"{show(other.loc) or Path(anonymized).name}: not in the original")
            elif other.loc in found:
                issues.append(f"{show(other.loc)}: found twice in the anonymized copy")
            elif leaf.raw:
                found.add(other.loc)
                if not other.raw or not hmac.compare_digest(_sha(other.data), _sha(leaf.data)):
                    issues.append(f"{name_of(other.loc)}: the copy differs from the original")
            else:
                found.add(other.loc)
                label = name_of(other.loc)
                ds = loads(leaf.data, leaf.fmt, delimiter, name=leaf.name, label=label)
                report = check_data(
                    ds, other.data, make_plans(ds.records, opts), opts, aligned=aligned, label=f"{label} (anonymized)",
                    fmt=None if leaf.loc else fmt, delimiter=delimiter,
                )  # fmt: skip
                _put(files, label, report)
        for want, leaf in mine.items():
            if leaf.raw:
                copied.append(name_of(want))
            if want not in found:
                issues.append(f"{name_of(want)}: missing from the anonymized copy (expected as {show(want) or 'a file'})")
        if crypto.encrypting and not crypto.opened_output:
            issues.append("an output key or passphrase was named, but nothing in the anonymized copy is encrypted")
        return _report(single, files, issues, copied, [])
    finally:
        crypto.close()


def inspect_path(
    path: str | Path,
    opts: Options,
    access: Access | None = None,
    fmt: str | None = None,
    delimiter: str | None = None,
) -> list[tuple[str, dict | str]]:
    """(name, column plans) for every data file inside ``path``; for a member
    that is not a data file, a note saying what would happen to it."""
    access = access or Access()
    path = Path(path)
    copy, skip = matcher(access.copy), matcher(access.skip)
    crypto = Crypto(dataclasses.replace(access, encrypt_passphrase=None, encrypt_key=None))
    out: list[tuple[str, dict | str]] = []
    try:
        for leaf in tree_leaves(
            path, opener=crypto.read, limit=access.max_bytes, fmt=fmt,
            classify=lambda loc: "skip" if skip(loc) else "copy" if copy(loc) else None,
        ):  # fmt: skip
            label = show(leaf.loc) or path.name
            if leaf.raw:
                out.append((label, "copied unchanged (--copy)"))
            elif leaf.fmt is None and leaf.loc:
                out.append((label, "not a data file: needs --copy or --skip"))
            else:
                ds = loads(leaf.data, leaf.fmt or guess_format(leaf.name), delimiter, name=leaf.name, label=label)
                out.append((label, make_plans(ds.records, opts)))
        return out
    finally:
        crypto.close()


__all__ = [
    "Access", "FORMATS", "anonymize_path", "verify_paths", "inspect_path", "leaves", "tree_leaves", "peel", "stage_file",
]  # fmt: skip
