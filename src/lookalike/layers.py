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
- every data file is verified before any of the output can be seen; the
  output is then read back from disk, taken apart again by separate code
  and must hold exactly the verified content, or it never appears.

CSV and JSON Lines files (alone or in a directory, behind any compression or
encryption) are read and written as streams and may be of any size; see
``lookalike.pipeline``. Archives, JSON and Parquet are held in memory.
Decrypted or decompressed originals are never written to disk either way.
"""

from __future__ import annotations

import bz2
import contextlib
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
import threading
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import guarantee, pipeline, secretref, streams
from .core import Options, anonymize, make_plans, null_test, selector
from .gpg import Gpg, GpgError, key_ids
from .io import EXTENSIONS, FORMATS, STREAMED, Dataset, dumps, guess_format, loads
from .streams import Digest, Spool, Unpacker, buffered, deflating, hasher, inflating
from .verify import verify

COMPRESSION = {".gz": "gz", ".bz2": "bz2", ".xz": "xz"}
ENCRYPTION = {".gpg": False, ".pgp": False, ".asc": True}  # suffix -> ASCII-armored
TAR_SHORTHAND = {".tgz": "gz", ".tbz2": "bz2", ".txz": "xz"}
ARCHIVES = {".zip": "zip", ".tar": "tar"}
MAX_DEPTH = 8
MAX_MEMBERS = 100_000  # archive members inside one input file, nested archives included
DEFAULT_MAX_BYTES = 1 << 30
CHUNK = 1 << 20
SMALL = 16 << 20  # a streamed file whose content is no larger than this is read once and kept in memory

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
    # How much of one input file (with everything it expands to) may be held in memory.
    max_bytes: int = DEFAULT_MAX_BYTES
    # The same allowance for a file that is read as a stream and never held whole; None is no limit.
    max_stream_bytes: int | None = None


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
        self._lock = threading.Lock()  # a stream's layers are read by more than one thread

    def member(self, label: str) -> None:
        """Count one archive member: entries cost time and memory even when they are empty."""
        self.members += 1
        if self.limit is not None and self.members > MAX_MEMBERS:
            raise ValueError(f"{label}: holds more than {MAX_MEMBERS} archive members")

    def spend(self, n: int, label: str) -> None:
        if self.left is not None:
            with self._lock:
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


def write_archive(kind: str, members: list[Member], now: float | None = None) -> bytes:
    """A new archive holding ``members``. Only names and contents are carried
    over: times, owners, permissions and comments of the original are not.
    ``now`` is the time its members get."""
    buf = io.BytesIO()
    now = time.time() if now is None else now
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
        self._sealed_streams: dict[str, str] = {}  # the same for streams: -> digest of the content inside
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

    # -- the same, for files that are streamed --------------------------------

    def read_stream(self, src, label: str, again: Callable | None = None):
        """Decrypt a layer of the input as it is read. (``again`` gives the encrypted layer once more.)"""
        return self.gpg.decrypt_stream(src, self.passphrase, self._home, label)

    def open_stream(self, src, label: str, again: Callable | None = None):
        """``open`` for a stream. That the output key cannot open the input is known only at its end."""

        def check(d) -> None:
            if d.keys & self._out_ids:
                raise ValueError(f"{label}: is encrypted to the key given as --encrypt-key. {_DIFFERENT}")
            if d.hidden and self._out_ids:
                raise ValueError(
                    f"{label}: has hidden recipients, so it cannot be shown that the key given as "
                    f"--encrypt-key is not one of them. {_DIFFERENT}"
                )

        return _Ended(self.read_stream(src, label), check)

    def refuse_shared_passphrase(self, src, label: str) -> None:
        """Stop if the output passphrase opens the encrypted input read from ``src``."""
        if self.out_passphrase is not None and self.gpg.opens_stream(src, self.out_passphrase, self._empty()):
            raise ValueError(f"{label}: the --encrypt-passphrase also opens the input. {_DIFFERENT}")

    def seal_stream(self, down, armor: bool, inner: list[Layer], label: str):
        """Something to write a layer of the output to; it reaches ``down`` encrypted."""
        self.sealed_count += 1
        if self._recipients:
            return _Sealing(self, down, armor, inner, label)
        return self.gpg.encrypt_stream(down.write, self._empty(), passphrase=self.out_passphrase, armor=armor)

    def content_digest(self, name: str, stream, label: str) -> str:
        """Take a file this run wrote apart, as its ``name`` says, and return a digest of the data file inside.

        Output encrypted to a public key cannot be decrypted here: its bytes
        are matched against the ciphertext this run produced, whose content
        was taken apart, by the code used here, on its way into gpg."""
        _, layers, _ = peel(name)
        opened: list = []
        try:
            for layer in layers:
                if not layer.encrypted:
                    stream = buffered(inflating(layer.kind, stream, label))
                elif self.out_passphrase is not None:
                    opened.append(self.gpg.decrypt_stream(stream, self.out_passphrase, self._empty(), label))
                    stream = buffered(opened[-1].read)
                else:
                    found = self._sealed_streams.get(_digest_of(stream))
                    if found is None:
                        raise ValueError(f"{label}: the encrypted data on disk is not what was written")
                    return found
            return _digest_of(stream)
        finally:
            for d in opened:
                d.close()

    def read_output_stream(self, src, label: str, again: Callable | None = None):
        """``read_output`` for a stream."""
        if not self.encrypting:
            raise ValueError(
                f"{label}: the anonymized copy is encrypted; name what opens it with "
                "--encrypt-passphrase or --encrypt-key (the key that protects the original must not)"
            )
        self.opened_output += 1
        if self.out_passphrase is not None:
            return self.gpg.decrypt_stream(src, self.out_passphrase, self._empty(), label)
        d = self.gpg.decrypt_stream(src, self.passphrase, self._home, label)
        if self._home is not None and again is not None:
            # Not something --key opens? The output key may be in the verifier's own keyring,
            # which gpg unlocks its usual way (--passphrase belongs to --key).
            d = _Fallback(d, lambda: self.gpg.decrypt_stream(again(), None, None, label))

        def check(d) -> None:
            if d.hidden or not (d.keys & self._out_ids) or d.keys - self._out_ids:
                raise ValueError(f"{label}: is not encrypted to the key given as --encrypt-key and to that key alone")

        return _Ended(d, check)

    def close(self) -> None:
        """Delete the temporary keyrings. Raises if one could not be deleted; may be called again."""
        self._sealed.clear()
        if self._gpg is not None:
            self._gpg.close()


def _digest_of(stream) -> str:
    h = hasher()
    while chunk := stream.read(CHUNK):
        h.update(chunk)
    return h.hexdigest()


class _Ended:
    """A decrypting stream with one more check to pass once it has ended well."""

    def __init__(self, d, check: Callable):
        self._d, self._check, self._state = d, check, None

    def read(self, n: int = -1) -> bytes:
        if isinstance(self._state, BaseException):
            raise self._state
        data = self._d.read(n)
        if not data and self._state is None:
            try:
                self._check(self._d)
                self._state = True
            except BaseException as e:
                self._state = e
                raise
        return data

    def close(self) -> None:
        self._d.close()


class _Fallback:
    """A decrypting stream, and another to use instead if the first cannot open the message at all."""

    def __init__(self, first, second: Callable):
        self._d, self._second, self._started = first, second, False

    keys = property(lambda self: self._d.keys)
    hidden = property(lambda self: self._d.hidden)

    def read(self, n: int = -1) -> bytes:
        if self._started or self._second is None:
            return self._d.read(n)
        try:
            data = self._d.read(n)
        except GpgError:
            self._d.close()
            self._d, self._second = self._second(), None
            return self._d.read(n)
        self._started = True
        return data

    def close(self) -> None:
        self._d.close()


class _Sealing:
    """Encrypts a stream to the output's public key.

    Nothing here can decrypt the result, so two things are noted on the way:
    a digest of the ciphertext, and a digest of the data file inside what is
    being encrypted, found by taking the plaintext apart with the reading code
    as it goes by. The read-back then only has to recognise the ciphertext.
    """

    def __init__(self, crypto: Crypto, down, armor: bool, inner: list[Layer], label: str):
        self._crypto, self._cipher = crypto, hasher()

        def out(chunk: bytes) -> None:
            self._cipher.update(chunk)
            down.write(chunk)

        self._enc = crypto.gpg.encrypt_stream(out, crypto._out_home, recipients=crypto._recipients, armor=armor)
        # ``inner`` are the layers inside this one, outermost first. A layer that is itself
        # encrypted is recognised by its ciphertext, like this one will be.
        self._end = Digest()
        self._nested = False
        chain = self._end
        for i, layer in enumerate(inner):
            if layer.encrypted:
                inner, self._nested = inner[:i], True
                break
        for layer in reversed(inner):
            chain = Unpacker(layer.kind, chain, label)
        self._shadow = chain

    def write(self, data: bytes) -> None:
        self._shadow.write(data)
        self._enc.write(data)

    def close(self) -> None:
        self._enc.close()
        self._shadow.close()
        inside = self._end.hash.hexdigest()
        if self._nested:  # what was unpacked is the ciphertext of the next layer in
            inside = self._crypto._sealed_streams[inside]
        self._crypto._sealed_streams[self._cipher.hexdigest()] = inside

    def abort(self) -> None:
        self._enc.abort()


# --------------------------------------------------------------------------
# streams: a data file behind its layers, read or written a piece at a time


class _Opened:
    """One reading of a ``Source``: the ``stream`` of the data file's content."""

    def __init__(self, stream, hash, part: Callable[[], float | None] = lambda: None):
        self.stream, self._hash = stream, hash
        self.part = part  # how much of the file has been read so far (0 to 1), when that can be told

    def finish(self) -> None:
        """Read to the end, which is where each layer says whether it was whole and genuine."""
        while self.stream.read(CHUNK):
            pass

    def digest(self) -> str:
        return self._hash.hexdigest()


class Source:
    """The content of one data file behind its compression and encryption layers.

    It can be read more than once, from the start each time, and is never held
    whole. ``opener(stream, label, again)`` decrypts an encrypted layer read
    from ``stream``; ``again()`` gives it that layer once more, from the start.
    """

    def __init__(
        self,
        raw: Callable[[], object],
        layers: list[Layer],
        label: str,
        opener: Callable | None = None,
        limit: int | None = None,
        max_line: int | None = None,
    ):
        self.raw, self.layers, self.label, self.opener = raw, layers, label, opener
        self.limit, self.max_line = limit, max_line
        self._small: bytes | None = None  # the content, once it has been read whole and found small

    @contextlib.contextmanager
    def open(self, upto: int | None = None) -> Iterator[_Opened]:
        """The content, or with ``upto`` what is under the first ``upto`` layers (still to be decrypted)."""
        budget, label = Budget(self.limit), self.label

        def spend(n: int) -> None:
            budget.spend(n, label)

        if upto is None and self._small is not None:
            hash = hasher()
            yield _Opened(buffered(io.BytesIO(self._small).read, hash=hash), hash)
            return
        with contextlib.ExitStack() as stack:
            f = stack.enter_context(self.raw())
            try:
                size = os.fstat(f.fileno()).st_size
            except (AttributeError, OSError, ValueError):
                size = 0
            taken = 0

            def raw_read(n: int) -> bytes:
                nonlocal taken
                data = f.read(n)
                taken += len(data)
                return data

            def part() -> float | None:
                return min(1.0, taken / size) if size and taken else None

            stream = buffered(raw_read, spend)
            for i, layer in enumerate(self.layers[:upto]):
                if layer.encrypted:
                    d = self.opener(stream, label, lambda i=i: stack.enter_context(self.open(upto=i)).stream)
                    stack.callback(d.close)
                    stream = buffered(d.read, spend)
                else:
                    stream = buffered(inflating(layer.kind, stream, label), spend)
            hash = hasher()
            read = self._guarded(stream.read1) if upto is None and self.max_line is not None else stream.read1
            if upto is not None:
                yield _Opened(buffered(read, hash=hash), hash)
                return
            # A small file is kept (in memory) once it has been read to its end, so that the
            # readings that follow need not decrypt and decompress it again.
            parts: list[bytes] | None = []
            held, ended = 0, False

            def keeping(n: int) -> bytes:
                nonlocal parts, held, ended
                data = read(n)
                if not data:
                    ended = True
                elif parts is not None:
                    parts.append(data)
                    held += len(data)
                    if held > SMALL:
                        parts = None
                return data

            yield _Opened(buffered(keeping, hash=hash), hash, part)
            if ended and parts is not None:
                self._small = b"".join(parts)

    def _guarded(self, read: Callable[[int], bytes]) -> Callable[[int], bytes]:
        """A line is the least that is held at once, so one line may not be longer than what may be held."""
        limit, label, run = self.max_line, self.label, 0

        def guarded(n: int) -> bytes:
            nonlocal run
            data = read(n)
            last = max(data.rfind(b"\n"), data.rfind(b"\r"))
            if last < 0:
                longest = run = run + len(data)
            else:
                ends = [i for i in (data.find(b"\n"), data.find(b"\r")) if i >= 0]
                longest, run = run + min(ends), len(data) - 1 - last  # the line that ends here; the one that starts
                if limit < len(data):  # and the lines that lie wholly within this piece
                    longest = max(longest, max(map(len, data[: last + 1].splitlines()), default=0))
                longest = max(longest, run)
            if longest > limit:
                raise ValueError(
                    f"{label}: holds a line longer than the {limit >> 20} MiB that may be held in memory at once; "
                    "raise --max-size if that is expected"
                )
            return data

        return guarded

    def check_keys(self, crypto: "Crypto") -> None:
        """Before anything else is done: the output passphrase must not open any encrypted layer of the input."""
        if crypto.out_passphrase is None:
            return
        for i, layer in enumerate(self.layers):
            if layer.encrypted:
                with self.open(upto=i) as f:
                    crypto.refuse_shared_passphrase(f.stream, self.label)


class Sink:
    """Where the bytes of an anonymized data file go: through the output's
    compression and encryption layers into a ``Spool``."""

    def __init__(self, out_layers: list[Layer], crypto: "Crypto", open_file: Callable | None, label: str, keep="default"):
        self.spool = Spool(open_file, streams.SPOOL if keep == "default" else keep)
        self._stages: list = []  # from the data file outwards
        down = self.spool
        for i, layer in enumerate(out_layers):  # outermost first
            if layer.encrypted:
                down = crypto.seal_stream(down, layer.armor, out_layers[i + 1 :], label)
            else:
                down = deflating(layer.kind, down)
            self._stages.insert(0, down)
        self.write = down.write
        self._closed = False

    def close(self) -> None:
        """Finish every layer: after this the spool holds the whole file."""
        for stage in self._stages:
            stage.close()
        self._closed = True  # (not before: a layer that fails to finish leaves the ones outside it to ``abort``)

    def abort(self) -> None:
        """Stop without finishing (nothing written so far is to be used). Does nothing after ``close``."""
        failed: BaseException | None = None
        if not self._closed:
            self._closed = True
            for stage in self._stages:  # every one of them, whatever happens to another
                if hasattr(stage, "abort"):
                    try:
                        stage.abort()
                    except Exception as e:
                        failed = failed or e
        try:
            self.spool.close()
        finally:
            if failed is not None:
                raise failed


# --------------------------------------------------------------------------
# reading: every leaf of a file, archive or directory


@dataclass
class Leaf:
    loc: Loc
    name: str  # its name without compression/encryption suffixes, e.g. "sub/a.tsv"
    fmt: str | None  # data format, or None when it is not a data file
    data: bytes
    raw: bool = False  # passed through unopened (copy)
    source: Source | None = None  # set, with no ``data``, for a file that is read as a stream

    def content(self) -> Source:
        """The data file's content as a stream, wherever it is held."""
        data = self.data
        return self.source or Source(lambda: io.BytesIO(data), [], show(self.loc) or self.name)


@dataclass
class Streams:
    """How ``tree_leaves`` reads the files it does not hold in memory."""

    opener: Callable  # (stream, label, again) -> a decrypting stream
    limit: int | None  # bytes one reading of a file may take, layers added up
    max_line: int | None

    def source(self, path: Path, name: str, label: str) -> Source:
        _, layers, _ = peel(name)
        return Source(lambda: open(path, "rb"), layers, label, self.opener, self.limit, self.max_line)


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

    Only its owner can read it: what goes into it may not have been verified yet.
    ``publish`` gives it the permissions of the file it becomes."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    for _ in range(100):
        tmp = dst.parent / f"{dst.name}.{secrets.token_hex(4)}.unverified"
        try:
            return os.open(tmp, flags, 0o600), tmp
        except FileExistsError:
            continue
    raise FileExistsError(f"cannot find an unused temporary name beside {dst}")


def _ordinary_mode(beside: Path, directory: bool) -> int:
    """The permissions a file or directory gets when it is made the ordinary way next to ``beside``.

    Found by making one: what it gets depends on the umask and on what the folder hands down, and
    the umask can only be read by changing it, for every thread at once."""
    for _ in range(100):
        probe = beside.parent / f"{beside.name}.{secrets.token_hex(4)}.unverified"
        try:
            if directory:
                os.mkdir(probe)
            else:
                os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666))
        except FileExistsError:
            continue
        try:
            return stat.S_IMODE(os.stat(probe).st_mode)
        finally:
            os.rmdir(probe) if directory else os.unlink(probe)
    raise FileExistsError(f"cannot find an unused temporary name beside {beside}")


def publish(tmp: Path, dst: Path) -> None:
    """Let a staged file or directory, verified by now, take the output name, with the
    permissions of what it replaces, or else those any new file or directory gets."""
    if not tmp.is_dir() and dst.exists():
        mode = stat.S_IMODE(dst.stat().st_mode)
    else:
        mode = _ordinary_mode(dst, tmp.is_dir())
    os.chmod(tmp, mode)
    os.replace(tmp, dst)


def streamed(name: str, fmt: str | None = None) -> str | None:
    """The format of a file that is read as a stream (CSV or JSON Lines, not an archive), else None."""
    base, _, implied = peel(name)
    kind = kind_of(base, implied, fmt)
    return kind if kind in STREAMED else None


def tree_leaves(
    path: Path,
    *,
    opener: Opener,
    limit: int | None,
    classify: Callable[[Loc], str | None] = lambda loc: None,
    fmt: str | None = None,
    streams: Streams | None = None,
) -> Iterator[Leaf]:
    """``leaves`` for a file, or for every file of a directory (each with its own size budget).

    With ``streams``, a CSV or JSON Lines file is not read here: its leaf has a
    ``source`` to read it from, and no ``data``."""
    if not path.is_dir():
        if streams and (kind := streamed(path.name, fmt)):
            yield Leaf((), peel(path.name)[0], kind, b"", source=streams.source(path, path.name, path.name))
            return
        budget = Budget(limit)
        yield from leaves(path.name, _read_file(path, budget), opener=opener, budget=budget, classify=classify, fmt=fmt)
        return
    for rel, p, problem in _dir_files(path):
        what = classify((rel,))
        if what == "skip":
            continue
        if problem:
            raise _unsupported((rel,), problem)
        if streams and what != "copy" and (kind := streamed(rel)):
            _refuse_mac_metadata((rel,))
            yield Leaf((rel,), peel(rel)[0], kind, b"", source=streams.source(p, rel, rel))
            continue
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
        self.stream_limit = access.max_stream_bytes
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
        self.data_files = 1  # that share the privacy budget (--guarantee-anonymity)
        self.started = time.time() if opts.guarantee_anonymity else None  # (when it ended may depend on the data)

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

    def _streams(self, fmt: str | None) -> bool:
        """Whether a data file of this format is taken through as a stream (rows cannot be shuffled that way)."""
        return fmt in STREAMED and (self.opts.guarantee_anonymity or not self.opts.shuffle_rows)

    def _within_budget(self, label: str) -> None:
        """Before a data file is looked at: is there anything left of the epsilon shared by all of them?"""
        if self.opts.guarantee_anonymity and len(self.files) >= self.data_files:
            raise ValueError(f"{label}: there are more data files now than when they were counted; run it again")

    def _stream(self, source: Source, sink: Sink, fmt: str, base: str, label: str, dst: Loc) -> bool:
        """Anonymize one data file from ``source`` into ``sink``, verifying what is written. True if it passed."""
        source.check_keys(self.crypto)
        self._within_budget(label)
        if self.opts.guarantee_anonymity:
            report, digest = pipeline.synthesize(
                source, sink.write, fmt, base, label, self.opts, self.delimiter, self.data_files
            )
        else:
            report, digest = pipeline.anonymize(source, sink.write, fmt, base, label, self.opts, self.delimiter)
        _put(self.files, label, report)
        self.failures += not report["passed"]
        if not report["passed"]:
            sink.abort()
            return False
        sink.close()
        self.expect[dst] = (label, digest, False)
        return True

    def _data(self, fmt: str, data: bytes, dst: Loc, base: str, label: str) -> bytes:
        if self._streams(fmt):  # the same code that handles a file too large to hold
            sink = Sink([], self.crypto, None, label, keep=None)
            if not self._stream(Source(lambda: io.BytesIO(data), [], label), sink, fmt, base, label, dst):
                return b""
            out = sink.spool.getvalue()
            if not hmac.compare_digest(sink.spool.hash.hexdigest(), self.expect[dst][1]):
                raise ValueError(f"{label}: what was produced is not what was verified")
            self.expect[dst] = (label, _sha(out), False)
            return out
        ds = loads(data, fmt, self.delimiter, name=base, label=label)
        opts = dataclasses.replace(self.opts, int_limits=ds.meta.get("int_limits", {}))
        dropped, order = selector(opts.drop), None
        if opts.guarantee_anonymity:
            if ds.meta.get("top") == "single":
                raise ValueError(f"{label}: holds a single record, and no single record can be made up anonymously")
            self._within_budget(label)
            schema = ds.meta.get("schema")
            records, report = guarantee.synthesize(ds.records, opts, self.data_files, schema, guarantee.JSON)
            if schema is not None:
                ds = dataclasses.replace(ds, meta={**ds.meta, "schema": guarantee.bare_schema(schema, dropped)})
            out = dumps(ds, records, dropped)
            written = loads(out, fmt, label=f"{label} (anonymized)").records
            if not guarantee.same(written, records):
                report["issues"].append("what was written is not what was made up")
                report["passed"] = False
        else:
            records, plans, order = anonymize(ds.records, opts)
            out = dumps(ds, records, dropped)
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
        members = read_archive(kind, data, self.budget, label, lambda n: self.skip(src + (n,)))
        if self.opts.guarantee_anonymity:  # the order may depend on the data: the largest first, say
            members.sort(key=lambda m: m.name)
        for m in members:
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
                method = zipfile.ZIP_DEFLATED if self.opts.guarantee_anonymity else m.method  # (it may depend on the data)
                out.append(dataclasses.replace(m, name=out_name, data=blob, method=method))
        return write_archive(kind, out, self.started)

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

    def _read_back_stream(self, name: str, path: Path, written: str, loc: Loc = ()) -> None:
        """``_read_back`` for a streamed file: ``written`` is the digest of the bytes sent to ``path``."""
        label = show(loc) or name
        on_disk = hasher()
        with open(path, "rb") as f:
            stream = buffered(f.read, hash=on_disk)
            digest = self.crypto.content_digest(name, stream, label)
            while stream.read(CHUNK):
                pass
        if not hmac.compare_digest(on_disk.hexdigest(), written):
            self.issues.append(f"{label}: the file on disk is not what was written")
        exp = self.expect.get(loc)
        if exp is None or loc in self.seen:
            self.issues.append(f"{label}: not expected in the output")
            return
        self.seen.add(loc)
        if exp[2] or not hmac.compare_digest(digest, exp[1]):
            self.issues.append(f"{exp[0]}: what was written is not what was verified")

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
        if self._streams(kind):
            return self._file_stream(src, dst, kind, base, layers, out_layers)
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
                publish(tmp, dst)
        finally:
            if os.path.lexists(tmp):
                os.unlink(tmp)

    def _source(self, path: Path, layers: list[Layer], label: str) -> Source:
        return Source(lambda: open(path, "rb"), layers, label, self.crypto.open_stream, self.stream_limit, self.limit)

    def _file_stream(self, src: Path, dst: Path, fmt: str, base: str, layers: list[Layer], out_layers: list[Layer]) -> None:
        """``file`` for CSV and JSON Lines: read twice as a stream, never held whole."""
        staged: list[Path] = []

        def open_file():
            fd, tmp = stage_file(dst)
            staged.append(tmp)
            return os.fdopen(fd, "wb")

        # Output small enough to hold is not written anywhere until it has passed; a larger one
        # goes to a file beside the destination under a name nothing else has. Either way that
        # file is read back from disk and checked before it is allowed to take the output name.
        sink = Sink(out_layers, self.crypto, open_file, src.name)
        try:
            if not self._stream(self._source(src, layers, src.name), sink, fmt, base, src.name, ()):
                return
            self._must_encrypt(bool(self.crypto.sealed_count))
            sink.spool.commit()
            tmp = staged[0]
            self._read_back_stream(dst.name, tmp, sink.spool.hash.hexdigest())
            if self._publishable():
                publish(tmp, dst)
        finally:
            try:
                sink.abort()
            finally:
                for tmp in staged:
                    if os.path.lexists(tmp):
                        os.unlink(tmp)

    def _member_stream(self, rel: str, p: Path, tmp: Path, names: dict, written: set[str]) -> bool:
        """A CSV or JSON Lines file of a directory, as a stream. False if ``rel`` is not one."""
        base, layers, implied = peel(rel)
        fmt = kind_of(base, implied)
        if self.copy((rel,)) or not self._streams(fmt):
            return False
        _refuse_mac_metadata((rel,))
        out_layers = [x for x in layers if not x.encrypted or self.crypto.encrypting]
        out_name = base + "".join(x.suffix for x in reversed(out_layers))
        self._claim(names, out_name, rel)
        target = tmp / out_name

        def open_file():
            if target.exists():  # names that differ only in case, on a file system that does not tell them apart
                raise ValueError(f"{rel} would overwrite another output file, {out_name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            return open(target, "xb")

        sink = Sink(out_layers, self.crypto, open_file, rel)
        try:
            if self._stream(self._source(p, layers, rel), sink, fmt, base, rel, (out_name,)):
                sink.spool.commit()
                where = target.relative_to(tmp).as_posix()
                written.add(where)
                self._read_back_stream(target.name, target, sink.spool.hash.hexdigest(), (where,))
        finally:
            sink.abort()
        return True

    def directory(self, src: Path, dst: Path) -> None:
        if dst.exists():
            raise ValueError(f"{dst} already exists; name an output directory that does not exist yet")
        s, d = src.resolve(), dst.resolve()
        if s == d or s in d.parents or d in s.parents:
            raise ValueError("the output directory must not be inside the input directory, or the other way round")
        tmp = dst.parent / f"{dst.name}.{secrets.token_hex(4)}.unverified"
        # Fails if the name is taken. Only its owner can look inside until it is published: files
        # too large to hold are written there before the verdict on them is in. (Not on Windows,
        # where that would stay with the directory once it has its name: there it has, from the
        # start, the permissions its folder hands down.)
        os.mkdir(tmp) if os.name == "nt" else os.mkdir(tmp, 0o700)
        try:
            names: dict[str, tuple[str, bool]] = {}
            written: set[str] = set()
            for rel, p, problem in _dir_files(src):
                if self.skip((rel,)):
                    self.skipped.append(rel)
                    continue
                if problem:
                    raise _unsupported((rel,), problem)
                if self._member_stream(rel, p, tmp, names, written):
                    continue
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
                publish(tmp, dst)
        finally:
            if tmp.exists():
                shutil.rmtree(tmp)

    def report(self) -> dict:
        files, skipped = self.files, self.skipped
        if self.opts.guarantee_anonymity:  # by name, not as they were found
            files, skipped = dict(sorted(files.items())), sorted(skipped)
        rep = _report(self.single, files, self.issues, self.copied, skipped, self.exposed)
        if self.opts.guarantee_anonymity and "guarantee" not in rep:  # of all the files together
            rep["guarantee"] = guarantee.describe(self.opts, self.data_files)
        return {**rep, "rows_shuffled": self.shuffled}


def _count_data_files(src: Path, access: Access, fmt: str | None) -> int:
    """How many data files a directory or archive holds."""
    base, _, implied = peel(src.name)
    if not src.is_dir() and kind_of(base, implied, fmt) not in ("zip", "tar"):
        return 1
    skip = matcher(access.skip)
    crypto = Crypto(dataclasses.replace(access, encrypt_passphrase=None, encrypt_key=None))
    try:
        found = tree_leaves(
            src, opener=crypto.read, limit=access.max_bytes, fmt=fmt,
            classify=lambda loc: "skip" if skip(loc) else None,
            streams=Streams(crypto.read_stream, access.max_stream_bytes, access.max_bytes),
        )  # fmt: skip
        return max(1, sum(1 for leaf in found if leaf.fmt is not None))
    finally:
        crypto.close()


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
    guarantee.check_options(opts)
    access = access or Access()
    if opts.guarantee_anonymity and access.copy:
        raise ValueError(
            "--copy cannot be combined with --guarantee-anonymity: a copied file is the source's own; --skip it"
        )
    run = _Run(opts, access, delimiter)
    try:
        if opts.guarantee_anonymity:
            run.data_files = _count_data_files(src, access, fmt)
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
    if opts.guarantee_anonymity:
        raise ValueError(
            "output made with --guarantee-anonymity cannot be verified against its original: no record of the one "
            "belongs to a record of the other, and the guarantee lies in how the output was made, which the two "
            "files do not show. What can be checked was checked when it was written"
        )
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
            streams=Streams(crypto.open_stream, access.max_stream_bytes, access.max_bytes),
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
            streams=Streams(crypto.read_output_stream, access.max_stream_bytes, access.max_bytes),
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
            elif leaf.fmt in STREAMED:
                found.add(other.loc)
                label = name_of(other.loc)
                if leaf.source is not None:
                    leaf.source.check_keys(crypto)
                report = pipeline.verify(
                    leaf.content(), other.content(), leaf.fmt, leaf.name, label, opts, delimiter, aligned
                )
                _put(files, label, report)
            else:
                found.add(other.loc)
                label = name_of(other.loc)
                if other.source is not None:  # the copy is named as a CSV or JSON Lines file and the original is not
                    raise ValueError(f"{label}: the anonymized copy is not the kind of file the original is")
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
            streams=Streams(crypto.read_stream, access.max_stream_bytes, access.max_bytes),
        ):  # fmt: skip
            label = show(leaf.loc) or path.name
            if leaf.raw:
                out.append((label, "copied unchanged (--copy)"))
            elif leaf.fmt is None and leaf.loc:
                out.append((label, "not a data file: needs --copy or --skip"))
            elif leaf.fmt in STREAMED:
                out.append((label, pipeline.plans_of(leaf.content(), leaf.fmt, leaf.name, label, delimiter, opts)))
            else:
                ds = loads(leaf.data, leaf.fmt or guess_format(leaf.name), delimiter, name=leaf.name, label=label)
                out.append((label, make_plans(ds.records, opts)))
        return out
    finally:
        crypto.close()


__all__ = [
    "Access", "FORMATS", "anonymize_path", "verify_paths", "inspect_path", "leaves", "tree_leaves", "peel", "stage_file",
]  # fmt: skip
