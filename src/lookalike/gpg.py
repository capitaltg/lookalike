"""OpenPGP through the ``gpg`` program.

Rules this module keeps:

- Everything gpg is given (a passphrase, a key, the data) goes in on its
  standard input, and everything it produces comes back through a pipe into
  memory. No data, key or passphrase is ever placed in a file or in gpg's
  arguments. The only file written is gpg's status output (result codes, key
  IDs and the file name stored inside a message).
- gpg's error text is read into memory to tell failures apart and is never
  repeated: it can quote a line of what gpg was given.
- A key fetched from a secret store is imported into a throwaway keyring that
  is deleted afterwards; the user's own keyring is read only when no key was
  named.
- The user's ``gpg.conf`` is not read (``--no-options``), so a setting there
  cannot redirect output to a file or add a recipient.
"""

from __future__ import annotations

import functools
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

MIN_VERSION = (2, 2, 0)
CHUNK = 1 << 20
GRACE = 10  # seconds a pipe may stay open after gpg has exited (a helper it started can hold it)
ERR_KEEP = 1 << 16  # how much of gpg's error text is kept (in memory) to classify a failure

# libgpg-error codes (the low 16 bits of the number in an ERROR or FAILURE status line)
_CODES = {
    9: "no public key",
    11: "bad passphrase",
    14: "invalid packet",
    15: "invalid armor",
    17: "no secret key",
    53: "unusable public key",
    54: "unusable secret key",
    58: "no data",
    85: "no pinentry",
    99: "cancelled",
    152: "decryption failed",
}


class GpgError(RuntimeError):
    pass


@dataclass
class Decrypted:
    data: bytes
    # Key IDs and fingerprints (upper-case hex) the message was encrypted to / opened with.
    keys: set[str] = field(default_factory=set)
    # Some recipient's key ID is withheld, other than the key that opened the message.
    hidden: bool = False


@dataclass
class _Result:
    rc: int
    out: bytes
    status: list[list[str]]
    err: str  # for telling failures apart only; never shown
    too_big: bool = False
    fed: bool = True  # gpg took everything it was sent

    def has(self, word: str) -> bool:
        return any(s and s[0] == word for s in self.status)

    def codes(self) -> list[tuple[str, int]]:
        """(where, error code) of every error gpg reported in its status output."""
        out = []
        for s in self.status:
            if s and s[0] in ("ERROR", "FAILURE") and len(s) > 2 and (m := re.match(r"\d+", s[2])):
                out.append((s[1], int(m.group()) & 0xFFFF))
        return out

    def said(self) -> str:
        """Why gpg failed, from its status codes. Its error text is not repeated:
        it can quote a line of the data or key it was given."""
        why = [f"{where}: {_CODES.get(code, f'error {code}')}" for where, code in self.codes() if where != "gpg-exit"]
        if self.has("INV_RECP"):
            why.append("a recipient key cannot be used")
        if not self.fed and self.rc == 0:
            why.append("gpg stopped reading before the end of its input")
        return f"gpg exit status {self.rc}" + (f" ({'; '.join(why)})" if why else "")


def key_ids(fingerprint: str) -> set[str]:
    """Everything gpg may call a key: its fingerprint and its 64-bit key ID
    (the last 16 hex digits of a v4 fingerprint, the first 16 of a v5 one)."""
    f = fingerprint.upper()
    return {f, f[-16:], f[:16]}


@functools.lru_cache(maxsize=None)
def _wants_posix_paths(exe: str) -> bool:
    """Git for Windows ships an MSYS build of gpg: it reads ``C:\\Users\\x`` as a
    relative path and wants ``/c/Users/x``. Gpg4win's build takes Windows paths."""
    if os.name != "nt":
        return False
    try:
        said = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(re.search(r"^Home: /", said, re.M))


def path_for(exe: str, p: object) -> str:
    """The path ``p`` in the form this gpg program reads."""
    s = str(p)
    if not _wants_posix_paths(exe):
        return s
    if cyg := shutil.which("cygpath", path=os.path.dirname(exe)):
        try:
            r = subprocess.run([cyg, "-u", s], capture_output=True, text=True, timeout=30)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    drive, rest = os.path.splitdrive(os.path.abspath(s))
    rest = rest.replace("\\", "/")
    return f"/{drive[0].lower()}{rest}" if len(drive) == 2 else rest


def _gpgconf(exe: str) -> str | None:
    return shutil.which("gpgconf", path=os.path.dirname(exe)) or shutil.which("gpgconf")


def launch_agent(exe: str, home: object = None) -> None:
    """Start the gpg-agent of a keyring before gpg needs it.

    Left to gpg, the agent starts as a child of the gpg run that first needs it
    and, on Windows, inherits the pipes that run's output is read from; the end
    of the output would then never arrive. Started here it has no pipes at all."""
    if conf := _gpgconf(exe):
        where = ["--homedir", path_for(exe, home)] if home is not None else []
        try:
            null = subprocess.DEVNULL
            subprocess.run([conf, *where, "--launch", "gpg-agent"], stdin=null, stdout=null, stderr=null, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass  # gpg will start it itself


class Gpg:
    def __init__(self) -> None:
        exe = shutil.which("gpg") or shutil.which("gpg2")
        if not exe:
            raise GpgError(
                "encrypted files need GnuPG, and no gpg program was found on the PATH "
                "(Windows: it comes with Git Bash and Gpg4win; macOS: brew install gnupg)"
            )
        self.exe = exe
        try:
            first = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30).stdout
        except (OSError, subprocess.SubprocessError) as e:
            raise GpgError(f"cannot run {exe}: {e}") from None
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", first.splitlines()[0] if first else "")
        self.version = tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
        if self.version < MIN_VERSION:
            raise GpgError(
                f"{exe} is GnuPG {'.'.join(map(str, self.version))}; "
                f"{'.'.join(map(str, MIN_VERSION))} or newer is needed"
            )
        self._scratch: Path | None = None
        self._homes: list[Path] = []
        self._agents: set[Path | None] = set()  # keyrings whose agent was started
        self._n = 0

    # -- temporary places -------------------------------------------------

    def _dir(self) -> Path:
        base = tempfile.gettempdir()
        # gpg-agent listens on a socket inside the keyring directory, and a
        # socket path may only be about 100 characters long.
        if os.name == "posix" and len(base) > 60 and os.path.isdir("/tmp"):
            base = "/tmp"
        return Path(tempfile.mkdtemp(prefix="lookalike-", dir=base))  # mode 0700

    def _log(self) -> Path:
        """A new name for a file that receives gpg's status or error output."""
        if self._scratch is None:
            self._scratch = self._dir()
        self._n += 1
        return self._scratch / f"log{self._n}"

    def new_home(self) -> Path:
        """A fresh, empty keyring directory that ``close`` removes."""
        home = self._dir()
        self._homes.append(home)
        return home

    def close(self) -> None:
        """Stop the agents and delete every temporary keyring. May be called again."""
        conf = _gpgconf(self.exe)
        for home in self._homes:
            if conf and home.exists():  # the agent holds the imported key (and, on Windows, the directory)
                try:
                    where = path_for(self.exe, home)
                    subprocess.run([conf, "--homedir", where, "--kill", "all"], capture_output=True, timeout=30)
                except (OSError, subprocess.SubprocessError):
                    pass
            for _ in range(10):  # on Windows the directory may stay locked for a moment after the agent stops
                shutil.rmtree(home, ignore_errors=True)
                if not home.exists():
                    break
                time.sleep(0.2)
        self._homes = [h for h in self._homes if h.exists()]
        if self._scratch is not None:
            shutil.rmtree(self._scratch, ignore_errors=True)
            self._scratch = None
        if self._homes:
            raise GpgError(
                "could not delete the temporary keyring; remove it by hand: " + ", ".join(map(str, self._homes))
            )

    # -- running gpg ------------------------------------------------------

    def _start(self, args: list[str], home: Path | None) -> tuple[subprocess.Popen, Path]:
        """Start gpg with all three of its streams on pipes; returns it and the file its status goes to."""
        if home not in self._agents:
            self._agents.add(home)
            launch_agent(self.exe, home)
        status = self._log()
        cmd = [self.exe, "--no-options", "--batch", "--no-tty", "--yes", "--status-file", path_for(self.exe, status)]
        if home is not None:
            cmd += ["--homedir", path_for(self.exe, home)]
        env = {**os.environ, "LC_ALL": "C"}
        try:
            pipe = subprocess.PIPE
            return subprocess.Popen(cmd + args, stdin=pipe, stdout=pipe, stderr=pipe, env=env), status
        except OSError as e:
            raise GpgError(f"cannot run {self.exe}: {e}") from None

    @staticmethod
    def _words(status: Path, finished: bool = True) -> list[list[str]]:
        """The status lines gpg wrote, as lists of words; the file is removed."""
        try:
            lines = status.read_text("utf-8", "replace").splitlines() if finished else []
        except OSError:
            lines = []
        try:
            status.unlink()
        except OSError:
            pass
        return [w for ln in lines if ln.startswith("[GNUPG:] ") and (w := ln.split()[1:])]

    def _run(self, args: list[str], home: Path | None, stdin: bytes = b"", limit: int | None = None) -> _Result:
        """Run gpg, feed it ``stdin`` and collect its standard output, up to ``limit`` bytes."""
        p, status = self._start(args, home)
        out, err = bytearray(), bytearray()
        flags = {"unfed": False, "too_big": False}

        def feed() -> None:
            try:
                p.stdin.write(stdin)
                p.stdin.close()
            except (OSError, ValueError):  # gpg stopped reading before the end
                flags["unfed"] = True

        def collect() -> None:
            try:
                while chunk := p.stdout.read1(CHUNK):
                    out.extend(chunk)
                    if limit is not None and len(out) > limit:
                        flags["too_big"] = True
                        p.kill()
                        break
            except (OSError, ValueError):
                pass

        def drain() -> None:  # kept in memory, and only the first part
            try:
                while chunk := p.stderr.read1(CHUNK):
                    if len(err) < ERR_KEEP:
                        err.extend(chunk[: ERR_KEEP - len(err)])
            except (OSError, ValueError):
                pass

        started: list[threading.Thread] = []
        finished = False
        try:
            for work in (feed, collect, drain):
                t = threading.Thread(target=work, daemon=True)
                t.start()
                started.append(t)
            p.wait()
            finished = True
        finally:
            if not finished:  # interrupted, or something broke: do not wait for gpg to finish
                p.kill()
                p.wait()
            # Everything gpg wrote is read within moments of its exit. A pipe that stays open longer is
            # being held by a helper gpg started; its reader is left behind rather than waited for.
            for t in started:
                t.join(GRACE)
            for t, f in zip(started, (p.stdin, p.stdout, p.stderr)):
                if not t.is_alive():
                    try:
                        f.close()
                    except OSError:
                        pass
            words = self._words(status, finished)
        fed = len(started) == 3 and not flags["unfed"] and not started[0].is_alive()
        return _Result(p.returncode, bytes(out), words, bytes(err).decode("utf-8", "replace"), flags["too_big"], fed)

    def _pass(self, passphrase: bytes | None, home: Path | None = None) -> tuple[list[str], bytes]:
        """Arguments that make gpg take the passphrase from the first line of its standard input.

        gpg reads that line one byte at a time, so the data can follow it on the same stream.
        Without a passphrase, gpg may ask for one in its own prompt, but only for the
        user's own keyring: a key that came from a secret store never prompts (on a
        machine nobody is watching, the prompt would wait for ever)."""
        if passphrase is None:
            return (["--pinentry-mode", "cancel"] if home is not None else []), b""
        args = ["--pinentry-mode", "loopback", "--passphrase-fd", "0"]
        if self.version >= (2, 2, 7):
            args.append("--no-symkey-cache")
        return args, passphrase + b"\n"

    # -- keys -------------------------------------------------------------

    def import_key(self, home: Path, key: bytes, option: str) -> None:
        """Import a key into ``home``. The only copy on disk is the one inside
        that keyring, still protected by the key's own passphrase."""
        r = self._run(["--import"], home, key)
        if not (r.has("IMPORT_OK") and r.rc == 0 and r.fed):
            raise GpgError(f"{option}: gpg could not import the key: {r.said()}")

    def fingerprints(self, home: Path | None, secret: bool = False) -> dict[str, set[str]]:
        """{primary fingerprint: fingerprints of the key and its subkeys}."""
        r = self._run(
            ["--with-colons", "--with-subkey-fingerprint", "--list-secret-keys" if secret else "--list-keys"], home
        )
        if r.rc != 0:
            raise GpgError(f"gpg could not list keys: {r.said()}")
        keys: dict[str, set[str]] = {}
        primary, kind = None, ""
        for line in r.out.decode("utf-8", "replace").splitlines():
            rec = line.split(":")
            if rec[0] in ("pub", "sec", "sub", "ssb"):
                kind = rec[0]
            elif rec[0] == "fpr" and len(rec) > 9:
                if kind in ("pub", "sec"):
                    primary = rec[9].upper()
                    keys[primary] = {primary}
                elif primary:
                    keys[primary].add(rec[9].upper())
                kind = ""
        return keys

    # -- messages ---------------------------------------------------------

    def _decrypt(self, data: bytes, passphrase: bytes | None, home: Path | None, limit: int | None) -> _Result:
        extra, first = self._pass(passphrase, home)
        # A signature inside the message is not checked (its key is usually not at hand, and a
        # missing one would make gpg report failure); integrity comes from the encryption itself.
        return self._run([*extra, "--skip-verify", "--output", "-", "--decrypt"], home, first + data, limit)

    @staticmethod
    def _opened(r: _Result, size: int | None = None) -> bool:
        """Decrypted and integrity-checked, with all of the input read and all of the output
        (``size`` bytes, when it was not collected in ``r.out``) received."""
        if not (r.fed and not r.too_big and r.has("DECRYPTION_OKAY") and r.has("GOODMDC")) or r.has("DECRYPTION_FAILED"):
            return False
        sizes = [int(s[1]) for s in r.status if s[0] == "PLAINTEXT_LENGTH" and len(s) > 1 and s[1].isdigit()]
        if sizes and sum(sizes) != (len(r.out) if size is None else size):
            return False
        if r.rc == 0:
            return True
        # GnuPG 2.4 and older exit with an error after a message with a hidden recipient was opened
        # through another recipient: trying our key on the hidden one failed, as it should. Nothing
        # else may have gone wrong.
        hidden = any(s[0] == "ENC_TO" and len(s) > 1 and not s[1].strip("0") for s in r.status)
        return hidden and all(where == "gpg-exit" for where, _ in r.codes())

    @staticmethod
    def _who(r: _Result) -> tuple[set[str], bool]:
        """(names of the keys an opened message was encrypted to, whether a recipient stays hidden)."""
        visible: set[str] = set()
        used: set[str] = set()  # every name of the key that opened it, its primary key included
        opener: set[str] = set()  # the (sub)key itself
        hidden = 0
        for s in r.status:
            if s[0] == "ENC_TO" and len(s) > 1:
                if s[1].strip("0"):
                    visible.add(s[1].upper())
                else:
                    hidden += 1
            elif s[0] == "DECRYPTION_KEY" and len(s) > 1:
                opener |= key_ids(s[1])
                for fpr in s[1:3]:
                    used |= key_ids(fpr)
        # One hidden recipient is accounted for if the key that opened the message is not a visible one.
        known_hidden = 1 if opener and not (opener & visible) else 0
        return visible | used, hidden > known_hidden

    @staticmethod
    def _why(r: _Result, passphrase: bytes | None) -> str:
        """Why a message could not be decrypted, from gpg's status codes."""
        codes = {code for _, code in r.codes()}
        asked = r.has("NEED_PASSPHRASE_SYM") or r.has("NEED_PASSPHRASE")
        if passphrase is None and (asked or codes & {11, 85, 99}):  # bad passphrase, no pinentry, cancelled
            return f"a passphrase is needed; name it with --passphrase ({r.said()})"
        if 11 in codes or r.has("BAD_PASSPHRASE") or "Bad passphrase" in r.err:
            return "wrong passphrase"
        if 17 in codes or "No secret key" in r.err:
            ids = ", ".join(s[1] for s in r.status if s[0] == "NO_SECKEY" and len(s) > 1)
            return f"it is encrypted to a key that is not available (key ID {ids}); name the private key with --key"
        if r.has("NO_SECKEY"):  # the key is there but could not be unlocked
            return f"the private key needs its passphrase; name it with --passphrase ({r.said()})"
        if r.has("DECRYPTION_FAILED") and passphrase is not None:
            return f"wrong passphrase or damaged file ({r.said()})"
        if not r.has("BEGIN_DECRYPTION"):
            return "it is not an encrypted OpenPGP message"
        if r.has("DECRYPTION_OKAY") and not r.has("GOODMDC"):
            return "it is encrypted without integrity protection, which is not accepted"
        return r.said()

    def decrypt(
        self, data: bytes, passphrase: bytes | None, home: Path | None, limit: int | None, name: str
    ) -> Decrypted:
        r = self._decrypt(data, passphrase, home, limit)
        if r.too_big:
            raise GpgError(f"{name}: decrypts to more than the size limit allows; raise --max-size if that is expected")
        if self._opened(r):
            return Decrypted(r.out, *self._who(r))
        raise GpgError(f"{name}: cannot decrypt: {self._why(r, passphrase)}")

    def opens(self, data: bytes, passphrase: bytes, home: Path, limit: int | None) -> bool:
        """Whether ``passphrase`` alone decrypts the message."""
        r = self._decrypt(data, passphrase, home, limit)
        return r.has("DECRYPTION_OKAY") and not r.has("DECRYPTION_FAILED")  # deliberately lenient: any sign it opens

    def encrypt(
        self,
        data: bytes,
        home: Path,
        *,
        passphrase: bytes | None = None,
        recipients: list[str] | None = None,
        armor: bool = False,
    ) -> bytes:
        args = ["--armor"] if armor else []
        if recipients:
            for fpr in recipients:
                args += ["--recipient", fpr]
            r = self._run([*args, "--trust-model", "always", "--output", "-", "--encrypt"], home, data)
        else:
            extra, first = self._pass(passphrase)
            r = self._run([*args, *extra, "--cipher-algo", "AES256", "--output", "-", "--symmetric"], home, first + data)
        if r.rc != 0 or not r.fed or not r.out:
            raise GpgError(f"gpg could not encrypt the output: {r.said()}")
        return r.out

    # -- messages of any size, a piece at a time ----------------------------

    def decrypt_stream(self, src, passphrase: bytes | None, home: Path | None, name: str) -> "Decrypting":
        """The plaintext of the message read from ``src``, as a stream (see ``Decrypting``)."""
        return Decrypting(self, src, passphrase, home, name)

    def opens_stream(self, src, passphrase: bytes, home: Path) -> bool:
        """Whether ``passphrase`` alone decrypts the message read from ``src``."""
        with Decrypting(self, src, passphrase, home, "input") as d:
            try:
                while d.read(CHUNK):
                    pass
            except GpgError:
                pass
            r = d.result
        return r is not None and r.has("DECRYPTION_OKAY") and not r.has("DECRYPTION_FAILED")  # lenient, as ``opens``

    def encrypt_stream(
        self,
        write,
        home: Path,
        *,
        passphrase: bytes | None = None,
        recipients: list[str] | None = None,
        armor: bool = False,
    ) -> "Encrypting":
        """Something to ``write`` plaintext to; the encrypted message is handed to ``write`` as gpg produces it."""
        args = ["--armor"] if armor else []
        if recipients:
            for fpr in recipients:
                args += ["--recipient", fpr]
            return Encrypting(self, [*args, "--trust-model", "always", "--output", "-", "--encrypt"], home, b"", write)
        extra, first = self._pass(passphrase)
        args = [*args, *extra, "--cipher-algo", "AES256", "--output", "-", "--symmetric"]
        return Encrypting(self, args, home, first, write)


class _Piped:
    """A running gpg whose error text is drained (and mostly dropped) by a thread."""

    def __init__(self, gpg: Gpg, args: list[str], home: Path | None):
        self._p, self._status = gpg._start(args, home)
        self._err = bytearray()
        self._threads: list[threading.Thread] = []
        self._over = False
        self.result: _Result | None = None
        self._spawn(self._drain)

    def _spawn(self, work) -> None:
        t = threading.Thread(target=work, daemon=True)
        t.start()
        self._threads.append(t)

    def _drain(self) -> None:  # kept in memory, and only the first part
        try:
            while chunk := self._p.stderr.read1(CHUNK):
                if len(self._err) < ERR_KEEP:
                    self._err.extend(chunk[: ERR_KEEP - len(self._err)])
        except (OSError, ValueError):
            pass

    def _end(self, fed: bool, kill: bool = False) -> _Result:
        """Wait for gpg (or stop it) and gather what it said. Safe to call again."""
        if self.result is not None:
            return self.result
        self._over = True
        if kill:
            self._p.kill()
        self._p.wait()
        # Everything gpg wrote is read within moments of its exit. A pipe that stays open longer is
        # being held by a helper gpg started; its reader is left behind rather than waited for.
        for t in self._threads:
            t.join(GRACE)
        if not any(t.is_alive() for t in self._threads):
            for f in (self._p.stdin, self._p.stdout, self._p.stderr):
                try:
                    f.close()
                except (OSError, ValueError):
                    pass
        words = Gpg._words(self._status, not kill)
        err = bytes(self._err).decode("utf-8", "replace")
        self.result = _Result(self._p.returncode, b"", words, err, False, fed and not kill)
        return self.result


class Decrypting(_Piped):
    """The plaintext of an encrypted message, read as gpg produces it.

    Nothing read can be relied on until the read that returns nothing: that is
    where gpg's verdict on the whole message arrives, and a message that did
    not decrypt and pass its integrity check raises ``GpgError`` there. After
    it, ``keys`` and ``hidden`` say whom the message was encrypted to.
    """

    def __init__(self, gpg: Gpg, src, passphrase: bytes | None, home: Path | None, name: str):
        extra, first = gpg._pass(passphrase, home)
        super().__init__(gpg, [*extra, "--skip-verify", "--output", "-", "--decrypt"], home)
        self._src, self._first, self._passphrase, self._name = src, first, passphrase, name
        self._unfed = False
        self._src_error: BaseException | None = None
        self._q: queue.Queue = queue.Queue(maxsize=8)
        self._exited_at: float | None = None
        self._failure: BaseException | None = None
        self._cut = False  # gpg's output stopped coming without having ended
        self._left = memoryview(b"")
        self.count = 0
        self.keys: set[str] = set()
        self.hidden = False
        self._spawn(self._feed)
        self._spawn(self._collect)

    def _feed(self) -> None:
        stdin = self._p.stdin
        try:
            stdin.write(self._first)
            while not self._over:
                try:
                    chunk = self._src.read(CHUNK)
                except BaseException as e:  # what is being decrypted could not be read: that is the error to report
                    self._src_error = e
                    break
                if not chunk:
                    break
                stdin.write(chunk)
        except (OSError, ValueError):  # gpg stopped reading before the end
            self._unfed = True
        finally:
            try:
                stdin.close()
            except (OSError, ValueError):
                self._unfed = True

    def _collect(self) -> None:
        try:
            while chunk := self._p.stdout.read1(CHUNK):
                while not self._over:
                    try:
                        self._q.put(chunk, timeout=0.5)
                        break
                    except queue.Full:
                        continue
        except (OSError, ValueError):
            if not self._over:  # (once it is over the pipe is closed under this thread: that is no news)
                self._cut = True
                self._p.kill()  # nothing takes its output any more: it must not be left waiting to write it
        while not self._over:
            try:
                self._q.put(None, timeout=0.5)
                break
            except queue.Full:
                continue

    def read(self, n: int = -1) -> bytes:
        """The next piece of plaintext (of whatever size gpg produced), or nothing at the verified end."""
        if self._failure is not None:
            raise self._failure
        if self._left:
            out = self._left[:n] if n >= 0 else self._left
            self._left = self._left[len(out) :]
            return bytes(out)
        if self._over:
            return b""
        while True:
            try:
                chunk = self._q.get(timeout=0.5)
            except queue.Empty:
                # gpg has exited and its output has not ended: a helper it started holds the pipe
                if self._p.poll() is not None:
                    self._exited_at = self._exited_at or time.monotonic()
                    if time.monotonic() - self._exited_at > GRACE:
                        chunk = None
                    else:
                        continue
                else:
                    continue
            if chunk is None:
                try:
                    self._finish()
                except BaseException as e:
                    self._failure = e  # and every later read says so again: this is never a clean end
                    raise
                return b""
            self.count += len(chunk)
            if 0 <= n < len(chunk):
                self._left = memoryview(chunk)[n:]
                chunk = chunk[:n]
            return chunk

    def _finish(self) -> None:
        r = self._end(not self._unfed)
        if self._src_error is not None:
            raise self._src_error
        if not Gpg._opened(r, self.count):
            raise GpgError(f"{self._name}: cannot decrypt: {Gpg._why(r, self._passphrase)}")
        if self._cut:
            raise GpgError(f"{self._name}: cannot decrypt: what gpg produced could not be read to its end")
        self.keys, self.hidden = Gpg._who(r)

    def close(self) -> None:
        if self.result is None:
            self._end(False, kill=True)

    def __enter__(self) -> "Decrypting":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class Encrypting(_Piped):
    """Takes plaintext with ``write``; passes the encrypted message on, as gpg produces it, to the
    ``write`` it was given (called from another thread). ``close`` raises unless all of it went through."""

    def __init__(self, gpg: Gpg, args: list[str], home: Path, first: bytes, write):
        super().__init__(gpg, args, home)
        self._write = write
        self._down_error: BaseException | None = None
        self._unfed = False
        self.count = 0
        self._spawn(self._pump)
        self._put(first)

    def _pump(self) -> None:
        while True:
            try:
                chunk = self._p.stdout.read1(CHUNK)
            except (OSError, ValueError) as e:  # the pipe was closed (gpg was stopped), or cannot be read
                if not self._over:
                    self._down_error = GpgError(f"gpg could not encrypt the output: its output could not be read ({type(e).__name__})")
                    self._p.kill()
                return
            if not chunk:
                return
            self.count += len(chunk)
            try:
                self._write(chunk)
            except BaseException as e:  # where the output goes failed (a full disk)
                # Stop gpg: with nothing taking its output it would stop taking input, and whoever
                # is writing that would wait for ever.
                self._down_error = e
                self._p.kill()
                return

    def _put(self, data: bytes) -> None:
        try:
            self._p.stdin.write(data)
        except (OSError, ValueError):
            self._unfed = True

    def write(self, data: bytes) -> None:
        if self._unfed or self._down_error is not None:
            self.close()
        self._put(data)

    def close(self) -> None:
        if self.result is not None:
            return
        try:
            self._p.stdin.close()
        except (OSError, ValueError):
            self._unfed = True
        r = self._end(not self._unfed)
        if self._down_error is not None:
            raise self._down_error
        if r.rc != 0 or not r.fed or not self.count:
            raise GpgError(f"gpg could not encrypt the output: {r.said()}")

    def abort(self) -> None:
        if self.result is None:
            self._end(False, kill=True)
