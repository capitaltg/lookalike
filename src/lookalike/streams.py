"""Byte streams: files of any size read and written a piece at a time.

Reading and writing are separate code on purpose. What ``Sink`` and
``Deflater`` write is read back by ``inflating`` (and ``Unpacker``), which
share nothing with them, so an output that only its own writer could read
does not pass.
"""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import zlib
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterator

CHUNK = 1 << 20
SPOOL = 32 << 20  # output up to this size is held in memory until it is verified
GZIP_LEVEL = 6
GZIP_BLOCK = 4 << 20  # gzip output is compressed in blocks of this size, several at a time


def hasher():
    return hashlib.blake2b(digest_size=32)


class Reading(io.RawIOBase):
    """A stream over a ``read(n)`` function; what passes is charged to ``spend`` and added to ``hash``."""

    def __init__(self, read: Callable[[int], bytes], spend: Callable[[int], None] | None = None, hash=None):
        self._read, self._spend, self.hash = read, spend, hash

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        data = self._read(len(b))
        n = len(data)
        if n > len(b):
            raise ValueError("a stream gave more than was asked for")
        if n:
            if self._spend is not None:
                self._spend(n)
            if self.hash is not None:
                self.hash.update(data)
            b[:n] = data
        return n


def buffered(read: Callable[[int], bytes], spend=None, hash=None) -> io.BufferedReader:
    return io.BufferedReader(Reading(read, spend, hash), CHUNK)


class Pull(io.RawIOBase):
    """What an iterator of byte strings yields, as a stream. Reading drives the
    iterator; ``hash`` covers everything that was read."""

    def __init__(self, parts: Iterator[bytes]):
        self._parts, self._cur, self.hash = parts, memoryview(b""), hasher()

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        while not self._cur:
            part = next(self._parts, None)
            if part is None:
                return 0
            self.hash.update(part)
            self._cur = memoryview(part)
        n = min(len(b), len(self._cur))
        b[:n] = self._cur[:n]
        self._cur = self._cur[n:]
        return n


def inflating(kind: str, stream, label: str) -> Callable[[int], bytes]:
    """``read(n)`` giving the decompressed content of ``stream``."""
    f = {"gz": lambda s: gzip.GzipFile(fileobj=s), "bz2": bz2.BZ2File, "xz": lzma.LZMAFile}[kind](stream)

    def read(n: int) -> bytes:
        try:
            data = f.read1(n)
        except (OSError, EOFError, lzma.LZMAError, zlib.error):
            # the decoder's own message can quote the first bytes of the (decrypted) data
            raise ValueError(f"{label}: not valid {kind} data") from None
        if not data and n != 0:
            # The compressed data has ended, and a decoder may stop there without reading on (bzip2
            # and xz pass over what follows that is not theirs). What it was read from has to end
            # too: the end of an encrypted layer is where it says whether it was whole and genuine.
            while stream.read(CHUNK):
                pass
        return data

    return read


# --------------------------------------------------------------------------
# writing


class Spool:
    """Where finished output goes: held in memory, and moved to a file (from
    ``open_file``) only once there is more than ``keep`` bytes of it, or when
    ``commit`` says it may be written."""

    def __init__(self, open_file: Callable[[], io.BufferedIOBase] | None, keep: int | None = SPOOL):
        self._open, self._keep = open_file, keep
        self._parts: list[bytes] = []
        self._held = 0
        self._file = None
        self.hash, self.size = hasher(), 0

    @property
    def on_disk(self) -> bool:
        return self._file is not None

    def write(self, data: bytes) -> None:
        self.hash.update(data)
        self.size += len(data)
        if self._file is not None:
            self._file.write(data)
            return
        self._parts.append(bytes(data))
        self._held += len(data)
        if self._keep is not None and self._held > self._keep:
            self._spill()

    def _spill(self) -> None:
        self._file = self._open()
        for part in self._parts:
            self._file.write(part)
        self._parts, self._held = [], 0

    def getvalue(self) -> bytes:
        """Everything written, when none of it went to a file."""
        assert self._file is None
        return b"".join(self._parts)

    def commit(self) -> None:
        """Put everything in the file and close it."""
        if self._file is None:
            self._spill()
        self._file.close()

    def close(self) -> None:
        if self._file is not None:
            self._file.close()


class Deflater:
    """Compresses what is written to it and passes it on to ``down.write``."""

    def __init__(self, kind: str, down):
        self._down = down
        self._c = bz2.BZ2Compressor() if kind == "bz2" else lzma.LZMACompressor()

    def write(self, data: bytes) -> None:
        out = self._c.compress(data)
        if out:
            self._down.write(out)

    def close(self) -> None:
        self._down.write(self._c.flush())


class Gzipper:
    """gzip, with the blocks of a large stream compressed several at a time.

    The result is one ordinary gzip member (no file name or time in its
    header): each block is deflated on its own and ended on a byte boundary,
    so the pieces can simply follow one another.
    """

    def __init__(self, down, threads: int = 4, level: int = GZIP_LEVEL):
        self._down, self._level = down, level
        self._buf: list[bytes] = []
        self._held = 0
        self._crc, self._size = 0, 0
        self._pool = ThreadPoolExecutor(threads) if threads > 1 else None
        self._pending: list = []
        self._threads = threads
        down.write(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")  # deflate, no flags, no time, unknown system

    def _deflate(self, block: bytes) -> bytes:
        c = zlib.compressobj(self._level, zlib.DEFLATED, -15)
        return c.compress(block) + c.flush(zlib.Z_SYNC_FLUSH)

    def write(self, data: bytes) -> None:
        self._crc = zlib.crc32(data, self._crc)
        self._size += len(data)
        self._buf.append(data)
        self._held += len(data)
        if self._held >= GZIP_BLOCK:
            self._block()

    def _block(self) -> None:
        block, self._buf, self._held = b"".join(self._buf), [], 0
        if not block:
            return
        if self._pool is None:
            self._down.write(self._deflate(block))
            return
        self._pending.append(self._pool.submit(self._deflate, block))
        while len(self._pending) > 2 * self._threads or (self._pending and self._pending[0].done()):
            self._down.write(self._pending.pop(0).result())

    def close(self) -> None:
        try:
            self._block()
            for f in self._pending:
                self._down.write(f.result())
            self._pending = []
        finally:
            if self._pool is not None:
                self._pool.shutdown(wait=False, cancel_futures=True)
        end = zlib.compressobj(self._level, zlib.DEFLATED, -15)
        self._down.write(end.flush() + self._crc.to_bytes(4, "little") + (self._size & 0xFFFFFFFF).to_bytes(4, "little"))

    def abort(self) -> None:
        if self._pool is not None:
            self._pool.shutdown(wait=False, cancel_futures=True)


def deflating(kind: str, down):
    return Gzipper(down) if kind == "gz" else Deflater(kind, down)


# --------------------------------------------------------------------------
# taking a stream apart as it goes by


class Unpacker:
    """Decompresses what is pushed into it, passing the content on to ``down.write``.

    The reading counterpart of ``deflating`` for data that cannot be read back
    later (it is about to be encrypted to a key we do not hold). ``close``
    raises ``ValueError`` unless the stream was complete.
    """

    def __init__(self, kind: str, down, label: str):
        self._kind, self._down, self._label = kind, down, label
        self._d = self._new()
        self._any = False

    def _new(self):
        if self._kind == "gz":
            return zlib.decompressobj(31)
        return bz2.BZ2Decompressor() if self._kind == "bz2" else lzma.LZMADecompressor()

    def write(self, data: bytes) -> None:
        try:
            while data:
                if self._d.eof:  # another member follows the one that just ended
                    self._d = self._new()
                out = self._d.decompress(data)
                self._any = True
                if out:
                    self._down.write(out)
                data = self._d.unused_data if self._d.eof else b""
        except (OSError, EOFError, lzma.LZMAError, zlib.error):
            raise ValueError(f"{self._label}: not valid {self._kind} data") from None

    def close(self) -> None:
        if not self._any or not self._d.eof:
            raise ValueError(f"{self._label}: not valid {self._kind} data")
        self._down.close()


class Digest:
    """The end of a chain of writers: only a digest of what arrives is kept."""

    def __init__(self):
        self.hash, self.closed = hasher(), False

    def write(self, data: bytes) -> None:
        self.hash.update(data)

    def close(self) -> None:
        self.closed = True
