"""Bit tables that stand in for sets too large to hold.

A column of a very large file can have hundreds of millions of different
values. Holding them one by one takes hundreds of bytes each; a ``Table``
remembers that a value was put in using a couple of bytes.

A table is a Bloom filter. Asked whether a value was put in, it never says no
wrongly; rarely it says yes wrongly. Everything built on it treats only a "no"
as a fact, so a wrong yes can cost some work or a refused run, never a wrong
result.

Values are put in as numbers (``marks``) that are the same in every process
and on every machine, so two runs over the same data fill a table alike.

With numpy installed a batch of values is handled in a few array operations;
without it, one value at a time in plain Python (several times slower).
"""

from __future__ import annotations

import functools
import operator
from typing import Iterable, Sequence

try:  # pragma: no cover - which branch runs depends on the installation
    import numpy as _np
except Exception:  # pragma: no cover
    _np = None

BITS = 12  # the least bits of table per value: about 1 wrong yes in 150 then; sizes are rounded up, so mostly fewer
PROBES = 4  # (fixed: ``places`` and ``_where`` are written out for four)
# Marks are taken modulo this prime. It is a "safe" prime (half of it, less one, is prime too), so
# the powers of 256 modulo it do not repeat within any text that could exist: with 2**61 - 1, bytes
# 61 places apart could be swapped, or zero bytes added in 61s, without changing the mark.
_P = (1 << 61) - 2373
_M64 = (1 << 64) - 1
_BATCH = 24  # fewer values than this are not worth an array

_encode = operator.methodcaller("encode", "utf-8", "surrogatepass")
_lead = b"\x01".__add__  # a leading byte, so that leading zero bytes of the text count
_number = functools.partial(int.from_bytes, byteorder="big")
_reduce = _P.__rmod__  # x -> x % _P


def marks(texts: Iterable[str]) -> list[int]:
    """One number below 2**61 for each text: the same text gives the same number, everywhere."""
    return list(map(_reduce, map(_number, map(_lead, map(_encode, texts)))))


def mark(text: str) -> int:
    return int.from_bytes(b"\x01" + text.encode("utf-8", "surrogatepass"), "big") % _P


def _mix(x: int) -> int:
    """Spread a mark over 64 bits (the finishing steps of splitmix64)."""
    z = (x + 0x9E3779B97F4A7C15) & _M64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M64
    return z ^ (z >> 31)


def bits_for(values: int, bits: int = BITS) -> int:
    """The size, in bits, of a table made for exactly this many values."""
    return max(1024, (values * bits + 7) // 8 * 8)


def bits_pow2(values: int, bits: int = BITS) -> int:
    """The same, rounded up to a power of two.

    A value's places in a table are its places in any table a whole number of
    times as large, taken modulo the smaller size. So of two tables whose
    sizes are powers of two, given the same values in the same order: where
    the smaller says "new", the larger does too.
    """
    return 1 << max(10, (values * bits - 1).bit_length())


def bits_within(values: int, most: int, bits: int = BITS) -> int:
    """The smallest halving of ``most`` (a power of two) that is still large enough for this many values."""
    size = most
    while size > 1024 and (size >> 1) >= values * bits:
        size >>= 1
    return size


class Table:
    """``size`` bits. A value has ``PROBES`` places in it; putting it in sets them all."""

    def __init__(self, size: int, use_numpy: bool | None = None):
        if size % 8:
            raise ValueError("a table holds a whole number of bytes")
        if use_numpy and _np is None:
            raise RuntimeError("numpy is not installed")
        self._np = _np if (use_numpy is None or use_numpy) else None
        self.size = size
        self.bits = bytearray(size >> 3)

    def like(self) -> "Table":
        """An empty table of the same size."""
        return Table(self.size, self._np is not None)

    # -- one value ---------------------------------------------------------

    def places(self, x: int) -> tuple[int, ...]:
        z = _mix(x)
        step, size = (z >> 32) | 1, self.size
        return (
            z % size,
            ((z + step) & _M64) % size,
            ((z + 2 * step) & _M64) % size,
            ((z + 3 * step) & _M64) % size,
        )

    def put(self, places: Iterable[int]) -> None:
        """Set these places (a value's own, from ``places``): what ``add`` does, when they are at hand."""
        bits = self.bits
        for p in places:
            bits[p >> 3] |= 1 << (p & 7)

    def first(self, x: int) -> int:
        """The first of the value's places."""
        return _mix(x) % self.size

    def has(self, x: int) -> bool:
        """Might the value have been put in? ("No" is certain.)"""
        bits = self.bits
        for p in self.places(x):
            if not bits[p >> 3] >> (p & 7) & 1:
                return False
        return True

    def is_set(self, place: int) -> bool:
        return bool(self.bits[place >> 3] >> (place & 7) & 1)

    def add(self, x: int) -> bool:
        """Put the value in; say whether it might have been there already."""
        bits, had = self.bits, True
        for p in self.places(x):
            byte, bit = p >> 3, 1 << (p & 7)
            if not bits[byte] & bit:
                had = False
                bits[byte] |= bit
        return had

    # -- many values -------------------------------------------------------

    def has_all(self, xs: Sequence[int]) -> list[bool]:
        """``has`` for each value."""
        if self._np is None or len(xs) < _BATCH:
            return list(map(self.has, xs))
        idx, bit, view = self._where(xs)
        return ((view[idx] & bit) != 0).all(axis=1).tolist()

    def add_all(self, xs: Sequence[int]) -> list[bool]:
        """Put the values in. For each: might it have been there before this call?

        The values of one call are not checked against each other.
        """
        if self._np is None or len(xs) < _BATCH:
            had = list(map(self.has, xs))
            for x in xs:
                Table.add(self, x)
            return had
        idx, bit, view = self._where(xs)
        had = ((view[idx] & bit) != 0).all(axis=1).tolist()
        self._np.bitwise_or.at(view, idx.ravel(), bit.ravel())
        return had

    def _where(self, xs: Sequence[int]):
        np = self._np
        u = np.uint64
        z = np.fromiter(xs, dtype=u, count=len(xs)) + u(0x9E3779B97F4A7C15)
        z = (z ^ (z >> u(30))) * u(0xBF58476D1CE4E5B9)
        z = (z ^ (z >> u(27))) * u(0x94D049BB133111EB)
        z = z ^ (z >> u(31))
        step = (z >> u(32)) | u(1)
        pos = (z[:, None] + step[:, None] * np.arange(PROBES, dtype=u)) % u(self.size)
        bit = np.left_shift(np.uint8(1), (pos & u(7)).astype(np.uint8))
        return (pos >> u(3)).astype(np.intp), bit, np.frombuffer(self.bits, dtype=np.uint8)

    # -- resizing ----------------------------------------------------------

    def double(self) -> None:
        """Twice the size, still saying yes to everything put in so far.

        Each value's places in the larger table are among the two copies of
        its places in the smaller one, so both copies are kept.
        """
        self.bits = self.bits + self.bits
        self.size *= 2


class Seen(Table):
    """A table that grows: made for an expected number of values, doubled when more arrive.

    Doubling keeps every earlier answer but not the low rate of wrong yeses
    of a table made large enough to begin with, so a good estimate matters.
    """

    def __init__(self, expect: int, use_numpy: bool | None = None):
        super().__init__(bits_pow2(max(1, expect)), use_numpy)
        self.count = 0

    def add_all(self, xs: Sequence[int]) -> list[bool]:
        while (self.count + len(xs)) * (BITS - 2) > self.size:
            self.double()
        self.count += len(xs)
        return super().add_all(xs)

    def add(self, x: int) -> bool:
        return self.add_all([x])[0]
