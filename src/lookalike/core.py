"""Planning and applying the anonymization.

For every column (a CSV header or a JSON path such as ``orders[].email``) a
one-to-one mapping ``original value -> fake value`` is built. Fake values are
drawn from the RNG; the original contributes only its type/shape and its
equality class. The mapping lives in memory only and is never written out.
"""

from __future__ import annotations

import fnmatch
import itertools
import math
import os
import random
import sys
from array import array
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timedelta
from decimal import ROUND_FLOOR, Context, Decimal
from typing import Any, Callable, Iterable, Iterator, Sequence

from . import detect
from .fake import Fakes
from .regexgen import RegexGen
from .sketch import Seen, Table, bits_pow2, bits_within, mark, marks

REGEX_PREFIX = "regex:"

DEFAULT_NULLS = ("NULL", "null", "None", "N/A", "n/a", "NA", "NaN", "nan", "#N/A")
SAMPLE = 2000
# A column is held one entry per distinct value until it has more of them than this. Past it,
# only its values that occur more than once are held; the rest are tracked in bit tables (``Sketch``).
LARGE = 1_000_000
NUMERIC = ("int", "float", "date", "datetime")
_CTX = Context(prec=1200)


@dataclass
class Options:
    keep: list[str] = field(default_factory=list)
    drop: list[str] = field(default_factory=list)
    types: dict[str, str] = field(default_factory=dict)
    null_values: tuple[str, ...] = DEFAULT_NULLS
    locale: str = "en_US"
    seed: int | None = None
    preserve_order: bool = False
    shuffle_rows: bool = False
    # Make the output up from noisy totals instead of replacing values (``lookalike.guarantee``).
    guarantee_anonymity: bool = False
    epsilon: float | None = None  # privacy budget: how much the output may depend on one record or person (None: 1)
    person: str | None = None  # the column that tells people apart; None: each record is protected on its own
    records_per_person: int | None = None  # how many records of each person are used (None: 10)
    # Storage bounds of integer columns (path -> (min, max)), e.g. Parquet int8.
    int_limits: dict[str, tuple[int, int]] = field(default_factory=dict)


@dataclass
class ColumnPlan:
    path: str
    type: str
    fmt: str | None
    action: str  # "anonymize" | "keep"
    values: int
    distinct: int
    exact: bool = True  # False: ``distinct`` is a close estimate (a column too large to hold)


def selector(patterns: list[str]) -> Callable[[str], bool]:
    """Predicate matching a path exactly, as a subtree prefix, or by * / ? glob."""
    pats = list(patterns)

    def match(path: str) -> bool:
        for p in pats:
            if path == p or path.startswith(p + ".") or path.startswith(p + "["):
                return True
            if ("*" in p or "?" in p) and fnmatch.fnmatchcase(path, p.replace("[", "[[]")):
                return True
        return False

    return match


def null_test(null_values) -> Callable[[Any], bool]:
    nulls = set(null_values)

    def is_null(v: Any) -> bool:
        if v is None:
            return True
        if isinstance(v, str):
            return v.strip() == "" or v in nulls
        if isinstance(v, float):
            return not math.isfinite(v)
        if isinstance(v, Decimal):
            return not v.is_finite()
        if isinstance(v, bytes):
            return len(v) == 0
        return False

    is_null.tokens = frozenset(nulls)  # with blank text, all the text that counts as null
    return is_null


def walk(node: Any, path: str = "", skip: Callable[[str], bool] | None = None) -> Iterator[tuple[str, Any]]:
    """Yield ``(path, scalar)`` for every leaf of a record tree."""
    if isinstance(node, dict):
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if skip and skip(p):
                continue
            yield from walk(v, p, skip)
    elif isinstance(node, (list, tuple)):
        p = path + "[]"
        if skip and skip(p):
            return
        for v in node:
            yield from walk(v, p, skip)
    else:
        yield (path or "$"), node


def rebuild(node: Any, fn: Callable[[str, Any], Any], skip: Callable[[str], bool], path: str = "") -> Any:
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            p = f"{path}.{k}" if path else str(k)
            if not skip(p):
                out[k] = rebuild(v, fn, skip, p)
        return out
    if isinstance(node, (list, tuple)):
        p = path + "[]"
        return [] if skip(p) else [rebuild(v, fn, skip, p) for v in node]
    return fn(path or "$", node)


def vkey(v: Any) -> tuple[str, Any]:
    """Hashable identity of a value; keeps 1, 1.0, True and "1" apart."""
    return type(v).__name__, v


def ident(v: Any) -> Any:
    """What a value is filed under in a column's mapping: like ``vkey``, but a
    string is its own key, so that a text column (every CSV column) is looked
    up without building anything per cell."""
    return v if type(v) is str else (type(v), v)


def _value(key: Any) -> Any:
    """The value an ``ident`` key stands for."""
    return key if type(key) is str else key[1]


def _sform(v: Any) -> str | None:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, bytes):
        return None
    return str(v)


class Collector:
    """Pass one: the distinct values of every column and how often each occurs.

    Fed a chunk at a time, so it holds one entry per distinct value, never the
    rows themselves. Columns are kept in the order they first appear.
    """

    def __init__(self, opts: Options, large: int | None = None):
        self.opts = opts
        self.is_null = null_test(opts.null_values)
        self.skip = selector(opts.drop)
        self.cols: dict[str, Counter] = {}  # column -> {ident(value): cells}; null values are counted too
        self.large = large  # distinct values past which a column is no longer held value by value (None: never)
        self.sketches: dict[str, Sketch] = {}  # the columns that outgrew it
        self.progress: Callable[[], float | None] = lambda: None  # how far into the file the reading is, if known
        self._held: set[str] = set()  # columns that have to be held whole whatever their size
        self._ends: dict[str, array] = {}  # column -> its number of distinct values after each chunk that added any
        self._wait: dict[str, int] = {}  # column -> distinct values at which to ask again whether it can be sketched
        self._names: tuple = ()
        self._skip: list[bool] = []

    def add_column(self, path: str, cells: Sequence) -> None:
        """The cells of one column, as ``ident`` keys (a text cell is its own), counted without a Python-level loop."""
        sk = self.sketches.get(path)
        if sk is not None:
            sk.add(cells)
            return
        ctr = self.cols.get(path)
        if ctr is None:
            ctr = self.cols[path] = Counter()
        ctr.update(cells)
        if self.large is not None and path not in self._held:
            n = len(ctr)
            ends = self._ends.get(path)
            if ends is None:
                ends = self._ends[path] = array("Q")
            if not ends or ends[-1] != n:
                ends.append(n)
            if n > self._wait.get(path, self.large):
                self._outgrown(path, ctr)

    def _outgrown(self, path: str, ctr: Counter) -> None:
        """Stop holding every value of a column: keep those that repeat, and a ``Sketch`` of the rest."""
        sampled = _sampled(ctr, self.is_null)
        if not selector(self.opts.keep)(path) and not (len(sampled[2]) >= SAMPLE and sampled[1] > SAMPLE):
            # How the column is treated is decided here, and must be what a reading of all of it would
            # decide: that looks at the first SAMPLE values, and there are not that many yet (the
            # rest are nulls). Ask again when the column has doubled.
            self._wait[path] = 2 * len(ctr)
            return
        plan = _plan(path, ctr, self.opts, self.is_null, sampled)
        if plan.action == "anonymize" and (
            plan.type == "bool" or (self.opts.preserve_order and plan.type in NUMERIC)
        ):  # keeping the order needs every value at once; boolean words cannot be redrawn
            self._held.add(path)
            del self._ends[path]
            return
        part = self.progress()
        expect = max(4 * self.large, int(len(ctr) / part * 1.5)) if part else 16 * self.large
        sk = self.sketches[path] = Sketch(plan, frozenset(self.opts.null_values), expect)
        # Hand it the values chunk by chunk, as they came: what a table says of a value depends on
        # what went in before it, and the verifier will go through the file by the same chunks.
        items, start = iter(ctr.items()), 0
        for end in self._ends.pop(path):
            if end > start:
                part = dict(itertools.islice(items, end - start))
                sk.count(part, sum(part.values()))
                start = end
        self.cols[path] = Counter()

    def add_rows(self, names: list[str], rows: list) -> None:
        """A chunk of CSV rows; ``names`` are the columns, and a row may be shorter than that."""
        skip = self._skips(names)
        if set(map(len, rows)) == {len(names)}:
            for name, out, cells in zip(names, skip, zip(*rows)):
                if not out:
                    self.add_column(name, cells)
            return
        for i, name in enumerate(names):
            if not skip[i]:
                cells = [r[i] for r in rows if len(r) > i]
                if cells:
                    self.add_column(name, cells)

    def _skips(self, names: list[str]) -> list[bool]:
        key = tuple(names)
        if self._names != key:
            self._names, self._skip = key, [self.skip(n) for n in names]
        return self._skip

    def add_records(self, records: Iterable) -> None:
        """Record trees (JSON, Parquet): every leaf, under its path."""
        is_null, skip = self.is_null, self.skip
        found: dict[str, list] = {}
        for rec in records:
            for path, v in walk(rec, "", skip):
                cells = found.get(path)
                if cells is None:
                    cells = found[path] = []
                    self.cols.setdefault(path, Counter())  # columns keep the order they first appear in
                if type(v) is str:
                    cells.append(v)
                elif not is_null(v):  # None, and NaN, which is never equal to itself and must not become a key
                    cells.append((type(v), v))
        for path, cells in found.items():
            self.add_column(path, cells)

    def _held_keys(self, path: str) -> Iterable:
        sk = self.sketches.get(path)
        return self.cols[path] if sk is None else sk.rep

    def values(self, path: str) -> list:
        """The distinct non-null values of a column that are held, in the order they were first seen.

        That is all of them, unless the column outgrew holding (``sketches``): then those that may repeat.
        """
        is_null = self.is_null
        return [v for v in map(_value, self._held_keys(path)) if not is_null(v)]

    def nulls(self, path: str) -> list:
        is_null = self.is_null
        return [v for v in map(_value, self._held_keys(path)) if is_null(v)]


class _Stats:
    """Per kind of value: how many there are and the range they span, which is what the
    fakes of a numeric or date column are drawn from when its values are not all at hand."""

    def __init__(self) -> None:
        self.kinds: dict[str, list] = {}  # kind -> [count, lowest, highest, decimals, flag]

    def add(self, kind: str, v: Any, parsed: Any) -> None:
        if kind == "int" or kind == "datetime":
            at = parsed
        elif kind == "date":
            at = parsed.toordinal()
        elif kind == "float":
            at = parsed[0]
        else:
            return
        s = self.kinds.get(kind)
        if s is None:
            s = self.kinds[kind] = [0, at, at, 0, False]
        s[0] += 1
        if at < s[1]:
            s[1] = at
        elif at > s[2]:
            s[2] = at
        if kind == "float":
            s[3] = max(s[3], parsed[1])
            s[4] = s[4] or isinstance(v, float)
        elif kind == "datetime":
            s[4] = s[4] or bool(parsed.microsecond)


class Sketch:
    """What the first reading keeps of a column with too many different values to hold one by one.

    ``rep`` holds every value that occurs more than once (and a few that do not), every null,
    and every value that is not text. A value that is not in ``rep`` occurs exactly once in the
    column: it was not in ``seen``, the table of all the column's text values, when it came by.
    Values are compared ignoring case here, as fakes are when they are kept apart.
    """

    def __init__(self, plan: ColumnPlan, nulls: frozenset, expect: int):
        self.plan, self.nulls = plan, nulls
        self.rep: dict = {}  # ident(value) -> cells counted (all of them for a null; some may be missed otherwise)
        self.seen = Seen(expect)  # every text value of the column, case folded
        self.cells = 0
        self.firsts = 0  # values met that were certainly new: the number of distinct values, closely
        self.stats = _Stats()
        self._ranged = plan.action == "anonymize" and plan.type in NUMERIC

    def add(self, cells: Sequence) -> None:
        self.count(Counter(cells), len(cells))

    def count(self, cc: dict, n: int) -> None:
        """A chunk of the column: each value in it with its number of cells."""
        self.cells += n
        rep, nulls, ranged = self.rep, self.nulls, self._ranged
        first: dict[str, str] = {}  # case-folded -> value, for the values to look up in ``seen``
        ranging = []
        for k, c in cc.items():
            if k in rep:
                rep[k] += c
            elif type(k) is not str:
                rep[k] = c
                self.firsts += 1
                ranging.append(k[1])
            elif k in nulls or not k.strip():
                rep[k] = c
            else:
                f = k.casefold()
                if f in first:  # differs only in case from another value of this chunk
                    rep[k] = c
                    self.firsts += 1
                else:
                    first[f] = k
                if ranged:
                    ranging.append(k)
        if first:
            for k, had in zip(first.values(), self.seen.add_all(marks(first))):
                c = cc[k]
                if had:
                    rep[k] = c  # seen before, or the table cannot tell
                else:
                    self.firsts += 1
                    if c > 1:
                        rep[k] = c
        for v in ranging:
            kind, parsed = _kind_of(self.plan, v, ())
            self.stats.add(kind, v, parsed)

    def null_cells(self, is_null: Callable[[Any], bool]) -> int:
        return sum(c for k, c in self.rep.items() if is_null(_value(k)))

    def most_bits(self) -> int:
        """The size of a table that is surely large enough for the column's fakes: it has no more than cells.

        It depends on the file alone, so any reading of the file arrives at it.
        """
        return bits_pow2(self.cells)

    def fakes_bits(self) -> int:
        """The size of the table the column's fakes are drawn against: large enough for its distinct
        values, of which ``firsts`` is a close count. A halving of ``most_bits``, so that what is new
        to a table of this size is new to one of that size."""
        return bits_within(self.firsts + self.firsts // 8 + 64, self.most_bits())


def collect(records: list, opts: Options) -> Collector:
    """Per column: the distinct values of ``records`` (see ``Collector``)."""
    got = Collector(opts)  # all of it is in memory already: every value is held
    got.add_records(records)
    return got


def check_types(opts: Options) -> None:
    """Reject an unknown --type or an unusable pattern."""
    for p, t in opts.types.items():
        if t.startswith(REGEX_PREFIX):
            RegexGen(t[len(REGEX_PREFIX) :])  # raises ValueError if the pattern cannot be used
        elif t not in detect.TYPES:
            raise ValueError(
                f"unknown type {t!r} for {p!r}; choose from {', '.join(detect.TYPES)} or regex:PATTERN"
            )


def make_plans(records: list, opts: Options, cols: Collector | None = None) -> dict[str, ColumnPlan]:
    """Decide, deterministically, how each column is treated."""
    cols = collect(records, opts) if cols is None else cols
    is_null = cols.is_null
    check_types(opts)
    plans = {}
    for path, ctr in cols.cols.items():
        sk = cols.sketches.get(path)
        if sk is None:
            plans[path] = _plan(path, ctr, opts, is_null)
        else:  # decided when the column outgrew holding, from the same first values
            plans[path] = sk.plan = replace(
                sk.plan, values=sk.cells - sk.null_cells(is_null), distinct=sk.firsts, exact=False
            )
    return plans


def _sampled(ctr: Counter, is_null: Callable[[Any], bool]) -> tuple[int, int, list[str]]:
    """(non-null cells, distinct non-null values, the first ``SAMPLE`` of those as text) of a column."""
    total = distinct = 0
    sample: list[str] = []
    for key, n in ctr.items():
        v = _value(key)
        if is_null(v):
            continue
        total += n
        distinct += 1
        if len(sample) < SAMPLE:
            s = _sform(v)
            if s is not None:
                sample.append(s)
    return total, distinct, sample


def _plan(path: str, ctr: Counter, opts: Options, is_null: Callable[[Any], bool], sampled: tuple | None = None) -> ColumnPlan:
    """How one column is treated, from its distinct values and their counts."""
    total, distinct, sample = sampled or _sampled(ctr, is_null)
    if selector(opts.keep)(path):
        return ColumnPlan(path, "kept", None, "keep", total, distinct)
    typ, fmt = detect.infer(path, sample, complete=distinct <= SAMPLE)
    forced = next((t for p, t in opts.types.items() if selector([p])(path)), None)
    if forced and forced.startswith(REGEX_PREFIX):
        typ, fmt = "regex", forced[len(REGEX_PREFIX) :]
    elif forced and forced != typ:
        typ, fmt = forced, None
        if forced in ("date", "datetime"):
            found = detect._date_format(sample)
            fmt = found[1] if found and found[0] == forced else ("iso" if forced == "datetime" else "%Y-%m-%d")
    return ColumnPlan(path, typ, fmt, "anonymize", total, distinct)


def _fold(s: str) -> str:
    """``s.casefold()``, but the string itself when folding changes nothing:
    a column of a hundred million lower-case values is then not held twice."""
    k = s.casefold()
    return s if k == s else k


_FORKS = 0


def _forked() -> None:
    global _FORKS
    _FORKS += 1


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forked)


class SystemRandom(random.Random):
    """The operating system's secure random source, like ``random.SystemRandom``,
    but read 64 KiB at a time: one system call per block rather than per number."""

    BLOCK = 1 << 16

    def __init__(self) -> None:
        self._buf, self._pos, self._forks = b"", 0, _FORKS
        super().__init__()

    def _take(self, n: int) -> bytes:
        pos = self._pos
        if pos + n > len(self._buf) or self._forks != _FORKS:  # a forked child must not replay its parent's bytes
            self._buf, pos, self._forks = os.urandom(max(n, self.BLOCK)), 0, _FORKS
        self._pos = pos + n
        return self._buf[pos : pos + n]

    def random(self) -> float:
        return (int.from_bytes(self._take(7), "big") >> 3) * 2.0**-53

    def getrandbits(self, k: int) -> int:
        if k < 0:
            raise ValueError("number of bits must be non-negative")
        n = (k + 7) // 8
        return int.from_bytes(self._take(n), "big") >> (n * 8 - k)

    def randbytes(self, n: int) -> bytes:
        return self._take(n)

    # The two below are what ``random.Random`` does, with fewer calls on the way: nearly
    # every fake costs a few numbers below some bound.
    def _randbelow(self, n: int) -> int:
        k = n.bit_length()
        size = (k + 7) >> 3
        shift = size * 8 - k
        while True:
            pos = self._pos
            if pos + size > len(self._buf) or self._forks != _FORKS:
                self._buf, pos, self._forks = os.urandom(max(size, self.BLOCK)), 0, _FORKS
            self._pos = pos + size
            r = int.from_bytes(self._buf[pos : pos + size], "big") >> shift
            if r < n:
                return r

    def randint(self, a: int, b: int) -> int:
        if type(a) is not int or type(b) is not int or b < a:
            return super().randint(a, b)
        return a + self._randbelow(b - a + 1)

    def seed(self, *args, **kwds) -> None:
        return None

    def getstate(self, *args, **kwds):
        raise NotImplementedError("the system random source has no state")

    setstate = getstate


def _flip(v: Any) -> Any:
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return 1 - v
    partner = detect.BOOL_PAIRS[v.casefold()]
    if v.isupper():
        return partner.upper()
    return partner.capitalize() if v[:1].isupper() else partner


_DT_MAX = datetime.max - datetime.min


def _kind_of(plan: ColumnPlan, v: Any, generators) -> tuple[str, Any]:
    """Which generator a value goes to, and the value as that generator reads it."""
    T = plan.type
    if type(v) is str:  # (the usual case first; what follows says the same of it, more slowly)
        if T == "text":
            return "text", None
        if T == "bool" and detect.is_boolish(v):
            return "bool", None
        return _kind_of_text(plan, T, v, generators)
    if isinstance(v, bool):
        return "bool", None
    if T == "bool":
        if isinstance(v, int) and v in (0, 1):
            return "bool", None
        if isinstance(v, str) and detect.is_boolish(v):
            return "bool", None
    if isinstance(v, int):
        return "int", v
    if isinstance(v, float):
        d = Decimal(repr(v))
        return "float", (d, detect.decimals_of(d))
    if isinstance(v, Decimal):
        return "float", (v, detect.decimals_of(v))
    if isinstance(v, datetime):
        return "datetime", v.replace(tzinfo=None)
    if isinstance(v, date):
        return "date", v
    if isinstance(v, bytes):
        return "bytes", None
    if isinstance(v, str):
        return _kind_of_text(plan, T, v, generators)
    raise ValueError(
        f"column {plan.path!r}: unsupported value type {type(v).__name__}; use --keep or --drop for it"
    )


def _kind_of_text(plan: ColumnPlan, T: str, v: str, generators) -> tuple[str, Any]:
    if T == "int":
        i = detect.parse_int(v)
        if i is not None:
            return "int", i
    elif T == "float":
        f = detect.parse_float(v)
        if f is not None:
            return "float", f
    elif T == "date":
        dt = detect.parse_strptime(v, plan.fmt or "%Y-%m-%d")
        if dt is not None:
            return "date", dt.date()
    elif T == "datetime":
        dt = detect.parse_iso(v) if plan.fmt == "iso" else detect.parse_strptime(v, plan.fmt)
        if dt is not None:
            return "datetime", dt
    elif T == "regex" or T in generators:
        return T, None
    return "text", None


def _ukey(x: Any) -> Any:
    """What a fake is told apart by: text ignoring case, anything else by type and value."""
    return _fold(x) if isinstance(x, str) else vkey(x)


class Engine:
    """Builds the per-column value mappings."""

    def __init__(self, opts: Options):
        self.opts = opts
        self.rng = random.Random(opts.seed) if opts.seed is not None else SystemRandom()
        self.fakes = Fakes(self.rng, opts.locale)
        self.is_null = null_test(opts.null_values)

    def _kind(self, plan: ColumnPlan, v: Any) -> tuple[str, Any]:
        return _kind_of(plan, v, self.fakes.GENERATORS)

    def build(self, plan: ColumnPlan, values: list) -> dict:
        """Return ``{ident(original): fake}`` for the distinct values of a column."""
        return _Column(self, plan).make(values)

    def column(self, plan: ColumnPlan, sketch: "Sketch") -> "_Column":
        """The fakes of a column too large to hold, to be drawn a batch of values at a time."""
        return _Column(self, plan, sketch)


class _Column:
    """Draws the fakes of one column.

    Ordinarily all at once: ``make`` is given every distinct value, and keeps the
    fakes apart with a set. For a column too large for that (``sketch``) it is
    given the values that repeat first and then, as the rows come by, those that
    occur once; what has been handed out is then remembered in a bit table:

    - a fake is never one the table of the column's own values (``sketch.seen``) might hold;
    - a fake is never one the table of fakes might hold already;
    - the fake of a repeating value has, in the table of fakes, a first place that no other
      fake uses: whenever a checker meets it, an honest table of the fakes met so far says "new".

    The first two keep the fakes distinct and off the originals. The third is for the
    verifier, which meets the fakes in file order rather than in the order they were drawn.
    All three hold as well in a table a power of two times as large (``sketch.bits_pow2``),
    which is what a verifier that was not part of this run uses.
    """

    def __init__(self, engine: Engine, plan: ColumnPlan, sketch: "Sketch | None" = None):
        self.e, self.plan, self.sk = engine, plan, sketch
        self.domains = engine.fakes.new_column()  # (the fake of each email domain: one per column, however it is drawn)
        self.strict = plan.type not in detect.NON_STRICT
        self.used: set = set()
        self.forbidden: set = set()
        self.swap: bool | None = None  # booleans: all flipped, or all left
        self.spans: dict[str, list] = {}  # kind -> [low, high] that its fakes are drawn from
        self.repeating = True  # sketch: the values being given are the ones that repeat
        if sketch is not None:
            self.given = Table(sketch.fakes_bits())  # the fakes handed out
            self.reserved: set[int] = set()  # first places, in ``given``, of the fakes of repeating values

    def make(self, values: list) -> dict:
        """Return ``{ident(original): fake}`` for these values (distinct, and not given before)."""
        try:
            return self._make(values)
        except RuntimeError as e:
            hint = " (try without --preserve-order)" if self.e.opts.preserve_order and "range" in str(e) else ""
            raise RuntimeError(f"column {self.plan.path!r}: {e}{hint}") from e

    def _make(self, values: list) -> dict:
        e, plan, sk = self.e, self.plan, self.sk
        rng, fakes, is_null = e.rng, e.fakes, e.is_null
        fakes.domains = self.domains  # another column may have been drawn from since
        groups: dict[str, list] = defaultdict(list)
        for v in values:
            kind, parsed = e._kind(plan, v)
            groups[kind].append((v, parsed))

        out: dict = {}
        used, ukey = self.used, _ukey
        if sk is None:
            forbidden = self.forbidden = {_fold(v) for v in values if isinstance(v, str)} if self.strict else set()
        else:
            strict, repeating = self.strict, self.repeating
            seen, given, reserved = sk.seen, self.given, self.reserved
            passed: list = [None, ()]  # the text fake that passed ``check`` last, and its places in ``given``

        tokens = is_null.tokens

        def check(orig, fake) -> bool:
            if type(fake) is not str or type(orig) is not str:
                k = ukey(fake)
                if k == ukey(orig) or is_null(fake) or type(fake) is not type(orig):
                    return False
                if not isinstance(fake, str):
                    return k not in used
                if not fake:
                    return False
            else:  # the usual case, without a call: the same tests on two plain strings
                k = fake.casefold()
                if k == orig.casefold() or not fake.strip() or fake in tokens:
                    return False
            if sk is None:
                return k not in used and k not in forbidden
            x = mark(k)
            if strict and seen.has(x):
                return False
            places = given.places(x)
            for p in places:
                if p in reserved:
                    return False
            bits = given.bits
            for p in places[:1] if repeating else places:
                if not bits[p >> 3] >> (p & 7) & 1:
                    passed[0], passed[1] = fake, places
                    return True
            return False

        def take(fake) -> None:
            if sk is None or not isinstance(fake, str):
                used.add(ukey(fake))
                return
            places = passed[1] if passed[0] is fake else given.places(mark(ukey(fake)))
            given.put(places)
            if repeating:
                reserved.add(places[0])

        def accept(orig, fake, checked=False) -> bool:
            if not checked and not check(orig, fake):
                return False
            take(fake)
            out[ident(orig)] = fake
            return True

        accept.check = check
        accept.ukey = ukey

        if "bool" in groups:
            if self.swap is None:
                self.swap = rng.random() < 0.5
            for v, _ in groups.pop("bool"):
                fake = _flip(v) if self.swap else v
                used.add(ukey(fake))  # (a column of boolean words is never large enough to be sketched)
                out[ident(v)] = fake

        for kind, items in groups.items():
            if kind == "int":
                self._numeric(
                    kind,
                    items,
                    accept,
                    lambda v, t: t if isinstance(v, int) else str(t),
                    lim=e.opts.int_limits.get(plan.path),
                )
            elif kind == "float":
                self._floats(items, accept)
            elif kind == "date":
                fmt = plan.fmt if plan.type == "date" and plan.fmt else "%Y-%m-%d"
                self._numeric(
                    kind,
                    [(v, d.toordinal()) for v, d in items],
                    accept,
                    lambda v, t: date.fromordinal(t) if isinstance(v, date) else date.fromordinal(t).strftime(fmt),
                    lim=(1, date.max.toordinal()),
                )
            elif kind == "datetime":
                self._datetimes(items, accept)
            elif kind == "bytes":
                for v, _ in items:
                    n = 0
                    while not accept(v, rng.randbytes(len(v) + n // 60)):
                        n += 1
            elif kind == "regex":
                self._regex(items, accept)
            else:
                gen = fakes.GENERATORS[kind]
                for v, _ in items:
                    n = 0
                    while True:
                        s = gen(v)
                        if s == v:  # nothing in the value was replaceable
                            s = fakes.word(max(1, len(v)))
                        if n >= 60:  # domain looks exhausted: grow the value
                            s = fakes.extend(s, 1 + (n - 60) // 20)
                        if accept(v, s):
                            break
                        n += 1
        return out

    def _known(self, kind: str) -> list | None:
        """What the first reading found of this kind of value, when the values are not all here."""
        return None if self.sk is None else self.sk.stats.kinds.get(kind)

    def _regex(self, items, accept) -> None:
        """Fill a column with distinct random strings matching the user's pattern."""
        plan = self.plan
        gen = RegexGen(plan.fmt)
        count = len(items) if self.sk is None else self.sk.firsts
        short = RuntimeError(
            f"the pattern {plan.fmt!r} cannot produce enough different new values "
            f"for the {count} distinct values of this column; use a wider pattern"
        )
        if gen.size() < count:
            raise short
        for v, _ in items:
            tries = 0
            while not accept(v, gen.make(self.e.rng)):
                tries += 1
                if tries > 5000:
                    raise short

    def _numeric(self, kind, items, accept, render, lim=None, min_span=0, bounds=None) -> None:
        """Map values on an integer axis to distinct random points of its range.

        ``items`` is ``[(original, tick)]``; ``render(original, tick)`` turns a
        drawn tick into an output value shaped like the original. ``bounds`` is
        (how many values, lowest tick, highest tick) of the whole column when
        ``items`` is only a part of it.
        """
        rng = self.e.rng
        n = len(items)

        def span(lo, hi, need):
            if hi - lo + 1 < need:
                hi = lo + need - 1
            if lim:
                if hi > lim[1]:
                    lo, hi = lo - (hi - lim[1]), lim[1]
                lo = max(lo, lim[0])
            return lo, hi

        box = self.spans.get(kind)
        if box is None:
            if bounds is None and kind in ("int", "date") and self._known(kind):
                bounds = self._known(kind)[:3]
            count, lo, hi = bounds or (n, min(t for _, t in items), max(t for _, t in items))
            box = self.spans[kind] = list(span(lo, hi, max(4 * count + 10, min_span)))
        lo, hi = box
        exhausted = RuntimeError("could not find free values; the value range of a column is exhausted")
        if self.e.opts.preserve_order:
            # All-or-nothing: redraw the whole column until every value is valid,
            # so the order is never broken by individual retries.
            ordered = sorted(items, key=lambda it: it[1])
            for attempt in range(1, 201):
                if hi - lo + 1 < n:
                    raise exhausted
                ticks: set[int] = set()
                while len(ticks) < n:
                    ticks.add(rng.randint(lo, hi))
                fakes = [render(v, t) for (v, _), t in zip(ordered, sorted(ticks))]
                if len({accept.ukey(f) for f in fakes}) == n and all(
                    accept.check(v, f) for (v, _), f in zip(ordered, fakes)
                ):
                    for (v, _), f in zip(ordered, fakes):
                        accept(v, f, checked=True)
                    return
                if attempt % 10 == 0:
                    lo, hi = span(lo, hi, 2 * (hi - lo + 1))
            raise exhausted
        for v, _ in items:
            tries = 0
            while not accept(v, render(v, rng.randint(lo, hi))):
                tries += 1
                if tries % 50 == 0:
                    lo, hi = box[:] = span(lo, hi, 2 * (hi - lo + 1))
                if tries > 20000:
                    raise exhausted

    def _floats(self, items, accept) -> None:
        known = self._known("float")
        dmax = known[3] if known else max(d for _, (_, d) in items)
        preserve = self.e.opts.preserve_order

        def tick(x: Decimal) -> int:
            return int(x.scaleb(dmax, _CTX).to_integral_value(ROUND_FLOOR, _CTX))

        def render(v, t):
            d = dmax if preserve else detect.decimals_of(
                v if isinstance(v, Decimal) else Decimal(repr(v) if isinstance(v, float) else v)
            )
            val = Decimal(t // 10 ** (dmax - d)).scaleb(-d, _CTX)
            if isinstance(v, float):
                return float(val)
            if isinstance(v, Decimal):
                return val
            return f"{val:.{d}f}"

        ticked = [(v, tick(x)) for v, (x, _) in items]
        # Floats carry ~17 significant digits: make sure the range is wide enough,
        # relative to the magnitude, for distinct ticks to be distinct floats.
        if known:
            ends = sorted((tick(known[1]), tick(known[2])))
            bounds, mag, floats = (known[0], ends[0], ends[1]), max(abs(ends[0]), abs(ends[1])), known[4]
        else:
            bounds, mag, floats = None, max(abs(t) for _, t in ticked), any(isinstance(v, float) for v, _ in items)
        lim = None
        if floats:
            top = tick(Decimal(repr(sys.float_info.max)))
            lim = (-top, top)
        self._numeric("float", ticked, accept, render, lim=lim, min_span=mag // 10**12, bounds=bounds)

    def _datetimes(self, items, accept) -> None:
        plan, fakes = self.plan, self.e.fakes
        known = self._known("datetime")
        micro = known[4] if known else any(dt.microsecond for _, dt in items)
        unit = timedelta(microseconds=1) if micro else timedelta(seconds=1)

        def render(v, t):
            dt = datetime.min + t * unit
            if isinstance(v, datetime):
                return dt.replace(tzinfo=v.tzinfo)
            if plan.fmt != "iso":
                return dt.strftime(plan.fmt)
            sep, second, fraction, zone = detect.ISO_DT.fullmatch(v).group(2, 5, 6, 7)
            s = f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}{sep}{dt.hour:02d}:{dt.minute:02d}"
            if second is not None:
                s += f":{dt.second:02d}"
            if fraction is not None:
                k = len(fraction)
                s += "." + (f"{dt.microsecond:06d}"[:k] if micro else fakes.digits(k)).ljust(k, "0")
            return s + (zone or "")

        bounds = (known[0], (known[1] - datetime.min) // unit, (known[2] - datetime.min) // unit) if known else None
        self._numeric(
            "datetime",
            [(v, (dt - datetime.min) // unit) for v, dt in items],
            accept,
            render,
            lim=(0, _DT_MAX // unit),
            bounds=bounds,
        )


_MISSING = object()


class Mapper:
    """Pass two: replaces each value by its fake, a chunk at a time.

    Built from what pass one collected. The mappings are held here, in memory,
    and nowhere else. Of a column too large to hold, the mapping covers the
    values that repeat; a value that occurs once gets its fake when it comes
    by, and nothing of the two is kept.
    """

    def __init__(self, opts: Options, cols: Collector, plans: dict[str, ColumnPlan], engine: Engine | None = None):
        self.engine = engine or Engine(opts)
        self.is_null = self.engine.is_null
        self.skip = selector(opts.drop)
        self.maps: dict[str, dict] = {}
        self.fresh: dict[str, _Column] = {}  # the columns whose once-only values are not in ``maps``
        self._names: tuple = ()
        self._gets: list = []
        self._cols: list = []
        for path, plan in plans.items():
            if plan.action == "anonymize":
                sk = cols.sketches.get(path)
                if sk is None:
                    m = self.engine.build(plan, cols.values(path))
                else:
                    col = self.fresh[path] = self.engine.column(plan, sk)
                    m = col.make(cols.values(path))
                    col.repeating = False
                for v in cols.nulls(path):  # a null stands for itself, so a text column is one lookup per cell
                    m[ident(v)] = v
                self.maps[path] = m
            cols.cols[path] = Counter()  # the mapping replaces the counts: do not hold both

    def _one(self, path: str) -> Callable[[Any], Any]:
        """ident(value) -> fake, for one column."""
        m, col = self.maps[path], self.fresh.get(path)
        if col is None:
            return m.__getitem__

        def get(key):
            fake = m.get(key, _MISSING)
            return col.make([_value(key)])[key] if fake is _MISSING else fake

        return get

    def _many(self, path: str) -> Callable[[Sequence], Sequence]:
        """The cells of one text column -> their fakes."""
        if path not in self.maps:
            return _as_is
        m, col = self.maps[path], self.fresh.get(path)
        if col is None:
            get = m.__getitem__
            return lambda cells: list(map(get, cells))

        def fakes(cells):
            out = [m.get(c, _MISSING) for c in cells]
            if _MISSING in out:
                new = col.make(list(dict.fromkeys(c for c, f in zip(cells, out) if f is _MISSING)))
                out = [new[c] if f is _MISSING else f for c, f in zip(cells, out)]
            return out

        return fakes

    def column(self, path: str, cells: Sequence[str]) -> Sequence[str]:
        """The fakes for the cells of one text column (CSV)."""
        try:
            return self._many(path)(cells)
        except KeyError:
            raise ValueError(_CHANGED) from None

    def rows(self, names: list[str], rows: list) -> Iterable:
        """A chunk of CSV rows -> the rows to write: fakes in the kept columns, dropped columns gone."""
        key = tuple(names)
        if self._names != key:
            self._names = key
            self._cols = [None if self.skip(n) else self._many(n) for n in names]
            self._gets = [None if self.skip(n) else self._one(n) if n in self.maps else _as_is for n in names]
        try:
            if set(map(len, rows)) == {len(names)}:
                out = [fakes(cells) for fakes, cells in zip(self._cols, zip(*rows)) if fakes is not None]
                return zip(*out) if out else [()] * len(rows)
            return [[get(cell) for get, cell in zip(self._gets, row) if get is not None] for row in rows]
        except KeyError:
            raise ValueError(_CHANGED) from None

    def record(self, rec: Any) -> Any:
        """A record tree with every leaf replaced (and dropped columns left out)."""
        return rebuild(rec, self._leaf, self.skip)

    def _leaf(self, path: str, v: Any) -> Any:
        m = self.maps.get(path)
        if m is None or self.is_null(v):
            return v
        key = v if type(v) is str else (type(v), v)
        fake = m.get(key, _MISSING)
        if fake is not _MISSING:
            return fake
        col = self.fresh.get(path)
        if col is None:
            raise ValueError(_CHANGED)
        return col.make([v])[key]


def _as_is(v: Any) -> Any:
    return v


_CHANGED = "the input holds a value that was not there when it was first read: it changed while lookalike was running"


def anonymize(records: list, opts: Options) -> tuple[list, dict[str, ColumnPlan], list[int] | None]:
    """Return ``(anonymized records, plans, row order)``.

    ``row order`` is ``None`` unless ``opts.shuffle_rows``; then output row
    ``i`` corresponds to input row ``order[i]``.
    """
    if opts.guarantee_anonymity:  # (must not be mistaken for output that has the guarantee)
        raise ValueError("this function replaces values one by one; with guarantee_anonymity use lookalike.synthesize")
    cols = collect(records, opts)
    plans = make_plans(records, opts, cols)
    mapper = Mapper(opts, cols, plans)
    out = [mapper.record(rec) for rec in records]
    order = None
    if opts.shuffle_rows and len(out) > 1:
        order = list(range(len(out)))
        mapper.engine.rng.shuffle(order)
        out = [out[i] for i in order]
    return out, plans, order
