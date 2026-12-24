"""Output with a mathematical guarantee of anonymity (``--guarantee-anonymity``).

The rest of lookalike replaces each value of each row and keeps the pattern of
the data exactly. Here nothing is replaced. The source is asked a fixed number
of questions, all of the form "how many records ...?"; random noise is added to
every answer; and new rows are drawn from the noisy answers alone. The result
is epsilon-differentially private: for any two sources that differ in one
record that only one of them has (or, with ``person``, in all records of one
person), every possible output is at most e^epsilon times as likely with one as
with the other.

Why that holds, and where in the code each step is:

1. ``Tally`` counts. With ``person``, it leaves out all but the first
   ``records_per_person`` records of each person, so that one person accounts
   for at most that many (``cap``) records of what is counted.
2. ``measure`` asks 1 question about the file and at most ``PER_COLUMN`` about
   each column. The answer to each is a list of counts that one record more or
   less changes by 1 in total: a histogram over a list of classes that is fixed
   without looking at the data (``Noisy.counts``), or the sizes of a column's
   groups of equal values in descending order (``Noisy.ranked``).
3. Noise with P(x) proportional to exp(-|x|/scale) is added to every count,
   those that are zero included. That makes one answer (1/scale)-private per
   record; ``scale`` is set so that all questions, for ``cap`` records, in all
   the files of the run, add up to epsilon.
4. ``draw`` gets the noisy answers (``Release``) and nothing else, and whatever
   is computed from private answers is as private as they are.

Taken as public knowledge, and so not protected: the options, the file format,
the schema of a Parquet file, the first line of a CSV file, and the set of keys
of a JSON file (of all records, each with the keys above it: "b.x"). A set has
no order: whatever is derived from the keys must not depend on which record had
one first, or on how often it occurs. The same goes for the names of the files
in an archive.

Also taken as public is that the file is one that can be read at all: a run that
ends in an error releases nothing, but that it did is not covered. A value that
can be read must not be able to end the run, so what sorts values into classes
(``_safely``) takes any. How long a run takes is not covered either.

Nothing may be added here that looks at the data in any other way than through
``Noisy``: that includes checks that reject an output because of what the source
holds, such as "no output value may equal an original".
"""

from __future__ import annotations

import itertools
import math
import random
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from decimal import Context, Decimal
from fractions import Fraction
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from . import detect
from .core import REGEX_PREFIX, Options, SystemRandom, check_types, selector
from .fake import Fakes
from .noise import discrete_laplace
from .regexgen import RegexGen

PER_COLUMN = 4  # questions asked about a column: what kind of values, their look or range, and two on repetition
QUIET = 20  # reading the group sizes stops after this many in a row that are lost in the noise
ABSENT = type("Absent", (), {"__repr__": lambda s: "ABSENT"})()  # a JSON key that a record does not have

PUBLIC = [
    "the file format and the column names: the first line of a CSV file, the schema of a Parquet file, "
    "the set of all keys in a JSON file, each with the keys above it",
    "in an archive or directory, the number and names of the files",
    "the options of the run",
]


def epsilon_of(opts: Options) -> float:
    return 1.0 if opts.epsilon is None else opts.epsilon


def cap_of(opts: Options) -> int:
    """How many records one unit of protection (a person, or a record) can account for."""
    if opts.person is None:
        return 1 if opts.records_per_person is None else opts.records_per_person
    return 10 if opts.records_per_person is None else opts.records_per_person


def check_options(opts: Options) -> None:
    """Refuse options that would break the guarantee, or that silently do nothing without it."""
    if not opts.guarantee_anonymity:
        for name, changed in (
            ("--epsilon", opts.epsilon),
            ("--person", opts.person),
            ("--records-per-person", opts.records_per_person),
        ):
            if changed is not None:
                raise ValueError(f"{name} only has a meaning together with --guarantee-anonymity")
        return
    for name, given, why in (
        ("--keep", opts.keep, "a kept column is copied from the source; --drop it, or let it be made up like the rest"),
        ("--preserve-order", opts.preserve_order, "it reveals the rank of every value"),
        ("--seed", opts.seed is not None, "noise that can be reproduced can be taken off again"),
    ):
        if given:
            raise ValueError(f"{name} cannot be combined with --guarantee-anonymity: {why}")
    epsilon, cap = epsilon_of(opts), cap_of(opts)
    if isinstance(epsilon, bool) or not isinstance(epsilon, (int, float)) or not math.isfinite(epsilon):
        raise ValueError("--epsilon must be a number")
    if epsilon <= 0:
        raise ValueError("--epsilon must be more than 0")
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < 1:
        raise ValueError("--records-per-person must be a whole number of at least 1")
    if opts.records_per_person is not None and opts.person is None:
        raise ValueError("--records-per-person only has a meaning together with --person")
    if opts.person is not None and not opts.person.strip():
        raise ValueError("--person must name a column")
    check_types(opts)


# --------------------------------------------------------------------------
# what is public


@dataclass(frozen=True)
class Field:
    """A column, as far as it is known without looking at the data."""

    key: tuple[str, ...]  # where it is in a record
    label: str  # what the user calls it: contact.email
    native: str | None = None  # the kind of value, where the format or the file's schema fixes it
    among: tuple[str, ...] | None = None  # the kinds of value there can be, where the format limits them (JSON)
    nullable: bool = True
    limits: tuple[int, int] | None = None  # of an integer column
    digits: tuple[int, int] | None = None  # precision and scale of a decimal column
    unit: str | None = None  # of a timestamp column; of a float column narrower than 64 bits, its ``struct`` code
    aware: bool = False  # a timestamp column with a time zone
    width: int | None = None  # of a fixed-size binary column


def _holds_lists(fld) -> bool:
    return str(fld.type).startswith(("list", "large_list", "fixed_size_list", "map"))


def _is_dropped(fld, label: str, dropped: Callable[[str], bool]) -> bool:
    """A column can be dropped by its name or, if it holds lists, by that of what is in them."""
    return dropped(label) or (_holds_lists(fld) and dropped(label + "[]"))


def parquet_keys(schema) -> list[tuple[str, ...]]:
    """Where all columns of a Parquet file are that hold single values, those inside a struct included."""
    out: list[tuple[str, ...]] = []

    def add(fld, above: tuple) -> None:
        if str(fld.type).startswith("struct"):
            for i in range(fld.type.num_fields):
                add(fld.type.field(i), (*above, fld.name))
        elif not _holds_lists(fld):
            out.append((*above, fld.name))

    for fld in schema:
        add(fld, ())
    return out


def bare_schema(schema, dropped: Callable[[str], bool]):
    """The schema of the output: without dropped columns, and without the notes a schema can carry,
    which may say anything."""
    import pyarrow as pa

    def bare(fields: Iterable, above: str) -> list:
        out = []
        for fld in fields:
            label, typ = f"{above}.{fld.name}" if above else fld.name, fld.type
            if _is_dropped(fld, label, dropped):
                continue
            if pa.types.is_struct(typ):
                inner = bare([typ.field(i) for i in range(typ.num_fields)], label)
                if not inner:
                    continue
                typ = pa.struct(inner)
            out.append(pa.field(fld.name, typ, fld.nullable))
        return out

    return pa.schema(bare(schema, ""))


def parquet_fields(schema, dropped: Callable[[str], bool]) -> list[Field]:
    """The columns of a Parquet file, from its schema."""
    import pyarrow as pa

    t = pa.types
    out: list[Field] = []

    def add(fld, key: tuple) -> None:
        key, typ = (*key, fld.name), fld.type
        label = ".".join(key)
        if _is_dropped(fld, label, dropped):
            return
        if t.is_dictionary(typ):
            typ = typ.value_type
        more: dict[str, Any] = {}
        if t.is_struct(typ):
            for i in range(typ.num_fields):
                add(typ.field(i), key)
            return
        if t.is_string(typ) or t.is_large_string(typ):
            native = "str"
        elif t.is_boolean(typ):
            native = "bool"
        elif t.is_integer(typ):
            native, bits = "int", typ.bit_width
            signed = t.is_signed_integer(typ)
            more["limits"] = (-(2 ** (bits - 1)), 2 ** (bits - 1) - 1) if signed else (0, 2**bits - 1)
        elif t.is_floating(typ):
            native = "float"
            if typ.bit_width < 64:
                more["unit"] = "f" if typ.bit_width == 32 else "e"
        elif t.is_decimal(typ):
            native, more["digits"] = "decimal", (typ.precision, typ.scale)
        elif t.is_date(typ):
            native = "date"
        elif t.is_timestamp(typ):
            native, more["unit"], more["aware"] = "datetime", typ.unit, typ.tz is not None
        elif t.is_fixed_size_binary(typ):
            native, more["width"] = "bytes", typ.byte_width
        elif t.is_binary(typ) or t.is_large_binary(typ):
            native = "bytes"
        else:
            raise ValueError(f"column {label!r}: {typ} cannot be made up by --guarantee-anonymity; --drop it")
        # (Structs always come out filled, so whether there can be nulls is up to the column itself.)
        out.append(Field(key, label, native, nullable=fld.nullable, **more))

    for fld in schema:
        add(fld, ())
    return out


# --------------------------------------------------------------------------
# step 1: counting


CELLS = (str, bool, int, float, Decimal, datetime, date, bytes, type(None))  # what a cell can hold


def _number(v: Any) -> str | None:
    """A number written out in full, always in the same way. None: not one, or out of all proportion."""
    d = Decimal(repr(v)) if isinstance(v, float) else Decimal(v)  # (both exact, whatever the size)
    if not d.is_finite() or (d and abs(d.adjusted()) > 100_000):
        return None
    s = format(d, "f")
    s = s.rstrip("0").rstrip(".") if "." in s else s
    return "0" if s in ("-0", "") else s


def _utc(v: datetime) -> datetime:
    """The same moment always written the same way: what is equal must be in the same class."""
    if v.tzinfo is None:
        return v
    try:
        return v.astimezone(timezone.utc)
    except OverflowError:  # within hours of year 1 or 9999
        return v.replace(tzinfo=None)


class Tally:
    """The records of the source, counted. Everything in here is the source's own and must go no further
    than ``measure``.

    What the columns are is settled by all records, not only by those that are counted (which those are is
    not public), and by nothing but the set of their keys.
    """

    def __init__(
        self,
        opts: Options,
        fields: list[Field] | None = None,
        keys: Iterable[tuple] = (),
        among: tuple[str, ...] | None = None,
    ):
        """``fields``: the columns, if a schema says so, and ``keys`` where all it has are, dropped ones too.
        ``among``: the kinds of value there can be in the format of the file."""
        self.dropped = selector(opts.drop)
        self.person, self.cap, self.nulls = opts.person, cap_of(opts), frozenset(opts.null_values)
        self.records = 0  # those that are counted
        self.columns: dict[tuple, Counter] = {f.key: Counter() for f in fields or ()}
        self.fields, self.among = fields, among  # None: the columns are the ones the records turn out to have
        self._had: Counter = Counter()  # person -> records counted
        self._person_at: set[tuple] = {k for k in keys if ".".join(k) == self.person}
        self._objects: set[tuple] = set()  # keys that have keys below them, dropped ones included
        self._by_schema = fields is not None
        if self._by_schema and self.person is not None:
            self._one_person_column()

    def _one_person_column(self) -> None:
        if not self._person_at:
            raise ValueError(f"--person: there is no column {self.person!r} to tell people apart by")
        if len(self._person_at) > 1:
            raise ValueError(f"--person: {self.person!r} is the name of more than one column")

    def _counts(self, who: Any) -> bool:
        """Whether a record of this person is counted. Depends on that person's other records only."""
        if isinstance(who, str):
            who = None if who in self.nulls else who.strip().casefold()
        elif isinstance(who, (int, float, Decimal)) and not isinstance(who, bool):
            json_float = isinstance(who, float) and self.among is not None and not self._by_schema
            if isinstance(who, float) and math.isfinite(who) and (json_float or who != int(who) or abs(who) >= 2**53):
                raise ValueError(  # different ones can have become the same when they were written or read
                    f"--person: {self.person!r} holds numbers with a decimal point, or too large for a floating-point "
                    "column, by which people cannot be told apart for certain; make them text or whole numbers"
                )
            who = _number(who)
        elif isinstance(who, datetime):
            who = _utc(who).isoformat()
        elif who is not None:
            who = str(who).casefold()
        if not who:
            return False  # nobody to answer for it
        self._had[who] += 1
        return self._had[who] <= self.cap

    def rows(self, names: list[str], rows: list) -> None:
        """A chunk of CSV rows."""
        if self.fields is None:
            self.fields = [Field((n,), n, "str") for n in names if not self.dropped(n)]
            self.columns = {f.key: Counter() for f in self.fields}
        if self.person is not None:
            if self.person not in names:
                raise ValueError(f"--person: there is no column {self.person!r}")
            i = names.index(self.person)
            self._person_at = {(self.person,)}
            rows = [r for r in rows if self._counts(r[i] if i < len(r) else None)]
        self.records += len(rows)
        for i, n in enumerate(names):
            ctr = self.columns.get((n,))
            if ctr is not None:
                ctr.update([r[i] for r in rows if i < len(r)])

    def trees(self, records: Iterable) -> None:
        """A chunk of record trees."""
        columns = self.columns
        for rec in records:
            if not isinstance(rec, dict):
                raise ValueError("records must be objects with named values for --guarantee-anonymity")
            cells = {}  # (a dict: no record may count twice in a column)
            for key, v in self._leaves(rec, (), ""):
                if key not in columns:
                    if self._by_schema:
                        continue  # (the null of a struct, whose own columns are then missing)
                    columns[key] = Counter()
                if v is ABSENT:
                    continue
                if not isinstance(v, CELLS):
                    raise ValueError(f"column {'.'.join(key)!r}: unsupported value type {type(v).__name__}; --drop it")
                cells[key] = v
            if self.person is not None:
                who = None
                for key, v in self._who(rec, (), ""):
                    if self._by_schema and key not in self._person_at:
                        continue  # (the null of a struct whose name is that of the person column)
                    self._person_at.add(key)
                    who = v
                if not self._counts(who):
                    continue
            self.records += 1
            for key, v in cells.items():
                if type(v) is not str:
                    if isinstance(v, datetime):
                        v = _utc(v)
                    nan = not v.is_finite() if isinstance(v, Decimal) else v != v
                    v = (type(v), None if nan else v)
                columns[key][v] += 1

    def _who(self, node: Any, key: tuple, label: str) -> Iterator[tuple[tuple, Any]]:
        """Where a record says whose it is, and what it says."""
        if isinstance(node, dict):
            for k, v in node.items():
                here = f"{label}.{k}" if label else str(k)
                if here == self.person and not isinstance(v, (dict, list, tuple)):
                    yield (*key, str(k)), v
                elif self.person.startswith(here + "."):
                    yield from self._who(v, (*key, str(k)), here)

    def _leaves(self, node: Any, key: tuple, label: str) -> Iterator[tuple[tuple, Any]]:
        if isinstance(node, dict):
            if node:
                self._objects.add(key)
            elif key and not self.dropped(label + "[]"):
                yield key, ABSENT  # an object with nothing in it is still a column that is there
            for k, v in node.items():
                here = f"{label}.{k}" if label else str(k)
                if not self.dropped(here):
                    yield from self._leaves(v, (*key, str(k)), here)
        elif isinstance(node, (list, tuple)):
            if not self.dropped(label + "[]"):
                raise ValueError(
                    f"column {label or '$'!r} holds lists, which --guarantee-anonymity cannot make up; --drop it"
                )
        elif not self.dropped(label + "[]"):  # (dropped for the lists it holds elsewhere: then altogether)
            yield key, node

    def finish(self) -> list[Field]:
        """The columns, once everything has been counted."""
        if self.person is not None and not self._by_schema:
            self._one_person_column()
        if self.fields is None:
            # Where some records have a value and others an object, the object is what is made up. The
            # order is that of the alphabet: that in the file depends on which record comes first.
            keys = sorted(k for k in self.columns if k not in self._objects)
            self.fields = [Field(k, ".".join(k), among=self.among) for k in keys]
        return self.fields


# --------------------------------------------------------------------------
# step 3: noise


class Noisy:
    """The one way from the source to the output: answers questions about counts, with noise.

    One record more or less must change the exact counts of a question by 1 in total.
    """

    def __init__(self, epsilon: Fraction, cap: int, questions: int, rng):
        self.scale = cap * questions / epsilon
        self.left, self.rng = questions, rng

    def _ask(self) -> None:
        if self.left < 1:
            raise RuntimeError("more questions than the privacy budget covers")
        self.left -= 1

    def counts(self, exact: Mapping[str, int], classes: Sequence[str]) -> dict[str, int]:
        """A histogram. ``classes`` must not depend on the data, and each of them gets noise, empty or not."""
        self._ask()
        if not exact.keys() <= set(classes) or len(set(classes)) != len(classes):
            raise RuntimeError("a histogram must be over a fixed list of classes")
        return {c: exact.get(c, 0) + discrete_laplace(self.rng, self.scale) for c in classes}

    def ranked(self, sizes: Iterable[int], floor: float) -> list[int]:
        """Group sizes in descending order, followed by zeros without end. Noise is added to each in turn;
        when to stop is decided from the noisy sizes."""
        self._ask()
        out: list[int] = []
        low = 0
        for n in itertools.chain(sizes, itertools.repeat(0)):
            x = n + discrete_laplace(self.rng, self.scale)
            out.append(x)
            low = 0 if x >= floor else low + 1
            if low == QUIET:
                break
        return out


@dataclass
class Column:
    """What is known of a column after ``measure``: public facts and noisy answers."""

    field: Field
    native: str = "str"  # str, int, float, decimal, bool, date, datetime or bytes
    type: str = "text"
    fmt: str | None = None
    silent: bool = False  # no kind of value stood out from the noise
    guessed: bool = False  # the source's answer was lost in the noise: the type is from the column's name
    nulls: dict[str, float] = field(default_factory=dict)  # class -> cells
    variants: dict[str, float] = field(default_factory=dict)  # classes of its values (formats, decimals, words) -> cells
    detail: dict[str, int] = field(default_factory=dict)  # looks, or places on the number line -> cells
    head: list[int] = field(default_factory=list)  # sizes of the groups of equal values, largest first
    tail: list[int] = field(default_factory=list)  # [j]: number of groups of at least j + 1 cells


@dataclass
class Release:
    """All that leaves the source."""

    records: int
    scale: float  # of the noise in every count
    columns: list[Column]


# -- the classes a cell can be in: fixed lists, whatever the data -------------

WORDS = tuple(dict.fromkeys(w for k in detect.BOOL_PAIRS for w in (k, k.upper(), k.capitalize())))
DECIMALS = 6  # most decimals told apart
_ISO = [f"s:iso:{sep}{sec}{frac}{zone}" for sep in "T_" for sec in "01" for frac in "036" for zone in ("-", "Z", "+")]
_DATEISH = re.compile(r"\d{1,4}\s*[-/.]|[^\W\d_]+\.?\s")  # anything that could be in one of the date formats

KINDS = (
    ["null:absent", "null:none", "null:blank", "null:nan", "bool:true", "bool:false", "n:int", "n:date", "n:bytes"]
    + ["n:datetime:0", "n:datetime:6"]
    + [f"{k}:{d}" for k in ("n:float", "n:decimal", "s:float") for d in range(DECIMALS + 1)]
    + [f"s:word:{w}" for w in WORDS]
    + [f"s:date:{f}" for f in detect.DATE_FORMATS]
    + [f"s:datetime:{f}" for f in detect.DATETIME_FORMATS]
    + _ISO
    + ["s:int"]
    + [f"s:{t}" for t in detect.STRING_TYPES]
)


def native_of(c: str) -> str:
    """The kind of value a class is of: str, or the name of a type that is not text."""
    return "str" if c.startswith("s:") else "bool" if c.startswith("bool:") else c.split(":")[1]


def kinds(tokens: Iterable[str], among: Iterable[str] | None = None, nan: bool = True) -> list[str]:
    """All classes; ``among``: only those that values of these kinds, or nulls among them, can be in.
    ``nan``: whether the format has a way to write a number that is not one (JSON does not)."""
    words = [f"null:token:{t}" for t in dict.fromkeys(tokens) if t.strip()]
    among = ("str", "float", "int", "bool", "date", "datetime", "decimal", "bytes") if among is None else among
    nulls = {"null:absent", "null:none"} | ({"null:blank"} if "str" in among else set())
    nulls |= {"null:nan"} if nan and "float" in among else set()
    known = [c for c in KINDS if c in nulls or (not c.startswith("null:") and native_of(c) in among)]
    return known + words if "str" in among else known


LONGEST = 1000  # longer text is just that: text


def _safely(otherwise: Any, sort: Callable, *args) -> Any:
    """What ``sort`` says of a value, or ``otherwise`` if it cannot take it (a number of 5000 digits, say).
    A value that ended the run would be told apart by that from all others."""
    try:
        return sort(*args)
    except (ValueError, ArithmeticError):
        return otherwise


def kind_of(label: str, v: Any, tokens: frozenset) -> str:
    """The one class of ``kinds(tokens)`` that a cell is in. Depends on nothing but the cell."""
    if v is None:
        return "null:none"
    if isinstance(v, str):
        if not v.strip():
            return "null:blank"
        if v in tokens:
            return f"null:token:{v}"
        if v in WORDS:
            return f"s:word:{v}"
        if len(v) > LONGEST:
            return "s:text"
        typ, fmt = detect.infer(label, [v], complete=False, dates=_DATEISH.match(v) is not None)
        if typ == "float":
            return f"s:float:{min(detect.parse_float(v)[1], DECIMALS)}"
        if typ == "datetime" and fmt == "iso":
            sep, sec, frac, zone = detect.ISO_DT.fullmatch(v).group(2, 5, 6, 7)
            digits = "0" if not frac else "3" if len(frac) <= 3 else "6"
            return f"s:iso:{'T' if sep == 'T' else '_'}{int(sec is not None)}{digits}{'-' if not zone else zone[0].replace('-', '+')}"
        return f"s:{typ}:{fmt}" if fmt else f"s:{typ}"
    if isinstance(v, bool):
        return f"bool:{str(v).lower()}"
    if isinstance(v, int):
        return "n:int"
    if isinstance(v, (float, Decimal)):
        if not (v.is_finite() if isinstance(v, Decimal) else math.isfinite(v)):
            return "null:nan"
        d = v if isinstance(v, Decimal) else Decimal(repr(v))
        return f"n:{'decimal' if isinstance(v, Decimal) else 'float'}:{min(detect.decimals_of(d.normalize()), DECIMALS)}"
    if isinstance(v, datetime):
        return f"n:datetime:{6 if v.microsecond else 0}"
    if isinstance(v, date):
        return "n:date"
    return "n:bytes" if v else "null:none"


# -- the number line: 0, then two places for every power of two, then the same below zero

PLACES = [str(i) for i in range(256)]
_TOP_BIT = 62
_FIRST_YEAR = 1900


def place_of(t: int) -> int:
    if t == 0:
        return 0
    bit = min(abs(t).bit_length() - 1, _TOP_BIT)
    half = 0 if bit == 0 else (abs(t) >> (bit - 1)) & 1 if abs(t).bit_length() - 1 == bit else 1
    return 1 + 2 * bit + half + (128 if t < 0 else 0)


def place_range(p: int) -> tuple[int, int]:
    """The smallest and largest number at a place."""
    if p % 128 == 0:
        return 0, 0
    bit, half = divmod(p % 128 - 1, 2)
    if bit > _TOP_BIT:
        bit, half = _TOP_BIT, 1
    step = 1 << max(bit - 1, 0)
    lo, hi = ((2 + half) * step, (3 + half) * step - 1) if bit else (1, 1)
    return (lo, hi) if p < 128 else (-hi, -lo)


# -- looks: what text of a type can look like. Each is stood for by an example, which the
# generators in ``fake`` copy the shape of, as they do that of an original elsewhere.

_CODE = re.compile(r"([A-Za-z]{0,6})([-_ /.#]?)([0-9]{1,16})")
_ID = re.compile(r"(^|_)(id|code|ref|reference|no|num|number|key|sku|account|acct|serial|mrn)(_|$)|[a-z]id$")


def _case(s: str) -> str:
    return "u" if s.isupper() else "l" if s.islower() else "t"


def _text_look(s: str) -> str:
    m = _CODE.fullmatch(s)
    if m:
        letters, sep, digits = m.groups()
        return f"code:{_case(letters) if letters else '-'}{len(letters)}:{sep}:{len(digits)}"
    words = len(s.split())
    if words == 1:
        return f"word:{_case(s)}:{min(len(s), 13)}"
    return f"words:{_case(s)}:{next((n for n in (2, 5, 12) if words <= n), 20)}"


_TEXT_LOOKS = (
    ["word:l:6", "code:u2:-:6"]
    + [f"code:{c}:{sep}:{d}" for c in ["-0"] + [f"{c}{n}" for c in "ult" for n in range(1, 7)]
       for sep in ["", *"-_ /.#"] for d in range(1, 17)]
    + [f"word:{c}:{n}" for c in "ult" for n in range(1, 14)]
    + [f"words:{c}:{n}" for c in "ult" for n in (2, 5, 12, 20)]
)  # fmt: skip
_TEXT_LOOKS = list(dict.fromkeys(_TEXT_LOOKS))
_DIGIT_LOOKS = {
    "phone": ["(200) 000-0000", "200-000-0000", "200.000.0000", "200 000 0000", "(200)000-0000", "2000000000",
              "+1 (200) 000-0000", "+1 200 000 0000", "+1-200-000-0000", "+12000000000", "1-200-000-0000", "12000000000"],
    "zip": ["00000", "00000-0000"],
    "ssn": ["000-00-0000", "000000000", "000 00 0000"],
    "credit_card": ["0000 0000 0000 0000", "0000000000000000", "0000-0000-0000-0000", "0000 000000 00000", "000000000000000"],
}  # fmt: skip
_CASED = {"t": "Abcdef", "u": "ABCDEF", "l": "abcdef"}


def _zeros(s: str) -> str:
    return re.sub(r"[0-9]", "0", s)


def looks(typ: str) -> dict[str, str]:
    """{look: example} for a type of text; the first is what is used when nothing is known. Empty: only one look."""
    if typ == "text":
        return dict.fromkeys(_TEXT_LOOKS, "")
    if typ in _DIGIT_LOOKS:
        return {_zeros(s): s for s in _DIGIT_LOOKS[typ]}
    if typ == "name":
        return {f"{c}{comma}": f"{s}, {s}" if comma else f"{s} {s}" for comma in ("", ",") for c, s in _CASED.items()}
    if typ == "state":
        return {"u2": "AB", "t": "Abcdef", "u": "ABCDEF", "l2": "ab", "l": "abcdef"}
    if typ == "country":
        return {"t": "Abcdef", "u2": "AB", "u3": "ABC", "u": "ABCDEF", "l2": "ab", "l3": "abc", "l": "abcdef"}
    if typ == "uuid":
        return {c: s * 6 for c, s in (("l", "abcdef"), ("u", "ABCDEF"))}
    if typ == "mac":
        return {f"{c}{sep}": sep.join([s] * 6) for c, s in (("l", "ab"), ("u", "AB")) for sep in ":-"}
    if typ == "hex":
        return {f"{c}{n}": s * n for n in [32, *range(8, 32), *range(33, 65), 128] for c, s in (("l", "a"), ("u", "A"))}
    if typ == "url":
        return {"/": "https://a.b/c", "": "https://a.b"}
    if typ == "ipv4":
        return {}
    if typ in ("email", "username"):
        return {"l": "abcdef", "u": "ABCDEF", "t": "Abcdef"}
    return dict(_CASED)


def look_of(typ: str, s: str) -> str:
    """A look for any text; it is counted only if it is one of ``looks(typ)``."""
    if typ == "text":
        return _text_look(s)
    if typ in _DIGIT_LOOKS:
        return _zeros(s)
    if typ == "name":
        return _case(s) + ("," if "," in s else "")
    if typ in ("state", "country"):
        n = len(s.strip())
        return _case(s) + (str(n) if n == 2 or (n == 3 and typ == "country") else "")
    if typ == "mac":
        return _case(s) + s[2:3]
    if typ == "hex":
        return f"{_case(s)}{len(s)}"
    if typ == "url":
        return "/" if "/" in s.partition("://")[2].rstrip("/") else ""
    return _case(s)


# -- step 2: the questions


_NAMED = [
    ("email", r"e_?mail"),
    ("uuid", r"uuid|guid"),
    ("ipv4", r"(^|_)ip(_|$)|ip_?addr"),
    ("url", r"(^|_)(url|website|link|homepage)(_|$)"),
    ("datetime", r"timestamp|date_?time|(created|updated|modified|deleted)(_at)?$|_at$"),
    ("date", r"(^|_)(date|dob|birthday|birthdate)(_|$)|_(on|date)$"),
    ("bool", r"^(is|has)_|(^|_)(active|enabled|flag|deleted)$"),
    ("float", r"(^|_)(amount|price|total|balance|cost|salary|rate|score|percent|pct|fee|tax|revenue|weight)(_|$)"),
    ("int", r"(^|_)(age|qty|quantity|count|year|visits|items|units)(_|$)"),
]
_NAMED = [(t, re.compile(rx)) for t, rx in _NAMED]
_HINT_ORDER = ("phone", "ssn", "credit_card", "zip", "company", "username", "first_name", "last_name", "name", "address2",
               "address", "city", "state", "country")  # fmt: skip


def named(label: str) -> str:
    """The type a column's name suggests, for when its values are too few to be heard over the noise."""
    h = detect.hint_name(label)
    for t, rx in _NAMED:
        if rx.search(h):
            return t
    return next((t for t in _HINT_ORDER if detect.HINTS[t].search(h)), "text")


def threshold(scale: float, classes: float) -> float:
    """A noisy count at least this large is not that of an empty class, in 199 questions of 200."""
    return scale * math.log(100 * classes)


def heard(noisy: Mapping[str, int], scale: float, doubt: float = 1.0) -> dict[str, int]:
    """The classes of a histogram that stand out from the noise. ``doubt``: less is stricter."""
    if not noisy:
        return {}
    floor = max(1.0, threshold(scale, len(noisy) / doubt))
    return {c: n for c, n in noisy.items() if n >= floor}


def _partners(mine: Mapping[str, int], noisy: Mapping[str, int], prefix: str) -> dict[str, int]:
    """The opposite of each boolean word that was heard, however rare it is itself."""
    out = {}
    for c in mine:
        w = c[len(prefix) :]
        if c.startswith(prefix) and w in WORDS:
            other = detect.BOOL_PAIRS[w.casefold()]
            other = other if w == w.lower() else other.upper() if w == w.upper() else other.capitalize()
            if (o := prefix + other) not in mine:
                out[o] = max(0, noisy[o])
    return out


_MOST = 0.85  # of a column's values must be of a type for the column to be of that type


def decide(fld: Field, noisy: Mapping[str, int], scale: float, opts: Options, records: int) -> Column:
    """How to treat a column, from public facts, the noisy number of records and of each kind of cell."""
    col = Column(fld)
    possible = records + _sure(1, scale)  # a class with more cells than there are records is noise
    found = {c: n for c, n in heard(noisy, scale).items() if n <= possible}
    col.nulls = {c: n for c, n in found.items() if c.startswith("null:")} if fld.nullable else {}
    values = {c: n for c, n in found.items() if not c.startswith("null:")}
    forced = next((t for p, t in opts.types.items() if selector([p])(fld.label)), None)

    if fld.native:
        col.native = fld.native
    else:
        sums: Counter = Counter()
        for c, n in values.items():
            sums[native_of(c)] += n
        if sums["float"]:
            sums["float"] += sums.pop("int", 0)  # 5 among 5.25 and 7.5
        if sums:
            col.native = max(sums, key=sums.get)
        elif not forced:
            guess = named(fld.label)
            col.native = guess if guess in ("int", "float", "bool") else "str"
    mine = {c: n for c, n in values.items() if native_of(c) == col.native or (col.native == "float" and c == "n:int")}
    col.silent = not mine
    col.guessed = col.silent and not (fld.native and fld.native != "str")
    if col.native != "str":
        col.type = {"decimal": "float", "bytes": "text"}.get(col.native, col.native)
        if col.native == "bool":
            mine.update(_partners(mine, noisy, "bool:"))
        col.variants = {("n:float:0" if col.native == "float" and c == "n:int" else c): n for c, n in mine.items()}
        return col

    # Text: each class speaks for one type.
    by: Counter = Counter()
    for c, n in mine.items():
        t = c.split(":")[1]
        by[{"iso": "datetime", "word": "bool", "street": "address"}.get(t, t)] += n
    if forced:
        col.guessed = False
        if forced.startswith(REGEX_PREFIX):
            col.type, col.fmt = "regex", forced[len(REGEX_PREFIX) :]
            return col
        col.type = forced
    elif not by:
        col.type = named(fld.label)
    else:
        digits = sum(n for c, n in mine.items() if c in ("s:word:0", "s:word:1"))
        if by["int"] or by["float"]:  # 0 and 1 are numbers here
            by["int"] += digits
            by["bool"] -= digits
        total, numbers = sum(by.values()), by["int"] + by["float"]
        if numbers >= _MOST * total:
            col.type = "float" if by["float"] else "int"
        else:
            best = max(by, key=by.get)
            col.type = best if by[best] >= _MOST * total else "text"
        if col.type == "address" and mine.get("s:street", 0) > mine.get("s:address", 0):
            col.type = "street"
    if col.type == "bool":
        mine.update(_partners(mine, noisy, "s:word:"))
    want = {"datetime": ("datetime", "iso"), "bool": ("word",), "float": ("float",)}.get(col.type, (col.type,))
    col.variants = {c: n for c, n in mine.items() if c.split(":")[1] in want and c.count(":") > 1}
    if col.type == "date":  # 03/04/2024 is read as month first; one 25/04/2024 in ten says otherwise
        for first, second in (("%m/%d/%Y", "%d/%m/%Y"), ("%m-%d-%Y", "%d-%m-%Y")):
            a, b = f"s:date:{first}", f"s:date:{second}"
            if col.variants.get(b, 0) * 10 >= col.variants.get(a, 0) > 0:
                col.variants[b] += col.variants.pop(a)
    return col


def _decimals(col: Column) -> int:
    return max((int(c.rsplit(":", 1)[1]) for c in col.variants if ":float:" in c or ":decimal:" in c), default=2)


def _place(col: Column, v: Any, decimals: int) -> int | None:
    """The place of a value on the number line of its column; dates go by year. None: not a number or date."""
    if isinstance(v, str) and len(v) > LONGEST:
        return None
    if col.type == "int":
        t = detect.parse_int(v) if isinstance(v, str) else v if isinstance(v, int) and not isinstance(v, bool) else None
        return None if t is None else place_of(t)
    if col.type == "float":
        if isinstance(v, str):
            f = detect.parse_float(v)
            d = f[0] if f else None
        elif isinstance(v, bool) or not isinstance(v, (int, float, Decimal)):
            d = None
        else:
            d = Decimal(repr(v)) if isinstance(v, float) else Decimal(v)
        if d is None:
            return None
        if d and d.adjusted() + decimals > 20:
            return 126 if d > 0 else 254  # (the last place: do not work out a number of 300 digits)
        return place_of(int(d.scaleb(decimals)))
    if isinstance(v, str):
        typ, fmt = detect.infer("", [v], complete=False)
        if typ not in ("date", "datetime"):
            return None
        d = detect.parse_iso(v) if fmt == "iso" else detect.parse_strptime(v, fmt)
    else:
        d = v if isinstance(v, date) else None
    return None if d is None else min(max(d.year - _FIRST_YEAR, 0), 255)


def measure(tally: Tally, opts: Options, files: int = 1, rng=None) -> Release:
    """Ask the source the questions. The only function that sees both the data and the output's future."""
    fields = tally.finish()
    epsilon = Fraction(str(epsilon_of(opts))) / files  # one person may be in every file of the run
    noisy = Noisy(epsilon, cap_of(opts), 1 + PER_COLUMN * len(fields), rng or SystemRandom())
    scale = float(noisy.scale)
    if scale > 1e6:  # (nothing would be left of the source, but the output could be of any size)
        raise ValueError(
            f"--epsilon {epsilon_of(opts):g} for {len(fields)} columns"
            + (f", {cap_of(opts)} records of a person" if opts.person is not None else "")
            + (f" and {files} files" if files > 1 else "")
            + f" takes noise of about {scale:,.0f} records in every count; use a larger --epsilon or fewer columns"
        )
    tokens = frozenset(t for t in opts.null_values if t.strip())
    records = max(0, noisy.counts({"all": tally.records}, ["all"])["all"])
    floor = math.ceil(6 * scale)  # group sizes from here up are read one by one, smaller ones counted by size
    sizes_told = min(max(floor, 16), 20_000)
    out = []
    for fld in fields:
        classes = kinds(opts.null_values, (fld.native,) if fld.native else fld.among, nan=fld.among is None)
        possible = set(classes)
        exact: Counter = Counter()
        filled = []  # (value, cells) of what is not a null
        for k, n in tally.columns[fld.key].items():
            v = k if type(k) is str else k[1]
            nan = v is None and k[0] is not type(None)
            c = "null:nan" if nan else _safely("s:text", kind_of, fld.label, v, tokens)
            if c not in possible:  # NaN in a JSON file, which Python writes and reads but JSON does not have
                c = "null:none"
            exact[c] += n
            if not c.startswith("null:"):
                filled.append((v, n))
        exact["null:absent"] += tally.records - sum(exact.values())
        col = decide(fld, noisy.counts(exact, classes), scale, opts, records)
        out.append(col)
        if col.type == "bool":
            continue  # how often each word occurs is known already
        if col.type in ("int", "float", "date", "datetime"):
            at: Counter = Counter()
            decimals = _decimals(col)
            for v, n in filled:
                t = _safely(None, _place, col, v, decimals)
                if t is not None:
                    at[str(t)] += n
            col.detail = noisy.counts(at, PLACES)
        elif col.type != "regex" and col.native == "str" and (known := looks(col.type)):
            seen: Counter = Counter()
            for v, n in filled:
                if isinstance(v, str) and (look := _safely(None, look_of, col.type, v)) in known:
                    seen[look] += n
            col.detail = noisy.counts(seen, list(known))
        groups = sorted((n for _, n in filled), reverse=True)
        col.head = noisy.ranked(groups, floor)
        by_size = [0] * (sizes_told + 1)
        for n in groups:
            by_size[min(n, sizes_told)] += 1
        at_least = list(itertools.accumulate(reversed(by_size[1:])))[::-1]
        told = noisy.counts({str(j): n for j, n in enumerate(at_least)}, [str(j) for j in range(sizes_told)])
        col.tail = [told[str(j)] for j in range(sizes_told)]
    return Release(records, scale, out)


# --------------------------------------------------------------------------
# step 4: making up the records. From here on there is no data, only a Release.


def _falling(xs: Sequence[float]) -> list[tuple[float, int]]:
    """The closest sequence to ``xs`` that never rises, as (value, how many times): noise is averaged out
    where the true sizes, which are known to fall, are level."""
    blocks: list[list[float]] = []
    for x in xs:
        blocks.append([x, 1])
        while len(blocks) > 1 and blocks[-2][0] < blocks[-1][0]:
            x2, n2 = blocks.pop()
            x1, n1 = blocks[-1]
            blocks[-1] = [(x1 * n1 + x2 * n2) / (n1 + n2), n1 + n2]
    return [(x, int(n)) for x, n in blocks]


def _sure(n: int, scale: float) -> float:
    """What the sum of ``n`` noisy zeros stays under, for all practical purposes (4 standard deviations)."""
    return 4 * scale * math.sqrt(2 * n)


def group_sizes(col: Column, scale: float, cells: int, most: int, plenty: bool) -> list[int]:
    """How many cells each different value of the column gets: whole numbers that add up to ``cells``.

    ``most``: how many different values there can be. ``plenty``: with nothing to go by, make
    every value different rather than a handful of them."""
    if cells <= 0:
        return []
    floor = max(6 * scale, 1)
    sizes = [round(x) for x, n in _falling(col.head) for _ in range(n) if x >= floor]
    large = len(sizes)
    blocks, level = [], 0.0
    for x, n in reversed(_falling(col.tail)):  # a level that is not certain says no more than the one after it
        if x * n >= max(_sure(n, scale), 1):
            level = max(level, x)
        blocks.append((level, n))
    at_least = [max(0, round(x) - large) for x, n in reversed(blocks) for _ in range(n)]
    for j in range(len(at_least), 0, -1):
        sizes += [j] * (at_least[j - 1] - (at_least[j] if j < len(at_least) else 0))

    first, doubt = (col.tail[0] if col.tail else 0), _sure(1, scale)  # how many different values there are, roughly
    if not sizes:
        n = first if first >= doubt else min(cells, math.ceil(max(first, 0) + doubt)) if plenty else 5
        n = max(1, min(n, cells, most))
        return [cells // n + (i < cells % n) for i in range(n)]
    missing = cells - sum(sizes)
    if missing > _sure(len(sizes), scale):  # more than noise: there are values besides, each too rare to be seen
        n = first - len(sizes) if first >= doubt else math.ceil(1.5 * missing / floor)
        if first < doubt or n > doubt:
            n = max(1, min(n, missing))
            sizes += [missing // n + (i < missing % n) for i in range(n)]
            sizes.sort(reverse=True)

    # The noisy sizes do not add up to the number of cells. What is missing or left over is shared
    # between values that occur once and the others, in proportion: a column of IDs stays one.
    once = sizes.count(1)
    more = sizes[: len(sizes) - once]
    have = sum(sizes)
    single = round(cells * (once / have))
    rest = cells - single
    if not more:
        single, rest = cells, 0
    if more:
        have = sum(more)
        more = [n * rest // have for n in more]
        for i in range(rest - sum(more)):
            more[i % len(more)] += 1
        more = [n for n in more if n]
    sizes = more + [1] * single
    if len(sizes) > most:  # more values than there can be: let the last ones join the others
        extra = sum(sizes[most:])
        sizes = [n + extra // most + (i < extra % most) for i, n in enumerate(sizes[:most])]
    return sizes


def spread(detail: Mapping[str, int], scale: float) -> list[tuple[int, int, float]]:
    """Where the values lie, as (first place, number of places, cells): in as much detail as the noise allows."""
    noisy = [detail.get(p, 0) for p in PLACES]

    def split(at: int, width: int) -> list[tuple[int, int, float]]:
        half = width // 2
        found = split(at, half) + split(at + half, half) if half else []
        if found:
            return found
        n = sum(noisy[at : at + width])
        sure = max(_sure(width, scale), threshold(scale, 256 // width), 1)
        return [(at, width, n)] if n >= sure and width < 256 else []

    return split(0, 256)


def _share(weights: Mapping[Any, float], n: int) -> list[tuple[Any, int]]:
    """``n`` divided in proportion to the weights, in whole numbers."""
    total = sum(weights.values())
    out, done, acc = [], 0, 0.0
    for k, w in weights.items():
        acc += w
        upto = round(n * acc / total)
        out.append((k, upto - done))
        done = upto
    return out


class _Pick:
    """Draws keys by weight."""

    def __init__(self, rng, weights: Mapping[Any, float]):
        self.rng, self.keys = rng, list(weights)
        self.cum = list(itertools.accumulate(weights.values()))

    def __call__(self) -> Any:
        return self.keys[0] if len(self.keys) == 1 else self.rng.choices(self.keys, cum_weights=self.cum)[0]


_WIDE = Context(prec=100)  # Parquet decimals have up to 76 digits


class _Maker:
    """Makes up the values of one column."""

    TRIES = 2000

    def __init__(self, col: Column, scale: float, fakes: Fakes, rng):
        self.col, self.scale, self.fakes, self.rng = col, scale, fakes, rng
        self.used: set = set()

    # -- text --

    def _example(self, look: str) -> str:
        """Something of this look for a generator to copy the shape of."""
        rng, typ = self.rng, self.col.type
        if typ == "email":  # as many mail domains as a handful of examples have
            s = f"ab@{rng.randrange(8)}.example"
            return s.upper() if look == "u" else s
        if typ != "text":
            return self.known[look]
        what, _, rest = look.partition(":")
        if what == "code":
            letters, sep, digits = rest[0] + rest[1], rest[3:-1 - len(rest.rpartition(":")[2])], int(rest.rpartition(":")[2])
            n = int(letters[1])
            word = "" if not n else "A" * n if letters[0] == "u" else "a" * n if letters[0] == "l" else "A" + "a" * (n - 1)
            return word + sep + "0" * digits
        case, n = rest[0], int(rest[2:])
        if what == "word":
            sizes = [n if n < 13 else rng.randint(13, 16)]
        else:
            sizes = [rng.randint(2, 9) for _ in range(rng.randint({2: 2, 5: 3, 12: 6, 20: 13}[n], n))]
        s = " ".join("a" * k for k in sizes)
        return s.upper() if case == "u" else "A" + s[1:] if case == "t" else s

    def _texts(self) -> Callable[[int], Any]:
        col, fakes = self.col, self.fakes
        if col.type == "regex":
            gen = RegexGen(col.fmt)
            return lambda n: gen.make(self.rng)
        self.known = looks(col.type)
        weights = heard(col.detail, self.scale, 0.1)  # a stray look is odder than a missing one
        if not weights:
            first = next(iter(self.known), "")
            if col.type == "text" and _ID.search(detect.hint_name(col.field.label)):
                first = "code:u2:-:6"
            weights = {first: 1}
            self.known = self.known or {"": "10.0.0.1"}
        pick, make = _Pick(self.rng, weights), fakes.GENERATORS[col.type]

        def text(tries: int) -> str:
            s = make(self._example(pick()))
            return s if tries < 60 else fakes.extend(s, 1 + (tries - 60) // 20)

        return text

    # -- numbers and dates --

    def _numbers(self) -> None:
        col = self.col
        self.decimals = _decimals(col) if col.type == "float" else 0
        limits = col.field.limits
        if col.field.digits:
            whole, dec = col.field.digits[0] - col.field.digits[1], col.field.digits[1]
            self.decimals = min(self.decimals, max(dec, 0))
            top = 10 ** max(whole + self.decimals, 0) - 1
            limits = (-top, top)
        self.limits = limits
        self.areas = spread(col.detail, self.scale)
        if not self.areas:
            if col.type in ("date", "datetime"):
                self.areas = [(2000 - _FIRST_YEAR, 25, 1.0)]
            else:  # up to about a thousand
                self.areas = [(place_of(10**self.decimals), 20, 1.0)]
        self.mass = [w for _, _, w in self.areas]

    def _at(self, area: int, tries: int) -> int:
        """A place in this area; further and further around it when no free value is found."""
        at, width, _ = self.areas[area]
        wider = tries // 20
        if not wider:
            return at + self.rng.randrange(width)
        side = 128 if self.col.type not in ("date", "datetime") and at >= 128 else 0
        top = 255 if self.col.type in ("date", "datetime") else side + 127
        return self.rng.randint(max(side, at - wider), min(top, at + width - 1 + wider))

    def _moment(self, year: int, tick: timedelta) -> datetime:
        start = datetime(_FIRST_YEAR + year, 1, 1)
        return start + self.rng.randrange((datetime(start.year + 1, 1, 1) - start) // tick) * tick

    def _number(self, place: int) -> Any:
        """A value from this place, as it is written in the column."""
        col, rng, variant = self.col, self.rng, self.variant() if self.variant else ""
        if col.type == "date":
            d = self._moment(place, timedelta(days=1)).date()
            return d if col.native == "date" else d.strftime(variant.split(":", 2)[2] if variant else "%Y-%m-%d")
        if col.type == "datetime":
            return self._datetime(place, variant)
        t = rng.randint(*place_range(place))
        if self.limits:
            t = min(max(t, self.limits[0]), self.limits[1])
        if col.type == "int":
            return t if col.native == "int" else str(t)
        d = min(int(variant.rsplit(":", 1)[1]) if variant else self.decimals, self.decimals)
        cut = 10 ** (self.decimals - d)
        x = Decimal(abs(t) // cut if t >= 0 else -(abs(t) // cut)).scaleb(-d)  # (towards 0: it must still fit)
        if col.native == "float":
            narrow = col.field.unit  # what is stored is the nearest number the column can hold
            if narrow == "e":
                x = max(min(x, Decimal(65504)), Decimal(-65504))
            return struct.unpack(narrow, struct.pack(narrow, float(x)))[0] if narrow else float(x)
        if col.native == "decimal":
            return x.quantize(Decimal(1).scaleb(-col.field.digits[1]), context=_WIDE) if col.field.digits else x
        return f"{x:.{d}f}"

    def _datetime(self, year: int, variant: str) -> Any:
        fine = variant.endswith(":6") if self.col.native == "datetime" else variant[8:9] in ("3", "6")
        unit = self.col.field.unit
        if self.col.native == "datetime":
            tick = timedelta(seconds=1) if not fine or unit == "s" else timedelta(microseconds=1000 if unit == "ms" else 1)
        else:
            tick = timedelta(microseconds={"3": 1000, "6": 1}.get(variant[8:9], 1)) if fine else timedelta(seconds=1)
        dt = self._moment(year, tick)
        if self.col.native == "datetime":
            return dt.replace(tzinfo=timezone.utc) if self.col.field.aware else dt
        if variant.startswith("s:datetime:"):
            return dt.strftime(variant.split(":", 2)[2])
        style = variant[6:] or "T10Z"  # separator, seconds or not, digits of the fraction, zone
        s = f"{dt:%Y-%m-%d}{'T' if style[0] == 'T' else ' '}{dt:%H:%M}"
        if style[1] == "1":
            s += f"{dt:%S}".join((":", ""))
        if style[2] != "0":
            s += "." + f"{dt.microsecond:06d}"[: int(style[2])]
        return s + {"-": "", "Z": "Z", "+": "+00:00"}[style[3]]

    # -- all of the column --

    def column(self, records: int) -> list:
        """The cells of the column, in random order."""
        col, rng = self.col, self.rng
        nulls = dict(col.nulls)
        total = sum(nulls.values())
        values = records - total
        if col.silent and nulls and values < threshold(self.scale, len(KINDS)):
            values = 0  # all that can be made out is nulls
        cells: list = []
        filled = records if not nulls else max(0, min(records, round(values)))
        for c, n in _share(nulls, records - filled) if nulls else ():
            what = c.split(":", 2)[1]
            cells += [{"absent": ABSENT, "none": None, "blank": "", "nan": float("nan")}.get(what, c[len("null:token:") :])] * n
        for v, n in self._values(filled):
            cells += [v] * n
        rng.shuffle(cells)
        return cells

    def _values(self, cells: int) -> Iterator[tuple[Any, int]]:
        """(value, number of cells) for each different value."""
        col, rng = self.col, self.rng
        if cells <= 0:
            return
        if col.type == "bool":
            words = {c: n for c, n in col.variants.items()}
            if not words:
                words = {"bool:true": 1, "bool:false": 1} if col.native == "bool" else {"s:word:true": 1, "s:word:false": 1}
            for c, n in _share(words, cells):
                if n:
                    yield (c == "bool:true" if c.startswith("bool:") else c[len("s:word:") :]), n
            return
        if col.native == "bytes":
            draw = lambda tries: rng.randbytes(col.field.width if col.field.width is not None else 16)  # noqa: E731
        elif col.type in ("int", "float", "date", "datetime"):
            draw = None
            self._numbers()
            self.variant = _Pick(rng, col.variants) if col.variants else None
        else:
            draw = self._texts()
        most = cells
        if col.type == "regex":
            most = max(1, RegexGen(col.fmt).size())
        plenty = col.type not in ("state", "country", "city", "int") and not (
            col.type == "text" and not _ID.search(detect.hint_name(col.field.label))
        )
        used, made, chance, limit = self.used, [], None, self.TRIES
        for i, n in enumerate(group_sizes(col, self.scale, cells, most, plenty)):
            area = None
            if draw is None:  # large groups go where there is most to place, one after the other; the rest by chance
                if n > 1 and i < 500:
                    area = max(range(len(self.mass)), key=self.mass.__getitem__)
                    self.mass[area] -= n
                else:
                    if chance is None or i < 500:
                        left = [max(m, 0.0) for m in self.mass]
                        chance = _Pick(rng, dict(enumerate(left if sum(left) > 0 else [w for _, _, w in self.areas])))
                    area = chance()
            for tries in range(limit):
                v = self._number(self._at(area, tries)) if draw is None else draw(tries)
                k = v.casefold() if type(v) is str else v
                if k not in used:
                    used.add(k)
                    if len(made) < 1000:
                        made.append(v)
                    break
            else:
                v = rng.choice(made) if made else v  # there are no more different values of this kind,
                limit = 20  # or so few that it is not worth looking for them as long again
            yield v, n


def draw(release: Release, opts: Options, rng=None) -> list[list]:
    """The columns of the output, each a list of ``release.records`` cells.

    The random source needs no secrecy here, only independence of the data: what is drawn from
    does not hold any.
    """
    rng = rng or random.Random(SystemRandom().getrandbits(256))
    fakes = Fakes(rng, opts.locale)
    out = []
    for col in release.columns:
        fakes.new_column()
        out.append(_Maker(col, release.scale, fakes, rng).column(release.records))
    return out


def as_rows(columns: list[list], records: int) -> Iterator[tuple]:
    """CSV rows. A cell that a short row did not have comes out blank."""
    if not columns:
        return iter([()] * records)
    return zip(*(["" if c is ABSENT or c is None else c for c in cells] for cells in columns))


def as_trees(release: Release, columns: list[list], keep_absent: bool = False) -> Iterator[Any]:
    """Record trees. ``keep_absent``: a missing value is a null rather than a missing key (Parquet)."""
    fields = [col.field for col in release.columns]
    if not fields:
        return iter([{} for _ in range(release.records)])

    def tree(cells: tuple) -> dict:
        rec: dict = {}
        for fld, v in zip(fields, cells):
            if v is ABSENT:
                if not keep_absent:
                    continue
                v = None
            node = rec
            for k in fld.key[:-1]:
                node = node.setdefault(k, {})
            node[fld.key[-1]] = v
        return rec

    return map(tree, zip(*columns))


JSON = ("str", "bool", "int", "float")  # the kinds of value in a JSON file


def same(a: Any, b: Any) -> bool:
    """Whether a record read back is the one that was written. (NaN is not equal to itself.)"""
    if isinstance(a, dict) and isinstance(b, dict):
        return list(a) == list(b) and all(same(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(map(same, a, b))
    if isinstance(a, datetime) and isinstance(b, datetime):
        a, b = _utc(a), _utc(b)  # a time in the hour that clocks repeat is otherwise equal to none in another zone
    return type(a) is type(b) and (a == b or (a != a and b != b))


def synthesize(records: list, opts: Options, files: int = 1, schema=None, among: tuple | None = None) -> tuple[list, dict]:
    """Records in memory -> (made-up records, the report). ``opts.guarantee_anonymity`` must be set.

    ``files``: how many calls share epsilon. ``schema``: that of the Parquet file the records are from.
    ``among``: the kinds of value there can be (``JSON``)."""
    if not opts.guarantee_anonymity:
        raise ValueError("synthesize needs Options(guarantee_anonymity=True)")
    check_options(opts)
    fields, keys = None, []
    if schema is not None:
        fields, keys = parquet_fields(schema, selector(opts.drop)), parquet_keys(schema)
    tally = Tally(opts, fields, keys, among)
    tally.trees(records)
    release = measure(tally, opts, files)
    del tally
    columns = draw(release, opts)
    return list(as_trees(release, columns, fields is not None)), report(release, columns, opts, files, [])


# --------------------------------------------------------------------------
# saying what was done


def describe(opts: Options, files: int = 1) -> dict:
    """The guarantee, for the report."""
    who = "one record"
    if opts.person is not None:
        who = f"one value of {opts.person} (at most {cap_of(opts)} of its records are used, the first ones)"
    return {
        "kind": "differential privacy",
        "epsilon": epsilon_of(opts),
        "delta": 0,
        "protects": who,
        "files_sharing_epsilon": files,
        "statement": (
            f"adding or removing {'one record' if opts.person is None else 'all records of one ' + opts.person} "
            f"changes the probability of any output by a factor of at most e^{_exactly(epsilon_of(opts))} "
            f"(about {_factor(epsilon_of(opts))})"
        ),
        "treated_as_public": PUBLIC,
    }


def _exactly(epsilon: float) -> str:
    return str(epsilon).removesuffix(".0")


def _factor(epsilon: float) -> str:
    return f"{math.exp(epsilon):,.3g}" if epsilon < 50 else "astronomically large"


def report(release: Release, columns: list[list], opts: Options, files: int, issues: list[str]) -> dict:
    """The JSON-able report on one file. It is made from the output and public facts only, so that it can go
    wherever the output goes: no exact count of the source is in it."""
    told: dict[str, dict] = {}
    for col, cells in zip(release.columns, columns):
        filled = [c for c in cells if not (c is None or c is ABSENT or c == "" or c != c or c in opts.null_values)]
        label, n = col.field.label, 1
        while label in told:  # a key "a.b" next to a key "b" in "a"
            n += 1
            label = f"{col.field.label}#{n}"
        told[label] = {
            "type": col.type,
            "format": col.fmt,
            "action": "made up",
            "cells": len(cells),
            "nulls": len(cells) - len(filled),
            "distinct_out": len(set(filled)),
            "type_from_name": col.guessed,
            "passed": True,
            "issues": [],
        }
    audible = math.ceil(threshold(release.scale, len(KINDS)))
    warnings = []
    if opts.person is None:
        warnings.append(
            "the guarantee covers each single record. If one person can have several records, "
            "name the column that tells people apart with --person"
        )
    if epsilon_of(opts) > 10:
        warnings.append(f"epsilon {_exactly(epsilon_of(opts))} is too large to promise much: 1 is strong, above 10 is weak")
    guessed = [p for p, c in told.items() if c["type_from_name"]]
    if guessed:
        warnings.append(
            f"too few records to make out the type of these columns, so it was taken from their names: {', '.join(guessed)}. "
            "What they hold may be of another kind in the source; --type sets a type, and --drop of other columns, "
            "more records or a larger --epsilon leave less noise"
        )
    return {
        "passed": not issues,
        "records": release.records,
        "row_aligned": False,
        "issues": list(issues),
        "warnings": warnings,
        "guarantee": {
            **describe(opts, files),
            "noise_scale": round(release.scale, 3),
            "smallest_visible_count": audible,
        },
        "columns": told,
    }
