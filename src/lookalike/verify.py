"""Independent verification of an anonymized dataset against its original.

Nothing here uses the mapping that produced the output: it only compares the
two datasets, so it can be re-run by anyone holding both files. The returned
report contains column names and counts, never cell values.

The two datasets are fed in a chunk at a time (``Verifier``), so what is held
is one entry per distinct (original, output) pair of each column, not the rows.

A column with too many different values for that is checked in bounded memory
(``_Large``): its values that repeat are held pair by pair as usual, and those
that occur once are shown to occur once, on each side, with bit tables.
"""

from __future__ import annotations

import re
from collections import Counter
from itertools import compress
from typing import Any, Callable, Iterable, Sequence

from . import detect
from .core import ColumnPlan, walk
from .sketch import Table, marks

PRESERVED_BY_DESIGN = [
    "schema: column names / JSON keys, nesting and record count",
    "position of null / empty values",
    "equality pattern within each column (which cells share a value), hence distinct counts and value frequencies",
    "value shape: type, length, letter case, punctuation layout, number of decimals",
    "approximate min/max range of numeric and date columns",
    "row order (unless --shuffle-rows) and co-occurrence of values within a row",
]


def _same(a: Any, b: Any) -> bool:
    return type(a) is type(b) and (a == b or (a != a and b != b))


def _nkey(v: Any) -> tuple[str, str]:
    return type(v).__name__, str(v)


def _is_container(x: Any) -> bool:
    return isinstance(x, (dict, list, tuple))


def shape_diff(o: Any, a: Any, dropped: Callable[[str], bool], path: str = "") -> str | None:
    """Path of the first structural difference (keys, nesting, list lengths), or None."""
    if isinstance(o, dict):
        if not isinstance(a, dict):
            return path or "$"
        keys = [k for k in o if not dropped(f"{path}.{k}" if path else str(k))]
        if list(a) != keys:
            return path or "$"
        for k in keys:
            d = shape_diff(o[k], a[k], dropped, f"{path}.{k}" if path else str(k))
            if d:
                return d
        return None
    if isinstance(o, (list, tuple)):
        p = path + "[]"
        if not isinstance(a, (list, tuple)):
            return path or "$"
        if dropped(p):
            return None if len(a) == 0 else p
        if len(a) != len(o):
            return p
        for x, y in zip(o, a):
            d = shape_diff(x, y, dropped, p)
            if d:
                return d
        return None
    return (path or "$") if _is_container(a) else None


def _key(v: Any) -> Any:
    """What a value is counted under: itself for a string, else (type, value),
    which keeps 1, 1.0, True and "1" apart. NaN is not equal to itself, so it is
    filed under its text."""
    if type(v) is str:
        return v
    try:
        same = v == v
    except ArithmeticError:  # a signalling NaN refuses to be compared
        same = False
    return (type(v), v) if same else (type(v), str(v), None)


def _val(k: Any) -> Any:
    """The value a ``_key`` stands for."""
    if type(k) is str:
        return k
    return k[1] if len(k) == 2 else (k[0])(k[1])


def _kind(k: Any) -> str:
    return "str" if type(k) is str else k[0].__name__


class _Large:
    """The verifier's account of a column too large to hold pair by pair.

    A row whose original value is in ``rep`` (the values the first reading
    found to repeat, or could not tell) is counted exactly, like any row of an
    ordinary column. For the other rows nothing is held; instead it is shown
    that each of their originals, and each of their outputs, occurs once:

    - every such original is put in a table (``o_seen``) and must be new to it;
    - every output, the first time it is met, is put in another (``a_seen``) and must be new to it;
    - no output may be in the table of all the column's originals (``known``),
      and every original met must be in it.

    A table's "new" is certain, so these show the mapping one-to-one whatever
    ``rep`` holds: ``rep`` only decides which rows are counted which way. A
    table's "maybe" shows nothing; it is counted as a failure to confirm, or,
    for outputs that might be originals, settled by a further reading of the
    original (``Verifier.settle_rows``). Text is compared ignoring case.
    """

    def __init__(self, sketch, same_run: bool):
        self.rep = sketch.rep
        self.known: Table = sketch.seen
        self.o_seen = sketch.seen.like()
        # The table of outputs: as large as the one they were drawn against if that was in this run,
        # else the largest that might have been used, in which whatever was new in that one is new too.
        if sketch.plan.action == "keep":
            self.a_seen = Table(1024)  # (not used: a kept column's outputs are its originals)
        else:
            self.a_seen = Table(sketch.fakes_bits() if same_run else sketch.most_bits())
        self.fakes: set = set()  # the outputs of the rows counted exactly
        self.singles = 0  # rows not held: original and output each occur once
        self.unsure_o = self.unsure_a = self.absent = self.off_pattern = 0
        self.suspects: set[str] = set()  # outputs (case folded) the table of originals might hold
        self.reused: set[str] = set()  # those of them found among the originals
        self.settled = False
        self.unpaired = False  # some rows could not be lined up


class Verifier:
    """Checks an anonymized dataset against its original, a chunk at a time.

    Feed it both datasets in step (``rows`` for CSV, ``records`` for record
    trees), or each side on its own when rows cannot be paired, then ask for
    the ``report``. ``plans`` may be filled in any time before the report.
    """

    def __init__(
        self,
        plans: dict[str, ColumnPlan],
        is_null: Callable[[Any], bool],
        dropped: Callable[[str], bool] = lambda p: False,
        aligned: bool = True,
        extra_issues: list[str] | None = None,
        sketches: dict | None = None,
        same_run: bool = False,
    ):
        self.plans, self.is_null, self.dropped = plans, is_null, dropped
        self._tokens = getattr(is_null, "tokens", None)
        # The columns too large to hold (``same_run``: the output is being made from them right now).
        self.large = {p: _Large(sk, same_run) for p, sk in (sketches or {}).items()}
        self.aligned = aligned
        self.extra = list(extra_issues or [])
        self.broken: str | None = None  # where the two stopped lining up
        self.n_orig = self.n_anon = 0
        self.pairs: dict[str, Counter] = {}  # column -> {(original, output): cells}, while rows line up
        self.src: dict[str, Counter] = {}  # column -> {original: cells}, for rows that cannot be paired
        self.dst: dict[str, Counter] = {}
        self._drops: dict[tuple, tuple] = {}

    # -- feeding -----------------------------------------------------------

    @staticmethod
    def _ctr(table: dict[str, Counter], path: str) -> Counter:
        c = table.get(path)
        if c is None:
            c = table[path] = Counter()
        return c

    def _kept(self, names: Sequence[str]) -> tuple:
        """(index, name) of the original's columns that are not dropped."""
        key = tuple(names)
        got = self._drops.get(key)
        if got is None:
            got = self._drops[key] = tuple((i, n) for i, n in enumerate(names) if not self.dropped(n))
        return got

    def rows(self, o_names: Sequence[str], o_rows: list, a_names: Sequence[str], a_rows: list) -> None:
        """A chunk of CSV rows from each side: row ``i`` of one belongs to row ``i`` of the other."""
        assert len(o_rows) == len(a_rows)
        if not self.aligned:
            self.original_rows(o_names, o_rows)
            self.anonymized_rows(a_names, a_rows)
            return
        kept = self._kept(o_names)
        full = len(o_names)
        if (
            len(kept) == len(a_names)
            and set(map(len, o_rows)) <= {full}
            and set(map(len, a_rows)) <= {len(a_names)}
        ):
            if o_rows:
                o_cols, a_cols = list(zip(*o_rows)), list(zip(*a_rows))
                large = self.large
                for (i, name), a_col in zip(kept, a_cols):
                    if name in large:
                        self._large(name, o_cols[i], a_col)
                    else:
                        self._ctr(self.pairs, name).update(zip(o_cols[i], a_col))
            self.n_orig += len(o_rows)
            self.n_anon += len(a_rows)
            return
        # Rows of different lengths (short rows are legal), or a header that does not line up.
        late: dict[str, tuple[list, list]] = {}
        for n, (o, a) in enumerate(zip(o_rows, a_rows)):
            cells = [(name, o[i]) for i, name in kept if i < len(o)]
            if len(cells) != len(a) or len(a) > len(a_names) or [nm for nm, _ in cells] != list(a_names[: len(a)]):
                self._flush(late)
                self._break(self.n_orig, "$")
                self.original_rows(o_names, o_rows[n:])
                self.anonymized_rows(a_names, a_rows[n:])
                return
            for (name, x), y in zip(cells, a):
                if name in self.large:
                    both = late.setdefault(name, ([], []))
                    both[0].append(x)
                    both[1].append(y)
                else:
                    self._ctr(self.pairs, name)[(x, y)] += 1
            self.n_orig += 1
            self.n_anon += 1
        self._flush(late)

    def _flush(self, late: dict[str, tuple[list, list]]) -> None:
        for name, (o_col, a_col) in late.items():
            self._large(name, o_col, a_col)
        late.clear()

    def original_rows(self, names: Sequence[str], rows: list) -> None:
        self._side(self.src, self._kept(names), rows)
        self.n_orig += len(rows)

    def anonymized_rows(self, names: Sequence[str], rows: list) -> None:
        self._side(self.dst, tuple(enumerate(names)), rows)
        self.n_anon += len(rows)

    def _side(self, table: dict[str, Counter], cols: tuple, rows: list) -> None:
        if not rows:
            return
        large = self.large
        if len(set(map(len, rows))) == 1:
            width = len(rows[0])
            columns = list(zip(*rows))
            for i, name in cols:
                if i < width:
                    if name in large:
                        self._unpaired(table, name)
                    else:
                        self._ctr(table, name).update(columns[i])
            return
        for i, name in cols:
            if name in large:
                self._unpaired(table, name)
                continue
            cells = [r[i] for r in rows if len(r) > i]
            if cells:
                self._ctr(table, name).update(cells)

    def _unpaired(self, table: dict[str, Counter], path: str) -> None:
        """Rows of a large column that cannot be lined up are not held: there is nothing to compare them by."""
        self._ctr(table, path)
        self.large[path].unpaired = True

    def records(self, original: Iterable, anonymized: Iterable) -> None:
        """A chunk of record trees from each side, paired in order."""
        original, anonymized = list(original), list(anonymized)
        assert len(original) == len(anonymized)
        if not self.aligned:
            self.original(original)
            self.anonymized(anonymized)
            return
        dropped, pairs, ctr, large = self.dropped, self.pairs, self._ctr, self.large
        late: dict[str, tuple[list, list]] = {}
        for n, (o, a) in enumerate(zip(original, anonymized)):
            where = shape_diff(o, a, dropped)
            ol = list(walk(o, "", dropped))
            al = list(walk(a, ""))
            if where or [p for p, _ in ol] != [p for p, _ in al]:
                self._flush(late)
                self._break(self.n_orig, where or "a leaf")
                self.original(original[n:])
                self.anonymized(anonymized[n:])
                return
            for (p, ov), (_, av) in zip(ol, al):
                if p in large:
                    both = late.setdefault(p, ([], []))
                    both[0].append(_key(ov))
                    both[1].append(_key(av))
                else:
                    ctr(pairs, p)[(_key(ov), _key(av))] += 1
            self.n_orig += 1
            self.n_anon += 1
        self._flush(late)

    def original(self, records: Iterable) -> None:
        for rec in records:
            for p, v in walk(rec, "", self.dropped):
                if p in self.large:
                    self._unpaired(self.src, p)
                else:
                    self._ctr(self.src, p)[_key(v)] += 1
            self.n_orig += 1

    def anonymized(self, records: Iterable) -> None:
        for rec in records:
            for p, v in walk(rec, ""):
                if p in self.large:
                    self._unpaired(self.dst, p)
                else:
                    self._ctr(self.dst, p)[_key(v)] += 1
            self.n_anon += 1

    # -- columns too large to hold -----------------------------------------

    def _any_null(self, cells: list) -> bool:
        """Is any of these text cells a null?"""
        tokens = self._tokens
        if tokens is None:
            return any(map(self.is_null, cells))
        return not tokens.isdisjoint(cells) or "" in cells or any(map(str.isspace, cells))

    def _large(self, path: str, o_col: Sequence, a_col: Sequence) -> None:
        """The cells of a large column for a chunk of rows, as keys (``_key``), original and output in step."""
        big = self.large[path]
        plan = self.plans.get(path)
        keep = plan is not None and plan.action == "keep"
        held = list(map(big.rep.__contains__, o_col))
        if False not in held:
            self._exactly(big, path, keep, plan, zip(o_col, a_col))
            return
        exact = list(compress(zip(o_col, a_col), held))
        loose = [(o, a) for o, a, h in zip(o_col, a_col, held) if not h]
        # Originals that are not held: each must be met for the first time, and be known to the first reading.
        texts = [o for o, _ in loose if type(o) is str]
        folds = list(map(str.casefold, texts))
        xs = marks(folds)
        big.unsure_o += len(folds) - len(set(folds)) + sum(big.o_seen.add_all(xs))
        big.absent += len(xs) - sum(big.known.has_all(xs))
        # Their rows need not be held if the pair is an ordinary one: two texts, neither null, not the same.
        if len(texts) == len(loose):
            fakes = [a for _, a in loose]
            if (
                set(map(type, fakes)) == {str}
                and not self._any_null(texts)
                and not self._any_null(fakes)
                and (texts == fakes if keep else True not in map(str.__eq__, texts, fakes))
            ):
                plain, loose = loose, []
            else:
                plain = []
        else:
            plain = []
        if loose:
            is_null = self.is_null
            for pair in loose:
                o, a = pair
                if type(o) is str and type(a) is str and not is_null(o) and not is_null(a) and (o == a) == keep:
                    plain.append(pair)
                else:
                    exact.append(pair)
        if exact:
            self._exactly(big, path, keep, plan, exact)
        else:
            self._ctr(self.pairs, path)
        if plain:
            big.singles += len(plain)
            if not keep:
                self._new_outputs(big, plan, [a for _, a in plain], counted=False)

    def _exactly(self, big: _Large, path: str, keep: bool, plan: ColumnPlan | None, pairs: Iterable) -> None:
        """Rows of a large column that are counted pair by pair."""
        cc = Counter(pairs)
        ctr = self._ctr(self.pairs, path)
        if not keep:
            fakes, new = big.fakes, []
            for pair in cc:
                if pair not in ctr:
                    o, a = pair
                    if type(a) is str and a not in fakes and not self.is_null(a):
                        fakes.add(a)
                        new.append(a)
                    if type(o) is str and not self.is_null(o):
                        big.absent += not big.known.has_all(marks([o.casefold()]))[0]
            if new:
                self._new_outputs(big, plan, new, counted=True)
        ctr.update(cc)

    def _new_outputs(self, big: _Large, plan: ColumnPlan | None, fakes: list[str], counted: bool) -> None:
        """Outputs met for the first time: each must be new, and none may be an original.

        ``counted``: they are held as well, so what is judged from the held pairs is not judged here.
        """
        folds = list(map(str.casefold, fakes))
        xs = marks(folds)
        big.unsure_a += len(folds) - len(set(folds)) + sum(big.a_seen.add_all(xs))
        if plan is not None and plan.type not in detect.NON_STRICT:  # (elsewhere an output may be an original)
            maybe = big.known.has_all(xs)
            if True in maybe:
                big.suspects.update(compress(folds, maybe))
        if not counted and plan is not None and plan.type == "regex":
            rx = re.compile(plan.fmt)
            big.off_pattern += sum(1 for a in fakes if not rx.fullmatch(a))

    def unsettled(self) -> bool:
        """Are there outputs of large columns that only a further reading of the original can clear?"""
        return any(big.suspects for big in self.large.values())

    def settle_rows(self, names: Sequence[str], rows: list) -> None:
        """A chunk of the original's CSV rows, read once more: which suspected outputs are really in it?"""
        todo = [(i, self.large[n]) for i, n in enumerate(names) if n in self.large and self.large[n].suspects]
        for i, big in todo:
            cells = {r[i].casefold() for r in rows if len(r) > i}
            for f in big.suspects & cells:  # (rare) ... unless only as a null, which is no value of the column
                if any(len(r) > i and r[i].casefold() == f and not self.is_null(r[i]) for r in rows):
                    big.reused.add(f)

    def settle_records(self, records: Iterable) -> None:
        large = self.large
        for rec in records:
            for p, v in walk(rec, "", self.dropped):
                if p in large and type(v) is str:
                    big = large[p]
                    f = v.casefold()
                    if f in big.suspects and not self.is_null(v):
                        big.reused.add(f)

    def settled(self) -> None:
        """The whole original has been through ``settle_rows`` / ``settle_records``."""
        for big in self.large.values():
            big.settled = True

    def _break(self, record: int, where: str) -> None:
        if self.broken is None:
            self.broken = f"record {record}: structure differs at {where}"
        self.aligned = False

    # -- judging -----------------------------------------------------------

    def report(self) -> dict:
        """The JSON-able report. Uses up what was gathered: call it once."""
        issues = list(self.extra)
        aligned = self.aligned
        if self.n_orig != self.n_anon:
            issues.append(f"record count differs: {self.n_orig} vs {self.n_anon}")
            aligned = False
        if self.broken:
            issues.append(self.broken)
        if self.src or self.dst:  # some rows were only seen one side at a time
            aligned = False
        if not aligned:  # rows that were paired before the two fell out of step count for each side on its own
            for p, ctr in self.pairs.items():
                o_side, a_side = self._ctr(self.src, p), self._ctr(self.dst, p)
                for (kx, ky), c in ctr.items():
                    o_side[kx] += c
                    a_side[ky] += c
            self.pairs = {}
        o_paths = list(dict.fromkeys([*self.pairs, *self.src]))
        a_paths = list(dict.fromkeys([*self.pairs, *self.dst]))
        for p in a_paths:
            if self.dropped(p):
                issues.append(f"{p}: dropped column is present in the output")
        for p in set(o_paths) ^ set(a_paths):
            issues.append(f"{p}: column present on one side only")

        columns = {}
        in_output = set(a_paths)
        for p in o_paths:
            if p not in in_output:
                continue
            big = self.large.get(p)
            if big is not None and (not aligned or big.unpaired):
                self.pairs.pop(p, None), self.src.pop(p, None), self.dst.pop(p, None)
                col = self._uncompared(p)
            else:
                col = self._column(p, aligned)
            columns[p] = col
            issues.extend(f"{p}: {m}" for m in col["issues"])

        kept = sorted(p for p, c in columns.items() if c["action"] == "keep")
        low = sorted(p for p, c in columns.items() if c.get("low_entropy_cells"))
        toks = sorted(p for p, c in columns.items() if c.get("null_token_cells") and c["action"] != "keep")
        warnings = []
        if kept:
            warnings.append(f"columns passed through unchanged at your request (--keep): {', '.join(kept)}")
        if low:
            warnings.append(
                "boolean columns have only two possible values; they are randomly swapped or left as is, "
                f"which hides nothing about the split: {', '.join(low)}"
            )
        if toks:
            warnings.append(
                "cells holding a null token (such as NA or NULL) were treated as missing and left as is; "
                f"use --no-null-tokens if these are real values: {', '.join(toks)}"
            )
        if not aligned:
            warnings.append(
                "rows were not aligned: only per-column aggregate checks were run; this cannot show that "
                "every cell changed or that the mapping is one-to-one"
            )
        return {
            "passed": not issues,
            "records": self.n_orig,
            "row_aligned": aligned,
            "issues": issues,
            "warnings": warnings,
            "preserved_by_design": PRESERVED_BY_DESIGN,
            "columns": columns,
        }

    def _uncompared(self, p: str) -> dict:
        plan = self.plans.get(p)
        return {
            "type": plan.type if plan else "unknown",
            "format": plan.fmt if plan else None,
            "action": plan.action if plan else "unknown",
            "large": True,
            "passed": False,
            "issues": [
                "has too many different values to be compared without holding them, "
                "which is only possible while the rows of the two files line up"
            ],
        }

    def _column(self, p: str, aligned: bool) -> dict:
        is_null = self.is_null
        big = self.large.get(p)
        plan = self.plans.get(p)
        keep = plan is not None and plan.action == "keep"
        is_bool = plan is not None and plan.type == "bool"
        col_issues: list[str] = []
        # Per side: cells of each non-null value, cells of each null value, and null-token cells.
        o_ctr: Counter = Counter()
        a_ctr: Counter = Counter()
        o_null: Counter = Counter()
        a_null: Counter = Counter()
        cells = a_cells = tokens = 0
        nulls_moved = retyped = unchanged = low_entropy = modified = 0
        bijective = True

        def side(ctr: Counter, into: Counter, nulls: Counter, original: bool) -> int:
            nonlocal tokens
            total = 0
            for k, c in ctr.items():
                v = _val(k)
                total += c
                if is_null(v):
                    nulls[_nkey(v)] += c
                    if original and isinstance(v, str) and v.strip():
                        tokens += c
                else:
                    into[k] += c
            return total

        if aligned:
            pairs = self.pairs.pop(p)
            for (kx, ky), c in pairs.items():
                x, y = _val(kx), _val(ky)
                cells += c
                nx, ny = is_null(x), is_null(y)
                if nx:
                    o_null[_nkey(x)] += c
                    if isinstance(x, str) and x.strip():
                        tokens += c
                else:
                    o_ctr[kx] += c
                if ny:
                    a_null[_nkey(y)] += c
                else:
                    a_ctr[ky] += c
                if keep and not _same(x, y):
                    modified += c
                if (nx or ny) and (nx != ny or not _same(x, y)):
                    nulls_moved += c
            a_cells = cells
            if not keep:
                # One-to-one: every original value is in exactly one pair, and so is every output value.
                # (Pairs with a null on either side do not count; they are reported as moved nulls.)
                o_tot, a_tot = o_ctr, a_ctr
                if nulls_moved:
                    o_tot, a_tot = Counter(), Counter()
                    for (kx, ky), c in pairs.items():
                        if not (is_null(_val(kx)) or is_null(_val(ky))):
                            o_tot[kx] += c
                            a_tot[ky] += c
                for (kx, ky), c in pairs.items():
                    x, y = _val(kx), _val(ky)
                    if is_null(x) or is_null(y):
                        continue
                    if type(x) is not type(y):
                        retyped += c
                    if o_tot[kx] != c or a_tot[ky] != c:
                        bijective = False
                    if isinstance(x, bool) or (
                        is_bool
                        and type(x) is type(y)
                        and ((isinstance(x, int) and x in (0, 1)) or (isinstance(x, str) and detect.is_boolish(x)))
                    ):
                        low_entropy += c
                    elif _same(x, y) or str(x) == str(y):
                        unchanged += c
                del o_tot, a_tot
            del pairs
        else:
            cells = side(self.src.pop(p), o_ctr, o_null, True)
            a_cells = side(self.dst.pop(p), a_ctr, a_null, False)

        # Rows of a large column that were not held: on each side, that many values that occur once.
        once = big.singles if big is not None else 0
        cells += once
        a_cells += once
        o_vals, a_vals = sum(o_ctr.values()) + once, sum(a_ctr.values()) + once
        o_distinct, a_distinct = len(o_ctr) + once, len(a_ctr) + once
        col: dict[str, Any] = {
            "type": plan.type if plan else "unknown",
            "format": plan.fmt if plan else None,
            "action": plan.action if plan else "unknown",
            "cells": cells,
            "nulls": cells - o_vals,
            "distinct_in": o_distinct,
            "distinct_out": a_distinct,
            "uniqueness_in": round(o_distinct / o_vals, 6) if o_vals else None,
            "uniqueness_out": round(a_distinct / a_vals, 6) if a_vals else None,
            "frequency_distribution_match": sorted(o_ctr.values()) == sorted(a_ctr.values()),
        }
        if big is not None:
            col["large"] = True
            if big.absent:
                col_issues.append(
                    f"{big.absent} original values were not there when the file was first read: it changed meanwhile"
                )
            unsure = big.unsure_o + big.unsure_a
            if unsure and not keep:
                bijective = False
                col_issues.append(
                    f"{unsure} values could not be shown to occur once (the column is too large to hold, "
                    "and the output was not made by this version of lookalike, or not from this original)"
                )
        if plan is None:
            col_issues.append("no plan for this column")
        if cells != a_cells:
            col_issues.append(f"cell count differs: {cells} vs {a_cells}")
        if o_vals != a_vals:
            col_issues.append("number of null values differs")
        if o_null != a_null:
            col_issues.append("null values differ")
        o_types: Counter = Counter()
        a_types: Counter = Counter()
        for k, c in o_ctr.items():
            o_types[_kind(k)] += c
        for k, c in a_ctr.items():
            a_types[_kind(k)] += c
        if o_types != a_types:
            col_issues.append("value types differ")
        col["null_token_cells"] = tokens
        if keep:
            if (modified if aligned else o_ctr != a_ctr):
                col_issues.append("kept column was modified")
        else:
            if not col["frequency_distribution_match"]:
                col_issues.append("value frequency distribution differs")
            if aligned:
                col["one_to_one"] = bijective
                col["unchanged_cells"] = unchanged
                col["low_entropy_cells"] = low_entropy
                if retyped:
                    col_issues.append(f"{retyped} cells changed their value type")
                if nulls_moved:
                    col_issues.append(f"{nulls_moved} null positions differ")
                if not bijective:
                    col_issues.append("mapping original -> output is not one-to-one")
                if unchanged:
                    col_issues.append(f"{unchanged} cells were left unchanged")
            # Output values that are also original values of the column, ignoring case.
            o_strs = {_fold(k) for k in o_ctr if type(k) is str}
            del o_ctr
            seen: set = set()
            for k in a_ctr:
                if type(k) is str:
                    f = k.casefold()
                    if f in o_strs:
                        seen.add(f)
            strict = plan is not None and plan.type not in detect.NON_STRICT
            reused: int | None = len(seen)
            unsettled = 0
            if big is not None:
                reused = len(seen | big.reused)
                unsettled = 0 if big.settled else len(big.suspects)
                if not strict:
                    reused = None  # not counted: outputs that occur once are not held, and may be originals here
            del o_strs, seen
            col["output_values_seen_in_original"] = reused
            if plan is not None and plan.type == "regex":
                rx = re.compile(plan.fmt)
                off = sum(c for k, c in a_ctr.items() if type(k) is str and not rx.fullmatch(k))
                off += big.off_pattern if big is not None else 0
                col["pattern_mismatches"] = off
                if off:
                    col_issues.append(f"{off} output values do not match the pattern {plan.fmt!r}")
            col["strict"] = strict
            if strict and reused:
                col_issues.append(f"{reused} output values also occur in the original column")
            if strict and unsettled:
                col_issues.append(
                    f"{unsettled} output values could not be shown to be absent from the original column "
                    "(the column is too large to hold)"
                )
        col["passed"] = not col_issues
        col["issues"] = col_issues
        return col


def _fold(s: str) -> str:
    k = s.casefold()
    return s if k == s else k


def verify(
    original: list,
    anonymized: list,
    plans: dict[str, ColumnPlan],
    is_null: Callable[[Any], bool],
    dropped: Callable[[str], bool] = lambda p: False,
    order: list[int] | None = None,
    aligned: bool = True,
    extra_issues: list[str] | None = None,
) -> dict:
    """Check ``anonymized`` against ``original``; return a JSON-able report.

    ``order`` maps output rows back to input rows when rows were shuffled.
    With ``aligned=False`` (shuffled rows, order unknown) only per-column
    aggregate checks are possible.
    """
    if order is not None:
        original = [original[i] for i in order]
    v = Verifier(plans, is_null, dropped, aligned and len(original) == len(anonymized), extra_issues)
    if v.aligned:
        v.records(original, anonymized)
    else:
        v.original(original)
        v.anonymized(anonymized)
    return v.report()
