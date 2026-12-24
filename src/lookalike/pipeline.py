"""Anonymizing and verifying one data file as a stream.

The file is read twice and never held whole. The first reading collects the
distinct values of each column, from which the fakes are drawn. The second
replaces every value, a chunk of rows at a time; the bytes produced are parsed
again by a reader of their own, as a recipient's would be, and checked against
the original rows before the run can pass.

What is held in memory is one entry per distinct value of each column (the
mapping, and the verifier's own record of which value became which), so memory
grows with the number of different values in the file, not with its size. A
column with more than ``core.LARGE`` different values is held only in part:
an entry for each value that occurs more than once, and a few bytes for each
that occurs once (``core.Sketch``).
"""

from __future__ import annotations

import functools
import gc
import io
import itertools
import os
import threading
from collections import deque
from typing import Callable

from . import core, guarantee
from .core import Collector, Mapper, Options, make_plans, null_test, selector
from .io import reader, writer
from .streams import CHUNK, Pull
from .verify import Verifier

CHANGED = "{}: the file changed while lookalike was reading it"
GC_EVERY = 100_000


def _steady(work):
    """Run ``work`` with the garbage collector looking for cycles far less often.

    Rows are made and dropped here by the million, none of them part of a cycle, and each look goes
    over the newest of them: about a tenth of the running time, for nothing found."""

    @functools.wraps(work)
    def run(*args, **kwargs):
        global _steady_runs, _steady_was
        with _steady_lock:  # (the setting is the whole process's: the first run in changes it, the last one out puts it back)
            if not _steady_runs:
                _steady_was = gc.get_threshold()
                if 0 < _steady_was[0] < GC_EVERY:
                    gc.set_threshold(GC_EVERY, *_steady_was[1:])
            _steady_runs += 1
        try:
            return work(*args, **kwargs)
        finally:
            with _steady_lock:
                _steady_runs -= 1
                if not _steady_runs:
                    gc.set_threshold(*_steady_was)

    return run


_steady_lock = threading.Lock()
_steady_runs = 0
_steady_was: tuple = ()


def collect(src, fmt: str, name: str, label: str, delimiter: str | None, opts: Options, bounded: bool = True):
    """First reading: (what each column holds, the file's layout, a digest of its content).

    ``bounded``: a column with very many different values is held only in part (``core.Sketch``)."""
    cols = Collector(opts, large=int(os.environ.get("LOOKALIKE_LARGE_COLUMN") or core.LARGE) if bounded else None)
    with src.open() as f:
        if opts.seed is None:  # (how far the reading is depends on timing: a seeded run must not)
            cols.progress = f.part
        r = reader(fmt, f.stream, name=name, delimiter=delimiter, label=label)
        if fmt == "csv":
            names = r.names
            for rows in r.chunks():
                cols.add_rows(names, rows)
        else:
            for recs in r.chunks():
                cols.add_records(recs)
        f.finish()
    return cols, r.meta, f.digest()


@_steady
def plans_of(src, fmt: str, name: str, label: str, delimiter: str | None, opts: Options) -> dict:
    """How each column of the file would be treated."""
    cols, _, _ = collect(src, fmt, name, label, delimiter, opts)
    return make_plans([], opts, cols)


class _Pairs:
    """Hands the verifier chunks of original and anonymized rows that belong together."""

    def __init__(self, verifier: Verifier, fmt: str, o_names: list[str], a_names: list[str], more: Callable[[int], None]):
        self.v, self.csv, self.o_names, self.a_names, self.more = verifier, fmt == "csv", o_names, a_names, more
        self.pending: deque = deque()  # chunks of the original that the anonymized side has not reached
        self.held = 0

    def original(self, chunk: list) -> None:
        self.pending.append(chunk)
        self.held += len(chunk)

    def anonymized(self, chunk: list) -> None:
        if self.held < len(chunk):
            self.more(len(chunk) - self.held)
        v, pending = self.v, self.pending
        while chunk:
            if not pending:
                v.anonymized_rows(self.a_names, chunk) if self.csv else v.anonymized(chunk)
                return
            o = pending[0]
            k = min(len(o), len(chunk))
            if k == len(o):
                pending.popleft()
            else:
                o, pending[0] = o[:k], o[k:]
            a, chunk = (chunk, []) if k == len(chunk) else (chunk[:k], chunk[k:])
            self.held -= k
            v.rows(self.o_names, o, self.a_names, a) if self.csv else v.records(o, a)

    def finish(self) -> None:
        """The anonymized side has ended: what is left of the original has nothing to go with."""
        while True:
            for o in self.pending:
                self.v.original_rows(self.o_names, o) if self.csv else self.v.original(o)
            self.pending.clear()
            self.held = 0
            self.more(1)  # a chunk at a time: the rest of the original may be most of a very large file
            if not self.pending:
                return


def _header_issues(fmt: str, meta: dict, written: dict, dropped: Callable[[str], bool]) -> list[str]:
    """CSV header text must survive unchanged (minus dropped columns)."""
    if fmt != "csv":
        return []
    want = [h for h, n in zip(meta["header"], meta["names"]) if not dropped(n)]
    return [] if written["header"] == want else ["CSV header differs from the original"]


@_steady
def anonymize(
    src,
    write: Callable[[bytes], None],
    fmt: str,
    name: str,
    label: str,
    opts: Options,
    delimiter: str | None = None,
) -> tuple[dict, str]:
    """Anonymize the file behind ``src`` into ``write`` and verify what was written.

    Returns (the verification report, a digest of exactly the bytes that were
    verified). ``write`` receives the output before the verdict on it is in:
    the caller must not let it be seen unless the report passes.
    """
    if opts.guarantee_anonymity:  # (must not be mistaken for output that has the guarantee)
        raise ValueError("this function replaces values one by one; with guarantee_anonymity use pipeline.synthesize")
    cols, meta, digest = collect(src, fmt, name, label, delimiter, opts)
    plans = make_plans([], opts, cols)
    mapper = Mapper(opts, cols, plans)
    dropped = selector(opts.drop)
    verifier = Verifier(plans, null_test(opts.null_values), dropped, sketches=cols.sketches, same_run=True)
    del cols
    delim = meta.get("delimiter") or delimiter
    with src.open() as f:
        r = reader(fmt, f.stream, name=name, delimiter=delim, label=label)
        if r.meta != meta:
            raise ValueError(CHANGED.format(label))
        w = writer(fmt, meta, dropped)
        names = meta.get("names", [])
        kept = [n for n in names if not dropped(n)]
        pairs = _Pairs(verifier, fmt, names, kept, lambda n: None)

        def produce():
            head = w.header()
            write(head)
            yield head
            for chunk in r.chunks():
                data = w.rows(mapper.rows(names, chunk) if fmt == "csv" else map(mapper.record, chunk))
                pairs.original(chunk)
                write(data)
                yield data

        # The output is read here as a stream of bytes, by a reader that knows nothing of the rows
        # it was made from; asking it for rows is what drives the anonymizing above.
        pull = Pull(produce())
        back = reader(
            fmt, io.BufferedReader(pull, CHUNK), name=name, delimiter=delim, names=kept if fmt == "csv" else None,
            label=f"{label} (anonymized)", chunk_rows=r.chunk_rows,
        )  # fmt: skip
        verifier.extra += _header_issues(fmt, meta, back.meta, dropped)
        for chunk in back.chunks():
            pairs.anonymized(chunk)
        while pull.read(CHUNK):  # nothing should be left; if something is, it is part of what was written
            pass
        pairs.finish()
        f.finish()
        if f.digest() != digest:
            raise ValueError(CHANGED.format(label))
    return verifier.report(), pull.hash.hexdigest()


@_steady
def synthesize(
    src,
    write: Callable[[bytes], None],
    fmt: str,
    name: str,
    label: str,
    opts: Options,
    delimiter: str | None = None,
    files: int = 1,
) -> tuple[dict, str]:
    """``anonymize`` with a guarantee of anonymity (``lookalike.guarantee``): the file behind ``src`` is
    read once, to be counted, and the output is made up from the noisy counts.

    The bytes written are parsed again and must hold exactly the records that were made up. They are
    not compared with the source: rejecting an output for what the source holds would tell of it.
    """
    guarantee.check_options(opts)
    tally = guarantee.Tally(opts, among=guarantee.JSON)
    with src.open() as f:
        r = reader(fmt, f.stream, name=name, delimiter=delimiter, label=label, header_only=True)
        meta, names = r.meta, r.meta.get("names", [])
        if fmt == "csv":
            tally.rows(names, [])
        for chunk in r.chunks():
            tally.rows(names, chunk) if fmt == "csv" else tally.trees(chunk)
        f.finish()
    release = guarantee.measure(tally, opts, files)
    del tally
    columns = guarantee.draw(release, opts)
    dropped = selector(opts.drop)
    kept = [n for n in names if not dropped(n)]
    w = writer(fmt, meta, dropped)
    made = iter(guarantee.as_rows(columns, release.records) if fmt == "csv" else guarantee.as_trees(release, columns))
    waiting: deque = deque()

    def produce():
        head = w.header()
        write(head)
        yield head
        while chunk := list(itertools.islice(made, r.chunk_rows)):
            data = w.rows(chunk)
            waiting.extend(chunk)
            write(data)
            yield data

    pull = Pull(produce())
    back = reader(
        fmt, io.BufferedReader(pull, CHUNK), name=name, delimiter=meta.get("delimiter"), names=kept if fmt == "csv" else None,
        label=f"{label} (anonymized)", chunk_rows=r.chunk_rows,
    )  # fmt: skip
    issues = _header_issues(fmt, meta, back.meta, dropped)
    found = 0
    for chunk in back.chunks():
        for rec in chunk:
            if not waiting or not guarantee.same(rec, waiting.popleft()):
                issues.append(f"record {found}: what was written is not what was made up")
                break
            found += 1
        if issues:
            break
    while pull.read(CHUNK):
        pass
    if not issues and found != release.records:
        issues.append(f"{found} records were written instead of {release.records}")
    return guarantee.report(release, columns, opts, files, issues), pull.hash.hexdigest()


@_steady
def verify(
    original,
    anonymized,
    fmt: str,
    name: str,
    label: str,
    opts: Options,
    delimiter: str | None = None,
    aligned: bool = True,
) -> dict:
    """Check the anonymized file behind one source against the original behind another."""
    # Rows that are not in step are compared as two bags of values, which have to be held whole.
    cols, meta, digest = collect(original, fmt, name, label, delimiter, opts, bounded=aligned)
    plans = make_plans([], opts, cols)
    dropped = selector(opts.drop)
    verifier = Verifier(plans, null_test(opts.null_values), dropped, aligned, sketches=cols.sketches)
    del cols
    delim = meta.get("delimiter") or delimiter
    names = meta.get("names", [])
    kept = [n for n in names if not dropped(n)]
    with original.open() as fo, anonymized.open() as fa:
        ro = reader(fmt, fo.stream, name=name, delimiter=delim, label=label)
        if ro.meta != meta:
            raise ValueError(CHANGED.format(label))
        ra = reader(
            fmt, fa.stream, name=name, delimiter=delim, names=kept if fmt == "csv" else None,
            label=f"{label} (anonymized)", chunk_rows=ro.chunk_rows,
        )  # fmt: skip
        verifier.extra += _header_issues(fmt, meta, ra.meta, dropped)
        chunks = ro.chunks()

        def more(n: int) -> None:  # read on in the original until ``n`` more rows are at hand
            while n > 0:
                chunk = next(chunks, None)
                if chunk is None:
                    return
                pairs.original(chunk)
                n -= len(chunk)

        pairs = _Pairs(verifier, fmt, names, kept, more)
        for chunk in ra.chunks():
            pairs.anonymized(chunk)
        pairs.finish()
        fo.finish()
        fa.finish()
        if fo.digest() != digest:
            raise ValueError(CHANGED.format(label))
    if verifier.unsettled():
        # Some outputs of a large column might be among its original values, as far as its table can
        # tell. Reading the original once more tells for certain.
        with original.open() as fo:
            ro = reader(fmt, fo.stream, name=name, delimiter=delim, label=label)
            for chunk in ro.chunks():
                verifier.settle_rows(names, chunk) if fmt == "csv" else verifier.settle_records(chunk)
            fo.finish()
            if fo.digest() != digest:
                raise ValueError(CHANGED.format(label))
        verifier.settled()
    return verifier.report()
