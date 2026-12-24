"""Reading and writing structured files as a list of record trees.

Every format is normalised to ``records``: a list whose items are dicts, lists
or scalars. CSV rows become ``{column: str}`` dicts; JSON keeps its nesting.

``loads``/``dumps`` work on bytes, so a file that arrives compressed, encrypted
or inside an archive never has to be written to disk in the clear; ``load`` and
``save`` are the same thing for a plain file.
"""

from __future__ import annotations

import codecs
import csv
import io
import itertools
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

EXTENSIONS = {
    ".csv": "csv",
    ".tsv": "csv",
    ".tab": "csv",
    ".json": "json",
    ".jsonl": "jsonl",
    ".ndjson": "jsonl",
    ".parquet": "parquet",
    ".pq": "parquet",
}
FORMATS = ("csv", "json", "jsonl", "parquet")


@dataclass
class Dataset:
    fmt: str
    records: list
    meta: dict = field(default_factory=dict)


def guess_format(path: str | Path, fmt: str | None = None) -> str:
    if fmt:
        if fmt not in FORMATS:
            raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")
        return fmt
    ext = Path(path).suffix.lower()
    if ext not in EXTENSIONS:
        raise ValueError(f"cannot infer format from {ext!r}; pass --format ({', '.join(FORMATS)})")
    return EXTENSIONS[ext]


def _sniff(name: str, text: str, complete: bool) -> str | None:
    """Pick the delimiter that parses the first records into the most, equally wide, rows.

    ``text`` is the start of the file. Returns None when it does not hold the
    first 25 records whole and more of the file is needed to tell.
    """
    if Path(name).suffix.lower() in (".tsv", ".tab"):
        return "\t"
    best, width = ",", 1
    for d in (",", "\t", ";", "|"):
        rows = list(itertools.islice(csv.reader(io.StringIO(text, newline=""), delimiter=d), 26))
        if len(rows) < 26 and not complete:
            return None  # the last record read may have been cut short
        rows = [r for r in rows[:25] if r]
        # The header must be the widest row (short rows are allowed).
        if rows and len(rows[0]) > width and all(len(r) <= len(rows[0]) for r in rows):
            best, width = d, len(rows[0])
    return best


def _header_delimiter(line: str, name: str, given: str | None) -> str:
    """The delimiter of a CSV file, told from its first line and nothing else.

    That line must hold the whole header. Read with the wrong delimiter, a quote in it can seem to
    open a cell that goes on in the lines below, and data would be taken for column names; and what
    is one record would be read as many.
    """
    if not given and Path(name).suffix.lower() in (".tsv", ".tab"):
        given = "\t"
    whole, fit = {}, []
    for d in (given,) if given else (",", "\t", ";", "|"):
        r = csv.reader([line, "\n"], delimiter=d)
        if len(next(r, [])) > 1:
            fit.append(d)
        whole[d] = r.line_num < 2  # the first record ends where the line does
    if len(fit) > 1:
        raise ValueError("the first line can be read with more than one delimiter; name the right one with --delimiter")
    delimiter = given or (fit[0] if fit else ",")
    if not whole[delimiter] and line.strip():
        raise ValueError(
            "the header must be on the first line, whole, for the output not to depend on what follows it; "
            "take line breaks out of the column names, or name the delimiter with --delimiter"
        )
    return delimiter


def _unique_names(header: list[str]) -> list[str]:
    seen: dict[str, int] = {}
    taken = set(header)
    names = []
    for i, h in enumerate(header):
        name = h if h != "" else f"column_{i + 1}"
        if name in seen:
            n = seen[name] + 1
            while f"{name}#{n}" in taken:
                n += 1
            seen[name] = n
            name = f"{name}#{n}"
            taken.add(name)
        else:
            seen[name] = 1
        names.append(name)
    return names


def _pyarrow():
    try:
        import pyarrow  # noqa: F401
        import pyarrow.parquet as pq
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("Parquet support needs pyarrow: pip install 'lookalike[parquet]'") from e
    return pyarrow, pq


BROTLI_FIXED = (26, 0, 1)  # pyarrow before this comes with a Brotli decoder that has CVE-2026-111497


def _refuse_brotli(pa, pq, data: bytes, name: str) -> None:
    """Stop before a vulnerable decoder sees the data: a crafted file could run code through it."""
    version = pa.__version__
    if re.fullmatch(r"\d+(\.\d+)*", version) and tuple(map(int, version.split("."))) >= BROTLI_FIXED:
        return  # (a development version may be from before the fix, whatever its number)
    meta = pq.read_metadata(pa.BufferReader(data))  # the footer, which is not compressed
    if int.from_bytes(data[-8:-4], "little") != meta.serialized_size:
        # A signature follows the footer: columns are encrypted. Asking pyarrow about such a column
        # does not raise, it ends the whole process.
        raise ValueError(f"{name}: a Parquet file with encrypted columns cannot be read")
    groups = (meta.row_group(i) for i in range(meta.num_row_groups))
    if any(g.column(i).compression == "BROTLI" for g in groups for i in range(g.num_columns)):
        raise ValueError(
            f"{name}: is compressed with Brotli, which pyarrow {version} cannot read safely "
            "(CVE-2026-111497); use pyarrow 26.0.1 or newer, which needs Python 3.11 or newer"
        )


def _text(data: bytes, name: str) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise ValueError(f"{name}: not valid UTF-8 text ({e.reason} at byte {e.start})") from None


# --------------------------------------------------------------------------
# reading and writing a chunk at a time (CSV and JSON Lines)

STREAMED = ("csv", "jsonl")  # formats that can be read and written without holding the file
CHUNK_CELLS = 400_000  # cells of a CSV file handled at a time
CHUNK_RECORDS = 5_000  # records of a JSON Lines file handled at a time
SNIFF = 1 << 16  # bytes looked at first to find a CSV delimiter; doubled until 25 records fit


class _Chained(io.RawIOBase):
    """Bytes already read from a stream, then the rest of it."""

    def __init__(self, first: bytes, rest):
        self._first, self._rest = memoryview(first), rest

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        if self._first:
            n = min(len(b), len(self._first))
            b[:n] = self._first[:n]
            self._first = self._first[n:]
            return n
        data = self._rest.read(len(b))
        b[: len(data)] = data
        return len(data)


def _lines(stream, name: str, newline: str | None) -> Iterator[str]:
    """The text lines of a byte stream, as a text file opened with ``newline`` gives them."""
    text = io.TextIOWrapper(stream, encoding="utf-8-sig", newline=newline)
    try:
        text._CHUNK_SIZE = 1 << 18  # the default reads 8 KiB at a time
    except (AttributeError, ValueError):  # pragma: no cover
        pass
    try:
        yield from text
    except UnicodeDecodeError as e:
        raise ValueError(f"{name}: not valid UTF-8 text ({e.reason})") from None
    finally:
        try:
            text.detach()  # the stream is the caller's to close
        except ValueError:  # ... and was closed already
            pass


class CsvReader:
    """A CSV file read from a byte stream: the header now, the rows in chunks.

    ``name`` is the file's own name (``a.tsv``, not ``a.tsv.gz``): it says that
    ``.tsv`` means tabs. ``label`` is what error messages call the file.
    ``names`` overrides the internal column names (used when re-reading an
    output whose duplicate or blank headers were partly dropped).
    ``header_only``: what the columns are must depend on the first line alone, and what
    is a record on nothing but itself (so a stray quote is an error).
    """

    fmt = "csv"

    def __init__(
        self,
        stream,
        name: str = "input",
        delimiter: str | None = None,
        names: list[str] | None = None,
        label: str | None = None,
        chunk_rows: int | None = None,
        header_only: bool = False,
    ):
        self.label = label or name
        if header_only or not delimiter:
            stream, delimiter = self._find_delimiter(stream, name, delimiter, header_only)
        self._reader = csv.reader(_lines(stream, self.label, ""), delimiter=delimiter, strict=header_only)
        self._row = 1
        header = self._next()
        if header is None:
            self.empty, header, names = True, [], []
        else:
            self.empty = False
            if names is not None and len(names) != len(header):
                raise ValueError(f"{self.label}: expected {len(names)} columns, found {len(header)}")
            names = list(names) if names is not None else _unique_names(header)
        self.meta = {"delimiter": delimiter, "header": header, "names": names}
        self.names: list[str] = names
        self.chunk_rows = chunk_rows or max(1, CHUNK_CELLS // max(1, len(names)))

    def _find_delimiter(self, stream, name: str, given: str | None, header_only: bool):
        """Read just enough of the start of the file to tell the delimiter."""
        got, size, decoder = b"", SNIFF, None
        while True:
            more = stream.read(size - len(got))
            got += more
            complete = not more
            try:
                decoder = codecs.getincrementaldecoder("utf-8-sig")()
                text = decoder.decode(got, final=complete)
            except UnicodeDecodeError as e:
                raise ValueError(f"{self.label}: not valid UTF-8 text ({e.reason} at byte {e.start})") from None
            try:
                if header_only:
                    line = io.StringIO(text, newline="").readline()
                    whole = complete or line.endswith(("\n", "\r"))
                    found = _header_delimiter(line, name, given) if whole else None
                else:
                    found = _sniff(name, text, complete)
            except (csv.Error, ValueError) as e:  # the message quotes no data
                raise ValueError(f"{self.label}: {e}") from None
            if found is not None:
                return io.BufferedReader(_Chained(got, stream), 1 << 18), found
            size *= 2

    def _next(self) -> list[str] | None:
        try:
            return next(self._reader, None)
        except csv.Error as e:  # e.g. a field over the csv module's size limit; the message quotes no data
            raise ValueError(f"{self.label}: row {self._row}: {e}") from None

    def chunks(self) -> Iterator[list[list[str]]]:
        """Lists of rows (each a list of cells), ``chunk_rows`` at a time."""
        width, take = len(self.names), self.chunk_rows
        while True:
            try:
                rows = list(itertools.islice(self._reader, take))
            except csv.Error as e:
                raise ValueError(f"{self.label}: after row {self._row}: {e}") from None
            if not rows:
                return
            if max(map(len, rows)) > width:
                n, row = next((n, r) for n, r in enumerate(rows, start=self._row + 1) if len(r) > width)
                raise ValueError(f"{self.label}: row {n} has {len(row)} cells but the header has {width}")
            self._row += len(rows)
            yield rows


class JsonlReader:
    """A JSON Lines file read from a byte stream, in chunks of records."""

    fmt = "jsonl"

    def __init__(self, stream, name: str = "input", label: str | None = None, chunk_rows: int | None = None, **_):
        self.label = label or name
        self.meta: dict = {}
        self.chunk_rows = chunk_rows or CHUNK_RECORDS
        # Lines end at \n, \r\n or \r only, as when reading a text file: other
        # Unicode line separators are legal inside a JSON string.
        self._lines = _lines(stream, self.label, None)

    def chunks(self) -> Iterator[list]:
        loads, take, out = json.loads, self.chunk_rows, []
        try:
            for line in self._lines:
                if line.strip():
                    out.append(loads(line))
                    if len(out) >= take:
                        yield out
                        out = []
        except json.JSONDecodeError as e:
            raise ValueError(f"{self.label}: not valid JSON Lines: {e}") from None
        except RecursionError:
            raise ValueError(f"{self.label}: not valid JSON Lines: nested too deeply") from None
        if out:
            yield out


def reader(fmt: str, stream, **kw) -> CsvReader | JsonlReader:
    return CsvReader(stream, **kw) if fmt == "csv" else JsonlReader(stream, **kw)


class CsvWriter:
    """Turns chunks of rows into the bytes of a CSV file laid out like the original."""

    def __init__(self, meta: dict, dropped: Callable[[str], bool] = lambda p: False):
        self.meta = meta
        self.kept = [(i, n) for i, n in enumerate(meta["names"]) if not dropped(n)]
        self._buf = io.StringIO(newline="")
        self._w = csv.writer(self._buf, delimiter=meta["delimiter"], lineterminator="\n")

    def _take(self) -> bytes:
        text = self._buf.getvalue()
        self._buf.seek(0)
        self._buf.truncate()
        return text.encode("utf-8")

    def header(self) -> bytes:
        if self.meta["names"]:
            header = self.meta["header"]
            self._w.writerow([header[i] for i, _ in self.kept])
        return self._take()

    def rows(self, rows: Iterable) -> bytes:
        """``rows`` hold the cells of the kept columns only."""
        self._w.writerows(rows)
        return self._take()


class JsonlWriter:
    def __init__(self, meta: dict | None = None, dropped: Callable[[str], bool] = lambda p: False):
        pass

    def header(self) -> bytes:
        return b""

    def rows(self, records: Iterable) -> bytes:
        dumps = json.dumps
        return "".join([dumps(rec, ensure_ascii=False) + "\n" for rec in records]).encode("utf-8")


def writer(fmt: str, meta: dict, dropped: Callable[[str], bool] = lambda p: False) -> CsvWriter | JsonlWriter:
    return CsvWriter(meta, dropped) if fmt == "csv" else JsonlWriter(meta, dropped)


# --------------------------------------------------------------------------
# whole files in memory


def loads(
    data: bytes,
    fmt: str,
    delimiter: str | None = None,
    names: list[str] | None = None,
    name: str = "input",
    label: str | None = None,
) -> Dataset:
    """Parse the bytes of a file. ``name`` is the file's own name (``a.tsv``,
    not ``a.tsv.gz``): it says ``.tsv`` means tabs. ``label`` is what error
    messages call the file (default: ``name``). ``names`` overrides the internal
    CSV column names (used when re-reading an output whose duplicate/blank
    headers were partly dropped)."""
    fmt = guess_format(name, fmt)
    sniff_name, name = name, label or name
    if fmt == "csv":
        _text(data, name)  # says where the text stops being UTF-8
        r = CsvReader(io.BytesIO(data), sniff_name, delimiter, names, name)
        names = r.names
        return Dataset(fmt, [dict(zip(names, row)) for rows in r.chunks() for row in rows], r.meta)
    if fmt == "json":
        try:
            top = json.loads(_text(data, name))
        except json.JSONDecodeError as e:
            raise ValueError(f"{name}: not valid JSON: {e}") from None
        if isinstance(top, list):
            return Dataset(fmt, top, {"top": "list"})
        return Dataset(fmt, [top], {"top": "single"})
    if fmt == "jsonl":
        _text(data, name)
        return Dataset(fmt, [rec for recs in JsonlReader(io.BytesIO(data), label=name).chunks() for rec in recs])
    pa, pq = _pyarrow()
    try:
        _refuse_brotli(pa, pq, data, name)
        table = pq.read_table(pa.BufferReader(data))
    except pa.ArrowException as e:
        raise ValueError(f"{name}: not a readable Parquet file: {e}") from None
    limits = {}
    for fld in table.schema:
        if pa.types.is_integer(fld.type):
            bits = fld.type.bit_width
            signed = pa.types.is_signed_integer(fld.type)
            limits[fld.name] = (-(2 ** (bits - 1)), 2 ** (bits - 1) - 1) if signed else (0, 2**bits - 1)
    return Dataset(fmt, table.to_pylist(), {"schema": table.schema, "int_limits": limits})


def dumps(ds: Dataset, records: list, dropped: Callable[[str], bool] = lambda p: False) -> bytes:
    """``records`` as the bytes of a file in the format (and layout) of ``ds``."""
    if ds.fmt == "csv":
        w = CsvWriter(ds.meta, dropped)
        return w.header() + w.rows([rec[n] for _, n in w.kept if n in rec] for rec in records)
    if ds.fmt == "json":
        top: Any = records if ds.meta.get("top") == "list" else records[0]
        return (json.dumps(top, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if ds.fmt == "jsonl":
        return JsonlWriter().rows(records)
    pa, pq = _pyarrow()
    schema = ds.meta["schema"]
    keep = [fld for fld in schema if not dropped(fld.name)]
    if not keep:
        raise ValueError("cannot drop every column of a Parquet file")
    table = pa.Table.from_pylist(records, schema=pa.schema(keep))
    sink = io.BytesIO()
    pq.write_table(table, sink)
    return sink.getvalue()


def load(
    path: str | Path,
    fmt: str | None = None,
    delimiter: str | None = None,
    names: list[str] | None = None,
) -> Dataset:
    """Load a plain file (not compressed, encrypted or archived; see ``lookalike.layers``)."""
    path = Path(path)
    return loads(path.read_bytes(), guess_format(path, fmt), delimiter, names, str(path))


def save(
    ds: Dataset,
    records: list,
    path: str | Path,
    dropped: Callable[[str], bool] = lambda p: False,
) -> None:
    """Write ``records`` to a plain file in the format (and layout) of ``ds``."""
    Path(path).write_bytes(dumps(ds, records, dropped))
