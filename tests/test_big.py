"""Files too large to hold: streaming in chunks, and columns with too many different values to hold."""

import bz2
import csv
import gzip
import io
import json
import lzma
import os
import random
import stat
import subprocess
import sys

import pytest

import lookalike.io as lio
from lookalike import core, detect, layers, pipeline, sketch, streams
from lookalike.cli import main
from lookalike.core import Mapper, Options
from lookalike.sketch import Seen, Table, bits_for, bits_pow2, bits_within, mark, marks


def rows_of(path) -> list[list[str]]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.reader(f))


def claims(path, n=400, seed=1) -> list[list[str]]:
    """A file with columns of every kind: unique, repeating, differing only in case, nulls, numbers, dates."""
    r = random.Random(seed)
    members = [f"M{r.randrange(10**6):06d}" for _ in range(n // 6)]
    rows = [["id", "member", "name", "email", "amount", "when", "day", "flag", "note", "state", "n"]]
    for i in range(n):
        rows.append([
            f"CLM{i:07d}", r.choice(members), r.choice(["Ann Lee", "Bob Ray", f"Zed {i}", f"ZED {i}"]),
            f"user{i}@example.com", f"{r.randrange(10**6) / 100:.2f}",
            f"2024-{r.randrange(1, 13):02d}-{r.randrange(1, 29):02d}T{r.randrange(24):02d}:{r.randrange(60):02d}:{r.randrange(60):02d}",
            f"19{r.randrange(40, 99)}-{r.randrange(1, 13):02d}-{r.randrange(1, 29):02d}", r.choice(["yes", "no"]),
            r.choice(["", "NA", f"note {i}", f"Note {i}", "same"]) if i != 7 else " ", r.choice(["VA", "MD", "DC"]),
            str(1000 + i * 3),
        ])  # fmt: skip
    with open(path, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows(rows)
    return rows


def check_mapping(original: list[list[str]], output: list[list[str]], kept=()) -> None:
    """What the verifier promises, worked out here from the two files alone."""
    assert len(original) == len(output) and original[0] == output[0]
    for c, name in enumerate(original[0]):
        o, a = [r[c] for r in original[1:]], [r[c] for r in output[1:]]
        forward, back = {}, {}
        for x, y in zip(o, a):
            assert forward.setdefault(x, y) == y and back.setdefault(y, x) == x, name  # one-to-one
        if name in kept:
            assert o == a
        elif name != "flag":
            assert all(x != y for x, y in zip(o, a) if x.strip() and x != "NA"), name


@pytest.fixture
def small_chunks(monkeypatch):
    monkeypatch.setattr(lio, "CHUNK_CELLS", 90)
    monkeypatch.setattr(lio, "CHUNK_RECORDS", 7)


@pytest.fixture
def large(monkeypatch, small_chunks):
    """Columns with more than 40 different values count as too large to hold.

    (A column's type is told from its first ``SAMPLE`` values, and it is not held in part before then.)"""
    monkeypatch.setattr(core, "LARGE", 40)
    monkeypatch.setattr(core, "SAMPLE", 30)


# -- the bit tables ------------------------------------------------------------


def test_tables_never_say_no_wrongly_and_agree_with_and_without_numpy():
    pytest.importorskip("numpy")
    r = random.Random(3)
    xs = [r.getrandbits(61) for _ in range(4000)]
    plain, fast = Table(bits_for(len(xs)), use_numpy=False), Table(bits_for(len(xs)), use_numpy=True)
    assert plain.add_all(xs[:2000]) == fast.add_all(xs[:2000])
    for x in xs[2000:]:
        assert plain.add(x) == fast.add(x)
    assert plain.bits == fast.bits
    assert all(plain.has_all(xs)) and all(fast.has_all(xs)) and all(map(plain.has, xs))
    others = [r.getrandbits(61) for _ in range(20000)]
    wrong = fast.has_all(others)
    assert wrong == plain.has_all(others) and sum(wrong) < 200  # about 1 in 400 expected
    assert set(plain.places(xs[0])) >= {plain.first(xs[0])} and len(plain.places(xs[0])) == sketch.PROBES


def test_marks_are_the_same_in_every_process():
    assert marks(["", "a", "ab", "é"]) == [1, 0x161, 0x16162, 0x1C3A9] and mark("ab") == marks(["ab"])[0]
    assert mark("x" * 200) == int.from_bytes(b"\x01" + b"x" * 200, "big") % ((1 << 61) - 2373)
    # zero bytes count, wherever they are and however many; so does the order of bytes far apart
    assert len(set(marks(["a", "\x00a", "\x00\x00a", "a\x00", "\x00" * 61 + "a", "a" + "\x00" * 61]))) == 6
    assert mark("A" + "x" * 60 + "B") != mark("B" + "x" * 60 + "A")
    code = "from lookalike.sketch import Table, marks; t = Table(4096); t.add_all(marks(['a', 'bc', 'd' * 40])); print(t.bits.hex())"
    seen = {
        subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True,
                       env={"PYTHONHASHSEED": seed, "PYTHONPATH": ":".join(sys.path)}).stdout  # fmt: skip
        for seed in ("1", "2")
    }
    assert len(seen) == 1 and len(seen.pop().strip()) == 1024


def test_tables_without_numpy():
    r = random.Random(8)
    xs = [r.getrandbits(61) for _ in range(1500)]
    t = Table(bits_for(len(xs)), use_numpy=False)
    assert not any(t.add_all(xs[:40])) and t.add_all(xs[:40]) == [True] * 40
    t.add_all(xs)
    assert all(t.has_all(xs)) and sum(t.has_all([r.getrandbits(61) for _ in range(4000)])) < 60
    twice = Table(t.size, use_numpy=False)
    twice.bits = bytearray(t.bits)
    twice.double()
    assert twice.size == 2 * t.size and all(twice.has_all(xs))


def test_a_grown_table_keeps_its_answers_and_can_be_replayed():
    r = random.Random(4)
    xs = [r.getrandbits(61) for _ in range(5000)]
    seen = Seen(100)
    start, new = seen.size, []
    for i in range(0, len(xs), 250):
        part = xs[i : i + 250]
        new.append([x for x, had in zip(part, seen.add_all(part)) if not had])
    assert seen.size > start and all(seen.has_all(xs))
    # What was new to the table when it went in is new to an empty table of the final size that
    # is given the same values in the same batches: this is what the verifier relies on.
    again = seen.like()
    assert again.size == seen.size and not any(had for part in new for had in again.add_all(part))


def test_what_is_new_to_a_table_is_new_to_a_larger_one():
    # The fakes of a large column are drawn against a table sized for the column; a verifier in a later
    # run checks them against the largest table that might have been used. It must find them new too.
    r = random.Random(6)
    xs = [r.getrandbits(61) for _ in range(5400)]
    small = Table(bits_within(len(xs), bits_pow2(80000)))
    assert small.size < bits_pow2(80000) and small.size >= len(xs) * sketch.BITS
    new = [x for x in xs if not small.add(x)]  # one at a time, as fakes are drawn
    assert len(new) < len(xs)  # (some were not new to it: those are redrawn, and not handed out)
    for size in (small.size * 2, bits_pow2(80000)):
        large = Table(size)
        r.shuffle(xs)
        for i in range(0, len(new), 200):  # in file order, a chunk at a time, as a verifier meets them
            assert not any(large.add_all(new[i : i + 200]))
        assert all(large.first(x) % small.size == small.first(x) for x in xs[:50])


# -- streaming in chunks ---------------------------------------------------------


def test_many_chunks_give_the_same_output_as_one(tmp_path, monkeypatch):
    src = tmp_path / "in.csv"
    original = claims(src)
    assert main(["anonymize", str(src), str(tmp_path / "one.csv"), "--seed", "5"]) == 0
    monkeypatch.setattr(lio, "CHUNK_CELLS", 90)
    assert main(["anonymize", str(src), str(tmp_path / "many.csv"), "--seed", "5", "--report", str(tmp_path / "r.json")]) == 0
    assert (tmp_path / "one.csv").read_bytes() == (tmp_path / "many.csv").read_bytes()
    check_mapping(original, rows_of(tmp_path / "many.csv"))
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["records"] == 400 and report["row_aligned"] and not any(c.get("large") for c in report["columns"].values())
    assert main(["verify", str(src), str(tmp_path / "many.csv")]) == 0


def test_odd_rows_across_chunk_boundaries(tmp_path, small_chunks, capsys):
    # short rows, a quoted line break, blank lines, a dropped column; JSON Lines with blank lines and nesting
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    lines = ["id,name,note,extra"]
    for i in range(120):
        lines.append(f'{i},"Name {i % 9}","line one\nline {i}",x{i}' if i % 5 else f"{i},Name {i % 9}")
    src.write_text("\n".join(lines) + "\n\n", encoding="utf-8")
    assert main(["anonymize", str(src), str(dst), "--drop", "extra", "--seed", "2"]) == 0
    out = rows_of(dst)
    assert out[0] == ["id", "name", "note"] and len(out) == 122 and out[-1] == []  # (a blank line is an empty row)
    assert [len(r) for r in out[1:-1]] == [3 if i % 5 else 2 for i in range(120)]
    assert all("\n" in r[2] for r in out[1:] if len(r) == 3) and "line one" not in dst.read_text(encoding="utf-8")
    assert main(["verify", str(src), str(dst), "--drop", "extra"]) == 0
    jl, jo = tmp_path / "in.jsonl", tmp_path / "out.jsonl"
    recs = [{"who": f"Person {i % 11}", "tags": [f"t{i}", "same"], "n": i, "deep": {"mail": f"p{i}@acme.com", "x": None}} for i in range(60)]
    jl.write_text("\n\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    assert main(["anonymize", str(jl), str(jo), "--seed", "2"]) == 0
    back = [json.loads(line) for line in jo.read_text(encoding="utf-8").splitlines()]
    assert len(back) == 60 and all(len(b["tags"]) == 2 and b["deep"]["x"] is None for b in back)
    assert len({b["who"] for b in back}) == 11 and "acme.com" not in jo.read_text(encoding="utf-8")
    assert main(["verify", str(jl), str(jo)]) == 0
    capsys.readouterr()
    # a row longer than the header is an error with the row's number, wherever its chunk starts
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b\n" + "1,2\n" * 100 + "1,2,3\n", encoding="utf-8")
    assert main(["anonymize", str(bad), str(tmp_path / "o.csv")]) == 1
    assert "row 102 has 3 cells" in capsys.readouterr().err  # (the header is row 1)


def test_large_output_is_staged_on_disk_and_never_left_behind(tmp_path, monkeypatch, small_chunks):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    original = claims(src)
    monkeypatch.setattr(streams, "SPOOL", 2000)  # the output no longer fits in memory until it has passed
    staged, modes = [], []
    real = streams.Spool.commit

    def commit(self, *a, **kw):
        staged.append(self.on_disk)
        modes.append(stat.S_IMODE(os.stat(self._file.name).st_mode))  # before the verdict on what it holds
        return real(self, *a, **kw)

    monkeypatch.setattr(streams.Spool, "commit", commit)
    assert main(["anonymize", str(src), str(dst), "--seed", "1"]) == 0
    assert staged == [True] and not list(tmp_path.glob("*unverified*"))
    check_mapping(original, rows_of(dst))
    if os.name != "nt":
        # only its owner can read the draft; the published file has what any new file gets, or what it replaces had
        mask = os.umask(0)
        os.umask(mask)
        assert modes == [0o600] and stat.S_IMODE(dst.stat().st_mode) == 0o666 & ~mask
        os.chmod(dst, 0o640)
        assert main(["anonymize", str(src), str(dst), "--seed", "1"]) == 0
        assert modes == [0o600, 0o600] and stat.S_IMODE(dst.stat().st_mode) == 0o640
        staged.pop()
    dst.unlink()
    # the same, compressed on the way out and read back through the compression
    assert main(["anonymize", str(src), str(tmp_path / "out.csv.gz"), "--seed", "1"]) == 0
    assert main(["verify", str(src), str(tmp_path / "out.csv.gz")]) == 0
    # an output that fails verification is removed, though by then it is on disk
    monkeypatch.setattr(Mapper, "rows", lambda self, names, rows: rows)
    assert main(["anonymize", str(src), str(dst)]) == 2
    assert not dst.exists() and not list(tmp_path.glob("*unverified*"))


class Stub:
    """A source for ``pipeline``: the given content, a different one at each opening if several are given."""

    def __init__(self, *contents: bytes):
        self.contents, self.opened = list(contents), 0

    def open(self, upto=None):
        data = self.contents[min(self.opened, len(self.contents) - 1)]
        self.opened += 1
        return layers.Source(lambda: io.BytesIO(data), [], "in.csv").open()


def test_a_file_that_changes_between_the_two_readings_is_refused(large):
    first = b"id,name\n" + b"".join(b"%d,Name %d\n" % (i, i % 5) for i in range(100))
    for second in (first.replace(b"Name 3", b"Name X"), first.replace(b"\n17,", b"\n1700,"), first + b"100,Name 0\n"):
        out = bytearray()
        with pytest.raises(ValueError, match="changed|was not there"):
            pipeline.anonymize(Stub(first, second), out.extend, "csv", "in.csv", "in.csv", Options())


# -- columns too large to hold ---------------------------------------------------


def test_large_columns_are_anonymized_and_verified_without_holding_them(tmp_path, large, capsys):
    src, dst, rep = tmp_path / "in.csv", tmp_path / "out.csv", tmp_path / "r.json"
    original = claims(src)
    assert main(["anonymize", str(src), str(dst), "--report", str(rep), "--seed", "9"]) == 0
    out = rows_of(dst)
    check_mapping(original, out)
    cols = json.loads(rep.read_text())["columns"]
    assert {p for p, c in cols.items() if c.get("large")} == {"id", "member", "name", "email", "amount", "when", "day", "note", "n"}
    assert cols["id"]["distinct_in"] == cols["id"]["distinct_out"] == 400 and cols["id"]["one_to_one"]
    assert cols["note"]["nulls"] == sum(1 for r in original[1:] if r[8].strip() in ("", "NA"))
    assert cols["name"]["output_values_seen_in_original"] == 0 and cols["amount"]["output_values_seen_in_original"] is None
    # numbers and dates stay in range and shape
    assert all(r[4].count(".") == 1 and len(r[4].split(".")[1]) == 2 for r in out[1:])
    assert all(len(r[5]) == 19 and r[5][10] == "T" for r in out[1:]) and all(len(r[6]) == 10 for r in out[1:])
    # the same seed gives the same output; a verifier that holds everything agrees, and so does one that does not
    assert main(["anonymize", str(src), str(tmp_path / "again.csv"), "--seed", "9"]) == 0
    assert dst.read_bytes() == (tmp_path / "again.csv").read_bytes()
    assert main(["verify", str(src), str(dst)]) == 0
    core.LARGE = 10**9
    assert main(["verify", str(src), str(dst)]) == 0
    capsys.readouterr()
    core.LARGE = 40
    assert main(["inspect", str(src)]) == 0
    table = capsys.readouterr().out
    assert "~" in table and "CLM" not in table


def test_large_columns_come_out_the_same_without_numpy(tmp_path, large, monkeypatch):
    src = tmp_path / "in.csv"
    claims(src)
    assert main(["anonymize", str(src), str(tmp_path / "a.csv"), "--seed", "9"]) == 0
    monkeypatch.setattr(sketch, "_np", None)
    assert main(["anonymize", str(src), str(tmp_path / "b.csv"), "--seed", "9", "--report", str(tmp_path / "r.json")]) == 0
    assert (tmp_path / "a.csv").read_bytes() == (tmp_path / "b.csv").read_bytes()
    assert json.loads((tmp_path / "r.json").read_text())["columns"]["id"]["large"]
    assert main(["verify", str(src), str(tmp_path / "a.csv")]) == 0


def test_large_columns_with_keep_drop_and_types(tmp_path, large):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    original = claims(src)
    args = ["--keep", "member", "--drop", "email", "--type", "id=regex:[A-Z]{3}[0-9]{7}", "--type", "n=text"]
    assert main(["anonymize", str(src), str(dst), *args, "--report", str(tmp_path / "r.json")]) == 0
    out = rows_of(dst)
    assert out[0] == [h for h in original[0] if h != "email"]
    kept = [[c for c, h in zip(r, original[0]) if h != "email"] for r in original]
    check_mapping(kept, out, kept=("member",))
    cols = json.loads((tmp_path / "r.json").read_text())["columns"]
    assert cols["member"]["large"] and cols["member"]["action"] == "keep" and cols["id"]["pattern_mismatches"] == 0
    assert all(len(r[0]) == 10 and r[0][:3].isalpha() and r[0][3:].isdigit() for r in out[1:])
    assert main(["verify", str(src), str(dst), *args]) == 0
    # keeping the order of a numeric column needs all of it at once: such a column is held, whatever its size
    assert main(["anonymize", str(src), str(tmp_path / "o.csv"), "--preserve-order", "--report", str(tmp_path / "r.json")]) == 0
    cols = json.loads((tmp_path / "r.json").read_text())["columns"]
    assert "large" not in cols["n"] and "large" not in cols["amount"] and cols["id"]["large"]
    order = [int(r[10]) for r in rows_of(tmp_path / "o.csv")[1:]]
    assert order == sorted(order)


def test_large_columns_of_json_lines(tmp_path, large):
    src, dst = tmp_path / "in.jsonl", tmp_path / "out.jsonl"
    recs = [
        {"id": f"A{i:05d}", "n": i * 7, "x": i / 4, "who": f"Person {i % 30}", "t": [f"tag{i}", f"tag{i // 2}"], "ok": i % 3 == 0,
         "odd": None if i % 50 == 0 else (i if i % 2 else f"s{i}")}
        for i in range(300)
    ]  # fmt: skip
    src.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    assert main(["anonymize", str(src), str(dst), "--report", str(tmp_path / "r.json")]) == 0
    out = [json.loads(line) for line in dst.read_text(encoding="utf-8").splitlines()]
    cols = json.loads((tmp_path / "r.json").read_text())["columns"]
    assert all(cols[p].get("large") for p in ("id", "n", "x", "t[]", "odd")) and "large" not in cols["who"]
    for key in ("id", "n", "x", "odd"):
        pairs = {(json.dumps(o[key]), json.dumps(a[key])) for o, a in zip(recs, out)}
        assert len(pairs) == len({p[0] for p in pairs}) == len({p[1] for p in pairs})
        assert all(type(o[key]) is type(a[key]) for o, a in zip(recs, out))
    assert all(a["odd"] is None for o, a in zip(recs, out) if o["odd"] is None)
    assert main(["verify", str(src), str(dst)]) == 0


@pytest.mark.parametrize(
    "how", ["same output twice", "left as it was", "another row's original", "one value, two outputs", "null filled", "null moved"]
)
def test_the_bounded_verifier_catches_what_the_exact_one_does(tmp_path, large, how):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    original = claims(src, n=300)
    assert main(["anonymize", str(src), str(dst), "--seed", "3"]) == 0
    out = rows_of(dst)
    r = random.Random(how)
    for col in (0, 1, 2, 3, 8):  # unique, repeating, mixed case, unique text, nulls
        bad = [list(row) for row in out]
        i, j = r.sample(range(1, len(bad)), 2)
        if how == "same output twice":
            bad[i][col] = bad[j][col]
        elif how == "left as it was":
            bad[i][col] = original[i][col]
        elif how == "another row's original":
            bad[i][col] = original[j][col]
        elif how == "one value, two outputs":
            i = next(k for k in range(1, len(bad)) if [row[col] for row in original].count(original[k][col]) > 1 or col in (0, 3))
            bad[i][col] = bad[i][col] + "x"
        elif how == "null moved":  # as many nulls as before, one of them in another row
            i = next(k for k in range(1, len(bad)) if not bad[k][8])
            j = next(k for k in range(1, len(bad)) if bad[k][8].strip() and bad[k][8] != "NA")
            bad[i][8], bad[j][8] = bad[j][8], bad[i][8]
        else:
            bad[i][8] = "" if bad[i][8] else "filled"
        if bad == out:
            continue
        with open(tmp_path / "bad.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows(bad)
        verdicts = []
        for limit in (10**9, 40):
            core.LARGE = limit
            verdicts.append(main(["verify", str(src), str(tmp_path / "bad.csv")]))
        core.LARGE = 40
        assert verdicts[0] == verdicts[1], (how, col)
        if how != "one value, two outputs" or col not in (0, 3):  # (appending to a unique value's output breaks nothing)
            assert verdicts[1] == 2, (how, col)


def test_an_output_from_elsewhere_is_judged_without_help(tmp_path, large):
    # The bounded verifier is never wrong about an output it was not made for: here one made while every
    # value was held (so made without regard to the tables), which may at worst fail to be confirmed.
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    claims(src, n=300)
    core.LARGE = 10**9
    assert main(["anonymize", str(src), str(dst), "--seed", "3"]) == 0
    core.LARGE = 40
    assert main(["verify", str(src), str(dst)]) in (0, 2)
    core.LARGE = 10**9
    assert main(["verify", str(src), str(dst)]) == 0


# -- found in review --------------------------------------------------------------


def test_review_a_column_is_not_held_in_part_before_its_type_can_be_told(tmp_path, monkeypatch, small_chunks):
    # A column's type is told from its first SAMPLE values. Deciding earlier, when it outgrew holding,
    # took these for whole numbers and let four reused originals pass.
    src, bad = tmp_path / "in.csv", tmp_path / "bad.csv"
    src.write_text("v\n" + "\n".join(["10", "20", "30", "40", "apple", "banana", "cherry"]) + "\n")
    bad.write_text("v\n" + "\n".join(["20", "30", "40", "10", "lemon", "pear", "plum"]) + "\n")
    monkeypatch.setattr(lio, "CHUNK_CELLS", 4)
    verdicts = []
    for limit in (10**9, 3):
        monkeypatch.setattr(core, "LARGE", limit)
        verdicts.append(main(["verify", str(src), str(bad)]))
        assert main(["anonymize", str(src), str(tmp_path / f"o{limit}.csv"), "--seed", "4", "--report", str(tmp_path / "r.json")]) == 0
        assert "large" not in json.loads((tmp_path / "r.json").read_text())["columns"]["v"]
    assert verdicts == [2, 2]
    assert (tmp_path / "o3.csv").read_bytes() == (tmp_path / f"o{10**9}.csv").read_bytes()
    # ... and nulls do not count towards those values: here the column outgrows holding with one real value seen
    blanks = tmp_path / "blanks.csv"
    blanks.write_text("a,b\n" + "".join(f"{' ' * (i + 1)},{i}\n" for i in range(60)) + "7,x\n8,y\n9,z\n")
    monkeypatch.setattr(core, "SAMPLE", 30)
    monkeypatch.setattr(core, "LARGE", 40)
    assert main(["anonymize", str(blanks), str(tmp_path / "o.csv"), "--report", str(tmp_path / "r.json")]) == 0
    cols = json.loads((tmp_path / "r.json").read_text())["columns"]
    assert "large" not in cols["a"] and cols["b"]["large"] and cols["a"]["type"] == "int" and cols["a"]["nulls"] == 60


def test_review_email_domains_stay_grouped_in_a_large_column(tmp_path, large):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    doms = ["acme.com", "corp.example.org", "mail.net"]
    rows = [(f"user{i if i % 7 else 0}@{doms[i % 3]}", str(i)) for i in range(240)]  # some addresses repeat, most do not
    src.write_text("email,z\n" + "".join(f"{e},{z}\n" for e, z in rows))
    assert main(["anonymize", str(src), str(dst), "--seed", "5", "--report", str(tmp_path / "r.json")]) == 0
    assert json.loads((tmp_path / "r.json").read_text())["columns"]["email"]["large"]
    fake_of: dict[str, set] = {}
    for (e, _), out in zip(rows, rows_of(dst)[1:]):
        fake_of.setdefault(e.split("@")[1], set()).add(out[0].split("@")[1])
    assert all(len(f) == 1 for f in fake_of.values()), fake_of  # one fake domain for each domain,
    assert len({next(iter(f)) for f in fake_of.values()}) == 3  # and a different one


class Late:
    """A stream (a decrypting one, say) that only fails at its very end."""

    def __init__(self, data: bytes, fail: bool):
        self._f, self.fail, self.ended = io.BytesIO(data), fail, False

    def read(self, n=-1):
        data = self._f.read(n)
        if not data:
            self.ended = True
            if self.fail:
                raise RuntimeError("not genuine")
        return data


@pytest.mark.parametrize("kind, pack", [("gz", gzip.compress), ("bz2", bz2.compress), ("xz", lzma.compress)])
def test_review_decompression_reads_what_is_under_it_to_the_end(kind, pack):
    # bzip2 and xz stop at the end of their data, whatever follows; the layer under them (an encrypted
    # one says only at its end whether it was genuine) must still be read to its end.
    packed = pack(b"id,name\n" + b"1,Ann\n" * 5000)
    for extra in (b"", b"\x00" * 70000, b"not compressed data " * 4000):
        ok = Late(packed + extra, fail=False)
        read = streams.inflating(kind, ok, "in")
        try:
            while read(1 << 16):
                pass
        except ValueError:
            assert extra  # (what follows the compressed data may be refused instead: that is as good)
        else:
            assert ok.ended
        bad = Late(packed + extra, fail=True)
        read = streams.inflating(kind, bad, "in")
        with pytest.raises((RuntimeError, ValueError)):
            while read(1 << 16):
                pass
    fresh = Late(packed, fail=False)
    read = streams.inflating(kind, fresh, "in")
    assert read(0) == b"" and not fresh.ended and read(8) == b"id,name\n"  # asking for nothing is not the end


def test_review_a_layer_that_fails_to_finish_leaves_the_outer_ones_to_be_stopped():
    calls = []

    class Stage:
        def __init__(self, name, fail=False):
            self.name, self.fail = name, fail

        def close(self):
            calls.append(("close", self.name))
            if self.fail:
                raise OSError("disk full")

        def abort(self):
            calls.append(("abort", self.name))

    sink = layers.Sink([], None, None, "out")
    sink._stages = [Stage("gzip", fail=True), Stage("gpg")]
    with pytest.raises(OSError):
        sink.close()
    sink.abort()
    assert ("abort", "gpg") in calls and ("close", "gpg") not in calls
    # ... and one that cannot be stopped does not keep the others from being stopped
    calls.clear()

    class Stuck(Stage):
        def abort(self):
            raise OSError("cannot stop")

    half = layers.Sink([], None, None, "out")
    half._stages = [Stuck("gzip"), Stage("gpg")]
    with pytest.raises(OSError, match="cannot stop"):
        half.abort()
    assert calls == [("abort", "gpg")]
    calls.clear()
    done = layers.Sink([], None, None, "out")
    done._stages = [Stage("gzip"), Stage("gpg")]
    done.close()
    done.abort()
    assert calls == [("close", "gzip"), ("close", "gpg")]


def test_review_a_line_longer_than_may_be_held_is_refused_wherever_it_lies():
    def read_all(data: bytes, piece: int, limit: int) -> None:
        src = layers.Source(lambda: io.BytesIO(data), [], "in.csv", max_line=limit)
        with src.open() as f:
            while f.stream.read(piece):
                pass

    for data in (b"abc\ndefghij\n", b"abcdefghij\nab\n", b"a\nb\nabcdefghij", b"ab\r\ncdefghij\r\n"):
        for piece in (1, 3, 5, 64):
            with pytest.raises(ValueError, match="line longer"):
                read_all(data, piece, 4)
            read_all(data, piece, 10)


def test_review_verify_does_not_hold_what_is_left_of_the_original(monkeypatch, small_chunks):
    original = b"id,name\n" + b"".join(b"%d,Name %d\n" % (i, i % 5) for i in range(2000))
    most = 0
    real = pipeline._Pairs.original

    def counting(self, chunk):
        nonlocal most
        real(self, chunk)
        most = max(most, len(self.pending))

    monkeypatch.setattr(pipeline._Pairs, "original", counting)
    report = pipeline.verify(Stub(original), Stub(b"id,name\n"), "csv", "in.csv", "in.csv", Options())
    assert not report["passed"] and most == 1
    report = pipeline.verify(Stub(original), Stub(original[:400]), "csv", "in.csv", "in.csv", Options())
    assert not report["passed"] and most <= 2


def test_review_rows_in_another_order_are_verified_whatever_the_size_of_the_columns(tmp_path, large):
    src, dst, mixed = tmp_path / "in.csv", tmp_path / "out.csv", tmp_path / "mixed.csv"
    claims(src, n=300)
    assert main(["anonymize", str(src), str(dst), "--seed", "3"]) == 0
    out = rows_of(dst)
    body = out[1:]
    random.Random(2).shuffle(body)
    with open(mixed, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([out[0], *body])
    assert main(["verify", str(src), str(mixed)]) == 2
    assert main(["verify", str(src), str(mixed), "--unordered"]) == 0
    assert main(["verify", str(src), str(dst), "--unordered"]) == 0
    body[0][0] = body[1][0]
    with open(mixed, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([out[0], *body])
    assert main(["verify", str(src), str(mixed), "--unordered"]) == 2


def test_review_the_fast_date_reading_takes_what_the_slow_one_does():
    assert detect.parse_strptime("2024-03-09", "%Y-%m-%d").day == 9
    for odd in ("2024-+1-01", "2024- 1-01", "+024-01-01", "2024-01-+1", "2024-13-01", "2024-02-30", "2024_01_01", "2024-٠١-٠١"):
        assert detect.parse_strptime(odd, "%Y-%m-%d") is None, odd


def test_review_a_pattern_with_zero_bytes_fills_a_large_column(tmp_path, monkeypatch, small_chunks):
    # "a", "\x00a" and "\x00\x00a" used to count as one value in the tables, so only one could be handed out
    monkeypatch.setattr(core, "LARGE", 2)
    monkeypatch.setattr(core, "SAMPLE", 2)
    opts = Options(types={"v": "regex:\x00{0,2}[ab]"}, seed=1)
    out = bytearray()
    data = b"".join(b'{"v": "value %d"}\n' % i for i in range(6))  # (JSON Lines: Python 3.10 reads no zero bytes in CSV)
    report, _ = pipeline.anonymize(Stub(data), out.extend, "jsonl", "in.jsonl", "in.jsonl", opts)
    assert report["passed"] and report["columns"]["v"]["large"] and report["columns"]["v"]["distinct_out"] == 6


def test_review_a_null_of_the_original_is_not_an_original_value_when_outputs_are_settled():
    # An output the table of originals "might hold" is looked for in a further reading of the original.
    # A null token there that differs from it only in case is not a value of the column.
    from lookalike.verify import Verifier, _Large

    opts = Options(null_values=("N/A",))
    cols = core.Collector(opts, large=2)
    rows = [("N/A",), ("alpha",), ("beta",), ("gamma",)]
    core.SAMPLE, was = 2, core.SAMPLE
    try:
        cols.add_rows(["v"], rows)
        plans = core.make_plans([], opts, cols)
    finally:
        core.SAMPLE = was
    assert "v" in cols.sketches
    for output, reused in (("N/a", 0), ("ALPHA", 1)):
        v = Verifier(plans, core.null_test(opts.null_values), sketches=cols.sketches)
        v.large["v"].suspects = {output.casefold()}
        assert v.unsettled()
        v.settle_rows(["v"], rows)
        v.settle_records([{"v": r[0]} for r in rows])
        assert len(v.large["v"].reused) == reused


def test_review_runs_at_the_same_time_leave_the_garbage_collector_as_it_was():
    import gc
    import threading

    was = gc.get_threshold()
    inside, go = threading.Event(), threading.Event()
    seen = []

    @pipeline._steady
    def first():
        inside.set()
        go.wait(30)

    @pipeline._steady
    def second():
        seen.append(gc.get_threshold()[0])

    a = threading.Thread(target=first)
    a.start()
    inside.wait(30)
    b = threading.Thread(target=second)  # starts while the first is running, and ends before it
    b.start()
    b.join(30)
    assert gc.get_threshold()[0] == pipeline.GC_EVERY == seen[0]  # (the first is still running)
    go.set()
    a.join(30)
    assert gc.get_threshold() == was
