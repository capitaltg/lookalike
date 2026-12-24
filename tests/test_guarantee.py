"""--guarantee-anonymity. The guarantee cannot be seen in any one output, so what is tested is each
step of the argument in the docstring of ``lookalike.guarantee``, one by one."""

import csv
import io
import json
import math
import random
import zipfile
from datetime import datetime
from collections import Counter
from dataclasses import asdict
from fractions import Fraction

import pytest

from lookalike import Options, anonymize, guarantee, pipeline, synthesize
from lookalike.cli import main
from lookalike.guarantee import Column, Field, Noisy, Release, Tally, draw, measure
from lookalike.layers import Access, anonymize_path, verify_paths
from lookalike.noise import bernoulli_exp, discrete_laplace


@pytest.fixture(autouse=True)
def same_every_time(monkeypatch, tmp_path):
    """The noise is real, but the same on each run of the tests."""
    r = random.Random(20261224)
    monkeypatch.setattr(guarantee, "SystemRandom", lambda: r)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("LOOKALIKE_CONFIG", raising=False)


def private(**kw):
    return Options(guarantee_anonymity=True, **kw)


def person_rows(n, seed=1):
    r = random.Random(seed)
    out = []
    for i in range(n):
        p = r.randrange(max(1, n // 6))
        out.append({
            "customer_id": f"CU-{1000 + p}", "full_name": f"Zebulon{p} Quux", "email": f"zq{p}@corp.test",
            "ssn": f"{100 + p % 700}-{10 + p % 80}-{1000 + p}", "phone": f"(703) 281-{p:04d}",
            "status": r.choices(["shipped", "pending", "lost"], [6, 3, 1])[0], "quantity": str(r.choice([1, 1, 1, 2, 3])),
            "amount": f"{r.uniform(5, 500):.2f}", "paid": r.choice(["yes", "yes", "no"]),
            "born": f"{r.randint(1950, 2000)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}",
            "seen_at": f"2024-{r.randint(1, 12):02d}-11T{r.randint(0, 23):02d}:15:00Z", "note": r.choice(["", "", "NA", "call back"]),
        })  # fmt: skip
    return out


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


# -- 1: the noise has the distribution the proof needs


@pytest.mark.parametrize("scale", [Fraction(5, 2), Fraction(1, 3), Fraction(7)])
def test_noise_has_the_exact_distribution(scale):
    r, n = random.Random(1), 40_000
    got = Counter(discrete_laplace(r, scale) for _ in range(n))
    q = math.exp(-1 / scale)
    for x in range(-6, 7):
        p = (1 - q) / (1 + q) * q ** abs(x)
        assert abs(got[x] / n - p) < 5 * math.sqrt(p * (1 - p) / n) + 1e-9, x
    for num, den in ((0, 1), (1, 3), (1, 1), (17, 10)):
        p = math.exp(-num / den)
        assert abs(sum(bernoulli_exp(r, num, den) for _ in range(n)) / n - p) <= 5 * math.sqrt(p * (1 - p) / n)


def test_every_class_gets_noise_and_the_budget_cannot_be_overspent():
    noisy = Noisy(Fraction(1, 2), 3, 4, random.Random(1))
    assert noisy.scale == 24  # cap * questions / epsilon
    got = noisy.counts({"a": 5}, ["a", *map(str, range(200))])
    assert len(got) == 201 and sum(v != 0 for v in got.values()) > 150
    with pytest.raises(RuntimeError, match="fixed list"):
        noisy.counts({"not listed": 1}, ["a"])
    noisy.ranked([9, 4], 5)
    noisy.counts({}, ["a"])
    with pytest.raises(RuntimeError, match="budget"):
        noisy.counts({}, ["a"])


# -- 2: one record more or less changes the exact answers by no more than the noise is made for


class Spy(Noisy):
    """Keeps the exact answers, and gives them out without noise."""

    asked: list

    def counts(self, exact, classes):
        self._ask()
        assert set(exact) <= set(classes)
        type(self).asked.append((tuple(classes), dict(exact)))
        return {c: exact.get(c, 0) for c in classes}

    def ranked(self, sizes, floor):
        self._ask()
        sizes = list(sizes)
        type(self).asked.append(("ranked", dict(enumerate(sizes))))
        return sizes + [0] * guarantee.QUIET


def exact_answers(monkeypatch, records, opts):
    monkeypatch.setattr(guarantee, "Noisy", Spy)
    Spy.asked = []
    tally = Tally(opts)
    tally.trees(records)
    measure(tally, opts)
    return Spy.asked


CELLS = {
    "a": ["x", "X", "yes", "no", "0", "1", "", " ", "NA", None, "AB-12", "call me back", "é", "x" * 40, "٣"],
    "b": [1, 2, 2, 2, -5, 10**30, None, 0, 1.5, True],
    "c": ["12.50", "7", "-3.25", "1e9", "1e300", "abc", "", "0.1234567890"],
    "d": ["2024-01-05", "03/04/2020", "25/04/2020", "Mar 5, 2021", "0001-01-01", "9999-12-31", "soon", None],
    "e": ["2024-01-05T10:00:00Z", "2024-01-05 10:00", "2024-01-05T10:00:00.123+02:00", "x"],
    "f": ["(703) 281-4410", "703-281-4410", "1", ""],
    "g": ["AB-12", "ab_99", "77", "note to self", "word", "X9"],
}
TYPES = {"a": "text", "c": "float", "d": "date", "e": "datetime", "f": "phone", "g": "text"}


@pytest.mark.parametrize("person,cap", [(None, 1), ("who", 1), ("who", 3)])
def test_one_record_or_person_changes_no_answer_by_more_than_the_noise_covers(monkeypatch, person, cap):
    r = random.Random(7)
    opts = private(types=TYPES, person=person, **({"records_per_person": cap} if person else {}))
    # Enough plain numbers that how b is treated does not depend on the record taken out.
    base = [{"who": "z", "b": 7}] * 30 if person is None else [{"who": f"z{i}", "b": 7} for i in range(30)]
    for _ in range(40):
        records = base + [
            {"who": r.choice(["p", "q", "P ", "r", "", None]), **{k: r.choice(v) for k, v in CELLS.items() if r.random() < 0.9}}
            for _ in range(r.randint(1, 25))
        ]
        i = r.randrange(len(base), len(records))
        if person is None:
            fewer = records[:i] + records[i + 1 :]
        else:
            who = (records[i]["who"] or "").strip().casefold()
            fewer = [rec for rec in records if (rec["who"] or "").strip().casefold() != who]
        whole = {"who": "whole", **{k: v[0] for k, v in CELLS.items()}}  # the same columns in both; other records lack some
        with_, without = exact_answers(monkeypatch, [whole, *records], opts), exact_answers(monkeypatch, [whole, *fewer], opts)
        assert len(with_) == len(without) <= 1 + guarantee.PER_COLUMN * 8
        for (ca, a), (cb, b) in zip(with_, without):
            assert ca == cb  # the classes asked about do not depend on the record
            assert sum(abs(a.get(k, 0) - b.get(k, 0)) for k in a.keys() | b.keys()) <= cap


def test_every_cell_is_in_a_known_class():
    known = set(guarantee.kinds(("NA", "n/a")))
    odd = ["\U0001f600", "\x00", "1" * 400, "T", "t", "True", "tRUE", "+5", "-0", ".5", "5.", "1e-400", "nan", "12:30", "２０２４-01-01"]
    for label in ("x", "zip", "phone", "state", "country", "email", "ssn", "card_no", "street_address", "address2", "org"):
        for v in [*itertools_chain(CELLS.values()), *odd, float("inf"), -0.0, 1e308, 5e-324]:
            assert guarantee.kind_of(label, v, frozenset({"NA"})) in known, (label, v)
    for t in range(-300, 300):
        lo, hi = guarantee.place_range(guarantee.place_of(t))
        assert lo <= t <= hi
    for t in (10**30, -(10**30), 2**63, 2**62, -(2**62)):
        assert 0 <= guarantee.place_of(t) < 256
    for typ in guarantee.detect.STRING_TYPES:  # each example has the look it stands for
        for look, example in guarantee.looks(typ).items():
            if typ != "text":
                assert guarantee.look_of(typ, example) == look, (typ, example)


def itertools_chain(lists):
    return [v for vs in lists for v in vs]


# -- 3: the noise is scaled to what is asked


def test_epsilon_is_shared_by_columns_records_of_a_person_and_files(monkeypatch, tmp_path):
    rows = person_rows(60)
    write_csv(tmp_path / "in.csv", rows)
    n = 1 + 4 * len(rows[0])

    def scale(src="in.csv", access=None, **kw):
        rep = anonymize_path(tmp_path / src, tmp_path / f"out-{random.random()}{src[2:]}", private(**kw), access)
        files = rep.get("files") or {"": rep}
        assert rep["passed"] and rep["guarantee"]["files_sharing_epsilon"] == len(files)
        return {f["guarantee"]["noise_scale"] for f in files.values()}

    assert scale() == {n}
    assert scale(epsilon=0.5) == {2 * n}
    assert scale(drop=["note"]) == {n - 4}
    assert scale(person="customer_id") == {10 * n}
    assert scale(person="customer_id", records_per_person=2) == {2 * n}
    with zipfile.ZipFile(tmp_path / "in.zip", "w") as z:
        for name in ("a.csv", "b.csv", "sub/c.csv"):
            z.write(tmp_path / "in.csv", name)
        z.writestr("README.txt", "hello")
    assert scale("in.zip", Access(skip=["README.txt"])) == {3 * n}


def test_a_file_that_appears_after_the_count_stops_the_run(monkeypatch, tmp_path, capsys):
    (tmp_path / "in").mkdir()
    for name in "abc":
        write_csv(tmp_path / "in" / f"{name}.csv", person_rows(20))
    monkeypatch.setattr("lookalike.layers._count_data_files", lambda *a: 2)
    rep = tmp_path / "r.json"
    assert main(["anonymize", str(tmp_path / "in"), str(tmp_path / "out"), "--guarantee-anonymity", "--report", str(rep)]) == 1
    assert "more data files" in capsys.readouterr().err  # and what was learned of the others is not told either
    assert not rep.exists() and not (tmp_path / "out").exists()


# -- 4: the output is made from the noisy answers alone


def test_the_output_is_a_function_of_the_release():
    opts = private(epsilon=20.0)
    tally = Tally(opts)
    tally.trees(person_rows(800))
    release = measure(tally, opts)
    told = json.loads(json.dumps(asdict(release)))  # nothing in it but plain numbers and words
    again = Release(told["records"], told["scale"], [
        Column(**{**c, "field": Field(**{**c["field"], "key": tuple(c["field"]["key"])})}) for c in told["columns"]
    ])  # fmt: skip
    a, b = draw(release, opts, random.Random(3)), draw(again, opts, random.Random(3))
    assert guarantee.same(a, b)
    text = json.dumps(told)
    assert "Zebulon" not in text and "CU-1" not in text and "shipped" not in text and "corp.test" not in text


def test_no_value_of_the_source_is_in_the_output(tmp_path):
    rows = person_rows(3000)
    write_csv(tmp_path / "in.csv", rows)
    anonymize_path(tmp_path / "in.csv", tmp_path / "out.csv", private(epsilon=100.0))
    out = read_csv(tmp_path / "out.csv")
    for col in ("full_name", "email", "ssn", "status"):  # (short codes can be hit by chance, which tells nothing)
        assert not {r[col] for r in rows} & {r[col] for r in out}, col


# -- what comes out


def test_output_is_like_the_source_when_there_is_enough_of_it(tmp_path):
    rows = person_rows(6000)
    write_csv(tmp_path / "in.csv", rows)
    rep = anonymize_path(tmp_path / "in.csv", tmp_path / "out.csv", private(epsilon=8.0))
    out = read_csv(tmp_path / "out.csv")
    assert rep["passed"] and list(out[0]) == list(rows[0]) and len(out) == rep["records"]
    assert abs(len(out) - 6000) < 100 and rep["warnings"] and "--person" in rep["warnings"][0]
    assert {p: c["type"] for p, c in rep["columns"].items()} == {
        "customer_id": "text", "full_name": "name", "email": "email", "ssn": "ssn", "phone": "phone", "status": "text",
        "quantity": "int", "amount": "float", "paid": "bool", "born": "date", "seen_at": "datetime", "note": "text",
    }  # fmt: skip
    a, b = ({c: Counter(r[c] for r in t) for c in rows[0]} for t in (rows, out))
    for col in ("status", "quantity", "paid", "note"):
        for (_, x), (_, y) in zip(a[col].most_common(), b[col].most_common()):
            assert abs(x - y) < 200, col
        assert len(a[col]) == len(b[col])
    assert abs(len(b["customer_id"]) - 1000) < 150
    # (nearly: now and then noise alone puts another look among the values)
    assert sum(n for v, n in b["customer_id"].items() if guarantee._text_look(v) == "code:u2:-:4") > 0.95 * len(out)
    assert set(b["paid"]) == {"yes", "no"} and set(b["quantity"]) == {"1", "2", "3"}
    assert all(1920 < int(v[:4]) < 2030 and len(v) == 10 for v in b["born"])
    assert all(v.startswith("2024-") and v.endswith("Z") and len(v) == 20 for v in b["seen_at"])
    assert all(v[-3] == "." and float(v) < 800 for v in b["amount"])
    assert "distinct_in" not in json.dumps(rep)  # the report goes with the output: nothing exact about the source


def test_an_id_column_stays_unique():
    out, rep = synthesize([{"id": i, "ref": f"R{i:06d}"} for i in range(5000)], private())
    assert len({r["id"] for r in out}) == len({r["ref"] for r in out}) == len(out) == rep["records"]


def test_very_few_records_leave_only_what_the_names_say(tmp_path):
    write_csv(tmp_path / "in.csv", person_rows(6))
    rep = anonymize_path(tmp_path / "in.csv", tmp_path / "out.csv", private())
    types = {p: c["type"] for p, c in rep["columns"].items()}
    assert rep["passed"] and types["email"] == "email" and types["full_name"] == "name" and types["amount"] == "float"
    assert any("too few records" in w for w in rep["warnings"])


def test_json_keeps_its_keys_and_kinds(tmp_path):
    r = random.Random(1)
    recs = [
        {"id": i, "contact": {"email": f"a{i}@b.test", **({"fax": None} if i % 2 else {})}, "score": r.random() * 10, "ok": i % 3 == 0}
        for i in range(4000)
    ]
    for name, text in (("a.json", json.dumps(recs)), ("a.jsonl", "\n".join(map(json.dumps, recs)))):
        (tmp_path / name).write_text(text)
        rep = anonymize_path(tmp_path / name, tmp_path / f"out-{name}", private(epsilon=10.0))
        got = (tmp_path / f"out-{name}").read_text()
        out = json.loads(got) if name == "a.json" else [json.loads(x) for x in got.splitlines()]
        assert rep["passed"] and len(out) == rep["records"]
        assert {type(x["id"]) for x in out} == {int} and {type(x["ok"]) for x in out} == {bool}
        assert {type(x["score"]) for x in out} == {float} and all("@" in x["contact"]["email"] for x in out)
        with_fax = sum("fax" in x["contact"] for x in out)
        assert 1700 < with_fax < 2300 and all(x["contact"].get("fax") is None for x in out)


def test_what_cannot_be_made_up_is_refused(tmp_path):
    recs = [{"id": 1, "tags": ["a"]}, {"id": 2, "tags": []}]
    with pytest.raises(ValueError, match="tags.*lists.*--drop"):
        synthesize(recs, private())
    assert set(synthesize(recs, private(drop=["tags"]))[1]["columns"]) == {"id"}
    (tmp_path / "one.json").write_text('{"name": "Maria"}')
    with pytest.raises(ValueError, match="single record"):
        anonymize_path(tmp_path / "one.json", tmp_path / "out.json", private())
    assert not (tmp_path / "out.json").exists()


def test_parquet_keeps_its_schema(tmp_path):
    pa = pytest.importorskip("pyarrow")
    import datetime as dt
    from decimal import Decimal

    import pyarrow.parquet as pq

    n = 3000
    schema = pa.schema([
        pa.field("id", pa.int32(), nullable=False), pa.field("small", pa.int8()), ("u", pa.uint8()), ("f", pa.float32()),
        ("d", pa.decimal128(9, 2)), ("day", pa.date32()), ("at", pa.timestamp("ms", tz="UTC")), ("at_s", pa.timestamp("s")),
        ("raw", pa.binary(4)), ("ok", pa.bool_()), ("who", pa.struct([("name", pa.string()), ("age", pa.int16())])),
    ])  # fmt: skip
    now = dt.datetime(2023, 5, 4, 3, 2, 1, 123000)
    recs = [{
        "id": i, "small": i % 100 - 50, "u": i % 256, "f": i / 8, "d": Decimal(i).scaleb(-2), "day": now.date(),
        "at": now.replace(tzinfo=dt.timezone.utc), "at_s": now.replace(microsecond=0), "raw": i.to_bytes(4, "big"), "ok": None,
        "who": {"name": f"N{i}", "age": i % 90} if i % 2 else None,
    } for i in range(n)]  # fmt: skip
    pq.write_table(pa.Table.from_pylist(recs, schema=schema), tmp_path / "in.parquet")
    rep = anonymize_path(tmp_path / "in.parquet", tmp_path / "out.parquet", private(epsilon=20.0))
    out = pq.read_table(tmp_path / "out.parquet")
    assert rep["passed"] and out.schema.equals(pq.read_schema(tmp_path / "in.parquet")) and out.num_rows == rep["records"]
    got = out.to_pylist()
    assert {r["at"].year for r in got} == {2023} and all(r["ok"] is None for r in got) and min(r["small"] for r in got) < 0


def test_options_that_break_the_guarantee_are_refused(tmp_path, capsys):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    write_csv(src, person_rows(50))
    run = ["anonymize", str(src), str(dst)]
    on = "--guarantee-anonymity"
    for extra, words in (
        ([on, "--keep", "status"], "--keep cannot"),
        ([on, "--preserve-order"], "--preserve-order cannot"),
        ([on, "--seed", "1"], "--seed cannot"),
        ([on, "--copy", "x"], "--copy cannot"),
        ([on, "--epsilon", "0"], "more than 0"),
        ([on, "--epsilon", "nan"], "must be a number"),
        ([on, "--epsilon", "inf"], "must be a number"),
        ([on, "--person", "nobody"], "no column 'nobody'"),
        ([on, "--records-per-person", "3"], "together with --person"),
        ([on, "--person", "customer_id", "--records-per-person", "0"], "at least 1"),
        (["--epsilon", "1"], "together with --guarantee-anonymity"),
        (["--person", "customer_id"], "together with --guarantee-anonymity"),
        (["--records-per-person", "10"], "together with --guarantee-anonymity"),
    ):
        assert main(run + extra) == 1, extra
        assert words in capsys.readouterr().err, extra
        assert not dst.exists()
    assert main(["verify", str(src), str(src), on]) == 1
    assert "cannot be verified against its original" in capsys.readouterr().err
    with pytest.raises(ValueError, match="cannot be verified"):
        verify_paths(src, src, private())
    with pytest.raises(ValueError, match="synthesize"):  # must not pass for output with the guarantee
        anonymize([{"a": 1}], private())
    with pytest.raises(ValueError, match="guarantee_anonymity=True"):
        synthesize([{"a": 1}], Options())


def test_people_are_told_apart_and_capped():
    tally = Tally(private(person="who.id", records_per_person=3, drop=["who"]))
    tally.trees([{"who": {"id": w}, "v": 1} for w in ["a"] * 50 + ["A "] * 5 + ["b"] * 2 + ["", None]] + [{"v": 1}])
    assert tally.records == 5 and set(tally.columns) == {("v",)}


# -- found in review: ways around the noise


def test_review_columns_do_not_depend_on_which_records_are_counted():
    def labels(records, **kw):
        tally = Tally(private(**kw))
        tally.trees(records)
        return [f.label for f in tally.finish()]

    nobody, someone = {"p": None, "x": 1}, {"p": "B", "x": 2}
    assert labels([nobody], person="p") == labels([nobody, someone], person="p") == ["p", "x"]
    late = [{"p": "A"}, {"p": "A", "extra": 1}]
    assert labels(late, person="p", records_per_person=1) == ["extra", "p"]
    assert labels([{"x": {}}]) == labels([{"x": {}}, {"x": 1}]) == ["x"]
    with pytest.raises(ValueError, match="lists"):  # nor does it depend on who a list belongs to
        labels([{"p": None, "tags": [1]}], person="p")


def test_review_no_value_ends_the_run(tmp_path):
    long = "9" * 5000
    odd = [long, "-" + long, "1e" + long, "1" * 400 + ".5", "\x00", "9999-12-31T23:59:59.9+00:00", "0000-00-00", "٣٣٣٣-٣٣-٣٣"]
    for typ in ("int", "float", "date", "datetime", "text", "phone", "hex", "bool", "name", "url", "state", None):
        opts = private(types={"x": typ} if typ else {}, epsilon=5.0)
        synthesize([{"x": v} for v in [*odd, 10**400, -(10**400), 1e308, float("nan"), None, True]] * 3, opts)
        with open(tmp_path / "in.csv", "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows([["x"], *([v] for v in odd if v != "\x00")])  # (which Python 3.10 cannot write)
        assert anonymize_path(tmp_path / "in.csv", tmp_path / "out.csv", opts)["passed"]
        (tmp_path / "out.csv").unlink()


@pytest.mark.parametrize("name", ["kind_of", "_place", "look_of"])
@pytest.mark.parametrize("error", [ValueError, OverflowError, ArithmeticError])
def test_review_a_value_that_cannot_be_sorted_is_still_counted(monkeypatch, name, error):
    real, met = getattr(guarantee, name), []

    def fails(*args):
        if "7" in str(args[1]):
            met.append(args[1])
            raise error("cannot take it")
        return real(*args)

    monkeypatch.setattr(guarantee, name, fails)
    typ = "int" if name == "_place" else "text"
    out, _ = synthesize([{"x": str(v)} for v in range(100, 180)], private(types={"x": typ}, epsilon=50.0))
    assert met and out


def test_review_every_way_to_write_a_person_is_one_person():
    import datetime as dt
    from decimal import Decimal

    def counted(people, cap=1):
        tally = Tally(private(person="p", records_per_person=cap))
        tally.trees([{"p": p, "x": 1} for p in people])
        return tally.records

    assert counted([float("nan") for _ in range(5)] + [float("inf"), Decimal("nan"), None, " ", "NA", "NULL"]) == 0
    assert counted([1, 1.0, "1", " 1", Decimal("1.00")]) == counted(["ann", "Ann ", "ANN"]) == counted([True, "true"]) == 1
    noon = dt.datetime(2020, 1, 1, 12, tzinfo=dt.timezone.utc)
    assert counted([noon, noon.astimezone(dt.timezone(dt.timedelta(hours=5)))]) == 1
    assert counted([10**9000, 10**9000 + 1, "a", "b"]) == 4
    with pytest.raises(ValueError, match="more than one column"):
        tally = Tally(private(person="who.id"))
        tally.trees([{"who.id": 1}, {"who": {"id": 2}}])
        tally.finish()


def test_review_moments_that_are_equal_are_in_the_same_year(monkeypatch):
    import datetime as dt

    a = dt.datetime.fromisoformat("2020-12-31T23:00:00+00:00")
    b = dt.datetime.fromisoformat("2021-01-01T01:00:00+02:00")
    assert a == b
    one, two = (exact_answers(monkeypatch, recs, private()) for recs in ([{"t": a}] * 50, [{"t": b}] + [{"t": a}] * 50))
    for (_, x), (_, y) in zip(one, two):
        assert sum(abs(x.get(k, 0) - y.get(k, 0)) for k in x.keys() | y.keys()) <= 1


def test_review_the_delimiter_is_told_from_the_header_alone(tmp_path):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    src.write_text("a;b\n1;2\n")
    assert list(anonymize_path(src, dst, private())["columns"]) == ["a", "b"]
    dst.unlink()
    src.write_text("a;b\n1;2\n1;2;3\n")  # does not fit: it is not read some other way because of that
    with pytest.raises(ValueError, match="row 3 has 3 cells"):
        anonymize_path(src, dst, private())


def test_review_parquet(tmp_path):
    pa = pytest.importorskip("pyarrow")
    from decimal import Decimal

    import pyarrow.parquet as pq

    note = {b"max": b"123-45-6789"}
    schema = pa.schema([
        pa.field("p", pa.string(), metadata=note), pa.field("s", pa.struct([pa.field("x", pa.int64(), metadata=note), ("y", pa.string())])),
        ("tags", pa.list_(pa.string())), ("d", pa.decimal128(38, 30)), ("n", pa.uint8()),
    ], metadata=note)  # fmt: skip
    src, dst = tmp_path / "in.parquet", tmp_path / "out.parquet"
    for rows in ([], [{"p": "a", "s": {"x": 1, "y": "b"}, "tags": ["c"], "d": Decimal("0.13"), "n": 3}] * 400):
        pq.write_table(pa.Table.from_pylist(rows, schema=schema), src)
        dst.unlink(missing_ok=True)
        # --person is looked for in the schema: an empty file has the column too
        assert anonymize_path(src, dst, private(person="p", drop=["s.y", "tags[]"], epsilon=50.0))["passed"]
        out = pq.read_schema(dst)
        assert out.names == ["p", "s", "d", "n"] and str(out.field("s").type) == "struct<x: int64>"
        # (looked for in the schema: in the bytes of the file it is encoded)
        assert not out.metadata and not any(f.metadata for f in (*out, out.field("s").type.field(0)))
    with pytest.raises(ValueError, match="no column 'q'"):
        anonymize_path(src, tmp_path / "x.parquet", private(person="q", drop=["tags"]))


def test_review_zip_members_are_all_compressed_alike(tmp_path):
    write_csv(tmp_path / "a.csv", person_rows(20))
    with zipfile.ZipFile(tmp_path / "in.zip", "w") as z:
        z.write(tmp_path / "a.csv", "a.csv", zipfile.ZIP_STORED)
        z.write(tmp_path / "a.csv", "b.csv", zipfile.ZIP_BZIP2)
    anonymize_path(tmp_path / "in.zip", tmp_path / "out.zip", private())
    with zipfile.ZipFile(tmp_path / "out.zip") as z:
        assert {i.compress_type for i in z.infolist()} == {zipfile.ZIP_DEFLATED}


def test_review_only_kinds_of_value_the_format_has():
    def native(among):
        return {guarantee.native_of(c) for c in guarantee.kinds(("NA",), among) if not c.startswith("null:")}

    assert native(guarantee.JSON) == set(guarantee.JSON) and native(("int",)) == {"int"}
    assert "null:token:NA" not in guarantee.kinds(("NA",), ("int",)) and "null:token:NA" in guarantee.kinds(("NA",), ("str",))


def test_review_no_entry_point_drops_the_guarantee_in_silence(tmp_path, capsys):
    src, conf = tmp_path / "in.csv", ["--config", str(tmp_path / "c.toml")]
    write_csv(src, person_rows(50))
    on = "--guarantee-anonymity"
    assert main(["anonymize", str(src), str(tmp_path / "o.csv"), on, "--person", ""]) == 1
    assert "--person must name a column" in capsys.readouterr().err
    assert main(["profile", "save", "a", on, "--copy", "x", *conf]) == 1
    assert main(["profile", "save", "b", on, *conf]) == 0
    capsys.readouterr()
    assert main(["inspect", str(src), "--profile", "b", *conf]) == 0
    assert "exact counts" in capsys.readouterr().err
    with pytest.raises(ValueError, match="pipeline.synthesize"):
        pipeline.anonymize(None, None, "csv", "a", "a", private())
    assert main(["anonymize", str(src), str(tmp_path / "o.csv"), on, "--epsilon", "1e-7"]) == 1
    assert "use a larger --epsilon" in capsys.readouterr().err


# -- found in the second review: what is public is the names, not where or how often they occur


def test_review2_data_is_never_taken_for_a_header(tmp_path):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    start = 'a,"b;"\nsecret,42\n'
    for text in (start, start + '"z;w",5\n'):  # read with semicolons, the header would go on into the data
        src.write_text(text)
        dst.unlink(missing_ok=True)
        with pytest.raises(ValueError, match="more than one delimiter"):
            anonymize_path(src, dst, private())
        rep = anonymize_path(src, dst, private(), delimiter=",")
        assert list(rep["columns"]) == ["a", "b;"] and "secret" not in dst.read_text() + json.dumps(rep)
    dst.unlink()
    for text, delimiter in ((start, ";"), ('a,"b\nsecret",42\n', None), ('a,"b\nsecret,42\n', ",")):
        src.write_text(text)
        with pytest.raises(ValueError, match="header must be on the first line") as e:
            anonymize_path(src, dst, private(), delimiter=delimiter)
        assert "secret" not in str(e.value) and not dst.exists()


def test_review2_json_columns_are_a_function_of_the_set_of_keys():
    def labels(records, **kw):
        tally = Tally(private(**kw))
        tally.trees(records)
        return [f.label for f in tally.finish()]

    assert labels([{"x": {"a": 2}, "z": 0}], drop=["x.a"]) == labels([{"x": {"a": 2}, "z": 0}, {"x": {}}], drop=["x.a"]) == ["z"]
    assert labels([{"x": {"a": 2}, "z": 0}, {"x": 5}], drop=["x.a"]) == ["z"]
    assert labels([{"t": [1], "z": 0}], drop=["t[]"]) == labels([{"t": [1], "z": 0}, {"t": 5}, {"t": {}}], drop=["t[]"]) == ["z"]
    assert labels([{"x": 1, "y": 2}]) == labels([{"y": 3}, {"x": 1, "y": 2}]) == ["x", "y"]
    out, _ = synthesize([{"y": 3, "o": {"d": 1, "c": 2}}] * 500, private(epsilon=20.0))
    assert all(list(r) == ["o", "y"] and list(r["o"]) == ["c", "d"] for r in out)


def test_review2_a_record_counts_once_in_a_column():
    tally = Tally(private())
    tally.trees([{1: "a", "1": "b"}])  # (from Python; JSON keys are text)
    assert tally.records == 1 and sum(tally.columns[("1",)].values()) == 1


def test_review2_numbers_that_name_a_person():
    from decimal import Decimal

    def counted(*people):
        tally = Tally(private(person="p", records_per_person=1))
        tally.trees([{"p": p, "x": 1} for p in people])
        return tally.records

    assert counted(10**3100, "1" + "0" * 3100) == counted(100, "100", 1e2, Decimal("1E+2")) == counted(0, -0.0, "0") == 1
    assert counted("1.5", Decimal("1.500")) == counted("0.0000001", Decimal("1e-7")) == 1
    assert counted(Decimal("12345678912345678912345678912"), Decimal("12345678912345678912345678913")) == 2
    assert counted("007", 7) == 2 and counted(Decimal("1e999999999"), Decimal("sNaN"), float("-inf")) == 0


def test_review2_parquet_person_and_required_fields(tmp_path):
    pa = pytest.importorskip("pyarrow")
    import pyarrow.parquet as pq

    src, dst = tmp_path / "in.parquet", tmp_path / "out.parquet"
    ids = pa.struct([("id", pa.string())])
    pq.write_table(pa.table({"who.id": ["Alice"] * 3, "who": pa.array([{"id": c} for c in "abc"], ids)}), src)
    with pytest.raises(ValueError, match="more than one column"):
        anonymize_path(src, dst, private(person="who.id"))
    inner = pa.struct([pa.field("i", pa.int64(), nullable=False), pa.field("j", pa.int64())])
    schema = pa.schema([pa.field("s", inner), pa.field("r", pa.string(), nullable=False)])
    pq.write_table(pa.Table.from_pylist([{"s": None, "r": ""}] * 100, schema=schema), src)
    assert anonymize_path(src, dst, private(epsilon=100.0))["passed"]
    rows = pq.read_table(dst).to_pylist()
    assert rows and all(type(r["s"]["i"]) is int and r["r"] is not None for r in rows) and any(r["s"]["j"] is None for r in rows)


def test_parquet_times_in_the_hour_that_clocks_repeat(tmp_path):
    pa = pytest.importorskip("pyarrow")
    from datetime import timedelta, timezone

    import pyarrow.parquet as pq

    schema = pa.schema([("t", pa.timestamp("us", tz="America/New_York"))])
    start = datetime(2024, 1, 1, tzinfo=timezone.utc)
    rows = [{"t": start + timedelta(minutes=i)} for i in range(0, 366 * 1440, 45)]
    pq.write_table(pa.Table.from_pylist(rows, schema=schema), tmp_path / "in.parquet")
    assert anonymize_path(tmp_path / "in.parquet", tmp_path / "out.parquet", private())["passed"]


def test_review2_output_is_strict_json():
    assert "null:nan" not in guarantee.kinds(("NA",), guarantee.JSON, nan=False)
    assert "null:nan" in guarantee.kinds((), ("float",)) and "null:nan" not in guarantee.kinds((), ("decimal",))
    odd = [{"x": v} for v in [float("nan"), float("inf"), 1.5, None] * 200]
    out, _ = synthesize(odd, private(epsilon=20.0), among=guarantee.JSON)
    json.dumps(out, allow_nan=False)
    assert 0.6 < sum(r.get("x") is None for r in out) / len(out) < 0.9


def test_review2_order_and_times_do_not_depend_on_the_data(tmp_path, monkeypatch):
    for n in "abc":
        write_csv(tmp_path / f"{n}.csv", person_rows(20))
    orders, clock = [], iter(range(1_700_000_000, 1_800_000_000, 86_400))
    monkeypatch.setattr("lookalike.layers.time.time", lambda: next(clock))
    for i, order in enumerate(("abc", "cab")):
        src = tmp_path / f"in{i}.zip"
        with zipfile.ZipFile(src, "w") as z:
            for n in order:
                z.write(tmp_path / f"{n}.csv", f"{n}.csv")
        first = next(clock)
        rep = anonymize_path(src, tmp_path / f"out{i}.zip", private())
        with zipfile.ZipFile(tmp_path / f"out{i}.zip") as z:
            orders.append((z.namelist(), [n.split("!")[-1].split("/")[-1] for n in rep["files"]]))
            made = {datetime(*m.date_time).timestamp() for m in z.infolist()}
        assert len(made) == 1 and abs(made.pop() - first - 86_400) <= 2  # when the run began (zip keeps even seconds)
    assert orders[0] == orders[1] == (["a.csv", "b.csv", "c.csv"],) * 2


# -- found in the third review: where records begin and end, and whose they are


def test_review3_records_are_objects():
    for odd in (7, None, "x", [{"a": 1}]):
        with pytest.raises(ValueError, match="records must be objects"):
            synthesize([{}, odd], private())


def test_review3_one_row_is_one_record(tmp_path, monkeypatch):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    seen = []
    real = guarantee.measure
    monkeypatch.setattr(guarantee, "measure", lambda t, *a: (seen.append(t.records), real(t, *a))[1])
    text = 'a,b;c;d\n1,z\n'
    more = '2,"' + "a\n" * 30 + 'b"\n'
    for t in (text, text + more):
        src.write_text(t)
        with pytest.raises(ValueError, match="more than one delimiter"):
            anonymize_path(src, dst, private())
        anonymize_path(src, dst, private(), delimiter=",")
        dst.unlink()
    assert seen == [1, 2]
    src.write_text('a,b\n1,2\n3,"4\n5,6\n7,8\n')  # a stray quote would swallow the rows after it
    with pytest.raises(ValueError, match="after row 1"):
        anonymize_path(src, dst, private())


def test_review3_ids_that_cannot_be_told_apart_are_refused():
    def counted(*people, among=None):
        tally = Tally(private(person="p", records_per_person=1), among=among)
        tally.trees([{"p": p, "x": 1} for p in people])
        return tally.records

    with pytest.raises(ValueError, match="cannot be told apart"):  # 1.0000000000000001 is read as 1.0
        counted(*json.loads("[1.0000000000000001, 1]"), among=guarantee.JSON)
    assert counted(*json.loads('[1, "1", 1e400, NaN, 2]'), among=guarantee.JSON) == 2
    for bad in (0.1234567890123456789, 9007199254740993.0, 1e300):
        with pytest.raises(ValueError, match="cannot be told apart"):
            counted(bad)
    assert counted(1001.0, "1001", 1001, 2.0**53 - 1, 2**53 + 1, 2**53) == 4


def test_review3_a_struct_does_not_hide_a_person(tmp_path):
    pa = pytest.importorskip("pyarrow")

    who = pa.struct([("id", pa.struct([("x", pa.int64())]))])
    schema = pa.schema([("who.id", pa.string()), ("who", who)])
    opts = private(person="who.id")
    tally = Tally(opts, guarantee.parquet_fields(schema, lambda p: False), guarantee.parquet_keys(schema))
    tally.trees([{"who.id": "A", "who": {"id": None}}])
    tally.finish()
    assert tally.records == 1


def test_review3_the_report_names_every_column_and_the_exact_epsilon():
    _, rep = synthesize([{"a.b": 1, "a": {"b": True}}] * 100, private(epsilon=200.0))
    assert {k: c["type"] for k, c in rep["columns"].items()} == {"a.b": "bool", "a.b#2": "int"}
    assert "e^1.000004 " in guarantee.describe(private(epsilon=1.000004))["statement"]
    assert "e^1 " in guarantee.describe(private())["statement"]
    _, rep = synthesize([{"a": 1}], private(epsilon=10.000004))
    assert any("epsilon 10.000004 is too large" in w for w in rep["warnings"])


def test_numbers_that_lose_decimals_still_fit_the_column():
    from decimal import Decimal

    fld = guarantee.Field(("x",), "x", "decimal", digits=(18, 2))
    col = guarantee.Column(fld, native="decimal", type="float", variants={"n:decimal:0": 50, "n:decimal:2": 50})
    release = guarantee.Release(400, 1.0, [col])
    col.detail = {p: 400 if p in ("126", "254") else 0 for p in guarantee.PLACES}  # beyond the largest that fits
    col.head, col.tail = [0] * 20, [400] + [0] * 15
    (cells,) = guarantee.draw(release, private(), random.Random(1))
    assert min(cells) < 0 and all(abs(v) < Decimal(10) ** 16 for v in cells)


def test_cli_and_profile(tmp_path, capsys):
    src, dst, rep = tmp_path / "in.csv", tmp_path / "out.csv", tmp_path / "r.json"
    write_csv(src, person_rows(400))
    conf = ["--config", str(tmp_path / "c.toml")]
    assert main(["profile", "save", "share", "--guarantee-anonymity", "--epsilon", "2.5", "--person", "customer_id",
                 "--records-per-person", "4", *conf]) == 0  # fmt: skip
    assert main(["profile", "save", "bad", "--guarantee-anonymity", "--keep", "status", *conf]) == 1
    capsys.readouterr()
    assert main(["profile", "list", *conf]) == 0
    assert capsys.readouterr().out.splitlines()[1:] == [
        "[share]", "guarantee_anonymity = true", "epsilon = 2.5", "records_per_person = 4", 'person = "customer_id"']  # fmt: skip
    assert main(["anonymize", str(src), str(dst), "--profile", "share", *conf, "--report", str(rep)]) == 0
    err = capsys.readouterr().err
    assert "adding or removing all records of one customer_id" in err and "e^2.5 (about 12.2)" in err and "distinct in" not in err
    report = json.loads(rep.read_text())
    assert report["guarantee"]["epsilon"] == 2.5 and report["guarantee"]["delta"] == 0
    assert report["options"]["person"] == "customer_id" and report["randomness"] == "operating system CSPRNG"
    assert main(["anonymize", str(src), str(dst), "--report", str(rep)]) == 0  # and without it nothing is different
    report = json.loads(rep.read_text())
    assert "guarantee" not in report and "epsilon" not in report["options"]


def test_empty_and_odd_files(tmp_path):
    for i, text in enumerate(("a,b\n", "a\n\n\n1\n", "a,b,c\n1\n1,2\n", "a,a,\n1,2,3\n", "é,b\n\U0001f600,2\n")):
        src, dst = tmp_path / f"{i}.csv", tmp_path / f"{i}-out.csv"
        src.write_text(text, encoding="utf-8")
        for eps in (0.01, 50.0):
            dst.unlink(missing_ok=True)
            rep = anonymize_path(src, dst, private(epsilon=eps, shuffle_rows=True))
            assert rep["passed"], (text, rep["issues"])
            out = list(csv.reader(io.StringIO(dst.read_text(encoding="utf-8"))))
            assert out[0] == text.splitlines()[0].split(",")
    (tmp_path / "e.jsonl").write_text("")
    assert anonymize_path(tmp_path / "e.jsonl", tmp_path / "e-out.jsonl", private())["passed"]


def test_types_with_a_single_look(tmp_path):
    out, rep = synthesize([{"ip": f"52.1.{i % 250}.9"} for i in range(2000)], private())
    assert rep["columns"]["ip"]["type"] == "ipv4" and all(r["ip"].startswith("10.") for r in out)


def test_declared_types_are_used(tmp_path):
    rows = [{"col1": "x", "col2": "whatever", "col3": "99"} for _ in range(300)]
    out, rep = synthesize(rows, private(types={"col1": "name", "col2": r"regex:EMP\d{6}", "col3": "regex:[AB]"}))
    assert rep["columns"]["col1"]["type"] == "name" and not any(c["type_from_name"] for c in rep["columns"].values())
    assert all(guarantee.re.fullmatch(r"EMP\d{6}", r["col2"]) and r["col3"] in "AB" for r in out)
