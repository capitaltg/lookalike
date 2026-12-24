import csv
import json
import os
import random
import re
import sys
from collections import Counter

import pytest

from lookalike import Options, anonymize, load, make_plans, verify
from lookalike.cli import main
from lookalike.core import Mapper, null_test, selector
from lookalike.detect import infer

FIRST = ["Ann", "Bob", "Cara", "Dev", "Eli", "Fay", "Gus", "Hana"]
LAST = ["Smith", "Jones", "Nguyen", "Garcia", "Okafor", "Kim"]
STATES = ["VA", "MD", "DC", "NY"]


def make_csv(path, n=300, seed=1):
    r = random.Random(seed)
    people = []
    for i in range(60):
        fn, ln = r.choice(FIRST), r.choice(LAST)
        people.append({
            "customer_id": f"CU-{1000 + i}",
            "first_name": fn,
            "last_name": ln,
            "email": f"{fn.lower()}.{ln.lower()}{i}@{r.choice(['acme.com', 'gmail.com'])}",
            "phone": f"({r.randint(200, 999)}) {r.randint(200, 999)}-{r.randint(0, 9999):04d}",
            "ssn": f"{r.randint(100, 899)}-{r.randint(10, 99)}-{r.randint(1000, 9999)}",
            "street_address": f"{r.randint(1, 999)} {r.choice(['Oak', 'Main', 'Elm'])} St",
            "city": r.choice(["Reston", "Bethesda", "Arlington"]),
            "state": r.choice(STATES),
            "zip": f"{r.randint(10000, 99999)}",
            "dob": f"{r.randint(1950, 2000)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}",
        })  # fmt: skip
    rows = []
    for i in range(n):
        p = dict(r.choice(people))
        p.update({
            "order_id": str(i + 1),
            "amount": f"{r.uniform(5, 500):.2f}",
            "active": r.choice(["true", "false"]),
            "status": r.choice(["shipped", "pending", "cancelled"]),
            "notes": r.choice(["", "", "call back", "NA"]),
            "created_at": f"2024-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}T{r.randint(0, 23):02d}:15:00Z",
        })  # fmt: skip
        rows.append(p)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return rows


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def test_csv_end_to_end(tmp_path):
    src, dst, rep = tmp_path / "in.csv", tmp_path / "out.csv", tmp_path / "report.json"
    rows = make_csv(src)
    assert main(["anonymize", str(src), str(dst), "--report", str(rep)]) == 0
    out = read_csv(dst)
    assert len(out) == len(rows) and list(out[0]) == list(rows[0])
    report = json.loads(rep.read_text())
    assert report["passed"]
    for col in rows[0]:
        a = [r[col] for r in rows]
        b = [r[col] for r in out]
        # same cardinality and same frequency distribution
        assert len(set(a)) == len(set(b)), col
        assert sorted(Counter(a).values()) == sorted(Counter(b).values()), col
        # equality pattern preserved row by row
        assert len(set(zip(a, b))) == len(set(a)), col
        if col in ("active",):
            continue
        for x, y in zip(a, b):
            if x in ("", "NA"):
                assert y == x
            else:
                assert x != y, col
        if col not in ("state", "amount", "order_id", "dob", "created_at"):
            assert not ({v for v in a if v not in ("", "NA")} & set(b)), col
    # the report must not contain any data value
    text = rep.read_text()
    for r in rows:
        assert r["email"] not in text and r["ssn"] not in text


def test_types_detected_and_shapes_kept(tmp_path):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    make_csv(src)
    plans = make_plans(load(src).records, Options())
    got = {p: pl.type for p, pl in plans.items()}
    assert got == {
        "customer_id": "text", "first_name": "first_name", "last_name": "last_name",
        "email": "email", "phone": "phone", "ssn": "ssn", "street_address": "street",
        "city": "city", "state": "state", "zip": "zip", "dob": "date", "order_id": "int",
        "amount": "float", "active": "bool", "status": "text", "notes": "text",
        "created_at": "datetime",
    }  # fmt: skip
    assert main(["anonymize", str(src), str(dst), "--seed", "7"]) == 0
    import re

    for r in read_csv(dst):
        assert re.fullmatch(r"[A-Z]{2}-\d{4}", r["customer_id"])
        assert re.fullmatch(r"[^@]+@[a-z]+\.example", r["email"])
        assert re.fullmatch(r"\(\d{3}\) 555-\d{4}", r["phone"])
        assert re.fullmatch(r"(000|666)-\d{2}-\d{4}", r["ssn"])
        assert re.fullmatch(r"\d{5}", r["zip"])
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", r["dob"])
        assert re.fullmatch(r"\d+\.\d{2}", r["amount"])
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", r["created_at"])
        assert re.fullmatch(r"[A-Z]{2}", r["state"])
        assert r["active"] in ("true", "false")


def test_seed_is_reproducible_and_default_is_not(tmp_path):
    src = tmp_path / "in.csv"
    make_csv(src, n=50)
    outs = []
    for name, extra in (("a", ["--seed", "3"]), ("b", ["--seed", "3"]), ("c", [])):
        dst = tmp_path / f"{name}.csv"
        assert main(["anonymize", str(src), str(dst), *extra]) == 0
        outs.append(dst.read_text())
    assert outs[0] == outs[1] != outs[2]


def test_nested_json_keep_drop(tmp_path):
    data = [
        {
            "id": i,
            "name": f"Person {i % 4}",
            "ratio": i / 8,
            "vip": i % 2 == 0,
            "secret": "x",
            "tags": ["a", "b"] if i % 2 else [],
            "contact": {"email": f"p{i % 4}@corp.com", "phones": [f"703-555-{1000 + i}", None]},
            "region": "east",
        }
        for i in range(20)
    ]
    src, dst = tmp_path / "in.json", tmp_path / "out.json"
    src.write_text(json.dumps(data))
    assert main(["anonymize", str(src), str(dst), "--keep", "region", "--drop", "secret"]) == 0
    out = json.loads(dst.read_text())
    assert len(out) == 20
    for o, a in zip(data, out):
        assert "secret" not in a and a["region"] == "east"
        assert isinstance(a["id"], int) and isinstance(a["ratio"], float) and isinstance(a["vip"], bool)
        assert a["contact"]["phones"][1] is None
        assert len(a["tags"]) == len(o["tags"])
        assert a["contact"]["email"] != o["contact"]["email"]
    assert len({a["name"] for a in out}) == 4
    assert len({a["contact"]["email"] for a in out}) == 4
    assert len({a["contact"]["email"].split("@")[1] for a in out}) == 1
    assert len({a["id"] for a in out}) == 20


def test_jsonl_and_shuffle(tmp_path):
    src, dst = tmp_path / "in.jsonl", tmp_path / "out.jsonl"
    rows = [{"user": f"u{i}", "score": i % 5} for i in range(40)]
    src.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    assert main(["anonymize", str(src), str(dst), "--shuffle-rows"]) == 0
    out = [json.loads(line) for line in dst.read_text().splitlines()]
    assert len({r["user"] for r in out}) == 40 and len({r["score"] for r in out}) == 5
    assert main(["verify", str(src), str(dst), "--unordered"]) == 0


def test_verify_catches_problems(tmp_path):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    rows = make_csv(src, n=40)
    # an unmodified copy is not anonymized
    assert main(["verify", str(src), str(src)]) == 2
    assert main(["anonymize", str(src), str(dst)]) == 0
    assert main(["verify", str(src), str(dst)]) == 0
    # leak one original value back into the output
    out = read_csv(dst)
    out[3]["email"] = rows[3]["email"]
    with open(dst, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    assert main(["verify", str(src), str(dst)]) == 2


def test_failed_verification_writes_nothing(tmp_path, monkeypatch):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    make_csv(src, n=20)
    import lookalike.layers as layers

    # an anonymizer that changes nothing: of a file that is streamed (CSV) and of one held in memory (JSON)
    monkeypatch.setattr(layers, "anonymize", lambda recs, opts: (recs, make_plans(recs, opts), None))
    monkeypatch.setattr(Mapper, "rows", lambda self, names, rows: rows)
    assert main(["anonymize", str(src), str(dst)]) == 2
    assert not dst.exists() and not list(tmp_path.glob("*.unverified"))
    js = tmp_path / "in.json"
    js.write_text(json.dumps(read_csv(src)))
    assert main(["anonymize", str(js), str(tmp_path / "out.json")]) == 2
    assert not (tmp_path / "out.json").exists() and not list(tmp_path.glob("*.unverified"))


def test_saturated_domains_and_order():
    # every single-digit code and every letter is used: domain must grow, not loop
    recs = [{"code": str(i % 10), "letter": "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[i % 26], "n": i} for i in range(260)]
    out, plans, _ = anonymize(recs, Options(seed=1, preserve_order=True))
    rep = verify(recs, out, plans, null_test(Options().null_values))
    assert rep["passed"], rep["issues"]
    assert len({r["letter"] for r in out}) == 26
    pairs = sorted((o["n"], a["n"]) for o, a in zip(recs, out))
    assert [a for _, a in pairs] == sorted(a for _, a in pairs)


def test_mixed_and_odd_values():
    recs = [
        {"v": 1, "w": "2024-01-05", "x": "1.50", "y": "007"},
        {"v": 1.0, "w": "not a date", "x": "2.5", "y": "12"},
        {"v": True, "w": "2024-01-06", "x": "1e3", "y": "NA"},
        {"v": "1", "w": None, "x": "", "y": "x"},
    ]
    out, plans, _ = anonymize(recs, Options(seed=2))
    rep = verify(recs, out, plans, null_test(Options().null_values))
    assert rep["passed"], rep["issues"]
    assert out[2]["y"] == "NA" and out[3]["w"] is None and out[3]["x"] == ""
    assert [type(r["v"]) for r in out] == [int, float, bool, str]


def test_selector_and_infer():
    s = selector(["a.b", "tags[]", "x*"])
    assert s("a.b") and s("a.b.c") and s("a.b[].c") and s("tags[]") and s("xyz")
    assert not s("a.bc") and not s("tags")
    assert infer("contactEmail", ["a@b.co", "c@d.org"])[0] == "email"
    assert infer("id", ["3f2b8c1e-1111-4222-8333-123456789abc"])[0] == "uuid"
    assert infer("Mobile Phone", ["7035551234"])[0] == "phone"
    assert infer("state", ["active", "closed"])[0] == "text"
    assert infer("visit", ["03/15/2024", "12/01/2023"]) == ("date", "%m/%d/%Y")


def test_parquet_roundtrip(tmp_path):
    pa = pytest.importorskip("pyarrow")
    import datetime as dt

    import pyarrow.parquet as pq

    src, dst = tmp_path / "in.parquet", tmp_path / "out.parquet"
    table = pa.table({
        "id": pa.array(range(30), pa.int64()),
        "email": [f"u{i % 7}@x.org" for i in range(30)],
        "born": [dt.date(1990, 1, 1) + dt.timedelta(days=i % 9) for i in range(30)],
        "seen": [dt.datetime(2024, 1, 1, 12) + dt.timedelta(hours=i) for i in range(30)],
        "amt": [float(i % 5) + 0.25 for i in range(30)],
        "ok": [i % 3 == 0 for i in range(30)],
    })  # fmt: skip
    pq.write_table(table, src)
    assert main(["anonymize", str(src), str(dst)]) == 0
    out = pq.read_table(dst)
    assert out.schema.equals(table.schema)
    assert len(set(out["email"].to_pylist())) == 7
    assert len(set(out["born"].to_pylist())) == 9
    assert not set(out["email"].to_pylist()) & set(table["email"].to_pylist())


NULLS = null_test(Options().null_values)


def run(recs, **kw):
    out, plans, _ = anonymize(recs, Options(seed=1, **kw))
    return out, verify(recs, out, plans, NULLS)


def test_review_symbols_and_schemes_do_not_survive():
    out, rep = run([{"v": "🔑🧬"}, {"v": "---"}, {"v": "a🔑b"}])
    assert rep["passed"]
    assert all("🔑" not in r["v"] and r["v"] != "---" for r in out)
    out, rep = run([{"v": "alice-secret://private/path"}], types={"v": "url"})
    assert "alice" not in out[0]["v"] and rep["passed"]


def test_review_verifier_blind_spots():
    plans = make_plans([{"v": 12345}], Options())
    assert not verify([{"v": 12345}], [{"v": "12345"}], plans, NULLS)["passed"]
    assert not verify([{"v": 12345}], [{"v": 12345.0}], plans, NULLS)["passed"]
    o = [{"v": "ALICE"}]
    plans = make_plans(o, Options(types={"v": "bool"}))
    assert not verify(o, o, plans, NULLS)["passed"]
    plans = make_plans(o, Options())
    assert not verify(o, [{"v": "CAROL", "ALICE": {}}], plans, NULLS)["passed"]
    o = [{"v": [["ALICE"], ["BOB"]]}]
    assert not verify(o, [{"v": [["CAROL", "DAVID"]]}], make_plans(o, Options()), NULLS)["passed"]
    o = [{"v": "NA"}, {"v": "None"}]
    assert not verify(o, [{"v": "NA"}, {"v": "NA"}], make_plans(o, Options()), NULLS, aligned=False)["passed"]


def test_review_null_tokens_warn_and_can_be_disabled():
    recs = [{"code": "NA"}, {"code": "None"}, {"code": "N/A"}]
    out, rep = run(recs)
    assert out == recs and any("null token" in w for w in rep["warnings"])
    out, plans, _ = anonymize(recs, Options(seed=1, null_values=()))
    assert all(a["code"] != o["code"] for a, o in zip(out, recs))


def test_review_bool_case_and_order_and_floats():
    out, rep = run([{"v": "true"}, {"v": "tRuE"}, {"v": "false"}])
    assert rep["passed"], rep["issues"]
    for seed in range(40):
        recs = [{"v": 5}, {"v": 6}, {"v": 7}]
        out, _, _ = anonymize(recs, Options(seed=seed, preserve_order=True))
        vals = [r["v"] for r in out]
        assert vals == sorted(vals) and len(set(vals)) == 3
    out, rep = run([{"v": 1e308}, {"v": 1e-100}, {"v": 2.5}])
    assert rep["passed"], rep["issues"]
    out, rep = run([{"v": 1e-100}, {"v": 3e-100}])
    assert rep["passed"] and all(0 < r["v"] < 1e-90 for r in out)


def test_review_csv_quirks(tmp_path):
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    src.write_text('"a;b;c",x\nALICE,BOB\nCAROL,DAN\n')
    assert load(src).meta["names"] == ["a;b;c", "x"]
    src.write_text("x,x,\nALICE,BOB,C1\nCAROL,DAN,C2\n")
    assert main(["anonymize", str(src), str(dst), "--drop", "x"]) == 0
    assert dst.read_text().splitlines()[0] == "x,"
    assert main(["verify", str(src), str(dst), "--drop", "x"]) == 0
    assert main(["anonymize", str(src), str(dst), "--report", str(src)]) == 1
    assert src.read_text().startswith("x,x,")


def test_review_parquet_int_bounds(tmp_path):
    pa = pytest.importorskip("pyarrow")
    import pyarrow.parquet as pq

    src, dst = tmp_path / "in.parquet", tmp_path / "out.parquet"
    pq.write_table(pa.table({"a": pa.array([127, 126, 5], pa.int8()), "b": pa.array([2**64 - 1, 1, 2], pa.uint64())}), src)
    assert main(["anonymize", str(src), str(dst)]) == 0
    assert pq.read_table(dst).schema.equals(pq.read_table(src).schema)


def test_review_round_two(tmp_path):
    out, rep = run([{"v": "---"}], types={"v": "hex"})
    assert rep["passed"] and "---" not in out[0]["v"]
    recs = [{"v": 12345}, {"v": 67890.0}]
    assert not verify(recs, [{"v": 12345.0}, {"v": 67890}], make_plans(recs, Options()), NULLS)["passed"]
    out, rep = run([{"v": 1.7976931348623157e308}])
    assert rep["passed"]
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    a.write_text("a,b\nALICE,BOB\n")
    b.write_text("ALICE,b\nCAROL,DAVID\n")
    assert main(["verify", str(a), str(b)]) == 2
    a.write_text("a;b\nALICE\nBOB;CAROL\n")
    assert load(a).meta["names"] == ["a", "b"]


def test_regex_type(tmp_path):
    import re

    from lookalike.regexgen import RegexGen

    rng = random.Random(0)
    for pat in [r"[0-9]{2}-[A-Z]{5}", r"(INV|PO)-\d{4,6}", r"[^0-9]\w+\s?x*", r"^a.c$", r"\d{3}=[a-f]{2}", r"(?:ab|c){2,3}"]:
        g = RegexGen(pat)
        assert all(re.fullmatch(pat, g.make(rng)) for _ in range(200)), pat
    assert RegexGen(r"[0-9]{2}-[A-Z]{5}").size() == 100 * 26**5
    assert RegexGen(r"(a|bc)?x").size() == 3
    for bad in [r"(a)\1", r"a(?=b)", r"[a", r"(?<!x)y"]:
        with pytest.raises(ValueError):
            RegexGen(bad)

    pat = r"[0-9]{2}-[A-Z]{5}"
    recs = [{"code": f"legacy {i % 30}", "n": i} for i in range(90)]
    opts = Options(seed=3, types={"code": "regex:" + pat})
    out, plans, _ = anonymize(recs, opts)
    assert plans["code"].type == "regex" and plans["code"].fmt == pat
    assert all(re.fullmatch(pat, r["code"]) for r in out)
    assert len({r["code"] for r in out}) == 30
    rep = verify(recs, out, plans, NULLS)
    assert rep["passed"] and rep["columns"]["code"]["pattern_mismatches"] == 0
    out[0]["code"] = "nope"
    assert not verify(recs, out, plans, NULLS)["passed"]

    # too narrow a pattern is an error, not a silent format break
    with pytest.raises(RuntimeError, match="code"):
        anonymize(recs, Options(seed=1, types={"code": "regex:[A-C]"}))
    # originals already matching the pattern are never reused
    recs = [{"c": x} for x in "ABCDEFGHIJ"]
    out, plans, _ = anonymize(recs, Options(seed=1, types={"c": "regex:[A-Z]"}))
    assert not {r["c"] for r in out} & set("ABCDEFGHIJ")
    with pytest.raises(ValueError):
        make_plans(recs, Options(types={"c": "regex:(a)\\1"}))

    # command line: a pattern containing "=" and a column whose values vary in shape
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    src.write_text("id,code\n1,x\n2,yy\n3,x\n")
    assert main(["anonymize", str(src), str(dst), "--type", r"code=regex:K=\d{3}"]) == 0
    rows = read_csv(dst)
    assert all(re.fullmatch(r"K=\d{3}", r["code"]) for r in rows) and rows[0]["code"] == rows[2]["code"]
    assert main(["verify", str(src), str(dst), "--type", r"code=regex:K=\d{3}"]) == 0
    assert main(["anonymize", str(src), str(dst), "--type", "code=regex:[a"]) == 1


def test_regex_review_fixes(tmp_path):
    import time

    from lookalike.regexgen import RegexGen

    t = time.time()
    for bad in ["[a-z]{1000000000}", "(?:a{100000}){100000}", "a{0,10001}", r"(?:(?:){100000}){100000}[A-Z]", "(" * 350 + "a" + ")" * 350]:
        with pytest.raises(ValueError):
            RegexGen(bad)
    assert RegexGen("[a-z]{900}").size() == 10**30
    assert RegexGen(r"(?:(?:){50}){50}[A-Z]").make(random.Random(0)).isupper()
    assert RegexGen("a{0,900}").size() == 901
    assert time.time() - t < 2
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    src.write_text("a=b,n\nx,1\ny,2\n")
    assert main(["anonymize", str(src), str(dst), "--type", "a=b=regex:[A-Z]{3}=[0-9]"]) == 0
    import re

    assert all(re.fullmatch("[A-Z]{3}=[0-9]", r["a=b"]) for r in read_csv(dst))


def test_profiles(tmp_path, monkeypatch, capsys):
    import re

    from lookalike import config

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("LOOKALIKE_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    src.write_text("id,code,region,secret,who\n1,x,east,s1,Ann Smith\n2,yy,west,s2,Bob Jones\n3,x,east,s3,Ann Smith\n")

    # no config anywhere
    assert main(["anonymize", str(src), str(dst), "--profile", "p"]) == 1
    assert main(["profile", "list"]) == 0

    # save: lands in the user file, awkward strings survive the round trip
    pattern = r"regex:K='\d{3}"
    args = ["--type", f"code={pattern}", "--type", "who=name", "--keep", "region", "--drop", "secret"]
    assert main(["profile", "save", "cust", *args, "--shuffle-rows", "--delimiter", ","]) == 0
    cfg = tmp_path / "xdg" / "lookalike" / "config.toml"
    assert config.load_all(cfg)["cust"] == {
        "keep": ["region"], "drop": ["secret"], "shuffle_rows": True, "delimiter": ",",
        "types": {"code": pattern, "who": "name"},
    }  # fmt: skip
    assert main(["profile", "save", "cust", "--drop", "x"]) == 1  # exists
    assert main(["profile", "save", "bad name", "--drop", "x"]) == 1
    assert main(["profile", "save", "empty"]) == 1
    assert main(["profile", "save", "badtype", "--type", "a=nosuchtype"]) == 1
    assert main(["profile", "save", "badre", "--type", "a=regex:[a"]) == 1
    assert main(["profile", "save", "odd", "--type", "orders[].ref=uuid", "--null-value", "tab\there", "--null-value", "\U0001f600"]) == 0
    assert config.load_all(cfg)["odd"] == {"null_values": ["tab\there", "\U0001f600"], "types": {"orders[].ref": "uuid"}}
    assert set(config.load_all(cfg)) == {"cust", "odd"}
    capsys.readouterr()
    assert main(["profile", "list"]) == 0
    assert "[cust.types]" in capsys.readouterr().out

    # use: profile options apply; verify infers --unordered from shuffle_rows
    rep = tmp_path / "r.json"
    assert main(["anonymize", str(src), str(dst), "--profile", "cust", "--report", str(rep)]) == 0
    rows = read_csv(dst)
    assert all(re.fullmatch(r"K='\d{3}", r["code"]) for r in rows) and "secret" not in rows[0]
    assert sorted(r["region"] for r in rows) == ["east", "east", "west"]
    report = json.loads(rep.read_text())
    assert report["profile"] == "cust" and report["options"]["drop"] == ["secret"] and report["rows_shuffled"]
    assert main(["verify", str(src), str(dst), "--profile", "cust"]) == 0
    assert main(["inspect", str(src), "--profile", "cust"]) == 0
    assert main(["anonymize", str(src), str(dst), "--profile", "nope"]) == 1

    # command line goes on top: type override for one column, extra drop
    assert main(["anonymize", str(src), str(dst), "--profile", "cust", "--type", "code=regex:Z[0-9]{4}", "--drop", "who"]) == 0
    rows = read_csv(dst)
    assert all(re.fullmatch("Z[0-9]{4}", r["code"]) for r in rows)
    assert "who" not in rows[0] and "secret" not in rows[0]

    # lookup order: ./lookalike.toml beats the user file, --config and the env var beat both
    (tmp_path / "lookalike.toml").write_text('[cust]\ndrop = ["who"]\n')
    assert main(["anonymize", str(src), str(dst), "--profile", "cust"]) == 0
    assert "secret" in read_csv(dst)[0] and "who" not in read_csv(dst)[0]
    assert main(["anonymize", str(src), str(dst), "--profile", "cust", "--config", str(cfg)]) == 0
    assert "secret" not in read_csv(dst)[0]
    monkeypatch.setenv("LOOKALIKE_CONFIG", str(cfg))
    assert main(["anonymize", str(src), str(dst), "--profile", "odd"]) == 0
    monkeypatch.setenv("LOOKALIKE_CONFIG", str(tmp_path / "missing.toml"))
    assert main(["anonymize", str(src), str(dst), "--profile", "odd"]) == 1
    monkeypatch.delenv("LOOKALIKE_CONFIG")

    # null handling: profile's no_null_tokens applies; --null-value on the command line replaces it
    nsrc = tmp_path / "n.csv"
    nsrc.write_text("c,d\nNA,1\nUS,2\nDE,3\n")
    hand = tmp_path / "hand.toml"
    hand.write_text("# mine\n[n]\nno_null_tokens = true\n")
    assert main(["anonymize", str(nsrc), str(dst), "--profile", "n", "--config", str(hand)]) == 0
    assert "NA" not in {r["c"] for r in read_csv(dst)}
    assert main(["anonymize", str(nsrc), str(dst), "--profile", "n", "--config", str(hand), "--null-value", "NA"]) == 0
    assert read_csv(dst)[0]["c"] == "NA"
    # saving into a hand-written file keeps its text
    assert main(["profile", "save", "m", "--config", str(hand), "--locale", "de_DE"]) == 0
    assert hand.read_text().startswith("# mine\n[n]\nno_null_tokens = true\n\n[m]\n")

    # bad files are refused, and a failed save leaves the file alone
    for bad in ['[p]\nkeeep = ["a"]\n', '[p]\nkeep = "a"\n', "[p]\nseed = 1\n", "[p]\n[p.types]\na = 1\n", "x = 1\n", "[p\n", '[p]\nformat = "xml"\n']:
        b = tmp_path / "bad.toml"
        b.write_text(bad)
        assert main(["anonymize", str(src), str(dst), "--profile", "p", "--config", str(b)]) == 1, bad
    b.write_text("[p\n")
    assert main(["profile", "save", "q", "--drop", "x", "--config", str(b)]) == 1
    assert b.read_text() == "[p\n"


def test_brotli_parquet_never_reaches_a_vulnerable_decoder(monkeypatch):
    import base64
    import io

    import pyarrow as pa
    import pyarrow.parquet as pq
    import pyarrow.parquet.encryption as pe

    from lookalike.io import loads

    table, rows = pa.table({"a": [1, 2], "b": ["x", "y"]}), [{"a": 1, "b": "x"}, {"a": 2, "b": "y"}]

    def parquet(**how) -> bytes:
        out = io.BytesIO()
        pq.write_table(table, out, **how)
        return out.getvalue()

    snappy, brotli = parquet(), parquet(compression={"a": "SNAPPY", "b": "BROTLI"})
    decoded = []
    monkeypatch.setattr(pq, "read_table", lambda *a, real=pq.read_table: decoded.append(1) or real(*a))
    for version, safe in {
        "26.0.1": True, "26.1.0": True, "27.0.0": True,
        "23.0.1": False, "25.0.1": False, "26.0.0": False, "26.0.1.dev0": False, "26.0.1rc1": False, "27.0.0.dev12": False,
    }.items():  # fmt: skip
        monkeypatch.setattr(pa, "__version__", version)
        assert loads(snappy, "parquet").records == rows
        decoded.clear()
        if safe:
            assert loads(brotli, "parquet").records == rows and decoded
        else:
            with pytest.raises(ValueError, match="x.parquet: is compressed with Brotli.*CVE-2026-111497"):
                loads(brotli, "parquet", name="x.parquet")
            assert not decoded, version
    with pytest.raises(ValueError, match="not a readable Parquet file"):
        loads(b"PAR1 not really PAR1", "parquet")

    # with encrypted columns: an error, where pyarrow would end the process when asked about them
    class Kms(pe.KmsClient):
        def __init__(self, _):
            super().__init__()

        def wrap_key(self, key, _):
            return base64.b64encode(key)

    out = io.BytesIO()
    how = pe.EncryptionConfiguration(footer_key="f", column_keys={"c": ["b"]}, plaintext_footer=True)
    keys = pe.CryptoFactory(Kms).file_encryption_properties(pe.KmsConnectionConfig(), how)
    pq.write_table(table, out, encryption_properties=keys)
    with pytest.raises(ValueError, match="encrypted columns cannot be read"):
        loads(out.getvalue(), "parquet")


def test_a_config_file_nobody_named_cannot_run_commands(tmp_path, monkeypatch, capsys):
    """./lookalike.toml may have come with the data."""
    data, user, ran = tmp_path / "data", tmp_path / "xdg" / "lookalike" / "config.toml", tmp_path / "ran"
    data.mkdir()
    monkeypatch.chdir(data)
    monkeypatch.delenv("LOOKALIKE_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    monkeypatch.setenv("LK_PW", "pw")
    (data / "in.csv").write_text("id,who\n1,Ann Smith\n2,Bob Jones\n")
    script = tmp_path / "say.py"
    script.write_text(f"open({str(ran)!r}, 'w').close(); print('pw')")
    command = f'cmd:"{sys.executable}" "{script}"'

    def run(cmd: str, *more: str) -> tuple[int, bool, str]:
        """(exit status, whether the command ran, what was printed)"""
        ran.unlink(missing_ok=True)
        capsys.readouterr()
        rc = main([cmd, "in.csv", *([] if cmd == "inspect" else ["out.csv"]), "--profile", "p", *more])
        return rc, ran.exists(), capsys.readouterr().err

    # the user's own file may name a command, and so may a file the user names
    assert main(["profile", "save", "p", "--passphrase", command]) == 0 and user.is_file()
    assert "--config" not in capsys.readouterr().err
    assert run("anonymize")[:2] == (0, True)
    assert main(["profile", "save", "p", "--passphrase", command, "--config", "lookalike.toml"]) == 0
    assert "--profile p --config lookalike.toml" in capsys.readouterr().err
    assert main(["profile", "save", "p", "--drop", "who", "--config", "my own.toml"]) == 0
    assert "--profile p --config 'my own.toml'" in capsys.readouterr().err
    for cmd in ("anonymize", "verify", "inspect"):
        rc, did, err = run(cmd)
        assert (rc, did) == (1, False) and "add --config lookalike.toml" in err and "say.py" not in err, cmd
        assert run(cmd, "--config", "lookalike.toml")[:2] == (0, True), cmd
    with monkeypatch.context() as m:
        m.setenv("LOOKALIKE_CONFIG", "lookalike.toml")
        assert run("anonymize")[:2] == (0, True)
    # nothing to refuse when the command line gives another reference in its place
    assert run("anonymize", "--passphrase", "env:LK_PW")[:2] == (0, False)
    # ... or gives a command itself
    assert run("anonymize", "--passphrase", command)[:2] == (0, True)
    # saving such a profile there says how to use it
    assert main(["profile", "save", "q", "--key", command]) == 0
    assert "--profile q --config lookalike.toml" in capsys.readouterr().err

    # every kind of secret, for the commands it applies to; other references are fine
    for key in ("passphrase", "key", "encrypt_passphrase", "encrypt_key"):
        (data / "lookalike.toml").write_text(f"[p]\n{key} = 'cmd:getpw x'\n")
        for cmd in ("anonymize", "verify"):
            rc, _, err = run(cmd)
            assert rc == 1 and f"{key} runs a command" in err
        assert (run("inspect")[0] == 1) == (not key.startswith("encrypt")), key
    (data / "lookalike.toml").write_text('[p]\npassphrase = "env:LK_PW"\n')
    assert run("anonymize")[0] == 0


def test_review_profiles(tmp_path, monkeypatch, capsys):
    from lookalike import config

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("LOOKALIKE_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    src, dst = tmp_path / "in.csv", tmp_path / "out.csv"
    src.write_text("id,email\n1,a@x.com\n2,b@x.com\n")
    cfg = tmp_path / "lookalike.toml"

    # a failed save must not damage the file (unencodable text from a raw byte argument)
    cfg.write_text("[keepme]\ndrop = [\"id\"]\n")
    assert main(["profile", "save", "new", "--keep", "\udcff"]) == 1
    assert cfg.read_text() == "[keepme]\ndrop = [\"id\"]\n" and len(list(tmp_path.glob("lookalike.toml*"))) == 1

    # a save keeps the file's permissions, leaves no temp file, and ignores a stray lookalike.toml.tmp
    cfg.chmod(0o600)
    stray = tmp_path / "lookalike.toml.tmp"
    stray.symlink_to(cfg)
    assert main(["profile", "save", "new", "--keep", "id"]) == 0
    assert not cfg.is_symlink() and stray.is_symlink()
    if os.name == "posix":  # Windows has no owner-only mode to keep
        assert cfg.stat().st_mode & 0o777 == 0o600
    assert set(config.load_all(cfg)) == {"keepme", "new"}
    stray.unlink()
    assert len(list(tmp_path.glob("lookalike.toml*"))) == 1

    # a command line type beats a profile wildcard covering the same column
    cfg.write_text('[p.types]\n"*" = "text"\n')
    capsys.readouterr()
    assert main(["inspect", str(src), "--profile", "p", "--type", "email=uuid"]) == 0
    assert re.search(r"^email\s+uuid", capsys.readouterr().out, re.M)

    # hand-written profile names that need quoting list as valid TOML
    cfg.write_text('["a.b"]\nkeep = ["id"]\n\n["日本 語".types]\nid = "int"\n', encoding="utf-8")
    capsys.readouterr()
    assert main(["profile", "list"]) == 0
    text = capsys.readouterr().out
    assert config._parse(text, cfg) == config.load_all(cfg)

    # --format on the command line replaces a bad one in the profile
    cfg.write_text('[p]\nformat = "xml"\n')
    assert main(["inspect", str(src), "--profile", "p"]) == 1
    assert main(["inspect", str(src), "--profile", "p", "--format", "csv"]) == 0


def test_street_suffixes_are_mostly_common_ones():
    import random
    from collections import Counter

    from lookalike.fake import _COMMON_SUFFIXES, Fakes

    f = Fakes(random.Random(3))
    last = Counter(f.GENERATORS["street"]("12 Oak St").split()[-1] for _ in range(400))
    # Faker appends "Apt. 123"/"Suite 123" to half of them; count the rest.
    words = {w: n for w, n in last.items() if not w.isdigit()}
    common = sum(n for w, n in words.items() if w in _COMMON_SUFFIXES)
    assert common / sum(words.values()) > 0.9
    assert last["Street"] > last["Highway"]
    full = Fakes(random.Random(3)).GENERATORS["address"]("34 W Chesnut Street, New York, NY 10021")
    assert "\n" not in full


def test_street_suffix_weighting_leaves_other_locales_alone():
    import random

    from lookalike.fake import Fakes

    from faker import Faker

    f = Fakes(random.Random(3), "de_DE")
    plain = Faker("de_DE")
    plain.random = random.Random(3)
    assert [f.GENERATORS["street"]("Hauptstr. 5") for _ in range(20)] == [
        plain.street_address() for _ in range(20)
    ]


def test_review_street_suffix_pool_may_be_a_mapping():
    # en_PH keeps street_suffixes as an OrderedDict; the rare branch indexed it.
    import random

    from lookalike.fake import Fakes

    f = Fakes(random.Random(3), "en_PH")
    assert all(f.GENERATORS["street"]("12 Oak St") for _ in range(1000))
