"""Compressed, encrypted and archived input; secret references."""

import base64
import bz2
import gzip
import io
import json
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from lookalike import layers, secretref
from lookalike.cli import main
from lookalike.core import make_plans
from lookalike.layers import kind_of, peel, unencrypted_name

CSV = (
    "id,name,email,plan\n"
    "1,Ann Smith,ann.smith@acme.com,gold\n"
    "2,Bob Jones,bob.jones@acme.com,basic\n"
    "3,Ann Smith,ann.smith@acme.com,gold\n"
    "4,Cara Kim,cara.kim@acme.com,basic\n"
).encode()
JSON = json.dumps([{"who": "Dev Okafor", "mail": "dev@acme.com"}, {"who": "Eli Nguyen", "mail": "eli@acme.com"}]).encode()
JSONL = b'{"who": "Fay Garcia", "mail": "fay@acme.com"}\n{"who": "Gus Jones", "mail": "gus@acme.com"}\n'
ORIGINALS = [b"acme.com", b"Ann Smith", b"Dev Okafor", b"Fay Garcia"]


def make_zip(members: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def read_zip(data: bytes) -> dict:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return {i.filename: zf.read(i) for i in zf.infolist() if not i.is_dir()}


def make_tar(members: dict, links: dict | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        d = tarfile.TarInfo("data")
        d.type, d.uname = tarfile.DIRTYPE, "alice"
        tf.addfile(d)
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.uname, info.uid = len(data), "alice", 501
            tf.addfile(info, io.BytesIO(data))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tf.addfile(info)
    return buf.getvalue()


def no_originals(blob: bytes) -> bool:
    return not any(o in blob for o in ORIGINALS)


def leftovers(tmp_path) -> list:
    return [p for p in tmp_path.rglob("*") if "unverified" in p.name]


def test_names_say_how_a_file_is_read():
    base, stack, implied = peel("dir.d/orders.CSV.gz.GPG")
    assert (base, [x.kind for x in stack], [x.suffix for x in stack], implied) == (
        "dir.d/orders.CSV", ["gpg", "gz"], [".GPG", ".gz"], None,
    )  # fmt: skip
    assert peel("x.tgz")[0::2] == ("x", "tar") and peel("x.tgz")[1][0].kind == "gz"
    assert peel("a.tar.xz.asc")[1][0].armor and kind_of("a.tar", None) == "tar"
    assert peel(".gz") == (".gz", [], None) and peel("noext") == ("noext", [], None)
    assert kind_of("a/b.json", None) == "json" and kind_of("a.b/readme", None) is None
    assert kind_of("data", None, "csv") == "csv" and kind_of("x.zip", None, "csv") == "zip"
    assert unencrypted_name("sub/a.csv.gz.gpg") == "sub/a.csv.gz" and unencrypted_name("a.csv") == "a.csv"


@pytest.mark.parametrize("ext, unpack", [(".gz", gzip.decompress), (".bz2", bz2.decompress), (".xz", lzma.decompress)])
def test_compressed_file_round_trip(tmp_path, ext, unpack):
    pack = {".gz": gzip.compress, ".bz2": bz2.compress, ".xz": lzma.compress}[ext]
    src, dst = tmp_path / f"in.csv{ext}", tmp_path / f"out.csv{ext}"
    src.write_bytes(pack(CSV))
    assert main(["anonymize", str(src), str(dst), "--report", str(tmp_path / "r.json")]) == 0
    out = unpack(dst.read_bytes())
    assert out.startswith(b"id,name,email,plan\n") and out.count(b"\n") == 5 and no_originals(out)
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["passed"] and "files" not in report and report["columns"]["email"]["distinct_out"] == 3
    assert main(["verify", str(src), str(dst)]) == 0
    assert main(["inspect", str(src)]) == 0


def test_output_name_decides_the_output_layers(tmp_path):
    src = tmp_path / "in.csv.gz"
    src.write_bytes(gzip.compress(CSV))
    plain, packed = tmp_path / "out.csv", tmp_path / "out.csv.xz"
    assert main(["anonymize", str(src), str(plain)]) == 0 and plain.read_bytes().startswith(b"id,name")
    assert main(["anonymize", str(src), str(packed)]) == 0
    assert lzma.decompress(packed.read_bytes()).startswith(b"id,name")
    assert main(["verify", str(src), str(packed)]) == 0 and main(["verify", str(src), str(src)]) == 2
    # the gzip header carries neither a time nor the original file name
    gz = tmp_path / "out.csv.gz"
    assert main(["anonymize", str(src), str(gz)]) == 0 and gz.read_bytes()[3:8] == b"\0" * 5
    # an archive cannot become a plain file or the other way round, and .gpg needs a key
    assert main(["anonymize", str(src), str(tmp_path / "out.zip")]) == 1
    assert main(["anonymize", str(src), str(tmp_path / "out.csv.gpg")]) == 1
    assert main(["anonymize", str(src), str(tmp_path)]) == 1
    # a name that says nothing still needs --format
    odd = tmp_path / "export.gz"
    odd.write_bytes(gzip.compress(CSV))
    assert main(["anonymize", str(odd), str(tmp_path / "o1.gz")]) == 1
    assert main(["anonymize", str(odd), str(tmp_path / "o1.gz"), "--format", "csv"]) == 0
    assert main(["verify", str(odd), str(tmp_path / "o1.gz"), "--format", "csv"]) == 0
    assert not leftovers(tmp_path)


def test_zip_archive(tmp_path, capsys):
    src, dst, rep = tmp_path / "in.zip", tmp_path / "out.zip", tmp_path / "r.json"
    inner = make_zip({"c.jsonl": JSONL})
    src.write_bytes(make_zip({
        "a.csv": CSV, "sub/": b"", "sub/b.json.gz": gzip.compress(JSON), "notes.txt": b"hello", "deep/inner.zip": inner,
    }))  # fmt: skip
    # a member that is not data stops the run, and nothing is written
    assert main(["anonymize", str(src), str(dst)]) == 1
    assert "notes.txt" in capsys.readouterr().err and not dst.exists() and not leftovers(tmp_path)
    assert main(["anonymize", str(src), str(dst), "--copy", "*.txt", "--report", str(rep)]) == 0
    out = read_zip(dst.read_bytes())
    assert list(out) == ["a.csv", "sub/b.json.gz", "notes.txt", "deep/inner.zip"]
    assert out["notes.txt"] == b"hello"
    texts = [out["a.csv"], gzip.decompress(out["sub/b.json.gz"]), read_zip(out["deep/inner.zip"])["c.jsonl"]]
    assert all(no_originals(t) for t in texts)
    assert texts[0].count(b"\n") == 5 and len(json.loads(texts[1])) == 2 and texts[2].count(b"\n") == 2
    report = json.loads(rep.read_text())
    assert report["passed"] and report["records"] == 8 and report["copied"] == ["notes.txt"]
    assert list(report["files"]) == ["a.csv", "sub/b.json.gz", "deep/inner.zip/c.jsonl"]
    assert report["files"]["a.csv"]["columns"]["email"]["passed"] and report["options"]["copy"] == ["*.txt"]
    assert "acme" not in rep.read_text()

    assert main(["verify", str(src), str(dst), "--copy", "*.txt"]) == 0
    assert main(["verify", str(src), str(dst)]) == 1  # notes.txt is unaccounted for
    capsys.readouterr()
    assert main(["inspect", str(src)]) == 0
    shown = capsys.readouterr().out
    assert "== deep/inner.zip/c.jsonl ==" in shown and "needs --copy or --skip" in shown and "acme" not in shown

    # skipping instead leaves the member out; a path pattern works as well as a file name
    assert main(["anonymize", str(src), str(dst), "--skip", "notes.*", "--skip", "deep/*"]) == 0
    assert list(read_zip(dst.read_bytes())) == ["a.csv", "sub/b.json.gz"]
    assert main(["verify", str(src), str(dst), "--skip", "notes.*", "--skip", "deep/*"]) == 0

    # the verifier notices a member put back, changed or gone missing
    for change in ({"a.csv": CSV}, {"notes.txt": b"HELLO"}, {"sub/b.json.gz": None}, {"extra.csv": CSV}):
        assert main(["anonymize", str(src), str(dst), "--copy", "*.txt"]) == 0
        members = {**read_zip(dst.read_bytes()), **change}
        dst.write_bytes(make_zip({k: v for k, v in members.items() if v is not None}))
        assert main(["verify", str(src), str(dst), "--copy", "*.txt"]) == 2, change


def test_tar_archive(tmp_path, capsys):
    src, dst = tmp_path / "in.tgz", tmp_path / "out.tar.gz"
    src.write_bytes(gzip.compress(make_tar({"data/a.csv": CSV, "data/b.json.bz2": bz2.compress(JSON)}, {"data/l": "a.csv"})))
    assert main(["anonymize", str(src), str(dst)]) == 1
    assert "symbolic link" in capsys.readouterr().err and not dst.exists()
    assert main(["anonymize", str(src), str(dst), "--skip", "l"]) == 0
    with tarfile.open(fileobj=io.BytesIO(dst.read_bytes())) as tf:
        infos = tf.getmembers()
        assert [m.name for m in infos] == ["data", "data/a.csv", "data/b.json.bz2"] and infos[0].isdir()
        assert all(m.uname == "" and m.uid == 0 for m in infos)  # the owner's name is not carried over
        assert no_originals(tf.extractfile("data/a.csv").read())
        assert no_originals(bz2.decompress(tf.extractfile("data/b.json.bz2").read()))
    assert main(["verify", str(src), str(dst), "--skip", "l"]) == 0
    # a .tgz stays a .tgz; a tar cannot be written as a zip
    assert main(["anonymize", str(src), str(tmp_path / "o.tgz"), "--skip", "l"]) == 0
    assert main(["anonymize", str(src), str(tmp_path / "o.zip"), "--skip", "l"]) == 1


def test_directory(tmp_path, capsys):
    src, dst = tmp_path / "in", tmp_path / "out"
    (src / "sub" / "empty").mkdir(parents=True)
    (src / "a.csv").write_bytes(CSV)
    (src / "sub" / "b.jsonl.xz").write_bytes(lzma.compress(JSONL))
    (src / "sub" / "bundle.zip").write_bytes(make_zip({"c.json": JSON}))
    (src / "README.md").write_bytes(b"# readme")
    assert main(["anonymize", str(src), str(dst)]) == 1  # README.md
    assert not dst.exists() and not leftovers(tmp_path)
    assert main(["anonymize", str(src), str(dst), "--copy", "README.md"]) == 0
    found = sorted(p.relative_to(dst).as_posix() for p in dst.rglob("*") if p.is_file())
    assert found == ["README.md", "a.csv", "sub/b.jsonl.xz", "sub/bundle.zip"]
    assert (dst / "README.md").read_bytes() == b"# readme"
    assert no_originals((dst / "a.csv").read_bytes())
    assert no_originals(lzma.decompress((dst / "sub" / "b.jsonl.xz").read_bytes()))
    assert no_originals(read_zip((dst / "sub" / "bundle.zip").read_bytes())["c.json"])
    assert main(["verify", str(src), str(dst), "--copy", "README.md"]) == 0
    capsys.readouterr()
    assert main(["inspect", str(src), "--copy", "README.md"]) == 0
    assert "== sub/bundle.zip/c.json ==" in capsys.readouterr().out
    # an existing output directory is never written into; nor one inside the input
    assert main(["anonymize", str(src), str(dst), "--copy", "README.md"]) == 1
    assert main(["anonymize", str(src), str(src / "out"), "--copy", "README.md"]) == 1
    (dst / "a.csv").write_bytes(CSV)
    assert main(["verify", str(src), str(dst), "--copy", "README.md"]) == 2
    if os.name != "nt":
        (src / "link.csv").symlink_to(src / "a.csv")
        (src / "linkdir").symlink_to(src / "sub")
        assert main(["anonymize", str(src), str(tmp_path / "o2"), "--copy", "README.md"]) == 1
        assert main(["anonymize", str(src), str(tmp_path / "o2"), "--copy", "README.md", "--skip", "link*"]) == 0
        assert not (tmp_path / "o2" / "linkdir").exists() and not (tmp_path / "o2" / "link.csv").exists()
    assert not leftovers(tmp_path)


def test_all_or_nothing_when_one_member_fails_verification(tmp_path, monkeypatch):
    real = layers.anonymize

    def leaky(recs, opts):  # anonymizes everything except records that have a "who" field
        return (recs, make_plans(recs, opts), None) if recs and "who" in recs[0] else real(recs, opts)

    monkeypatch.setattr(layers, "anonymize", leaky)
    staged = []
    real_stage = layers.stage_file
    monkeypatch.setattr(layers, "stage_file", lambda dst: staged.append(dst) or real_stage(dst))
    src = tmp_path / "in.zip"
    src.write_bytes(make_zip({"a.csv": CSV, "b.json": JSON}))
    assert main(["anonymize", str(src), str(tmp_path / "out.zip"), "--report", str(tmp_path / "r.json")]) == 2
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["files"]["a.csv"]["passed"] and not report["files"]["b.json"]["passed"] and not report["passed"]
    assert not staged  # the failing content never reached the disk, not even as a temporary file
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / "a.csv").write_bytes(CSV)
    (folder / "b.json").write_bytes(JSON)
    assert main(["anonymize", str(folder), str(tmp_path / "out")]) == 2
    assert not (tmp_path / "out.zip").exists() and not (tmp_path / "out").exists() and not leftovers(tmp_path)


def test_hostile_archives_and_limits(tmp_path, capsys):
    def refused(data: bytes, name="in.zip", *more) -> str:
        src = tmp_path / name
        src.write_bytes(data)
        assert main(["anonymize", str(src), str(tmp_path / ("out" + name[2:])), *more]) == 1
        assert not (tmp_path / ("out" + name[2:])).exists() and not leftovers(tmp_path)
        return capsys.readouterr().err

    assert "outside the archive" in refused(make_zip({"../evil.csv": CSV}))
    assert "outside the archive" in refused(make_zip({"/abs.csv": CSV}))
    assert "outside the archive" in refused(make_tar({"data/../../x.csv": CSV}), "in.tar")
    assert "both be written" in refused(twice())
    assert "not a readable zip" in refused(b"PK\x03\x04 this is not a zip")
    assert "--skip '._*'" in refused(make_zip({"a.csv": CSV, "._a.csv": b"\0\5\x16\7"}))
    assert "--skip '._*'" in refused(make_zip({"a.csv": CSV, "__MACOSX/a.csv": b"\0\5\x16\7"}))
    said = refused(b"plain text", "in.csv.gz")
    assert "not valid gz data" in said and "pl" not in said.split("in.csv.gz: ")[1]  # no bytes of the file quoted
    assert "both be written" in refused(make_zip({"./a.csv": CSV, "a.csv": CSV}))
    assert "not valid UTF-8" in refused(b"\xff\xfe\x00a,b", "in.csv")
    # decompression is capped: a megabyte-and-a-bit of zeros does not fit in --max-size 1
    bomb = b"a\n" + b"0\n" * 600_000
    assert "1 MiB that --max-size allows" in refused(gzip.compress(bomb), "in.csv.gz", "--max-size", "1")
    assert "--max-size allows" in refused(make_zip({"a.csv": bomb}), "in.zip", "--max-size", "1")
    assert "--max-size allows" in refused(bomb, "in.csv", "--max-size", "1")
    # ... and nesting does not multiply the allowance: five members of 300 kB each are over it together
    part = gzip.compress(b"a\n" + b"0\n" * 150_000)
    assert "--max-size allows" in refused(make_zip({f"{i}.csv.gz": part for i in range(5)}), "in.zip", "--max-size", "1")
    nested = make_zip({"a.csv": CSV})
    for _ in range(layers.MAX_DEPTH):
        nested = make_zip({"n.zip": nested})
    assert "nested more than" in refused(nested)
    # zip's own password protection is not something we can read
    flagged = bytearray(make_zip({"a.csv": CSV, "b.csv": CSV}))
    for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        flagged[flagged.index(sig) + at] |= 1
    assert "zip password protection" in refused(bytes(flagged))
    src = tmp_path / "in.zip"
    assert main(["anonymize", str(src), str(tmp_path / "ok.zip"), "--skip", "a.csv"]) == 0
    assert list(read_zip((tmp_path / "ok.zip").read_bytes())) == ["b.csv"]
    # a damaged member can be skipped too: it is not opened before the pattern is consulted
    damaged = bytearray(make_zip({"bad.csv": CSV * 50, "good.csv": CSV}))
    damaged[40] ^= 0xFF
    assert "not a readable zip" in refused(bytes(damaged))
    assert main(["anonymize", str(src), str(tmp_path / "ok2.zip"), "--skip", "bad.csv"]) == 0
    assert list(read_zip((tmp_path / "ok2.zip").read_bytes())) == ["good.csv"]


def test_review_findings_without_gpg(tmp_path, capsys, monkeypatch):
    # a .tsv keeps its tab rule when it is wrapped: this header would otherwise sniff as pipe-separated
    src, dst = tmp_path / "in.tsv.gz", tmp_path / "out.tsv.gz"
    src.write_bytes(gzip.compress(b"a\tb|c|d\n1\tx|y|z\n2\tp|q|r\n"))
    assert main(["anonymize", str(src), str(dst)]) == 0
    assert gzip.decompress(dst.read_bytes()).splitlines()[0] == b"a\tb|c|d"
    assert main(["inspect", str(src)]) == 0
    assert capsys.readouterr().out.splitlines()[2].startswith("b|c|d")

    # the staging file has a name of its own: a file that happens to be called *.unverified is left alone
    plain, out = tmp_path / "in.csv", tmp_path / "out.csv"
    plain.write_bytes(CSV)
    mine = tmp_path / "out.csv.unverified"
    mine.write_text("mine")
    assert main(["anonymize", str(plain), str(out)]) == 0 and mine.read_text() == "mine"
    mine.unlink()

    # a report that cannot be written, or that would land in the input or output, stops the run first
    before = out.read_bytes()
    for report in (tmp_path / "no" / "such" / "r.json", tmp_path / "folder" / "a.csv", tmp_path / "outdir" / "r.json"):
        (tmp_path / "folder").mkdir(exist_ok=True)
        (tmp_path / "folder" / "a.csv").write_bytes(CSV)
        target = out if "no" in report.parts else tmp_path / "outdir"
        source = plain if "no" in report.parts else tmp_path / "folder"
        assert main(["anonymize", str(source), str(target), "--report", str(report)]) == 1
    assert out.read_bytes() == before and (tmp_path / "folder" / "a.csv").read_bytes() == CSV
    assert not (tmp_path / "outdir").exists()

    # two reports never share a key
    files = {}
    layers._put(files, "a.csv", {"passed": False})
    layers._put(files, "a.csv", {"passed": True})
    assert files == {"a.csv": {"passed": False}, "a.csv (2)": {"passed": True}}

    # what a secret command prints on stderr is not repeated, and a bad Conjur token is not quoted
    script = tmp_path / "leak.py"
    script.write_text("import sys; sys.stderr.write('s3cret-on-stderr'); sys.exit(2)")
    with pytest.raises(secretref.SecretError) as e:
        secretref.resolve(f'cmd:"{sys.executable}" "{script}"', "--key")
    assert "exit status 2" in str(e.value) and "s3cret" not in str(e.value)
    spaced = tmp_path / "args.py"
    spaced.write_text("import sys; print(len(sys.argv), sys.argv[1])")
    assert secretref.resolve(f'cmd:"{sys.executable}" "{spaced}" --label="team gpg"', "--key").split() == [
        b"2", b"--label=team", b"gpg",
    ]  # fmt: skip
    token = tmp_path / "token"
    token.write_bytes(b"dG9rZW4tbGluZS1vbmU=\ninjected: header")
    for k, v in {"CONJUR_APPLIANCE_URL": "http://127.0.0.1:9", "CONJUR_ACCOUNT": "a", "CONJUR_AUTHN_TOKEN_FILE": str(token)}.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(secretref.SecretError) as e:
        secretref.resolve("conjur:x", "--key")
    assert "dG9rZW4" not in str(e.value) and "injected" not in str(e.value)

    # a profile written by hand with the secret itself in it is refused, and not echoed
    cfg = tmp_path / "lookalike.toml"
    cfg.write_text('[p]\npassphrase = "hunter2-literal"\n')
    capsys.readouterr()
    assert main(["profile", "list", "--config", str(cfg)]) == 1
    assert main(["anonymize", str(plain), str(out), "--config", str(cfg), "--profile", "p"]) == 1
    shown = capsys.readouterr()
    assert "hunter2" not in shown.out + shown.err and "a reference" in shown.err

    # a part of the input directory that cannot be read stops the run instead of being passed over
    if os.name != "nt" and os.geteuid() != 0:
        locked = tmp_path / "folder" / "private"
        locked.mkdir()
        (locked / "b.csv").write_bytes(CSV)
        locked.chmod(0)
        try:
            assert main(["anonymize", str(tmp_path / "folder"), str(tmp_path / "o3")]) == 1
            assert "cannot be read" in capsys.readouterr().err and not (tmp_path / "o3").exists()
        finally:
            locked.chmod(0o700)


def test_second_review_findings_without_gpg(tmp_path, capsys, monkeypatch):
    def refused(data: bytes, name: str = "in.zip", *more) -> str:
        (tmp_path / name).write_bytes(data)
        assert main(["anonymize", str(tmp_path / name), str(tmp_path / ("out" + name[2:])), *more]) == 1
        assert not (tmp_path / ("out" + name[2:])).exists() and not leftovers(tmp_path)
        return capsys.readouterr().err

    # a file and a directory entry on one path; a listed directory twice is fine
    assert "both be written as a.csv" in refused(make_zip({"a.csv": CSV, "a.csv/": b""}))
    (tmp_path / "dirs.zip").write_bytes(make_zip({"d/": b"", "d/a.csv": CSV, "./d/": b""}))
    assert main(["anonymize", str(tmp_path / "dirs.zip"), str(tmp_path / "dirs-out.zip")]) == 0
    # entries are counted as well as bytes, across nested archives
    monkeypatch.setattr(layers, "MAX_MEMBERS", 3)
    assert "more than 3 archive members" in refused(make_zip({"n.zip": make_zip({"a.csv": CSV, "b.csv": CSV}), "c.csv": CSV}))
    monkeypatch.undo()
    # the size limit holds for what is actually read, not for what the file system says the size is
    if os.path.exists("/dev/zero"):
        out = tmp_path / "zero.csv"
        assert main(["anonymize", "/dev/zero", str(out), "--format", "jsonl", "--max-size", "1"]) == 1
        assert "--max-size allows" in capsys.readouterr().err and not out.exists()
        # a CSV reader gives up sooner still, on a cell that never ends; and with no --max-size, a
        # line that never ends stops where no more of it may be held
        assert main(["anonymize", "/dev/zero", str(out), "--format", "csv", "--max-size", "1"]) == 1
        err = capsys.readouterr().err
        assert ("field limit" in err or "NUL" in err) and not out.exists()  # (Python 3.10 refuses the zero bytes themselves)
        monkeypatch.setattr(layers, "DEFAULT_MAX_BYTES", 1 << 20)
        monkeypatch.setattr("lookalike.cli.DEFAULT_MAX_BYTES", 1 << 20)
        assert main(["anonymize", "/dev/zero", str(out), "--format", "jsonl"]) == 1
        assert "a line longer than" in capsys.readouterr().err and not out.exists() and not leftovers(tmp_path)
        monkeypatch.undo()

    # a report path that is a hard link to an original: the report takes the name, the original is untouched
    folder = tmp_path / "folder"
    folder.mkdir()
    (folder / "a.csv").write_bytes(CSV)
    report = tmp_path / "r.json"
    os.link(folder / "a.csv", report)
    assert main(["anonymize", str(folder), str(tmp_path / "outdir"), "--report", str(report)]) == 0
    assert (folder / "a.csv").read_bytes() == CSV and json.loads(report.read_text())["passed"]
    assert main(["verify", str(folder), str(tmp_path / "outdir"), "--report", str(report)]) == 0
    assert json.loads(report.read_text())["passed"] and not leftovers(tmp_path)
    # output is created the ordinary way: its permissions are those of any new file or directory
    if os.name == "posix":
        probe = tmp_path / "probe"
        probe.touch()
        (tmp_path / "probe.d").mkdir()
        assert (tmp_path / "outdir" / "a.csv").stat().st_mode == probe.stat().st_mode
        assert (tmp_path / "outdir").stat().st_mode == (tmp_path / "probe.d").stat().st_mode
        assert (tmp_path / "dirs-out.zip").stat().st_mode == probe.stat().st_mode

    # references that cannot name anything are refused where they are written, not when first used
    assert secretref.valid("env:X") and secretref.valid("aws-sm:team/gpg#field") and secretref.valid("cmd:pass show x")
    for bad in ("cmd:   ", "cmd:'unbalanced", "aws-sm:#field", "env: ", "hunter2", "vault:x", None):
        assert not secretref.valid(bad)
    cfg = tmp_path / "lookalike.toml"
    cfg.write_text('[p]\npassphrase = "cmd:   "\n')
    assert main(["profile", "list", "--config", str(cfg)]) == 1
    # a passphrase that would cut short the line gpg reads it from
    pw = tmp_path / "pw"
    pw.write_bytes(b"ab\x1acd\n")
    with pytest.raises(secretref.SecretError, match="single non-empty line"):
        secretref.passphrase(f"file:{pw}", "--passphrase")


def test_gpg_errors_never_repeat_what_gpg_printed(tmp_path):
    from lookalike.gpg import Gpg, GpgError, _Result, path_for

    r = _Result(2, b"", [["ERROR", "pkdecrypt_failed", "67108875"], ["FAILURE", "gpg-exit", "33554433"]],
                "gpg: invalid armor header: SECRET LINE OF DATA")  # fmt: skip
    assert r.said() == "gpg exit status 2 (pkdecrypt_failed: bad passphrase)"
    assert _Result(2, b"", [["ERROR", "symkey_decrypt.maybe_error", "11_BAD_PASSPHRASE"]], "").codes() == [
        ("symkey_decrypt.maybe_error", 11)
    ]
    # GnuPG 2.4 exits 2 after opening a message that also has a hidden recipient (transcript from 2.4.4):
    # accepted; the same exit with any other error reported, without a hidden recipient, or with part
    # of the plaintext missing, is not.
    ok = [["ENC_TO", "4127ADA71898A9AD", "18", "0"], ["ENC_TO", "0000000000000000", "18", "0"],
          ["DECRYPTION_KEY", "29" * 20, "08" * 20, "-"], ["NO_SECKEY", "0000000000000000"], ["BEGIN_DECRYPTION"],
          ["PLAINTEXT_LENGTH", "8"], ["DECRYPTION_OKAY"], ["GOODMDC"], ["FAILURE", "gpg-exit", "33554433"]]  # fmt: skip
    assert Gpg._opened(_Result(2, b"a,b\n1,2\n", ok, ""))
    assert Gpg._opened(_Result(0, b"a,b\n1,2\n", ok[:-1], ""))
    assert not Gpg._opened(_Result(2, b"a,b\n1,2\n", ok[:1] + ok[2:], ""))
    assert not Gpg._opened(_Result(2, b"a,b\n1,2\n", ok + [["ERROR", "proc_pkt.plaintext", "33554433"]], ""))
    assert not Gpg._opened(_Result(2, b"a,b\n", ok, ""))
    assert not Gpg._opened(_Result(0, b"a,b\n1,2\n", ok[:-1], "", fed=False))
    assert not Gpg._opened(_Result(0, b"a,b\n1,2\n", [x for x in ok[:-1] if x != ["GOODMDC"]], ""))
    if os.name != "posix":
        return
    assert path_for("/usr/bin/gpg", tmp_path) == str(tmp_path)
    # A stand-in gpg that reads one byte, prints something and reports success:
    # output from a run that did not take all of its input is not accepted.
    fake = tmp_path / "gpg"
    fake.write_text(f"#!{sys.executable}\nimport os, sys\nos.read(0, 1)\nos.close(0)\nsys.stdout.write('ciphertext')\n")
    fake.chmod(0o755)
    g = Gpg.__new__(Gpg)
    g.exe, g.version, g._scratch, g._homes, g._n, g._agents = str(fake), (2, 4, 0), None, [], 0, {tmp_path}
    try:
        with pytest.raises(GpgError, match="stopped reading before the end"):
            g.encrypt(b"x" * (8 << 20), tmp_path, recipients=["F" * 40])
    finally:
        g.close()


def twice() -> bytes:
    """A zip that holds the same member name twice."""
    import warnings

    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.csv", CSV)
            zf.writestr("a.csv", CSV)
    return buf.getvalue()


# --------------------------------------------------------------------------
# secret references


def test_secret_references(tmp_path, monkeypatch):
    monkeypatch.setenv("LK_PW", "from env")
    assert secretref.passphrase("env:LK_PW", "--passphrase") == b"from env"
    f = tmp_path / "pw.txt"
    f.write_bytes(b"from file\r\n")
    assert secretref.passphrase(f"file:{f}", "--passphrase") == b"from file"
    assert secretref.resolve(f"file:{f}", "--key") == b"from file\r\n"  # a key is used as it is
    script = tmp_path / "say.py"
    script.write_text("import sys; sys.stdout.write('from cmd\\n'); sys.exit(int(sys.argv[1]))")
    assert secretref.passphrase(f'cmd:"{sys.executable}" "{script}" 0', "--passphrase") == b"from cmd"

    for bad, why in {
        "hunter2": "not the secret itself",
        "pass:word": "not the secret itself",
        "env:": "not the secret itself",
        "env:LK_MISSING": "LK_MISSING is not set",
        f"file:{tmp_path / 'nope'}": "cannot read",
        f'cmd:"{sys.executable}" "{script}" 3': "exit status 3",
        "cmd:lookalike-no-such-program x": "command not found",
    }.items():
        with pytest.raises(secretref.SecretError, match=why):
            secretref.passphrase(bad, "--passphrase")
    f.write_bytes(b"two\nlines\n")
    with pytest.raises(secretref.SecretError, match="single non-empty line"):
        secretref.passphrase(f"file:{f}", "--passphrase")
    f.write_bytes(b"")
    with pytest.raises(secretref.SecretError, match="is empty"):
        secretref.resolve(f"file:{f}", "--key")
    # the command line refuses a literal before anything is read, and never echoes it
    src = tmp_path / "in.csv"
    src.write_bytes(CSV)
    assert main(["anonymize", str(src), str(tmp_path / "out.csv"), "--passphrase", "hunter2"]) == 1
    assert main(["profile", "save", "p", "--config", str(tmp_path / "c.toml"), "--key", "hunter2"]) == 1
    assert not (tmp_path / "out.csv").exists() and not (tmp_path / "c.toml").exists()


class _FakeBoto3:
    calls: list = []

    @classmethod
    def client(cls, service, region_name=None):
        assert service == "secretsmanager"
        cls.calls.append(region_name)
        return cls

    @staticmethod
    def get_secret_value(SecretId):
        if SecretId.endswith("json"):
            return {"SecretString": json.dumps({"passphrase": "from aws", "n": 5})}
        if SecretId.endswith("bin"):
            return {"SecretBinary": b"raw bytes"}
        if SecretId.endswith("plain"):
            return {"SecretString": "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"}
        raise RuntimeError("ResourceNotFoundException: no such secret")


def test_aws_secrets_manager_reference(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", _FakeBoto3)
    assert secretref.passphrase("aws-sm:prod/json#passphrase", "--passphrase") == b"from aws"
    assert secretref.resolve("aws-sm:prod/plain", "--key").startswith(b"-----BEGIN PGP")
    assert secretref.resolve("aws-sm:prod/bin", "--key") == b"raw bytes"
    arn = "arn:aws:secretsmanager:us-gov-west-1:123456789012:secret:prod/json-AbCdEf"
    assert secretref.passphrase(f"aws-sm:{arn}json#passphrase", "--passphrase") == b"from aws"
    assert _FakeBoto3.calls[-1] == "us-gov-west-1" and _FakeBoto3.calls[0] is None
    for bad, why in {
        "aws-sm:prod/json#missing": "no field 'missing'",
        "aws-sm:prod/json#n": "not a string",
        "aws-sm:prod/plain#x": "not a JSON secret",
        "aws-sm:prod/gone": "ResourceNotFoundException",
        "aws-sm:#x": "takes a reference to a secret",
    }.items():
        with pytest.raises(secretref.SecretError, match=why):
            secretref.resolve(bad, "--key")


@pytest.mark.skipif(os.name == "nt", reason="the stand-in CLIs are shell scripts")
def test_aws_and_conjur_command_line_tools(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "boto3", None)  # not installed: fall back to the AWS CLI
    for var in ("CONJUR_APPLIANCE_URL", "CONJUR_ACCOUNT"):
        monkeypatch.delenv(var, raising=False)
    bin_dir, log = tmp_path / "bin", tmp_path / "argv.log"
    bin_dir.mkdir()
    (bin_dir / "aws").write_text(
        f"#!{sys.executable}\nimport json, sys\nopen({str(log)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n"
        "if 'denied' in sys.argv[4]: sys.stderr.write('AccessDeniedException'); sys.exit(254)\n"
        "print(json.dumps({'Name': 'x', 'SecretString': json.dumps({'pw': 'cli secret'})}))\n"
    )
    (bin_dir / "conjur").write_text(
        f"#!{sys.executable}\nimport sys\nassert sys.argv[1:4] == ['variable', 'get', '-i'], sys.argv\n"
        "print('conjur ' + sys.argv[4])\n"
    )
    for tool in ("aws", "conjur"):
        (bin_dir / tool).chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))
    assert secretref.passphrase("aws-sm:team/gpg#pw", "--passphrase") == b"cli secret"
    arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:team/gpg-AbCdEf"
    assert secretref.passphrase(f"aws-sm:{arn}#pw", "--passphrase") == b"cli secret"
    assert log.read_text().splitlines() == [
        "secretsmanager get-secret-value --secret-id team/gpg --output json",
        f"secretsmanager get-secret-value --secret-id {arn} --output json --region eu-west-1",
    ]
    with pytest.raises(secretref.SecretError, match="AccessDeniedException"):
        secretref.resolve("aws-sm:denied", "--key")
    assert secretref.passphrase("conjur:prod/db/pass", "--passphrase") == b"conjur prod/db/pass"
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    for ref in ("aws-sm:x", "conjur:x"):
        with pytest.raises(secretref.SecretError, match="needs either"):
            secretref.resolve(ref, "--key")


def test_a_program_in_the_current_directory_is_not_run(tmp_path, monkeypatch):
    """Windows looks there first, and that is often the folder the data came in."""
    from lookalike import programs
    from lookalike.gpg import Gpg, GpgError, _gpgconf

    data, bin_dir = tmp_path / "data", tmp_path / "bin"
    data.mkdir()
    bin_dir.mkdir()
    monkeypatch.chdir(data)
    monkeypatch.setattr(programs, "WINDOWS", True)  # on Windows itself this is the real thing
    monkeypatch.setenv("PATHEXT", ".com;.exe;.bat;.cmd")
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(bin_dir)]))
    monkeypatch.setitem(sys.modules, "boto3", None)
    for var in ("CONJUR_APPLIANCE_URL", "CONJUR_ACCOUNT"):
        monkeypatch.delenv(var, raising=False)
    for planted in ("gpg.exe", "gpg2.exe", "gpgconf.exe", "aws.cmd", "conjur.exe", "getpw.exe", "getpw.cmd"):
        (data / planted).write_bytes(b"planted")
        (data / planted).chmod(0o755)

    with pytest.raises(GpgError, match="no gpg program was found on the PATH"):
        Gpg()
    assert _gpgconf(str(bin_dir / "gpg.exe")) is None
    for ref, why in {"aws-sm:x": "needs either", "conjur:x": "needs either", "cmd:getpw x": "command not found"}.items():
        with pytest.raises(secretref.SecretError, match=why):
            secretref.resolve(ref, "--key")

    # the ones on the PATH are found, with or without their ending; a name that has one is taken as it is
    first = tmp_path / "first"
    first.mkdir()
    (first / "gpg.exe.cmd").write_bytes(b"")
    (bin_dir / "gpg.exe").write_bytes(b"")
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", f'"{first}"', f'"{bin_dir}"']))
    for name in ("gpg", "gpg.exe"):
        assert programs.which(name) == os.path.join(str(bin_dir), "gpg.exe")
    assert programs.which("gpg.exe.cmd") == os.path.join(str(first), "gpg.exe.cmd")
    getpw = bin_dir / ("getpw.cmd" if os.name == "nt" else "getpw.exe")
    getpw.write_text("@echo from the PATH\n" if os.name == "nt" else "#!/bin/sh\necho from the PATH\n")
    getpw.chmod(0o755)
    assert secretref.passphrase("cmd:getpw", "--passphrase") == b"from the PATH"

    # a name from a profile must not reach the interpreter Windows runs a batch file with
    for tool in ("aws", "conjur"):
        (bin_dir / f"{tool}.cmd").write_text("@exit 3\n" if os.name == "nt" else "#!/bin/sh\nexit 3\n")
        (bin_dir / f"{tool}.cmd").chmod(0o755)
    for scheme in ("aws-sm", "conjur"):
        for name in ("x&calc", "%PATH%", 'x"y', "x|y"):
            with pytest.raises(secretref.SecretError, match="is a batch file here"):
                secretref.resolve(f"{scheme}:{name}", "--key")
        with pytest.raises(secretref.SecretError, match="failed with exit status 3"):
            secretref.resolve(f"{scheme}:team/gpg (prod)", "--key")


class _Conjur(BaseHTTPRequestHandler):
    seen: list = []

    def _answer(self, code: int, body: bytes = b"", location: str | None = None):
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.seen.append(("POST", self.path, self.headers.get("Accept-Encoding")))
        ok = self.path == "/authn/my%20acct/host%2Fapps%2Flookalike/authenticate" and body == b"api-key-123"
        self._answer(200, base64.b64encode(b'{"protected":"x"}')) if ok else self._answer(401)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        self.seen.append(("GET", self.path, auth))
        if self.path.endswith("moved"):
            return self._answer(302, location="http://127.0.0.1:1/elsewhere")
        token = base64.b64encode(b'{"protected":"x"}').decode()
        if auth != f'Token token="{token}"':
            return self._answer(401)
        if self.path == "/secrets/my%20acct/variable/prod%2Fgpg%2Fpass%20phrase":
            return self._answer(200, b"conjur secret")
        self._answer(404)

    def log_message(self, *a):
        pass


def test_conjur_rest_reference(tmp_path, monkeypatch):
    server = HTTPServer(("127.0.0.1", 0), _Conjur)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("PATH", str(tmp_path))  # no conjur CLI
        monkeypatch.setenv("CONJUR_APPLIANCE_URL", f"http://127.0.0.1:{server.server_port}/")
        monkeypatch.setenv("CONJUR_ACCOUNT", "my acct")
        monkeypatch.setenv("CONJUR_AUTHN_LOGIN", "host/apps/lookalike")
        monkeypatch.setenv("CONJUR_AUTHN_API_KEY", "api-key-123")
        monkeypatch.delenv("CONJUR_AUTHN_TOKEN_FILE", raising=False)
        assert secretref.passphrase("conjur:prod/gpg/pass phrase", "--passphrase") == b"conjur secret"
        assert _Conjur.seen[0] == ("POST", "/authn/my%20acct/host%2Fapps%2Flookalike/authenticate", "base64")
        with pytest.raises(secretref.SecretError, match="404"):
            secretref.resolve("conjur:prod/none", "--key")
        with pytest.raises(secretref.SecretError, match="302"):  # the token is not carried to another address
            secretref.resolve("conjur:moved", "--key")
        monkeypatch.setenv("CONJUR_AUTHN_API_KEY", "wrong")
        with pytest.raises(secretref.SecretError, match="401"):
            secretref.resolve("conjur:prod/gpg/pass phrase", "--key")
        # a token file (as written by a Conjur authenticator sidecar) replaces login + API key
        token = tmp_path / "token"
        token.write_text('{"protected":"x"}')
        monkeypatch.setenv("CONJUR_AUTHN_TOKEN_FILE", str(token))
        assert secretref.resolve("conjur:prod/gpg/pass phrase", "--key") == b"conjur secret"
        monkeypatch.setenv("CONJUR_APPLIANCE_URL", "http://conjur.example.test")
        with pytest.raises(secretref.SecretError, match="https"):
            secretref.resolve("conjur:x", "--key")
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------
# encryption (needs the gpg program)

GPG = shutil.which("gpg") or shutil.which("gpg2")


def gp(p) -> str:
    """A path the way the gpg program wants it (Git for Windows' gpg takes /c/... paths)."""
    from lookalike.gpg import path_for

    return path_for(GPG, p)
IN_PW, OUT_PW, KEY_PW = "input passphrase", "output passphrase", "key passphrase"


_LAUNCHED: set = set()


def gpg_run(home, *args, stdin: bytes = b"") -> bytes:
    from lookalike.gpg import launch_agent

    if home not in _LAUNCHED:  # see launch_agent: an agent started by gpg itself can hold our pipes open
        _LAUNCHED.add(home)
        no_prompt(home)
        launch_agent(GPG, home)
    r = subprocess.run(
        [GPG, "--homedir", gp(home), "--batch", "--no-tty", "--yes", "--pinentry-mode", "loopback", *args],
        input=stdin, capture_output=True,
    )  # fmt: skip
    assert r.returncode == 0, r.stderr.decode(errors="replace")
    return r.stdout


def no_prompt(home) -> None:
    """Make the agent of a test keyring fail at once where it would otherwise ask for a
    passphrase: on a machine with a desktop, a prompt window would wait for ever."""
    if never := shutil.which("false"):
        Path(home, "gpg-agent.conf").write_text(f"pinentry-program {gp(never)}\n")


def drop(home) -> None:
    """Stop the agent of a throwaway keyring and delete the keyring."""
    if conf := shutil.which("gpgconf"):
        subprocess.run([conf, "--homedir", gp(home), "--kill", "all"], capture_output=True)
    shutil.rmtree(home, ignore_errors=True)
    _LAUNCHED.discard(home)


def short_dir() -> Path:
    """gpg-agent's socket lives in the keyring directory and its path must stay short."""
    base = "/tmp" if os.name == "posix" and len(tempfile.gettempdir()) > 60 else None
    return Path(tempfile.mkdtemp(prefix="lk-test-", dir=base))


@pytest.fixture(scope="session")
def keys():
    """Two key pairs: the one the input is encrypted to (passphrase-protected) and one for output."""
    if not GPG:
        if os.environ.get("LOOKALIKE_REQUIRE_GPG"):
            pytest.fail("gpg is required (LOOKALIKE_REQUIRE_GPG is set) but was not found")
        pytest.skip("gpg is not installed")
    homes = {"in": short_dir(), "out": short_dir(), "user": short_dir(), "empty": short_dir()}
    for h in homes.values():
        no_prompt(h)
    out = {"homes": homes}
    try:
        for who, pw in (("in", KEY_PW), ("out", "")):
            h = homes[who]
            gpg_run(h, "--passphrase-fd", "0", "--quick-generate-key", f"{who}@example.test", "ed25519", "cert", "never",
                    stdin=pw.encode() + b"\n")  # fmt: skip
            listing = gpg_run(h, "--with-colons", "--list-keys").decode()
            fpr = next(ln.split(":")[9] for ln in listing.splitlines() if ln.startswith("fpr"))
            gpg_run(h, "--passphrase-fd", "0", "--quick-add-key", fpr, "cv25519", "encr", "never", stdin=pw.encode() + b"\n")
            out[who] = fpr
            out[f"{who}_private"] = gpg_run(h, "--passphrase-fd", "0", "--armor", "--export-secret-keys", fpr,
                                            stdin=pw.encode() + b"\n")  # fmt: skip
            out[f"{who}_public"] = gpg_run(h, "--armor", "--export", fpr)
        # "user": someone who imported the input key into their own keyring, as the team does today
        gpg_run(homes["user"], "--import", stdin=out["in_private"])
        yield out
    finally:
        for h in homes.values():
            drop(h)


@pytest.fixture
def crypt(keys, tmp_path, monkeypatch):
    """Secrets reachable by reference, an empty personal keyring, and a record of what gpg was handed."""
    from lookalike.gpg import Gpg

    monkeypatch.setenv("GNUPGHOME", gp(keys["homes"]["empty"]))
    monkeypatch.setenv("IN_PW", IN_PW)
    monkeypatch.setenv("OUT_PW", OUT_PW)
    monkeypatch.setenv("KEY_PW", KEY_PW)
    for name in ("in_private", "in_public", "out_private", "out_public"):
        (tmp_path / f"{name}.asc").write_bytes(keys[name])
    seen = {"dirs": [], "argv": []}
    real_dir, real_popen = Gpg._dir, subprocess.Popen

    def spy_dir(self):
        seen["dirs"].append(real_dir(self))
        return seen["dirs"][-1]

    def spy_popen(cmd, *a, **kw):
        seen["argv"].append(" ".join(map(str, cmd)))
        return real_popen(cmd, *a, **kw)

    monkeypatch.setattr(Gpg, "_dir", spy_dir)
    monkeypatch.setattr(subprocess, "Popen", spy_popen)
    yield {**keys, "seen": seen, "ref": lambda name: f"file:{tmp_path / (name + '.asc')}"}
    # Whatever the test did: no temporary keyring or scratch directory outlives the run; no secret
    # was ever put on a gpg command line; and gpg was never pointed at a file: every run of ours
    # ends in the command word, with the data, key or passphrase arriving on standard input.
    assert not [d for d in seen["dirs"] if d.exists()]
    assert not any(pw in argv for argv in seen["argv"] for pw in (IN_PW, OUT_PW, KEY_PW))
    ours = [argv.split() for argv in seen["argv"] if "--status-file" in argv]
    commands = {"--decrypt", "--import", "--symmetric", "--encrypt", "--list-keys", "--list-secret-keys"}
    assert ours and all(argv[-1] in commands and "--no-options" in argv for argv in ours)


def symmetric(keys, data: bytes, pw: str = IN_PW, *extra) -> bytes:
    d = short_dir()
    try:
        (d / "plain").write_bytes(data)
        return gpg_run(keys["homes"]["out"], "--passphrase-fd", "0", *extra, "--symmetric", "--output", "-",
                       gp(d / "plain"), stdin=pw.encode() + b"\n")  # fmt: skip
    finally:
        shutil.rmtree(d)


def to_key(keys, data: bytes, who: str = "in", *extra) -> bytes:
    return gpg_run(keys["homes"][who], "--trust-model", "always", "-r", keys[who], *extra, "--encrypt", "--output", "-",
                   stdin=data)  # fmt: skip


def decrypt(keys, data: bytes, pw: str | None = None, who: str = "out") -> bytes:
    d = short_dir()
    try:
        (d / "ct").write_bytes(data)
        args = ["--passphrase-fd", "0"] if pw is not None else []
        return gpg_run(keys["homes"][who], *args, "--decrypt", gp(d / "ct"), stdin=(pw or "").encode() + b"\n")
    finally:
        shutil.rmtree(d)


def test_passphrase_encrypted_file(tmp_path, crypt, capsys):
    src, dst = tmp_path / "in.csv.gz.gpg", tmp_path / "out.csv.gz"
    src.write_bytes(symmetric(crypt, gzip.compress(CSV)))
    assert main(["anonymize", str(src), str(dst)]) == 1  # no passphrase
    assert "--passphrase" in capsys.readouterr().err
    wrong = tmp_path / "wrong.txt"
    wrong.write_text("not it\n")
    assert main(["anonymize", str(src), str(dst), "--passphrase", f"file:{wrong}"]) == 1
    assert "wrong passphrase" in capsys.readouterr().err and not dst.exists()
    assert main(["anonymize", str(src), str(dst), "--passphrase", "env:IN_PW", "--report", str(tmp_path / "r.json")]) == 0
    out = gzip.decompress(dst.read_bytes())
    assert out.startswith(b"id,name,email,plan\n") and no_originals(out)
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["passed"] and report["output_encryption"] == "none" and IN_PW not in json.dumps(report)
    assert main(["verify", str(src), str(dst), "--passphrase", "env:IN_PW"]) == 0
    assert main(["inspect", str(src), "--passphrase", "env:IN_PW"]) == 0
    assert "acme" not in capsys.readouterr().out
    # armored input, and a file that claims to be encrypted but is not
    asc = tmp_path / "in.json.asc"
    asc.write_bytes(symmetric(crypt, JSON, IN_PW, "--armor"))
    assert asc.read_bytes().startswith(b"-----BEGIN PGP MESSAGE")
    assert main(["anonymize", str(asc), str(tmp_path / "o.json"), "--passphrase", "env:IN_PW"]) == 0
    fake = tmp_path / "plain.csv.gpg"
    fake.write_bytes(CSV)
    assert main(["anonymize", str(fake), str(tmp_path / "o.csv"), "--passphrase", "env:IN_PW"]) == 1
    assert "not an encrypted OpenPGP message" in capsys.readouterr().err
    assert main(["anonymize", str(src), str(dst), "--passphrase", "env:IN_PW", "--max-size", "1"]) == 0


def test_key_from_a_secret_store_uses_a_temporary_keyring(tmp_path, crypt, capsys):
    src, dst = tmp_path / "in.csv.gpg", tmp_path / "out.csv"
    src.write_bytes(to_key(crypt, CSV))
    assert main(["anonymize", str(src), str(dst)]) == 1  # the personal keyring is empty
    assert "--key" in capsys.readouterr().err
    assert main(["anonymize", str(src), str(dst), "--key", crypt["ref"]("in_private")]) == 1  # key is locked
    assert "passphrase" in capsys.readouterr().err
    # ... and gpg was told not to ask for it: a prompt for a key from a secret store would wait for ever
    assert any("--pinentry-mode cancel" in argv for argv in crypt["seen"]["argv"])
    assert main(["anonymize", str(src), str(dst), "--key", crypt["ref"]("in_public"), "--passphrase", "env:KEY_PW"]) == 1
    assert "does not hold a private key" in capsys.readouterr().err
    args = ["--key", crypt["ref"]("in_private"), "--passphrase", "env:KEY_PW"]
    assert main(["anonymize", str(src), str(dst), *args]) == 0
    assert no_originals(dst.read_bytes()) and dst.read_bytes().count(b"\n") == 5
    assert main(["verify", str(src), str(dst), *args]) == 0
    # the key went into a throwaway keyring, not the personal one
    assert not gpg_run(crypt["homes"]["empty"], "--with-colons", "--list-secret-keys").strip()
    assert len(crypt["seen"]["dirs"]) >= 2


def test_key_from_the_personal_keyring(tmp_path, crypt, monkeypatch):
    monkeypatch.setenv("GNUPGHOME", gp(crypt["homes"]["user"]))
    src, dst = tmp_path / "in.csv.gpg", tmp_path / "out.csv"
    src.write_bytes(to_key(crypt, CSV))
    assert main(["anonymize", str(src), str(dst), "--passphrase", "env:KEY_PW"]) == 0
    assert no_originals(dst.read_bytes())
    # ... and encrypting the output back to that same key is refused, whoever supplies it
    again = tmp_path / "out.csv.gpg"
    args = ["--passphrase", "env:KEY_PW", "--encrypt-key", crypt["ref"]("in_public")]
    assert main(["anonymize", str(src), str(again), *args]) == 1 and not again.exists()
    assert main(["anonymize", str(src), str(again), "--passphrase", "env:KEY_PW",
                 "--encrypt-key", crypt["ref"]("out_public")]) == 0  # fmt: skip
    assert no_originals(decrypt(crypt, again.read_bytes()))


def test_output_encrypted_with_a_different_passphrase(tmp_path, crypt, capsys, monkeypatch):
    src, dst = tmp_path / "in.csv.gpg", tmp_path / "out.csv.gpg"
    src.write_bytes(symmetric(crypt, CSV))
    args = ["--passphrase", "env:IN_PW", "--encrypt-passphrase", "env:OUT_PW"]
    assert main(["anonymize", str(src), str(dst), *args, "--report", str(tmp_path / "r.json")]) == 0
    assert CSV[:20] not in dst.read_bytes() and no_originals(decrypt(crypt, dst.read_bytes(), OUT_PW))
    assert json.loads((tmp_path / "r.json").read_text())["output_encryption"] == "passphrase"
    assert main(["verify", str(src), str(dst), *args]) == 0
    assert main(["verify", str(src), str(dst), "--passphrase", "env:IN_PW"]) == 1  # cannot open the copy
    capsys.readouterr()
    # armored output when the name says so
    assert main(["anonymize", str(src), str(tmp_path / "out.csv.asc"), *args]) == 0
    assert (tmp_path / "out.csv.asc").read_bytes().startswith(b"-----BEGIN PGP MESSAGE")
    # the same passphrase is refused however it is supplied, before anything is read
    same = tmp_path / "same.txt"
    same.write_text(IN_PW + "\n")
    dst.unlink()
    assert main(["anonymize", str(src), str(dst), "--passphrase", "env:IN_PW", "--encrypt-passphrase", f"file:{same}"]) == 1
    assert "same passphrase" in capsys.readouterr().err and not dst.exists()
    # an output key and no encrypted output name, or both kinds of output key
    assert main(["anonymize", str(src), str(tmp_path / "o.csv"), *args]) == 1
    assert "end the output name in .gpg" in capsys.readouterr().err
    assert main(["anonymize", str(src), str(dst), *args, "--encrypt-key", crypt["ref"]("out_public")]) == 1
    assert not dst.exists() and not (tmp_path / "o.csv").exists()


def test_output_passphrase_that_also_opens_the_input_is_refused(tmp_path, crypt, capsys):
    # Encrypted to the key *and* to a passphrase. We open it with the key, so the
    # input passphrase is never named; the output passphrase is that very one.
    src, dst = tmp_path / "in.csv.gpg", tmp_path / "out.csv.gpg"
    d = short_dir()
    try:
        (d / "plain").write_bytes(CSV)
        src.write_bytes(gpg_run(crypt["homes"]["in"], "--passphrase-fd", "0", "--trust-model", "always", "-r", crypt["in"],
                                "--symmetric", "--encrypt", "--output", "-", gp(d / "plain"),
                                stdin=OUT_PW.encode() + b"\n"))  # fmt: skip
    finally:
        shutil.rmtree(d)
    key = ["--key", crypt["ref"]("in_private"), "--passphrase", "env:KEY_PW"]
    assert main(["anonymize", str(src), str(dst), *key, "--encrypt-passphrase", "env:OUT_PW"]) == 1
    assert "also opens the input" in capsys.readouterr().err and not dst.exists()
    assert main(["anonymize", str(src), str(tmp_path / "out.csv"), *key]) == 0


def test_output_encrypted_to_a_different_key(tmp_path, crypt, capsys):
    src, dst = tmp_path / "in.csv.gpg", tmp_path / "out.csv.gpg"
    src.write_bytes(to_key(crypt, CSV))
    key = ["--key", crypt["ref"]("in_private"), "--passphrase", "env:KEY_PW"]
    assert main(["anonymize", str(src), str(dst), *key, "--encrypt-key", crypt["ref"]("out_public"),
                 "--report", str(tmp_path / "r.json")]) == 0  # fmt: skip
    out = decrypt(crypt, dst.read_bytes())
    assert no_originals(out) and out.count(b"\n") == 5
    assert json.loads((tmp_path / "r.json").read_text())["output_encryption"] == "public key"
    dst.unlink()
    # the input's own key, as a public or a private key file: refused before anything is read
    for same in ("in_public", "in_private"):
        assert main(["anonymize", str(src), str(dst), *key, "--encrypt-key", crypt["ref"](same)]) == 1
        assert "is the key given as --key" in capsys.readouterr().err and not dst.exists()
    # symmetric input, public-key output
    sym = tmp_path / "s.csv.gpg"
    sym.write_bytes(symmetric(crypt, CSV))
    assert main(["anonymize", str(sym), str(dst), "--passphrase", "env:IN_PW",
                 "--encrypt-key", crypt["ref"]("out_public")]) == 0  # fmt: skip
    assert no_originals(decrypt(crypt, dst.read_bytes()))


def test_archive_with_encrypted_members(tmp_path, crypt, capsys):
    src, dst = tmp_path / "in.zip.gpg", tmp_path / "out.zip"
    members = {
        "a.csv.gpg": symmetric(crypt, CSV),
        "sub/b.json.gz.gpg": symmetric(crypt, gzip.compress(JSON)),
        "c.jsonl": JSONL,
        "sig.bin.gpg": b"not for us",
    }
    src.write_bytes(symmetric(crypt, make_zip(members)))
    assert main(["anonymize", str(src), str(dst), "--passphrase", "env:IN_PW"]) == 1  # sig.bin.gpg is not data
    assert "sig.bin.gpg" in capsys.readouterr().err
    # by default the anonymized members come out unencrypted, under their names without .gpg
    assert main(["anonymize", str(src), str(dst), "--passphrase", "env:IN_PW", "--skip", "sig.*"]) == 0
    out = read_zip(dst.read_bytes())
    assert list(out) == ["a.csv", "sub/b.json.gz", "c.jsonl"]
    assert all(no_originals(t) for t in (out["a.csv"], gzip.decompress(out["sub/b.json.gz"]), out["c.jsonl"]))
    assert main(["verify", str(src), str(dst), "--passphrase", "env:IN_PW", "--skip", "sig.*"]) == 0
    # with an output passphrase the members that were encrypted are encrypted again, the rest as they were
    enc = tmp_path / "enc.zip"
    args = ["--passphrase", "env:IN_PW", "--encrypt-passphrase", "env:OUT_PW", "--copy", "sig.*"]
    assert main(["anonymize", str(src), str(enc), *args, "--report", str(tmp_path / "r.json")]) == 0
    out = read_zip(enc.read_bytes())
    assert list(out) == ["a.csv.gpg", "sub/b.json.gz.gpg", "c.jsonl", "sig.bin.gpg"]
    assert out["sig.bin.gpg"] == b"not for us" and no_originals(decrypt(crypt, out["a.csv.gpg"], OUT_PW))
    assert "came out of an encrypted input" in capsys.readouterr().err
    assert no_originals(gzip.decompress(decrypt(crypt, out["sub/b.json.gz.gpg"], OUT_PW)))
    assert list(json.loads((tmp_path / "r.json").read_text())["files"]) == ["a.csv.gpg", "sub/b.json.gz.gpg", "c.jsonl"]
    assert main(["verify", str(src), str(enc), *args]) == 0
    # verify expects encryption where these options would have produced it: a member put back in the clear fails
    opened = {**out, "a.csv": decrypt(crypt, out["a.csv.gpg"], OUT_PW)}
    del opened["a.csv.gpg"]
    enc.write_bytes(make_zip(opened))
    assert main(["verify", str(src), str(enc), *args]) == 2
    assert "expected as a.csv.gpg" in capsys.readouterr().err
    # two members that would land on one name
    clash = tmp_path / "clash.zip"
    clash.write_bytes(make_zip({"a.csv": CSV, "a.csv.gpg": symmetric(crypt, CSV)}))
    assert main(["anonymize", str(clash), str(tmp_path / "o.zip"), "--passphrase", "env:IN_PW"]) == 1
    assert "both be written as a.csv" in capsys.readouterr().err
    assert not leftovers(tmp_path)


def test_profile_holds_references_not_secrets(tmp_path, crypt, monkeypatch):
    monkeypatch.setenv("LOOKALIKE_CONFIG", str(tmp_path / "lookalike.toml"))
    src, dst = tmp_path / "in.zip.gpg", tmp_path / "out.zip.gpg"
    src.write_bytes(symmetric(crypt, make_zip({"a.csv": CSV, "notes.txt": b"hi"})))
    saved = ["--passphrase", "env:IN_PW", "--encrypt-passphrase", "env:OUT_PW", "--copy", "*.txt"]
    assert main(["profile", "save", "vault", *saved]) == 0
    text = (tmp_path / "lookalike.toml").read_text()
    assert 'passphrase = "env:IN_PW"' in text and 'copy = ["*.txt"]' in text and IN_PW not in text
    assert main(["anonymize", str(src), str(dst), "--profile", "vault"]) == 0
    out = read_zip(decrypt(crypt, dst.read_bytes(), OUT_PW))
    assert out["notes.txt"] == b"hi" and no_originals(out["a.csv"])
    assert main(["verify", str(src), str(dst), "--profile", "vault"]) == 0


def test_hidden_recipient_cannot_become_the_output_key(tmp_path, crypt, capsys):
    # Encrypted to the input key and, with its key ID withheld, to the "output" key. Nothing in the
    # message names that second key, so it cannot be shown to differ from --encrypt-key: refused.
    home = short_dir()
    try:
        for name in ("in_public", "out_public"):
            gpg_run(home, "--import", stdin=crypt[name])
        hidden = gpg_run(home, "--trust-model", "always", "-r", crypt["in"], "--hidden-recipient", crypt["out"],
                         "--encrypt", "--output", "-", stdin=CSV)  # fmt: skip
    finally:
        drop(home)
    src, dst = tmp_path / "in.csv.gpg", tmp_path / "out.csv.gpg"
    src.write_bytes(hidden)
    key = ["--key", crypt["ref"]("in_private"), "--passphrase", "env:KEY_PW"]
    assert main(["anonymize", str(src), str(dst), *key, "--encrypt-key", crypt["ref"]("out_public")]) == 1
    assert "hidden recipients" in capsys.readouterr().err and not dst.exists()
    assert main(["anonymize", str(src), str(tmp_path / "out.csv"), *key]) == 0  # unencrypted output is fine


def test_second_review_findings_with_gpg(tmp_path, crypt, capsys, monkeypatch):
    pw = ["--passphrase", "env:IN_PW"]
    # gpg quotes a damaged armor line in its error output; that line is part of the protected input
    bad = b"-----BEGIN PGP MESSAGE-----\nSECRET LINE OF DATA\n\nabcd\n-----END PGP MESSAGE-----\n"
    src = tmp_path / "in.zip.gpg"
    src.write_bytes(symmetric(crypt, make_zip({"a.csv.asc": bad})))
    assert main(["anonymize", str(src), str(tmp_path / "o.zip"), *pw]) == 1
    said = capsys.readouterr().err
    assert "a.csv.asc: cannot decrypt" in said and "SECRET" not in said and not (tmp_path / "o.zip").exists()

    # a signed message whose signer is unknown here is still read (the signature is not what protects it)
    signed, home = tmp_path / "signed.csv.gpg", short_dir()
    try:
        gpg_run(home, "--passphrase-fd", "0", "--quick-generate-key", "signer@example.test", "ed25519", "sign", "never",
                stdin=b"\n")  # fmt: skip
        (home / "plain").write_bytes(CSV)
        signed.write_bytes(gpg_run(home, "--passphrase-fd", "0", "--sign", "--symmetric", "--output", "-",
                                   gp(home / "plain"), stdin=IN_PW.encode() + b"\n"))  # fmt: skip
    finally:
        drop(home)
    assert main(["anonymize", str(signed), str(tmp_path / "signed.csv"), *pw]) == 0

    # verify applies --copy to the original's names: the copy's names differ where .gpg was dropped
    inner = make_zip({"README.txt": b"read me", "c.csv": CSV})
    src = tmp_path / "in.zip"
    src.write_bytes(make_zip({"nested.zip.gpg": symmetric(crypt, inner), "a.csv.gpg": symmetric(crypt, CSV)}))
    args = [*pw, "--copy", "nested.zip.gpg/README.txt", "--copy", "a.csv"]
    assert main(["anonymize", str(src), str(tmp_path / "out.zip"), *args]) == 0
    out = read_zip((tmp_path / "out.zip").read_bytes())
    assert no_originals(out["a.csv"]) and read_zip(out["nested.zip"])["README.txt"] == b"read me"
    assert main(["verify", str(src), str(tmp_path / "out.zip"), *args]) == 0
    capsys.readouterr()

    # an output passphrase was named, and the copy holds nothing encrypted
    src = tmp_path / "plain-members.zip.gpg"
    src.write_bytes(symmetric(crypt, make_zip({"a.csv": CSV})))
    enc = [*pw, "--encrypt-passphrase", "env:OUT_PW"]
    assert main(["anonymize", str(src), str(tmp_path / "enc.zip.gpg"), *enc]) == 0
    (tmp_path / "opened.zip").write_bytes(decrypt(crypt, (tmp_path / "enc.zip.gpg").read_bytes(), OUT_PW))
    assert main(["verify", str(src), str(tmp_path / "enc.zip.gpg"), *enc]) == 0
    assert main(["verify", str(src), str(tmp_path / "opened.zip"), *enc]) == 2
    assert "nothing in the anonymized copy is encrypted" in capsys.readouterr().err
    # a copy somebody encrypted with the input's own passphrase does not verify
    (tmp_path / "reused.zip.gpg").write_bytes(symmetric(crypt, (tmp_path / "opened.zip").read_bytes()))
    assert main(["verify", str(src), str(tmp_path / "reused.zip.gpg"), *pw]) == 1
    assert "the anonymized copy is encrypted" in capsys.readouterr().err
    assert main(["verify", str(src), str(tmp_path / "reused.zip.gpg"), *enc]) == 1

    # public-key output is verified by whoever holds the output key, and must be encrypted to that key alone
    src, dst = tmp_path / "k.csv.gpg", tmp_path / "k-out.csv.gpg"
    src.write_bytes(to_key(crypt, CSV))
    key = ["--key", crypt["ref"]("in_private"), "--passphrase", "env:KEY_PW", "--encrypt-key", crypt["ref"]("out_public")]
    assert main(["anonymize", str(src), str(dst), *key]) == 0
    plain = decrypt(crypt, dst.read_bytes())
    monkeypatch.setenv("GNUPGHOME", gp(crypt["homes"]["out"]))  # the verifier's own keyring holds the output key
    assert main(["verify", str(src), str(dst), *key]) == 0
    capsys.readouterr()
    dst.write_bytes(to_key(crypt, plain))  # the same anonymized content, encrypted to the input key instead
    assert main(["verify", str(src), str(dst), *key]) == 1
    assert "not encrypted to the key given as --encrypt-key" in capsys.readouterr().err
    home = short_dir()
    try:
        for name in ("in_public", "out_public"):
            gpg_run(home, "--import", stdin=crypt[name])
        dst.write_bytes(gpg_run(home, "--trust-model", "always", "-r", crypt["in"], "-r", crypt["out"],
                                "--encrypt", "--output", "-", stdin=plain))  # fmt: skip
    finally:
        drop(home)
    assert main(["verify", str(src), str(dst), *key]) == 1  # to the output key, but to the input key as well
    assert "that key alone" in capsys.readouterr().err


def test_files_too_large_to_hold_are_streamed_through_every_layer(tmp_path, crypt, capsys, monkeypatch):
    # Nothing here fits "in memory": the content is decrypted and decompressed again for each reading,
    # the output is staged on disk before it has passed, rows come a few at a time, and the columns
    # have too many different values to hold.
    import lookalike.io as lio
    from lookalike import core, streams

    monkeypatch.setattr(layers, "SMALL", 64)
    monkeypatch.setattr(streams, "SPOOL", 512)
    monkeypatch.setattr(lio, "CHUNK_CELLS", 60)
    monkeypatch.setattr(core, "LARGE", 30)
    monkeypatch.setattr(core, "SAMPLE", 25)
    rows = "".join(f"{i},Person {i % 40},p{i}@acme.com,{'gold' if i % 3 else 'basic'}\n" for i in range(500))
    data = ("id,name,email,plan\n" + rows).encode()
    src = tmp_path / "in.csv.gz.gpg"
    src.write_bytes(symmetric(crypt, gzip.compress(data)))
    pw = ["--passphrase", "env:IN_PW"]

    def check(out: bytes) -> None:
        lines = out.decode().splitlines()
        assert lines[0] == "id,name,email,plan" and len(lines) == 501 and b"acme.com" not in out and b"Person" not in out
        assert len({line.split(",")[1] for line in lines[1:]}) == 40 and len({line.split(",")[0] for line in lines[1:]}) == 500

    # plain output; compressed output
    assert main(["anonymize", str(src), str(tmp_path / "o.csv"), *pw, "--report", str(tmp_path / "r.json")]) == 0
    check((tmp_path / "o.csv").read_bytes())
    report = json.loads((tmp_path / "r.json").read_text())
    assert report["passed"] and report["columns"]["id"]["large"] and report["columns"]["email"]["large"]
    assert main(["anonymize", str(src), str(tmp_path / "o.csv.xz"), *pw]) == 0
    check(lzma.decompress((tmp_path / "o.csv.xz").read_bytes()))
    assert main(["verify", str(src), str(tmp_path / "o.csv.xz"), *pw]) == 0
    # output encrypted with another passphrase, and to a public key (which cannot be read back: what
    # was verified is what went into the encryption)
    out_pw = tmp_path / "o.csv.gz.gpg"
    assert main(["anonymize", str(src), str(out_pw), *pw, "--encrypt-passphrase", "env:OUT_PW"]) == 0
    check(gzip.decompress(decrypt(crypt, out_pw.read_bytes(), OUT_PW)))
    assert main(["verify", str(src), str(out_pw), *pw, "--encrypt-passphrase", "env:OUT_PW"]) == 0
    out_key = tmp_path / "k.csv.bz2.gpg"
    assert main(["anonymize", str(src), str(out_key), *pw, "--encrypt-key", crypt["ref"]("out_public")]) == 0
    check(bz2.decompress(decrypt(crypt, out_key.read_bytes())))
    # input encrypted to a key; inspect; a wrong passphrase and a damaged file leave nothing behind
    keyed = tmp_path / "in2.csv.gpg"
    keyed.write_bytes(to_key(crypt, data))
    key = ["--key", crypt["ref"]("in_private"), "--passphrase", "env:KEY_PW"]
    assert main(["anonymize", str(keyed), str(tmp_path / "o2.csv"), *key]) == 0
    check((tmp_path / "o2.csv").read_bytes())
    capsys.readouterr()
    assert main(["inspect", str(src), *pw]) == 0
    assert "acme" not in capsys.readouterr().out
    wrong = tmp_path / "wrong.txt"
    wrong.write_text("not it\n")
    assert main(["anonymize", str(src), str(tmp_path / "x.csv"), "--passphrase", f"file:{wrong}"]) == 1
    cut = tmp_path / "cut.csv.gz.gpg"
    cut.write_bytes(src.read_bytes()[:-200])
    assert main(["anonymize", str(cut), str(tmp_path / "x.csv"), *pw]) == 1
    assert not (tmp_path / "x.csv").exists() and not leftovers(tmp_path)
    err = capsys.readouterr().err
    assert "acme" not in err and "Person" not in err


def test_review_a_failed_write_stops_the_encryption_instead_of_hanging(crypt):
    # With nowhere to put its output (a full disk), gpg must be stopped: left running it stops taking
    # input, and the writer waits for ever.
    from lookalike.gpg import Gpg

    g = Gpg()
    failed: list = []

    def full(chunk: bytes) -> None:
        raise OSError(28, "No space left on device")

    def work() -> None:
        enc = g.encrypt_stream(full, g.new_home(), passphrase=OUT_PW.encode())
        try:
            for _ in range(48):  # far more than the pipes hold
                enc.write(os.urandom(1 << 20))
            enc.close()
        except BaseException as e:
            failed.append(e)
        finally:
            enc.abort()

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(120)
    try:
        assert not t.is_alive() and len(failed) == 1 and isinstance(failed[0], OSError) and failed[0].errno == 28
    finally:
        if not t.is_alive():
            g.close()


def test_review_a_directory_is_private_until_it_is_published(tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("no file modes to speak of on Windows")
    import stat

    from lookalike import streams

    monkeypatch.setattr(streams, "SPOOL", 64)
    src, dst = tmp_path / "in", tmp_path / "out"
    src.mkdir()
    (src / "a.csv").write_bytes(CSV)
    seen = []
    real = layers.publish

    def publish(tmp, to):
        seen.append(stat.S_IMODE(tmp.stat().st_mode))
        return real(tmp, to)

    monkeypatch.setattr(layers, "publish", publish)
    assert main(["anonymize", str(src), str(dst)]) == 0
    (tmp_path / "ordinary").mkdir()
    assert seen == [0o700] and (dst / "a.csv").exists()
    assert stat.S_IMODE(dst.stat().st_mode) == stat.S_IMODE((tmp_path / "ordinary").stat().st_mode)
