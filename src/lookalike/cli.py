"""Command line interface: anonymize, inspect, verify."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import stat
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from . import __version__ as _  # noqa: F401
from . import config, detect, guarantee, secretref
from .core import DEFAULT_NULLS, Options, make_plans
from .io import FORMATS
from .layers import DEFAULT_MAX_BYTES, Access, anonymize_path, inspect_path, stage_file, verify_paths

SECRETS = {  # setting -> option
    "passphrase": "--passphrase",
    "key": "--key",
    "encrypt_passphrase": "--encrypt-passphrase",
    "encrypt_key": "--encrypt-key",
}
GUARANTEE = ("guarantee_anonymity", "epsilon", "person", "records_per_person")  # settings of --guarantee-anonymity
_REF = "a reference, never the secret itself: env:VAR, file:PATH, cmd:COMMAND, aws-sm:NAME#field or conjur:ID"


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--format", choices=FORMATS, help="file format (default: from the extension)")
    p.add_argument("--delimiter", help="CSV delimiter (default: sniffed; tab for .tsv)")
    p.add_argument("--keep", action="append", default=[], metavar="COLUMN",
                   help="pass a column through unchanged (repeatable; * globs and JSON paths allowed)")
    p.add_argument("--drop", action="append", default=[], metavar="COLUMN",
                   help="remove a column from the output (repeatable)")
    p.add_argument("--type", action="append", default=[], metavar="COLUMN=TYPE", dest="types",
                   help=f"override the detected type (repeatable). Types: {', '.join(detect.TYPES)}, "
                   "or regex:PATTERN for values matching your own pattern, e.g. 'code=regex:[0-9]{2}-[A-Z]{5}'")
    p.add_argument("--null-value", action="append", metavar="TOKEN", dest="nulls",
                   help=f"string treated as null and left as is (repeatable; default: {', '.join(DEFAULT_NULLS)})")
    p.add_argument("--no-null-tokens", action="store_true",
                   help="treat only empty cells as null; NA, NULL etc. are anonymized like any value")
    p.add_argument("--passphrase", metavar="REF",
                   help=f"passphrase that opens an encrypted input (.gpg, .pgp, .asc) or unlocks --key; {_REF}")
    p.add_argument("--key", metavar="REF",
                   help="private key that opens an encrypted input, used from a temporary keyring "
                   "(default: your own gpg keyring); a reference like --passphrase")
    p.add_argument("--copy", action="append", default=[], metavar="PATTERN",
                   help="inside an archive or directory, pass files matching this glob through unchanged "
                   "(repeatable; without it a file that is not data stops the run)")
    p.add_argument("--skip", action="append", default=[], metavar="PATTERN",
                   help="inside an archive or directory, leave files matching this glob out (repeatable)")
    p.add_argument("--max-size", type=int, metavar="MIB",
                   help="how much, in MiB, a file plus everything it expands to when decompressed and unpacked may take "
                   f"(default: {DEFAULT_MAX_BYTES >> 20} for files that are loaded into memory, no limit for CSV and "
                   "JSON Lines files, which are read as a stream)")
    p.add_argument("--config", metavar="FILE",
                   help=f"config file holding profiles (default: ${config.ENV_VAR}, ./{config.LOCAL_NAME}, "
                   "then ~/.config/lookalike/config.toml)")


def _run_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--profile", metavar="NAME",
                   help="start from the options saved under [NAME] in the config file; "
                   "options given on the command line are added on top")


def _encrypt_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--encrypt-passphrase", metavar="REF",
                   help="encrypt the output with this passphrase (output is unencrypted by default); "
                   "a reference like --passphrase, and it must not be the input's passphrase")
    p.add_argument("--encrypt-key", metavar="REF",
                   help="encrypt the output to this public key instead; it must not be the input's key")


def _anonymize_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--locale", help="Faker locale for names and addresses (default en_US)")
    p.add_argument("--preserve-order", action="store_true",
                   help="keep the sort order of numeric and date columns (leaks rank; off by default)")
    p.add_argument("--shuffle-rows", action="store_true", help="output rows in random order")
    p.add_argument("--guarantee-anonymity", action="store_true",
                   help="make the output up from noisy totals, so that it is differentially private: it provably "
                   "depends only very little on any one record. Frequencies become approximate, and columns are "
                   "made up independently of each other")
    p.add_argument("--epsilon", type=float, metavar="E",
                   help="with --guarantee-anonymity: the privacy budget (default 1). No record can change the "
                   "probability of any output by more than a factor of e^E; smaller is more private and noisier")
    p.add_argument("--person", metavar="COLUMN",
                   help="with --guarantee-anonymity: the column that tells people apart (e.g. customer_id), so that "
                   "all records of a person are protected together. Without it each record is protected on its own")
    p.add_argument("--records-per-person", type=int, metavar="N",
                   help="with --person: use at most N records of each person (default 10)")


def _parse_types(items: list[str]) -> dict[str, str]:
    types = {}
    for item in items:
        cut = item.find("=regex:")
        if cut > 0:  # the pattern itself may contain "=", so split at the first "=regex:"
            col, sep, typ = item[:cut], "=", item[cut + 1 :]
        else:
            col, sep, typ = item.rpartition("=")
        if not sep or not col:
            raise ValueError(f"--type expects COLUMN=TYPE, got {item!r}")
        types[col] = typ
    return types


def _cli_settings(a: argparse.Namespace) -> dict:
    """The options given on the command line, in the shape of a config profile."""
    s: dict = {}
    if a.keep:
        s["keep"] = list(a.keep)
    if a.drop:
        s["drop"] = list(a.drop)
    for k in ("copy", "skip"):
        if getattr(a, k):
            s[k] = list(getattr(a, k))
    for k, option in SECRETS.items():
        if getattr(a, k, None):
            secretref.check(getattr(a, k), option)
            s[k] = getattr(a, k)
    if a.no_null_tokens:
        s["no_null_tokens"] = True
    elif a.nulls:
        s["null_values"] = list(a.nulls)
    for k in ("preserve_order", "shuffle_rows", "guarantee_anonymity"):
        if getattr(a, k, False):
            s[k] = True
    for k in ("format", "delimiter", "locale"):
        if getattr(a, k, None):
            s[k] = getattr(a, k)
    for k in ("person", "epsilon", "records_per_person"):  # an empty --person must not pass for none
        if getattr(a, k, None) is not None:
            s[k] = getattr(a, k)
    types = _parse_types(a.types)
    if types:
        s["types"] = types
    return s


def _is_command(ref: str | None) -> bool:
    return ref is not None and ref.startswith("cmd:")


def _resolve(a: argparse.Namespace) -> dict:
    """Profile settings with the command line on top.

    Lists (keep, drop) and types add up, with the command line winning for a
    column named in both; a single-valued option on the command line replaces
    the profile's. Null handling is one choice: either source may make it, and
    the command line wins.
    """
    cli = _cli_settings(a)
    if not a.profile:
        return cli
    path, profile = config.load_profile(a.profile, a.config)
    s = dict(profile)
    if "no_null_tokens" in cli or "null_values" in cli:
        s.pop("no_null_tokens", None)
        s.pop("null_values", None)
    for k, v in cli.items():
        if k in ("keep", "drop", "copy", "skip"):
            s[k] = list(s.get(k, [])) + v
        elif k == "types":
            # Command line entries go first: the first matching selector decides a
            # column's type, so --type email=uuid beats a profile's "*" = "text".
            s[k] = {**v, **{c: t for c, t in s.get(k, {}).items() if c not in v}}
        else:
            s[k] = v
    if config.unnamed(path, a.config):
        # Only what this command would fetch: not a reference replaced on the command line,
        # nor one that does not apply to it (the output key, in inspect).
        for k in SECRETS:
            if hasattr(a, k) and k not in cli and _is_command(s.get(k)):
                raise ValueError(
                    f"profile [{a.profile}]: {k} runs a command, and {config.LOCAL_NAME} was found in the current "
                    f"directory, not named by you. If you trust that file, add --config {config.LOCAL_NAME}"
                )
    if s.get("format") is not None and s["format"] not in FORMATS:
        raise ValueError(f"profile [{a.profile}]: format must be one of {', '.join(FORMATS)}")
    return s


def _options(a: argparse.Namespace) -> Options:
    s = a.settings
    return Options(
        keep=s.get("keep", []),
        drop=s.get("drop", []),
        types=s.get("types", {}),
        null_values=() if s.get("no_null_tokens") else tuple(s.get("null_values", DEFAULT_NULLS)),
        locale=s.get("locale", "en_US"),
        seed=getattr(a, "seed", None),
        preserve_order=s.get("preserve_order", False),
        shuffle_rows=s.get("shuffle_rows", False),
        **{k: s[k] for k in GUARANTEE if k in s},
    )


def _access(a: argparse.Namespace) -> Access:
    s = a.settings
    size = getattr(a, "max_size", None)
    if size is not None and size < 1:
        raise ValueError("--max-size must be at least 1 (MiB)")
    return Access(
        **{k: s.get(k) for k in SECRETS},
        copy=s.get("copy", []),
        skip=s.get("skip", []),
        max_bytes=size << 20 if size else DEFAULT_MAX_BYTES,
        max_stream_bytes=size << 20 if size else None,
    )


def _check_report_path(report: str | None, *others: Path) -> None:
    """The report must not land on, or inside, the input or output, and must be
    writable: finding that out after the output was published would be too late."""
    if not report:
        return
    rp = Path(report)
    for o in others:
        if rp.resolve() == o.resolve() or (rp.exists() and o.exists() and os.path.samefile(rp, o)):
            raise ValueError("--report must not point at the input or output file")
        if o.resolve() in rp.resolve().parents and (o.is_dir() or not o.exists()):
            raise ValueError("--report must not be inside the input or output directory")
    folder = rp.resolve().parent
    if rp.is_dir() or not folder.is_dir() or not os.access(rp if rp.exists() else folder, os.W_OK):
        raise ValueError(f"--report: cannot write {report}")


def _write_report(path: str, report: dict) -> None:
    text = json.dumps(report, indent=2) + "\n"
    p = Path(path)
    if p.is_symlink() or (p.exists() and not p.is_file()):  # a link the user set up, or a device such as /dev/stdout
        p.write_text(text, encoding="utf-8")
        return
    # A new file takes the name. Writing into an existing one would also change
    # whatever else is hard-linked to it, which could be the original.
    fd, tmp = stage_file(p)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if p.exists():
            os.chmod(tmp, stat.S_IMODE(p.stat().st_mode))
        os.replace(tmp, p)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def _table(rows: list[list[str]]) -> str:
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip() for r in rows)


def _summary(report: dict) -> str:
    out = []
    files = report.get("files")
    for name, rep in ({"": report} if files is None else files).items():
        made_up = "guarantee" in rep
        rows = [["column", "type", "action", "cells", "distinct in", "distinct out", "check"]]
        if made_up:
            rows = [["column", "type", "cells", "blank", "distinct"]]
        for path, c in rep["columns"].items():
            if made_up:
                rows.append([path, c["type"], str(c["cells"]), str(c["nulls"]), str(c["distinct_out"])])
                continue
            rows.append([
                path, c["type"], c["action"], str(c.get("cells", "?")),
                str(c.get("distinct_in", "?")), str(c.get("distinct_out", "?")), "ok" if c["passed"] else "FAIL",
            ])  # fmt: skip
        out += ([f"== {name} =="] if name else []) + [_table(rows), ""]
        if files is not None:  # a single file's own warnings and issues are the report's, printed below
            out += [f"warning: {name}: {w}" for w in rep["warnings"]]
            out += [f"FAILED: {name}: {i}" for i in rep["issues"][:50]]
            if len(rep["issues"]) > 50:
                out.append(f"... and {len(rep['issues']) - 50} more issues in {name}")
    out += [f"warning: {w}" for w in report["warnings"]]
    out += [f"FAILED: {i}" for i in report["issues"][:50]]
    if len(report["issues"]) > 50:
        out.append(f"... and {len(report['issues']) - 50} more issues")
    count = f"{report['records']} records" + ("" if files is None else f" in {len(files)} file{'s' * (len(files) != 1)}")
    if g := report.get("guarantee"):
        out.append(f"guarantee: {g['statement']}")
        if g["files_sharing_epsilon"] > 1:
            out.append(f"  epsilon is shared by the {g['files_sharing_epsilon']} files, so this holds for all of them together")
        out.append(f"output: {'written as made up' if report['passed'] else 'FAILED'} ({count})")
        return "\n".join(out)
    out.append(f"verification: {'PASSED' if report['passed'] else 'FAILED'} ({count})")
    return "\n".join(out)


def cmd_inspect(a: argparse.Namespace) -> int:
    found = inspect_path(a.input, _options(a), _access(a), a.format, a.delimiter)
    for name, plans in found:
        if len(found) > 1 or isinstance(plans, str):
            print(f"== {name} ==")
        if isinstance(plans, str):
            print(plans + "\n")
            continue
        rows = [["column", "type", "format", "action", "non-null", "distinct"]]
        for p in plans.values():
            rows.append([p.path, p.type, p.fmt or "", p.action, str(p.values), ("" if p.exact else "~") + str(p.distinct)])
        print(_table(rows) + ("\n" if len(found) > 1 else ""))
    if a.settings.get("guarantee_anonymity"):
        print("note: these are the exact counts of the source, for you alone; the guarantee does not cover them",
              file=sys.stderr)
    return 0


def cmd_anonymize(a: argparse.Namespace) -> int:
    opts, access = _options(a), _access(a)
    src, dst = Path(a.input), Path(a.output)
    if dst.exists() and src.resolve() == dst.resolve():
        raise ValueError("output must not be the input file")
    _check_report_path(a.report, src, dst)
    started = datetime.now(timezone.utc)
    # Nothing takes the output name unless it was read back from disk and verified.
    result = anonymize_path(src, dst, opts, access, a.format, a.delimiter)
    # How long a run took may tell of the data, which --guarantee-anonymity is not to do.
    when = started if opts.guarantee_anonymity else datetime.now(timezone.utc)
    report = {
        "tool": "lookalike",
        "generated_at": when.isoformat(timespec="seconds"),
        "input": src.name,
        "output": dst.name,
        "randomness": "seeded PRNG (reproducible; testing only)" if opts.seed is not None else "operating system CSPRNG",
        **({"profile": a.profile} if a.profile else {}),
        "options": {
            **{k: v for k, v in asdict(opts).items() if k not in ("seed", "int_limits")
               and (k not in GUARANTEE or (opts.guarantee_anonymity and v is not None))},
            **{k: v for k, v in (("copy", access.copy), ("skip", access.skip)) if v},
        },
        "output_encryption": "passphrase" if access.encrypt_passphrase else "public key" if access.encrypt_key else "none",
        **result,
    }
    if a.report:
        _write_report(a.report, report)
    print(_summary(report), file=sys.stderr)
    if not report["passed"]:
        print("no output was written because verification failed", file=sys.stderr)
        return 2
    return 0


def cmd_verify(a: argparse.Namespace) -> int:
    opts = _options(a)
    _check_report_path(a.report, Path(a.original), Path(a.anonymized))
    report = verify_paths(
        a.original, a.anonymized, opts, _access(a), a.format, a.delimiter,
        aligned=not (a.unordered or a.settings.get("shuffle_rows", False)),
    )  # fmt: skip
    if a.report:
        _write_report(a.report, report)
    print(_summary(report), file=sys.stderr)
    return 0 if report["passed"] else 2


def cmd_profile_save(a: argparse.Namespace) -> int:
    prof = _cli_settings(a)
    guarantee.check_options(Options(**{k: prof[k] for k in ("keep", "preserve_order", *GUARANTEE) if k in prof}))
    if prof.get("guarantee_anonymity") and prof.get("copy"):
        raise ValueError("--copy cannot be combined with --guarantee-anonymity: a copied file is the source's own")
    make_plans([], Options(types=prof.get("types", {})))  # reject unknown types and unusable patterns now
    path = config.save_profile(a.name, prof, a.config)
    print(f"saved profile [{a.name}] to {path}", file=sys.stderr)
    hint = f"use it with: lookalike anonymize INPUT OUTPUT --profile {a.name}"
    # A file named now has to be named then, and so has one that must be trusted to run a command.
    if a.config or (config.unnamed(path) and any(_is_command(prof.get(k)) for k in SECRETS)):
        hint += f" --config {shlex.quote(str(path))}"
    print(hint, file=sys.stderr)
    return 0


def cmd_profile_list(a: argparse.Namespace) -> int:
    path = config.find(a.config)
    if path is None:
        print(f"no config file (looked for ./{config.LOCAL_NAME} and {config.user_path()})", file=sys.stderr)
        return 0
    print(f"# {path}")
    profiles = config.load_all(path)
    print("\n".join(config.render(n, p) for n, p in profiles.items()), end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="lookalike",
        description="Replace every value of a structured data file with random fake data of the same "
        "type and shape, keeping each column's uniqueness cardinality and value frequencies.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("anonymize", help="write an anonymized copy of a file, archive or directory and verify it",
                       description="INPUT may be a data file, compressed (.gz .bz2 .xz) and/or encrypted "
                       "(.gpg .pgp .asc) in any order, a .zip or .tar archive of such files, or a directory. "
                       "Its name says how it is read: orders.csv.gz.gpg is decrypted, then decompressed.")
    p.add_argument("input")
    p.add_argument("output")
    _common(p)
    _run_options(p)
    _anonymize_options(p)
    _encrypt_options(p)
    p.add_argument("--report", metavar="FILE", help="write the verification report (JSON, no data values)")
    p.add_argument("--seed", type=int, help="seed the generator for reproducible output (testing only)")
    p.set_defaults(func=cmd_anonymize)

    p = sub.add_parser("inspect", help="show the detected type of each column; prints no data values")
    p.add_argument("input")
    _common(p)
    _run_options(p)
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("verify", help="re-check an anonymized file against its original "
                       "(pass the same --keep/--drop/--type/--null-value flags used to create it)")
    p.add_argument("original")
    p.add_argument("anonymized")
    _common(p)
    _run_options(p)
    _encrypt_options(p)
    p.add_argument("--unordered", action="store_true", help="the output was written with --shuffle-rows")
    p.add_argument("--guarantee-anonymity", action="store_true",
                   help="not possible: says why output made with this option cannot be verified afterwards")
    p.add_argument("--report", metavar="FILE", help="write the verification report as JSON")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("profile", help="save and list named sets of options (see --profile)")
    psub = p.add_subparsers(dest="profile_cmd", required=True)
    p = psub.add_parser("save", help="save the given options under a name in the config file",
                        description="Save options under NAME so later runs can use --profile NAME. "
                        "Only option values are stored (column names, types, flags), never data.")
    p.add_argument("name", metavar="NAME")
    _common(p)
    _anonymize_options(p)
    _encrypt_options(p)
    p.set_defaults(func=cmd_profile_save)
    p = psub.add_parser("list", help="print the config file in use and its profiles")
    p.add_argument("--config", metavar="FILE", help="config file to read")
    p.set_defaults(func=cmd_profile_list)

    a = ap.parse_args(argv)
    try:
        if a.cmd != "profile":
            a.settings = _resolve(a)
            a.format, a.delimiter = a.settings.get("format"), a.settings.get("delimiter")
        return a.func(a)
    except (ValueError, RuntimeError, OSError) as e:
        print(f"lookalike: error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
