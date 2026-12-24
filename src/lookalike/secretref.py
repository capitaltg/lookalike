"""Secrets are named, never typed.

A passphrase or key is given as a reference that says where to fetch it:

    env:VAR            the value of an environment variable
    file:PATH          the contents of a file
    cmd:COMMAND        the standard output of a command (run without a shell;
                       quote arguments as in a POSIX shell, on Windows too)
    aws-sm:NAME#field  an AWS Secrets Manager secret (``#field`` picks one key
                       of a JSON secret; NAME may be an ARN)
    conjur:ID          a CyberArk Conjur variable

The secret itself therefore never appears on the command line, in shell
history, in a profile or in a report. Nothing in this module prints or logs a
fetched value.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shlex
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import programs

SCHEMES = ("env", "file", "cmd", "aws-sm", "conjur")
TIMEOUT = 60


class SecretError(ValueError):
    pass


def split(ref: str, option: str) -> tuple[str, str]:
    """(scheme, rest) of a reference; rejects anything that looks like a literal secret."""
    scheme, sep, rest = ref.partition(":")
    if not sep or scheme not in SCHEMES or not _complete(scheme, rest):
        raise SecretError(
            f"{option} takes a reference to a secret, not the secret itself: "
            f"env:VAR, file:PATH, cmd:COMMAND, aws-sm:NAME#field or conjur:ID"
        )
    return scheme, rest


def _complete(scheme: str, rest: str) -> bool:
    """Whether a reference names something, as far as can be told without fetching it."""
    if scheme == "cmd":
        try:
            return bool(shlex.split(rest))
        except ValueError:  # unbalanced quotes
            return False
    return bool((rest.partition("#")[0] if scheme == "aws-sm" else rest).strip())


def check(ref: str, option: str) -> None:
    split(ref, option)


def valid(ref: object) -> bool:
    """Whether ``ref`` is a well-formed reference. Nothing is fetched."""
    if not isinstance(ref, str):
        return False
    scheme, sep, rest = ref.partition(":")
    return bool(sep) and scheme in SCHEMES and _complete(scheme, rest)


def resolve(ref: str, option: str) -> bytes:
    """Fetch the secret a reference points at."""
    scheme, rest = split(ref, option)
    value = _FETCH[scheme](rest, option)
    if not value:
        raise SecretError(f"{option}: {scheme}:{_shown(scheme, rest)} is empty")
    return value


def passphrase(ref: str, option: str) -> bytes:
    """A fetched secret used as a passphrase: one line, without its line ending."""
    value = resolve(ref, option)
    for end in (b"\r\n", b"\n", b"\r"):
        if value.endswith(end):
            value = value[: -len(end)]
            break
    # Ctrl-Z (0x1A) ends a text-mode read on Windows, which would cut the line gpg reads the passphrase from.
    if not value or any(c in value for c in b"\r\n\0\x1a"):
        raise SecretError(f"{option}: a passphrase must be a single non-empty line without control characters")
    return value


def _shown(scheme: str, rest: str) -> str:
    """The part of a reference that is safe to repeat in an error message."""
    return rest.split()[0] if scheme == "cmd" else rest


def _env(name: str, option: str) -> bytes:
    if name not in os.environ:
        raise SecretError(f"{option}: environment variable {name} is not set")
    return os.environ[name].encode("utf-8")


def _file(path: str, option: str) -> bytes:
    try:
        return Path(path).expanduser().read_bytes()
    except OSError as e:
        raise SecretError(f"{option}: cannot read {path}: {e.strerror or e}") from None


def _run(args: list[str], option: str, what: str, known_cli: bool = True) -> bytes:
    """What a program prints. ``known_cli``: aws or conjur, given a name; not a command of the user's own."""
    if known_cli and programs.WINDOWS and args[0].lower().endswith((".bat", ".cmd")):
        # Windows runs these through its command interpreter, which would act on such characters
        # in a name (aws.cmd is how the AWS CLI comes when it is installed with pip).
        if any(c in a for a in args[1:] for c in '"%&|<>^!\r\n'):
            raise SecretError(f"{option}: {what} is a batch file here, and the name has characters it cannot be given")
    try:
        r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
    except FileNotFoundError:
        raise SecretError(f"{option}: {what}: command not found: {args[0]}") from None
    except subprocess.TimeoutExpired:
        raise SecretError(f"{option}: {what} did not finish within {TIMEOUT} seconds") from None
    except OSError as e:
        raise SecretError(f"{option}: {what}: {e.strerror or e}") from None
    if r.returncode != 0:
        # A known CLI explains itself on stderr (expired sign-in, access denied). What an arbitrary
        # command prints there is not repeated: it could be the secret.
        said = r.stderr.decode("utf-8", "replace").strip()[-500:] if known_cli else ""
        raise SecretError(f"{option}: {what} failed with exit status {r.returncode}" + (f": {said}" if said else ""))
    return r.stdout


def _cmd(command: str, option: str) -> bytes:
    try:
        args = shlex.split(command)  # POSIX quoting rules on every platform
    except ValueError:
        raise SecretError(f"{option}: cmd: unbalanced quotes in the command") from None
    if not args:
        raise SecretError(f"{option}: cmd: needs a command")
    what = f"the command {args[0]!r}"
    if programs.WINDOWS and not os.path.dirname(args[0]):  # Windows would try the current directory first
        found = programs.which(args[0])
        if found is None:
            raise SecretError(f"{option}: {what}: command not found: {args[0]}")
        args[0] = found
    return _run(args, option, what, known_cli=False)


def _aws(rest: str, option: str) -> bytes:
    name, _, field = rest.partition("#")
    if not name:
        raise SecretError(f"{option}: aws-sm: needs a secret name or ARN")
    # arn:aws:secretsmanager:REGION:ACCOUNT:secret:NAME
    parts = name.split(":")
    region = parts[3] if name.startswith("arn:") and len(parts) > 5 else None
    try:
        import boto3  # optional: pip install 'lookalike[aws]'
    except ImportError:
        boto3 = None
    if boto3 is not None:
        try:
            got = boto3.client("secretsmanager", region_name=region).get_secret_value(SecretId=name)
        except Exception as e:  # botocore raises many types; none of them carries the secret
            raise SecretError(f"{option}: AWS Secrets Manager: {e}") from None
        text, blob = got.get("SecretString"), got.get("SecretBinary")
    elif cli := programs.which("aws"):
        args = [cli, "secretsmanager", "get-secret-value", "--secret-id", name, "--output", "json"]
        out = _run(args + (["--region", region] if region else []), option, "the AWS CLI")
        try:
            got = json.loads(out)
            text = got.get("SecretString")
            blob = base64.b64decode(got["SecretBinary"]) if got.get("SecretBinary") else None
        except (ValueError, AttributeError):
            raise SecretError(f"{option}: the AWS CLI did not return a secret") from None
    else:
        raise SecretError(
            f"{option}: aws-sm: needs either the AWS CLI (aws) on the PATH or boto3 (pip install 'lookalike[aws]')"
        )
    if not field:
        return text.encode("utf-8") if text is not None else (blob or b"")
    try:
        value = json.loads(text if text is not None else blob)[field]
    except (ValueError, TypeError):
        raise SecretError(f"{option}: aws-sm:{name} is not a JSON secret, so #{field} cannot be read") from None
    except KeyError:
        raise SecretError(f"{option}: aws-sm:{name} has no field {field!r}") from None
    if not isinstance(value, str):
        raise SecretError(f"{option}: aws-sm:{name}#{field} is not a string")
    return value.encode("utf-8")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):  # a redirect would carry the access token to another host
        return None


def _http(url: str, option: str, *, data: bytes | None = None, headers: dict[str, str]) -> bytes:
    host = urllib.parse.urlsplit(url)
    if host.scheme != "https" and not (host.scheme == "http" and host.hostname in ("localhost", "127.0.0.1", "::1")):
        raise SecretError(f"{option}: CONJUR_APPLIANCE_URL must be an https:// address")
    ctx = None
    if host.scheme == "https":
        pem, ca = os.environ.get("CONJUR_SSL_CERTIFICATE"), os.environ.get("CONJUR_CERT_FILE")
        try:
            ctx = ssl.create_default_context(cadata=pem) if pem else ssl.create_default_context(cafile=ca or None)
        except (OSError, ssl.SSLError) as e:
            raise SecretError(f"{option}: cannot load the Conjur CA certificate: {e}") from None
    handlers = [_NoRedirect()] + ([urllib.request.HTTPSHandler(context=ctx)] if ctx else [])
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    where = f"{host.scheme}://{host.netloc}{host.path}"
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        raise SecretError(f"{option}: Conjur answered {e.code} {e.reason} for {where}") from None
    except (urllib.error.URLError, OSError) as e:
        raise SecretError(f"{option}: cannot reach Conjur at {where}: {getattr(e, 'reason', e)}") from None
    except Exception as e:  # whatever it is, its text may quote a header, and a header holds the token
        raise SecretError(f"{option}: the request to Conjur at {where} failed ({type(e).__name__})") from None


def _conjur(ident: str, option: str) -> bytes:
    """Read a Conjur variable: over the REST API when a machine identity is set
    in the environment, otherwise through the logged-in ``conjur`` CLI."""
    env = os.environ
    url, account = env.get("CONJUR_APPLIANCE_URL"), env.get("CONJUR_ACCOUNT")
    token_file = env.get("CONJUR_AUTHN_TOKEN_FILE")
    login, api_key = env.get("CONJUR_AUTHN_LOGIN"), env.get("CONJUR_AUTHN_API_KEY")
    if url and account and (token_file or (login and api_key)):
        base, q = url.rstrip("/"), urllib.parse.quote
        if token_file:
            raw = _file(token_file, option).strip()
            token = base64.b64encode(raw) if raw.startswith(b"{") else raw
        else:
            token = _http(
                f"{base}/authn/{q(account, safe='')}/{q(login, safe='')}/authenticate",
                option, data=api_key.encode("utf-8"), headers={"Accept-Encoding": "base64"},
            ).strip()  # fmt: skip
        if not re.fullmatch(rb"[A-Za-z0-9+/=_-]+", token):
            raise SecretError(f"{option}: Conjur did not supply a usable access token")
        return _http(
            f"{base}/secrets/{q(account, safe='')}/variable/{q(ident, safe='')}",
            option, headers={"Authorization": f'Token token="{token.decode("ascii")}"'},
        )  # fmt: skip
    if cli := programs.which("conjur"):
        out = _run([cli, "variable", "get", "-i", ident], option, "the Conjur CLI")
        # the CLI prints the value and a line ending
        return out[:-2] if out.endswith(b"\r\n") else out[:-1] if out.endswith(b"\n") else out
    raise SecretError(
        f"{option}: conjur: needs either the conjur CLI on the PATH (after 'conjur login') or "
        "CONJUR_APPLIANCE_URL, CONJUR_ACCOUNT and CONJUR_AUTHN_LOGIN + CONJUR_AUTHN_API_KEY "
        "(or CONJUR_AUTHN_TOKEN_FILE) in the environment"
    )


_FETCH = {"env": _env, "file": _file, "cmd": _cmd, "aws-sm": _aws, "conjur": _conjur}
