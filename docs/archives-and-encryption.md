# Compressed, encrypted and archived files

`lookalike` reads a data file that is compressed, encrypted, inside an archive
or directory, or any combination of these. You do not unpack or decrypt
anything yourself, and the original never touches the disk in the clear.

```
lookalike anonymize orders.csv.gz       safe.csv.gz
lookalike anonymize orders.csv.gpg      safe.csv      --passphrase env:GPG_PASS
lookalike anonymize export.zip          safe.zip      --copy README.txt
lookalike anonymize export.tar.gz.gpg   safe.tar.gz   --passphrase env:GPG_PASS
lookalike anonymize exports/            safe-exports/
```

## The file name says how a file is read

Suffixes are peeled from the right. `orders.csv.gz.gpg` is decrypted, then
decompressed, then read as CSV.

| Suffix | Meaning |
|---|---|
| `.gz`, `.bz2`, `.xz` | Compression |
| `.gpg`, `.pgp`, `.asc` | OpenPGP encryption (`.asc` is the text "armored" form). Needs the `gpg` program. |
| `.zip`, `.tar` | Archive. `.tgz`, `.tbz2` and `.txz` are short for `.tar.gz`, `.tar.bz2`, `.tar.xz`. |
| `.csv`, `.json`, `.jsonl`, `.parquet`, ... | The data itself; see [File formats](formats.md) |

Archives and directories are opened to any depth (up to 8 archives inside one
another), and every member is read by its own name: a zip may hold
`a.csv.gz`, `b.json.gpg` and another zip.

The same goes for the output of a single file: **the output name you give
decides how it is written.** `safe.csv.gz` is gzip-compressed, `safe.csv` is
not, whatever the input was. An archive stays the same kind of archive, and a
directory becomes a directory (which must not exist yet).

## What the output looks like

- **Members keep their names and their compression.** `sub/b.json.gz` in the
  input is `sub/b.json.gz` in the output.
- **Encryption is removed.** The output is anonymized, so it is written
  unencrypted and the `.gpg` suffix is dropped: `a.csv.gpg` becomes `a.csv`.
  To encrypt it again, see [Encrypting the output](#encrypting-the-output).
- **Only names and contents are carried over.** File times, owners,
  permissions and archive comments are not copied from the original, and
  empty directories inside an input directory are not recreated.
- **All or nothing.** Every data file is verified before the output gets
  its name; the finished output is then read back from disk and must hold
  exactly what was verified. If one member fails, or anything goes wrong, no
  output is left behind.

Each data file is anonymized on its own. The same customer ID in two files
gets two unrelated fakes.

## Files that are not data

An archive or directory often holds more than data: a README, a manifest, a
checksum file. `lookalike` cannot know whether such a file contains anything
sensitive, so by default it **stops** and names the file. Decide for each
kind what should happen:

| Option | Meaning |
|---|---|
| `--copy PATTERN` | Put matching files in the output exactly as they are, without opening them. Repeatable. |
| `--skip PATTERN` | Leave matching files out of the output. Repeatable. |

A pattern is a glob matched against the file's path inside the input
(`docs/README.txt`, or `inner.zip/notes.txt` for a file in a nested archive)
and against its name alone (`README.txt`). `--skip` wins when both match.

```
lookalike inspect   export.zip                               # lists every member and flags the ones needing a decision
lookalike anonymize export.zip safe.zip --copy '*.md' --skip '*.log'
```

`--copy` and `--skip` also work on data files and on a whole nested archive
(`--skip old-exports.zip`). A skipped file is not opened at all, so a damaged
one can be skipped. A copied file is not anonymized: the run lists every
copied and skipped file as a warning and in the report. **A file copied out of
an encrypted archive is in the output as it was**: unless the output is
encrypted again, anyone who has the output can read it. The warning names
those files separately.

Symbolic links, special files and members protected with zip's own password
feature cannot be read. They stop the run unless a `--skip` pattern matches
them. Archives made on macOS often contain `._name` and `__MACOSX/` entries
that hold file attributes; the run stops at the first one and tells you to
pass `--skip '._*'`.

## Encrypted input

`lookalike` runs the `gpg` program (GnuPG 2.2 or newer) to decrypt. On
Windows it comes with Git Bash and with Gpg4win; on macOS, `brew install
gnupg`. On Windows, `gpg`, `aws`, `conjur` and the programs of `cmd:` are looked
for in the folders your `PATH` names in full, and not in the current directory:
a program that came with the data is not run.

A passphrase or key is never typed on the command line, where it would end up
in your shell history and in the process list. You name **where it is** and
`lookalike` fetches it:

| Reference | The secret is |
|---|---|
| `env:VAR` | the value of environment variable `VAR` |
| `file:PATH` | the contents of a file |
| `cmd:COMMAND` | what a command prints, e.g. `cmd:pass show team/gpg`. Run directly, not through a shell; quote arguments the way a POSIX shell does, on Windows too (`cmd:'C:\tools\getpw.exe' --name "team gpg"`). (Windows itself runs a `.cmd` or `.bat` file through its command interpreter.) Not accepted from a `lookalike.toml` that was only [found in the current directory](cli.md#profiles). |
| `aws-sm:NAME` | an AWS Secrets Manager secret. `aws-sm:NAME#field` picks one key of a JSON secret. `NAME` may be an ARN. |
| `conjur:ID` | a CyberArk Conjur variable |

| Option | Meaning |
|---|---|
| `--passphrase REF` | The passphrase of a file encrypted with a passphrase (`gpg -c`), and the passphrase that unlocks `--key`. One passphrase serves both. |
| `--key REF` | A private key (the text `gpg --export-secret-keys --armor` writes) for a file encrypted to a public key. |

A file encrypted with a passphrase:

```
export GPG_PASS="$(aws secretsmanager get-secret-value --secret-id team/gpg --query SecretString --output text)"
lookalike anonymize orders.csv.gpg safe.csv --passphrase env:GPG_PASS
```

or without the variable:

```
lookalike anonymize orders.csv.gpg safe.csv --passphrase aws-sm:team/gpg#passphrase
```

A file encrypted to a key that is kept in a secret store:

```
lookalike anonymize orders.csv.gpg safe.csv \
    --key aws-sm:team/gpg#private_key --passphrase aws-sm:team/gpg#passphrase
```

With `--key`, the key is imported into a temporary keyring that is deleted
when the run ends. Your own gpg keyring is neither read nor changed. Without
`--key`, your own keyring is used, so a key you have already imported with
`gpg --import` works as it does with `gpg` itself; `--passphrase` then unlocks
it. If you leave `--passphrase` out, gpg asks for it in its own prompt window
when it can, and the run waits for you. With `--key`, nothing is ever asked: a
key that needs a passphrase and gets none stops the run.

Your `gpg.conf` is not read, so a setting there cannot send decrypted data to
a file. A file encrypted without integrity protection (very old tools) is
refused. A signature inside an encrypted file is not checked. When gpg fails,
the error gives gpg's result codes and not its own message, because that
message can quote a line of the file.

### Where the secret stores are reached

- **AWS Secrets Manager** uses your usual AWS sign-in (environment variables,
  an SSO profile, an instance role). It needs either the `aws` command or
  `pip install "lookalike[aws]"`.
- **Conjur** uses the REST API when `CONJUR_APPLIANCE_URL`, `CONJUR_ACCOUNT`
  and either `CONJUR_AUTHN_LOGIN` + `CONJUR_AUTHN_API_KEY` or
  `CONJUR_AUTHN_TOKEN_FILE` are set (`CONJUR_CERT_FILE` or
  `CONJUR_SSL_CERTIFICATE` for a private CA); otherwise it runs
  `conjur variable get -i ID`, which works after `conjur login`.

## Encrypting the output

Anonymized output is unencrypted unless you ask. To encrypt it, end the
output name in `.gpg` (or `.asc`) and name a passphrase or a public key:

| Option | Meaning |
|---|---|
| `--encrypt-passphrase REF` | Encrypt the output with this passphrase. |
| `--encrypt-key REF` | Encrypt the output to this public key (the text `gpg --export --armor` writes). |

```
lookalike anonymize orders.csv.gpg safe.csv.gpg \
    --passphrase env:GPG_PASS --encrypt-passphrase env:SHARE_PASS
```

Inside an archive or directory, the members that were encrypted in the input
are encrypted again and keep their `.gpg` names; the others are left as they
were.

**The output key must not be the input key.** Whoever can read the anonymized
copy should not thereby hold the key to the original. The run stops, before
writing anything, when:

- `--encrypt-passphrase` is the same passphrase as `--passphrase`, even when
  the two come from different places;
- `--encrypt-passphrase` turns out to open an input file;
- `--encrypt-key` is the key given as `--key`, or a key an input file is
  encrypted to, or the input has hidden recipients (so it cannot be shown
  that the output key is not one of them).

If you name an output key but nothing would be encrypted (the output name has
no `.gpg`), the run also stops rather than quietly write plain output.

## Checking later

`verify` reads both sides the same way. Pass the options that were used to
create the copy; they also say what each member should be called (`a.csv`, or
`a.csv.gpg` when an output key was named), and a member under another name
counts as missing:

```
lookalike verify export.zip.gpg safe.zip --passphrase env:GPG_PASS --copy README.txt
lookalike verify orders.csv.gpg safe.csv.gpg --passphrase env:GPG_PASS --encrypt-passphrase env:SHARE_PASS
```

`--copy` and `--skip` patterns are matched against the original's names, as
they were when the copy was made.

`verify` also checks how the copy is encrypted, and stops if it is not what
the options say:

- an encrypted copy needs `--encrypt-passphrase` or `--encrypt-key` to be
  opened. The original's passphrase or key is never tried on it;
- with `--encrypt-key`, the copy must be encrypted to that key and to no
  other;
- when an output key or passphrase is named and nothing in the copy is
  encrypted, verification fails.

Output encrypted to a public key can be verified later only by someone whose
own gpg keyring holds the matching private key. gpg unlocks that key its usual
way (its prompt window, or the agent's cache); `--passphrase` belongs to
`--key`.

## Saving the options

References are safe to store, so a [profile](cli.md#profiles) can hold them:

```
lookalike profile save vault --passphrase aws-sm:team/gpg#passphrase --copy README.txt
lookalike anonymize export.zip.gpg safe.zip --profile vault
```

## Limits

- Archives are held in memory, and so are JSON and Parquet files. Such a
  file, plus everything it expands to when decrypted, decompressed and
  unpacked (all layers and members added up), may take at most 1 GiB by
  default; change that with `--max-size MIB`. The cap also stops a small
  archive that expands enormously. In a directory, each file has its own
  allowance. One input file may hold at most 100,000 archive members, nested
  archives included.
- CSV, TSV and JSON Lines files that are not inside an archive are read as a
  stream, through their compression and encryption, and have no size limit
  unless you give `--max-size`. See [Large files](large-files.md).
- An archive member whose name points outside the archive (`../x`, `/x`)
  stops the run.
- **File and member names are not anonymized.** `john_smith_2024.csv` keeps
  its name. Rename such files before sharing.
- Decrypted originals are never written to disk. Data, keys and
  passphrases reach `gpg` through a pipe, never as files or command-line
  arguments.
- Not supported: `.zst`, `.7z` and `.rar`, zip's own password protection,
  and files signed but not encrypted.
