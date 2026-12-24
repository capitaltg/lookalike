# Verification

Verification answers one question: *does this output file still contain, or
fail to match the structure of, the original?* It works only from the two
files. It never sees the pairing of originals to fakes, so it can be repeated
by anyone who holds both.

## When it runs

- **Automatically, in `anonymize`, twice.** First, the exact bytes of each
  anonymized file are parsed again and checked against the original. If a
  file fails, no output is left and the exit code is `2`. Then the output,
  written under a temporary name ending in `.unverified`, is read back from
  disk and taken apart the way a recipient would: decompressed and opened
  member by member. Every member must be there, with exactly the content
  that was verified, and nothing else. Only then is the output given its
  name.

  Output of up to 32 MiB is checked in memory before anything is written,
  not even temporarily. Larger output is written to the `.unverified` file
  while it is being checked, and that file is deleted if the check fails.
  See [Large files](large-files.md).

  Output encrypted with a passphrase is decrypted for the read-back. Output
  encrypted to a public key cannot be (there is no private key), so the
  bytes on disk are matched against the encrypted data that was produced
  from the verified content.
- **On demand, with `verify`.**

  ```
  lookalike verify original.csv anonymized.csv
  ```

  Pass the same `--keep`, `--drop`, `--type`, `--null-value` and
  `--no-null-tokens` options used when anonymizing. They change how columns
  are judged; with different options a good file may be reported as failing.
  If you anonymized with `--profile NAME`, pass the same `--profile NAME`.

## The checks

For the file as a whole:

- same number of records;
- same structure in every record: keys, nesting and list lengths (minus
  dropped columns);
- for CSV, the same header.

For each anonymized column:

| Check | Fails when |
|---|---|
| Blanks | A blank cell moved, appeared, disappeared or changed |
| One-to-one | Two originals share a fake, or one original got two fakes |
| Frequencies | The counts per distinct value differ |
| Changed | Any cell still holds its original value |
| Types | A value changed kind (a number became text) |
| No reuse | An output value equals any original value of the same column, ignoring case. Applies to all types except `int`, `float`, `date`, `datetime`, `bool`, `state` and `country`, where overlap is unavoidable or harmless. |
| Pattern | The column has a `regex:` type and an output value does not match the pattern |

For each kept column: every cell is identical to the original.

Booleans are exempt from the *Changed* check, since a two-valued column that
is always flipped would be as readable as one that never is.

## The report

`--report FILE` writes the results as JSON. It contains column names, the
options you passed and counts. It never contains cell values, so it can be
stored alongside the output as a record of the run.

Top level:

| Field | Meaning |
|---|---|
| `passed` | `true` only if every check passed |
| `issues` | One line per failed check; empty when passed |
| `warnings` | Things that did not fail but deserve a look (kept columns, booleans, null markers) |
| `records` | Number of records compared |
| `row_aligned` | `false` when rows could only be compared as totals (`--unordered`) |
| `randomness` | Secure system source, or seeded |
| `profile` | The `--profile` name, when one was used. `options` already includes what it contributed |
| `options` | The options used |
| `preserved_by_design` | The properties the tool keeps on purpose |
| `columns` | Per-column results, below |

Per column:

| Field | Meaning |
|---|---|
| `type`, `format`, `action` | How the column was treated |
| `cells`, `nulls` | Total cells and how many were blank |
| `distinct_in`, `distinct_out` | Distinct non-blank values before and after |
| `uniqueness_in`, `uniqueness_out` | Distinct values divided by non-blank cells |
| `frequency_distribution_match` | Value counts are the same before and after |
| `one_to_one` | Originals and fakes pair up exactly |
| `unchanged_cells` | Cells still holding their original value (must be 0) |
| `output_values_seen_in_original` | Output values that also occur among the column's originals. `null` (not counted) for a large column of a type where this is allowed |
| `strict` | Whether the previous count must be 0 for this type |
| `low_entropy_cells` | Boolean cells, exempt from the changed check |
| `null_token_cells` | Cells such as `NA` that were treated as blank |
| `large` | Present and `true` when the column has more than a million different values and was checked in bounded memory. See [Large files](large-files.md) |
| `passed`, `issues` | Result for this column |

Example:

```json
"email": {
  "type": "email",
  "action": "anonymize",
  "cells": 6,
  "nulls": 0,
  "distinct_in": 5,
  "distinct_out": 5,
  "frequency_distribution_match": true,
  "one_to_one": true,
  "unchanged_cells": 0,
  "output_values_seen_in_original": 0,
  "strict": true,
  "passed": true,
  "issues": []
}
```

### Archives and directories

When the input holds several data files, the top level has `passed`,
`records` (the total), `issues`, `warnings`, and:

| Field | Meaning |
|---|---|
| `files` | One report per data file, keyed by its path in the input, each with the fields described above |
| `copied` | Files passed through unchanged (`--copy`) |
| `skipped` | Files left out (`--skip`) |

`passed` is `true` only if every file passed. The report of an `anonymize`
run also has `output_encryption`: `none`, `passphrase` or `public key`. It
never contains a passphrase, a key or a reference to one.

## Shuffled rows

When `anonymize` runs with `--shuffle-rows` it remembers the new order for
its own check, so that check is as thorough as usual.

A later `verify` does not know the order. Run it with `--unordered`; it then
compares each column's totals (counts, frequencies, blanks, reuse) but cannot
confirm that every individual cell changed. The summary says so.

## Output with `--guarantee-anonymity`

[Such output](anonymity-guarantee.md) is made up, not mapped row by row, so
comparing it with the original cannot confirm it, and `verify` with this option
says so instead of checking. The run itself checks that the file on disk holds
exactly the records that were made up.
In its report, `columns` has `type`, `cells`, `nulls` and `distinct_out` of the
output only, `type_from_name` is `true` where the type was taken from the
column's name, and `guarantee` states ε, what it protects, and the noise used.

## What verification does not tell you

A pass means no value survived and the structure matches. It does not mean
the output is safe to publish: the patterns described in
[Privacy guarantees](privacy.md) are still there by design.
