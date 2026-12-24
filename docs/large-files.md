# Large files

CSV, TSV and JSON Lines files of any size can be anonymized, including
compressed and encrypted ones (`claims.csv.gz.gpg`), alone or as files of a
directory. They are read as a stream and never loaded whole, so a 100 GB file
does not need 100 GB of memory.

```
lookalike anonymize claims.csv.gz.gpg claims-safe.csv.gz --passphrase env:GPG_PASS
```

Nothing has to be switched on. This page says what to expect.

## How a large file is processed

1. **First reading.** The file is read from start to end to learn each
   column's type and its distinct values. Fakes are then drawn.
2. **Second reading.** The file is read again. Every value is replaced and
   the output is written a block of rows at a time. As the output is
   produced, its bytes are parsed again by a separate reader and checked
   against the original rows, as [verification](verification.md) describes.
3. **Read-back.** The finished output is read once more from disk and must
   be, byte for byte, what was just verified. Only then does it get its name.

An encrypted or compressed input is decrypted and decompressed once per
reading. The decrypted original is never written to disk.

## What is still loaded whole

| Input | Held in memory? |
|---|---|
| CSV, TSV, JSON Lines (also `.gz`, `.bz2`, `.xz`, `.gpg`; also as files of a directory) | No, streamed |
| JSON (`.json`) and Parquet | Yes |
| Any file inside a `.zip` or `.tar` archive | Yes |
| Any file when `--shuffle-rows` is used | Yes |

Files that are loaded whole are limited by `--max-size` (1 GiB by default).
For a very large export, use CSV or JSON Lines, and a directory of files
rather than an archive.

## Memory

Memory depends on how many *different* values the columns hold, not on the
size of the file.

- **A column with up to a million different values** is held one entry per
  value: about half a kilobyte each, so at most about half a gigabyte for
  such a column.
- **A column with more than a million different values** is held in part.
  Each value that occurs more than once still takes about half a kilobyte.
  Each value that occurs only once (a row ID, a timestamp, a free-text note)
  takes about 10 bytes: such values are tracked in compact bit tables
  instead of being held. These columns are marked `"large": true` in the
  report. (In JSON Lines this applies to text values. Numbers in such a
  column are held one entry each.)

As a guide:

| Column | Rows | Memory |
|---|---|---|
| Unique ID | 500 million | about 5 GB |
| Customer number, 5 million customers | 500 million | about 2.5 GB |
| Customer number, 50 million customers | 500 million | about 25 GB |
| Timestamp to the second, spread over one year | 500 million | about 16 GB |
| Status code, state, date of birth | any | negligible |

So the columns to watch are those with tens of millions of values that each
occur several times: a person identifier repeated on every transaction, or
a timestamp to the second in a file with far more rows than there are
seconds in its time span. If such a column is not needed in the output,
`--drop` it: a dropped column costs nothing. (`--keep` does not save
memory, because a kept column is still verified.)

`lookalike inspect FILE` reads the file once and prints the number of
different values per column (marked `~` for large columns), which shows
what to expect before a long run.

Three options hold more than this:

- `--preserve-order` needs all values of a numeric or date column at once,
  so such a column is held one entry per value whatever its size.
- `--shuffle-rows` loads the whole file.
- `--guarantee-anonymity` reads the file once, as a stream, but holds every
  different value of every column and then the whole output.

## Time

Expect roughly 4 to 5 MB of CSV per second on one processor core: about 3
hours for 50 GB and 6 hours for 100 GB. `lookalike` uses one core, so
several files can be processed at the same time, one process each, if
there is memory for them. Measured on a laptop, plain CSV with 18 columns:

| File | Rows | Time | Peak memory |
|---|---|---|---|
| 35 MB | 200,000 | 8 s | 0.6 GB |
| 356 MB | 2 million | 80 s | 1.0 GB |
| 3.6 GB | 20 million | 13 min | 4.6 GB |

(The last file has a timestamp column in which 4 million values occur more
than once, and four columns with a million different values each: that is
where its memory goes.)

Most of the time goes into drawing a fake for each different value, so a
file with few different values is faster than these, and one where every
cell is unique is slower.

If [numpy](https://numpy.org) is installed (`pip install numpy`), the bit
tables of large columns are handled several times faster. Without it the
result is the same.

## Disk space

- Output of more than 32 MiB is written to disk while it is being verified,
  under a temporary name ending in `.unverified` next to the output. On
  Linux and macOS only the user running `lookalike` can read that file (or,
  for a directory, look inside it) until it has passed; on Windows it has
  the permissions of the folder it is in, as the finished output will. If
  verification fails, it is deleted and no output is left. Smaller output
  is verified in memory first, as before.
- You need free space for the output only. Nothing else is written.

## Size limits

Without `--max-size`, a streamed file may be of any size, and a file that is
loaded whole may take up to 1 GiB. With `--max-size MIB`, that limit applies
to both.

A single line of a streamed file may be at most as long as the limit for
files that are loaded whole (1 GiB by default).

## Seeds

With `--seed`, the same input file gives the same output, also for large
files. The same rows stored differently (say, compressed and uncompressed)
give the same output too.

## Verifying a large file later

`lookalike verify original.csv anonymized.csv` streams both files in the
same way. It takes a little over half the time of `anonymize` (8 minutes
for the 3.6 GB file above) and somewhat less memory (3.6 GB for it). For a
column with more than a million different values it may read the original a
third time.

`verify --unordered` (for output written with `--shuffle-rows`) compares
each column as a whole and holds every different value of it.

Such a column can only be confirmed in bounded memory if the output was made
by this version of `lookalike` or a later one. For output made by an older
version, or by another tool, `verify` may report that values "could not be
shown to occur once". It never passes an output that is wrong. To check such
an output anyway, let `verify` hold every value (this needs about a kilobyte
of memory per different value):

```
LOOKALIKE_LARGE_COLUMN=1000000000 lookalike verify original.csv anonymized.csv
```

## How the bit tables keep the guarantees

The guarantees are the same for large columns: the same original always
becomes the same fake, different originals become different fakes, and no
fake is an original value of its column.

A value that occurs once needs no entry in the mapping, because it is never
looked up again. It only needs a fake that nothing else has. `lookalike`
keeps bit tables (Bloom filters) of the column's original values and of the
fakes handed out. Such a table can say "this is certainly new" or "this may
have been seen". A fake is used only when the tables say it is certainly new
and certainly not an original; otherwise another one is drawn. The verifier
builds its own tables from the two files and accepts a value as unique only
on a "certainly new". When it cannot be certain, it reports a failure.

Fakes are still drawn at random and are not computed from the original
values. See [Privacy guarantees](privacy.md).
