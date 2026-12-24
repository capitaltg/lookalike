# Guaranteed anonymity

Normally `lookalike` replaces every value but keeps the pattern of the data
exactly: which rows share a value, how often each value occurs, where the
blanks are. Someone who already knows a person's details could look for their
pattern ([Privacy guarantees](privacy.md)).

`--guarantee-anonymity` closes that gap with a mathematical guarantee, and
gives up exact patterns in return:

```
lookalike anonymize orders.csv safe.csv --guarantee-anonymity --person customer_id
```

It is off unless you ask for it.

## What is guaranteed

The output is **differentially private**. In plain words:

> Take any one person out of the source, or put anyone in. The chance of
> getting any particular output changes by at most a factor of e^ε, which is
> 2.72 for the default ε of 1.

So nobody can tell from the output, beyond that factor, whether a given person
was in the source at all. What their records *said* is protected too, by twice
the ε: a person with other data is one person less and one more. This holds

- whatever else they know, including every other record of the source;
- however much computing power they have;
- also against someone who has read this page and the source code.

No row of the output belongs to a row of the source. The source is only used
to answer a fixed list of questions of the form "how many records ...?".
Random noise is added to every answer, and the output is made up from the
noisy answers.

It is a limit on what the output gives away *about a person*, not a promise
that it gives away nothing at all. Facts about the whole group are meant to
come through: if most customers in the source are from one city, that shows.

## `--person`: whose anonymity

Without `--person`, the guarantee covers each **record** on its own. If one
person can have many records, name the column that tells people apart:

```
--person customer_id
```

Then all records of a person are protected together. To make that possible, at
most 10 records of each person are used (the first ones in the file); change
that with `--records-per-person N`.

- A larger `N` means more noise: ten records per person need ten times the
  noise of one. A smaller `N` leaves out more of the data of people with many
  records, so the output has fewer records than the source.
- Pick `N` from what you know about the data in general, not by trying which
  output looks best.
- Records with nothing in that column, or only a null token such as `NA`, are
  left out.
- The person column is itself made up in the output like any other. You can
  also `--drop` it.
- Upper and lower case, spaces around it, and `1` or `"1"` make no difference
  to who an ID stands for. Otherwise two different IDs (`7` and `007`) count as
  two people. If your data knows someone under several IDs, clean that up
  first.
- IDs must be text or whole numbers. Fractions, numbers with a decimal point in
  JSON (`7.0`), and whole numbers of 16 digits and more in a floating-point
  column of a Parquet file are refused: different ones may have become the same
  already.

## `--epsilon`: how strong

| ε | Largest change in probability | |
|---|---|---|
| 0.1 | 1.1 times | very strong; needs a lot of data |
| **1** | 2.7 times | strong; the default |
| 3 | 20 times | moderate |
| 10 | 22,000 times | weak; `lookalike` warns above this |

Smaller is more private and noisier. ε covers the whole output: it is shared
by all columns, and by all files when the input is a directory or an archive,
since one person may be in each of them.

**Every output counts.** Publish two outputs made from the same data with ε = 1
each, and together they are only good for ε = 2. Make one and give that one to
everybody.

## What comes out

The same columns in the same format (those of a JSON file in alphabetical
order), with approximately the same

- number of records;
- share of blanks and of null tokens such as `NA`;
- number of different values in each column, and how often each occurs;
- types, date formats, number of decimals, and shape of codes (`AA-0000`);
- range and rough distribution of numbers and dates (dates by year).

From a run on 20,000 made-up orders with 17 columns, ε = 1:

| Column | Source | Output |
|---|---|---|
| records | 20,000 | 20,390 |
| `city`, records per value | 8334, 3765, 3647, 3388, 866 | 8361, 4016, 3741, 3495, 777 |
| `status`, records per value | 14029, 4017, 1349, 605 | 14370, 4149, 1316, 555 |
| `customer_id`, different values | 2,498 | 2,508 |
| `order_id`, different values | 20,000 (all) | 20,390 (all) |
| `discount`, blank | 7,957 | 8,055 |

What does **not** survive:

- **Relations between columns.** Each column is made up on its own. The same
  customer number appears with different names, and a city with any state. If a
  test needs rows that hang together, this mode is not for it.
- **Anything rare.** What fewer than a certain number of records have in common
  is most likely lost in the noise. That number is in the report as
  `smallest_visible_count`. It says what you can expect to see, not what is
  hidden for sure: what is promised about a person is the factor above, no more
  and no less.
- **Row order**, and which value was the frequent one.

### How much data is needed

Roughly, a feature must be shared by this many records to show:

| Columns | ε = 1 | ε = 3 | ε = 1, `--person` with 10 records each |
|---|---|---|---|
| 5 | 200 | 70 | 2,000 |
| 10 | 390 | 130 | 3,900 |
| 20 | 770 | 260 | 7,700 |

For a file with many columns and a few hundred records the output says almost
nothing about the source: types are then mostly taken from the column names,
with a warning. That is not a shortcoming of the tool; among so few, everybody
stands out. What helps:

- `--drop` columns nobody needs: each column left has more of ε to itself;
- `--type COLUMN=TYPE` for columns whose type is known. For codes,
  `--type 'sku=regex:[A-Z]{3}-\d{4}'` gives the shape without using any data;
- a larger ε, if you can accept it.

## What the guarantee rests on

**Taken as public**, and so not protected:

- the file format and the column names, which are in the output as they are:
  - CSV: the first line. **A file without a header line would have its first
    record published**; add one before. The delimiter is told from that line
    alone; where more than one fits, you have to name it with `--delimiter`.
    Column names with line breaks are refused;
  - JSON: all keys that occur, each with the keys above it (`address.city`).
    If keys are themselves data (an
    object with one key per customer), or a key that only one record has says
    something about it, do not use this mode, or `--drop` those keys;
  - Parquet: the schema, that is names and types. Any notes stored in it are
    left out;
- that the file can be processed at all. A run that ends in an error (a
  damaged file, one over `--max-size`, a CSV row longer than the header or
  with a stray quote, a JSON column with lists) releases nothing, but *that* it failed is visible to
  whoever is waiting for the output;
- how long the run took, and with it the time at which the file was written.
  (Times *in* the output and the report are those of the start of the run.);
- in an archive or directory, the number and names of the files;
- the options you pass.

**Not combinable** with options that would break it: `--keep`, `--copy`,
`--preserve-order` and `--seed` are refused. JSON or Parquet columns holding
lists must be `--drop`ped.

**What a record is.** The guarantee is about records as they are read: rows of
the CSV file with the delimiter used (it is that of the output), objects of the
JSON file (other values in place of an object are refused). If a wrong `--delimiter` breaks one row into several, each of them
counts as a record of its own.

**About adding or removing.** The factor is for one person more or less.
Between two sources in which one person's records are *different*, it applies
twice (e^(2ε)), as that is one person less and one more.

**Not checked afterwards.** The guarantee is a property of how the output was
made, not something two files can show. `lookalike verify` checks something
else, exact patterns, which such output does not have; with
`--guarantee-anonymity` it says so. The run itself checks that the file holds
exactly the records that were made up. A made-up value is not compared with the
source: a random name can happen to equal a real one. That is chance, and the
factor above covers it like anything else in the output; rejecting such a value
would tell something about the source.

**Safe to pass on:** the output and the `--report` file. The report holds only
noisy numbers in this mode. What `lookalike inspect` prints is exact and is
for you alone.

## Why it holds

For the reader who wants to check. The code is in
[`guarantee.py`](../src/lookalike/guarantee.py) and
[`noise.py`](../src/lookalike/noise.py).

1. **Few records per person.** Only the first `N` records of each person are
   counted, so adding or removing a person adds or removes at most `N` records.
   Whether a record is counted depends on that person's own records only.
2. **Questions that one record barely moves.** One question is asked about the
   file (how many records) and at most four about each column: how many cells
   are of each kind; how many have each look, or lie in each range of numbers;
   the sizes of the groups of equal values, largest first; and how many groups
   have at least 1, 2, 3, ... cells. The lists of kinds, looks and ranges are
   fixed in advance. One record more or less changes the answer to each
   question by 1 in total.
3. **Noise.** Every number in every answer, zeros included, gets independent
   noise from the discrete Laplace distribution, P(x) ∝ exp(−|x|/s). A question
   answered this way is (1/s)-differentially private for one record. With `d`
   columns and `f` files, `s = f · N · (1 + 4d) / ε`, so all answers together
   are ε-differentially private for one person.
4. **Nothing else is used.** The output is computed from the noisy answers, and
   computing with them cannot make them less private.

The noise is drawn with whole-number arithmetic from the operating system's
secure random source, using the exact method of
[Canonne, Kamath and Steinke (2020)](https://arxiv.org/abs/2004.00010).
Floating-point noise, the usual shortcut, is known to leak
([Mironov, 2012](https://doi.org/10.1145/2382196.2382264)). There is no "small
probability of failure" (δ = 0).

NIST's guide to judging such claims is
[SP 800-226](https://csrc.nist.gov/pubs/sp/800/226/final).
