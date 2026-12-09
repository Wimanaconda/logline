# Searches over long ranges: decisions for review (#126)

Written for the owner with the pull request that gives the events table skip
indexes the planner's terms can use. Numbered D126-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The measurements are
in [BENCH.md](../BENCH.md) ("Searches over long ranges"); the term forms
in [COMPATIBILITY.md](../COMPATIBILITY.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | The indexes are over `lower(_raw)`, the terms compiled to match | `tokenbf_v1` and `ngrambf_v1` over `lower(_raw)`; `hasToken` for a word, `LIKE` for a phrase or wildcard | built |
| 2 | Two bloom filters, sized for 20,000 tokens a block | 32 KiB and 64 KiB a block of four granules, three hashes | built |
| 3 | Reconciled on install and upgrade, in the schema package | `schema.Plan`, `Reconcile`, `Pending`; the installer's schema step; a `doctor` check | built |
| 4 | The key stays; `host` gets no index | measured: a bloom filter on `host` pruned 4 of 3,080 granules for a rare host but saved 26 ms of an 81 ms count over 18.5 million events on the copy | built |
| 5 | Codecs from the measurement | `Delta(8), ZSTD(1)` on the times; `_raw` keeps `ZSTD(3)`; `source` stays `String` | built |
| 6 | A term with an underscore is a substring match | was a ClickHouse error | built |
| 7 | Summary indexing stays a non-goal, written down | SEARCH.md, "Not yet" | built |
| 8 | `bench search` plants its needles | three events with unique words, `--clean` removes them | built |

## 1. The indexes are over `lower(_raw)`, the terms compiled to match

**Built.** Both skip indexes are defined over `lower(_raw)`. The planner
compiles a bare word to `hasToken(lower(_raw), word)`, a quoted phrase
or a term with punctuation to `lower(_raw) LIKE '%...%'` and a wildcard
to `lower(_raw) LIKE` with `%`, each with the term lower-cased too; a
term holding a byte beyond ASCII keeps `positionCaseInsensitiveUTF8` or
`ILIKE`, which fold the whole of Unicode and which the indexes do not
serve. The in-engine `search` lower-cases both sides as it did.

**Why.** 1.1.0 defined a `tokenbf_v1` index over `_raw` and compiled a
word to `hasTokenCaseInsensitive(_raw, word)`. `EXPLAIN indexes = 1`
shows that predicate reading every granule: a skip index serves a
function over the very expression it is built on, and the
case-insensitive functions are not among those the token filter
answers. ClickHouse's own guidance is an index over `lower(col)` and
`hasToken(lower(col), ...)`. `lower()` folds ASCII only, which is why a
term beyond ASCII keeps the slower functions: the same rows come back
either way, and ASCII is what log lines are.

**Else.** The `text` index (a full-text inverted index) is experimental
in the pinned ClickHouse and cannot be added to a table in place
without a rebuild; it is the step after the bloom filters when it is
stable. Compiling to `ILIKE` and leaving the index unused was the
status quo.

## 2. Two bloom filters, sized for 20,000 tokens a block

**Built.** `tokenbf_v1(32768, 3, 0)` and `ngrambf_v1(4, 65536, 3, 0)`,
both `GRANULARITY 4`: a filter per four granules (32,768 events), 32 KiB
for the tokens and 64 KiB for the 4-grams, three hash functions.

**Why.** A bloom filter's false-positive rate is set by bits per
distinct item and the hash count: at 20,000 distinct tokens in a block
the token filter reads about one block in a hundred for nothing, at
50,000 about one in twelve; 4-grams are more numerous than tokens, so
their filter is twice the size. That is 3.5 bytes of index per event as measured, 985 MiB for 298 million events, 6.3 % of the table on disk on the measured host. The
measured false-positive rates in BENCH.md come from the generator's
lines, which hold far fewer distinct tokens than real logs; they are the
floor.

**Else.** `GRANULARITY 1` (a filter per granule) selects less per hit
and costs four times the index bytes; a bigger filter lowers the rate at
the same cost in bytes. Either is a change to `schema.Indexes` that the
reconcile applies on the next upgrade, with the measurement to justify
it.

## 3. Reconciled on install and upgrade, in the schema package

**Built.** `schema.Indexes` and `schema.Codecs` are the one source for
the `CREATE TABLE` and for the reconcile: `Plan` reads
`system.data_skipping_indices` and `system.columns` and returns the
`ALTER`s an existing table needs (drop and add an index present under
the name with another expression or type, add a missing one and
`MATERIALIZE` it, `MODIFY COLUMN ... CODEC` where a codec differs);
`Reconcile` applies them; the installer's schema step, which `logline
upgrade` and a re-run of `logline install` run, calls it. `doctor`
reports a table behind this version, a mutation still running and one
that failed. An operator's own indexes are not touched.

**Why.** The table was created once with `CREATE TABLE IF NOT EXISTS`,
so no host that installed 1.1.0 would ever have gained an index this
version adds. The reconcile is idempotent and reads the table rather
than a version number, so a host that was altered by hand, or restored
from a backup of an older table, comes out the same. The index build
is a background mutation, as ClickHouse runs every `MATERIALIZE INDEX`;
the installer does not wait for it, and searches use the index once it
is built.

**Else.** The engine reconciling at start, as retention does its TTL:
an `ALTER` that rewrites gigabytes belongs to the operator's command
(`upgrade`), where its log and `doctor` are, not to a service start. A
migrations table with version numbers: more machinery for one table.

## 4. The key stays; `host` gets no index

**Built.** `ORDER BY (index, sourcetype, _time)` is unchanged and
`host` has no index.

**Why.** The primary key already prunes `index=` and `sourcetype=`,
the two filters every search carries; a MergeTree table's sorting key
cannot change in place, so the alternative was a rebuild of every
host's table. A bloom filter on `host` was measured on a copy of the
table instead: the filter read 4 of 3,080 granules for the rarest host and 752 for the commonest, and saved 15 to 26 ms of an 80 ms count over 18.5 million events. The filter prunes for a rare
host, but what it skips is cheap: a `host=` comparison on a
`LowCardinality` column scans at that speed anyway, and the raw-text
indexes carry a search that names a term. Without a win worth an index
per block it stays out. `schema.Indexes` is where it goes when a
customer's data shows the win, and the upgrade applies it.

**Else.** `(index, host, sourcetype, _time)` as the key for a new
install only: two shapes of table to reason about, for a gain the
measurement did not show.

## 5. Codecs from the measurement

**Built.** `_time` and `_indextime` take `CODEC(Delta(8), ZSTD(1))`;
`_raw` keeps `CODEC(ZSTD(3))`; `source` stays `String`; the other
columns keep the server default (LZ4). The codec change applies to
parts written or merged after the upgrade.

**Why.** On the copy measured (18,478,483 events): `Delta(8), ZSTD(1)` compressed `_time` 637 times and `_indextime` 178 times against 131 and 45 under the default LZ4, 3.3 MiB of 900 saved, for inserts no slower (246 s against 251 s for the copy). `_raw` under `ZSTD(1)` was the size of `ZSTD(3)` within 0.2 %, and `ZSTD(6)` saved 17 % of the column (48 MiB, 5 % of the table) for inserts 8 % longer, so level 3 stays as every installed table has it. `LowCardinality(String)` for `source` saved 1.6 MiB, 0.2 % of the table. The JSON `fields` column is 72 % of the table on disk at 5.8x under LZ4 and was not measured under `ZSTD`; it is the next lever.

**Else.** `DoubleDelta` on the times (for strictly regular stamps,
which logs are not); `ZSTD(6)` on `_raw` for five percent of the table at
eight percent more insert time; `LowCardinality(String)` for `source`, whose gain
did not pay for the risk of a high-cardinality source list on some host.

## 6. A term with an underscore is a substring match

**Built.** `isToken` (in the planner and in the engine) admits ASCII
letters and digits only. `foo_bar` as a bare term compiles to
`lower(_raw) LIKE '%foo\_bar%'` and the engine's `search` matches it as
a substring.

**Why.** ClickHouse breaks tokens at every character that is not an
ASCII letter or digit, an underscore among them, and `hasToken` refuses
a needle holding one (`Needle must not contain whitespace or separator
characters`). 1.1.0 compiled such a term to `hasTokenCaseInsensitive`
and the search failed with that error. A substring match is a superset
of the token match (it also finds `xfoo_bar`), which is the lesser
surprise.

**Else.** Splitting the term at the underscore into two `hasToken`
predicates in sequence: not expressible as one predicate, and wrong for
`foo_bar` inside `foo_barn`.

## 7. Summary indexing stays a non-goal, written down

**Built.** SEARCH.md's "Not yet" names summary indexing: a scheduled
search writing its results back as events (`collect`), for the
dashboards people reload all day; until then the skip indexes and the
time range are the levers.

**Why.** DESIGN.md lists summary indexing among the non-goals for now,
and the issue asked for it as the documented answer; the honest
document says what exists (scheduled searches that alert, dashboards
that run their searches on load) and what does not (`collect`). Building
`collect` is a search command with an insert path, its own issue.

## 8. `bench search` plants its needles

**Built.** `logline bench search` inserts three events (sourcetype
`bench:needle`, source `logline bench search`, in the index with the
most events) carrying a word, a phrase and a wildcard target that
nothing else holds, spread over the table's days, then searches for
each with `use_skip_indexes` off and on and reports the median of three
runs with the rows, bytes and granules read from `system.query_log`.
`--clean` deletes them afterwards.

**Why.** The generator's lines draw from a few dozen values, so no word
in the table is rare; a needle search is by definition for a word that
is, and a planted event is that case exactly. The common word in the
same table shows what an index cannot do for a term in every block.

**Else.** Searching for a word that happens to be rare in a customer's
data: not reproducible from one host to the next.
