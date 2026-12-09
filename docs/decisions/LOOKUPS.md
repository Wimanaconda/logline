# Lookups, join, append and subsearches: decisions for review (#87)

Written for the owner with the pull request that builds lookup tables, the
commands around them and subsearches. Each decision says what was built,
why, and what else was possible. Numbered D87-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[LOOKUPS.md](../LOOKUPS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | A lookup is a CSV file and a ClickHouse table | the file under the data directory is the truth; the engine mirrors it into `lookup_<name>` so `lookup` and `inputlookup` compile to SQL, and falls back to the engine when the table is not there | proposed |
| 2 | Not in the configuration history | lookups are data: in the backups and the support bundle, not committed to `config.git` | proposed (differs from DESIGN.md 5.4 and TODO.md) |
| 3 | `lookup` is a `LEFT ANY JOIN` on string keys | exact, case-sensitive matching on the key values as strings; one row per key; outputs null where nothing matched | proposed |
| 4 | Subsearches are resolved by the planner | a `[subsearch]` runs while the search is planned and becomes `(field="v" AND ...) OR ...` in the search terms, so ClickHouse sees a plain condition; `join` and `append` get the rows the same way | proposed |
| 5 | `join`, `append`, `return` and `format` run in-process | the right side is at most 10,000 rows and the commands usually follow a transforming command, so an in-process form is enough; no SQL join between two event scans | proposed |
| 6 | Subsearch limits | 10,000 rows, 60 seconds, three levels deep, the search's own account and index access, query ids suffixed `-subN` | proposed |
| 7 | `outputlookup` needs `lookups.write` | the capability that uploads a CSV also writes one from a search; the last command only, never in a subsearch | proposed |
| 8 | One capability, no ownership | `lookups.write` (power, admin) changes any lookup; anyone who can search reads them all; no per-lookup owner or sharing | proposed |

## 1. A lookup is a CSV file and a ClickHouse table

**Built.** `lookups/<name>.csv` and `lookups.json` under the engine's
data directory hold the lookups (`internal/lookup`). Each is mirrored
into a ClickHouse table, `lookup_<name>`, all columns `String`, the CSV's
SHA-256 as the table comment. The mirror is kept by pushes on upload and
`outputlookup`, a drop on delete, a reconcile at engine start, and a
check before a search reads a table (`Syncer.Ensure`), which pushes a
table that is missing or stale. If the table cannot be made the lookup
still works in the engine.

**Why.** The file is what an admin uploads, downloads and backs up; the
table is what lets `lookup` on a million events be one SQL join rather
than a million-row result pulled into the engine. Making the file the
truth and the table a cache keeps restores simple (restore the files,
the tables come back on use) and keeps ClickHouse out of the write path
of the Settings page.

**Else.** Lookups in ClickHouse alone (a restore would lose them unless
backed up separately, and the CSV download would be a query); lookups in
the engine alone (every `lookup` in-process, which the event cap would
make wrong for large searches); SQLite as DESIGN.md 5.4 once said (one
more store for one feature).

## 2. Not in the configuration history

**Built.** Lookups are not committed to `config.git` and `logline config
restore` does not touch them. They are in the backups (the data
directory is) and `lookups.json` is in the support bundle.

**Why.** The history is for settings a human changes and wants to diff
and roll back. A lookup is data: often large (the limit is 50 MiB), often
machine-written (`outputlookup` on a schedule), and a diff of a CSV is
not a thing anyone reads in `logline config log`. Putting a nightly
`outputlookup` of 100,000 rows in a git repository of settings would make
the repository useless for its purpose.

**Else.** Commit the metadata (`lookups.json`) alone, which would make a
restore claim lookups whose files are not there; commit small lookups
and skip large ones, which is a rule nobody remembers. DESIGN.md 5.4 and
TODO.md said lookups join the repository; this decision changes that.

## 3. `lookup` is a `LEFT ANY JOIN` on string keys

**Built.** The results get a string column per key (`coalesce(toString(key),
'')`) and are left-joined with `SELECT key, 1 AS matched, outputs FROM
lookup_<name>` with `ANY`, so one row of the table joins; output columns
are `if(matched, value, NULL)`; `OUTPUTNEW` keeps the result's value
unless it is empty or null. A key field the results do not have skips
the join and gives null outputs. The in-process form indexes the table
on the key fields and takes the first row per key.

**Why.** Exact string matching is what a CSV lookup is in Splunk by
default (`case_sensitive_match=true`, `match_type=WILDCARD` off), and
`ANY` makes the join a lookup rather than a multiplication of rows when a
key repeats. Null for "no match" is what `fillnull` and `isnull` expect.

**Else.** Case-insensitive matching by default (Splunk's default is
case-sensitive for CSV lookups, so this would differ); `ALL` joins
duplicating results on duplicate keys (Splunk's `max_matches` default is
1 for lookups as well); a ClickHouse dictionary per lookup (faster on
very large tables, but one more object to keep in step and a different
privilege set).

## 4. Subsearches are resolved by the planner

**Built.** `plan.Build` runs every `[subsearch]` in the search terms
first (through `Options.RunSubsearch`, which the search package supplies
as a recursive search) and replaces it with search terms: one `field="value"`
per field of a row, the fields of a row ANDed, the rows ORed; `_` fields
left out, a `search` or `query` field parsed as search text. No rows is
an empty OR, which compiles to `0`. `join` and `append` run their
pipelines the same way and keep the rows.

**Why.** It is what Splunk does (the subsearch runs first and its result
is a string of search terms) and it keeps the SQL compiler ignorant of
subsearches: the main query is a plain condition ClickHouse indexes
well. Running subsearches in the planner, not the executor, means the
plan's SQL and the plan golden show the resolved condition.

**Else.** An SQL `IN (subquery)` across both scans in one ClickHouse
query (works for `fields host` shapes, not for `return`, `format` or
multi-field rows, and fights the event cap and the search profile's
limits on one query); an executor step that filters rows in-process (the
main search would scan everything up to the cap first).

## 5. `join`, `append`, `return` and `format` run in-process

**Built.** The four are `exec` steps; the planner stops pushing at them
and everything after runs in the engine, as after a pivot. `join` takes
the first matching subsearch row per result (inner, left and outer, the
last two the same, `overwrite`), `append` adds rows and columns, `return`
and `format` make one `search` row.

**Why.** Their right side is a subsearch capped at 10,000 rows and they
nearly always follow `stats` or another transforming command, where the
left side is small as well. An SQL form would need the subsearch as a
query, which decision 4 avoids on purpose.

**Else.** Compile `join` to a ClickHouse join when the subsearch is a
plain pipeline (a second compiler path for one command); build `join` on
events before any transforming command (bounded by the event cap, which
would make it quietly wrong on large searches, as Splunk's own `join` is
with its 50,000-row limit).

## 6. Subsearch limits

**Built.** 10,000 rows (`search.SubsearchRows`, applied as both the
event and the table-row cap of the subsearch), 60 seconds
(`SubsearchTimeout`, inside the search's own timeout), three levels
deep (`SubsearchDepth`). A subsearch runs under the account, index access
and time range defaults of the search, through the search profile, with
the query id `<id>-sub1`, `-sub2`, so a kill of the search kills them.

**Why.** Splunk's defaults are 10,000 rows and 60 seconds, so searches
written there behave the same here; three levels is enough for every
real search and bounds the recursion. Sharing the account and index
access means a subsearch cannot read what the search could not.

**Else.** Settings for the three (fine to add to the search limits later;
constants today, as the limits were before `docs/SEARCH-LIMITS.md`).

## 7. `outputlookup` needs `lookups.write`

**Built.** `outputlookup <table>` is read by the planner off the end of
the pipeline; the search runs and its rows are written as the lookup by
the server, which checks the account's capabilities as for an upload,
audits `lookup.update` with the query, and pushes the table. A
subsearch may not `outputlookup`. A built-in alert's search (which runs
as the platform) may.

**Why.** Writing a lookup from a search is the same act as uploading one,
and the same people should be able to do it. The server does the write
because the search package has no store and no notion of accounts.

**Else.** A capability of its own (`lookups.output`); letting anyone who
can search write lookups (a user could replace a table admins depend on).

## 8. One capability, no ownership

**Built.** `lookups.write` (reserved until now in RBAC; power and admin
hold it) uploads, replaces, describes and deletes any lookup. Anyone with
`search` lists, opens, downloads and uses them all.

**Why.** Lookups are shared reference data, not personal objects like
saved searches or dashboards; two roles that may change them is enough
for the single-team installs this is built for.

**Else.** Per-lookup owners and sharing as dashboards have (more model,
more UI, for a case that has not come up); a read capability of its own
(a search needs the lookups, so `search` must cover reading them anyway).
