# Lookups round two: decisions for review (#120)

Written for the owner with the pull requests that build #120: lookup
definitions, the missing `inputlookup` and `outputlookup` options,
automatic lookups, import and export, KV store lookups and lookups from
a URL. Each decision says what was built, why, and what else was
possible. Numbered D120-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[LOOKUPS.md](../LOOKUPS.md). The first round's decisions (D87-n) are in
[LOOKUPS.md](LOOKUPS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | A definition belongs to its lookup | one definition per lookup, kept in `lookups.json` with it; no separate, named definitions over a shared file | proposed |
| 2 | What compiles to SQL | exact and case-insensitive keys with one match and a default compile to the join; wildcard, CIDR, several matches and time-based lookups run in the engine | proposed |
| 3 | Lookup tables carry a row number | a `__row` column, so `inputlookup` reads in file order and `start`/`max` mean rows of the file; tables in the old layout are pushed again | proposed |
| 4 | A time-based lookup takes the closest earlier rows | rows at or before the event's `_time`, within the offsets, closest first; the format is read in the search's time zone | proposed |
| 5 | `outputlookup` with no results | an empty lookup with the old fields, unless `create_empty=false` or `override_if_empty=false` says to leave it; `append=true` with no results changes nothing | proposed |
| 6 | An in-process `lookup` with no match clears its outputs | the same as the SQL join: `OUTPUT` fields become empty where nothing matched; `OUTPUTNEW` keeps what was there | proposed |
| 7 | Automatic lookups are part of a sourcetype's search time | `search_time.lookups`, `lookup` command text naming its outputs, applied after the other search-time fields to that sourcetype's events; one whose lookup is gone is skipped | proposed |
| 8 | A search term on a multivalue field matches any value | `field=value` when one value matches, `!=` when there are values and none is equal, in SQL and in the engine | proposed |
| 9 | Row edits are made against the hash read | an edit carries the lookup's hash; a lookup changed since is refused (409), and the edit rewrites the whole file | proposed |
| 10 | The support bundle lists lookups without their contents | `lookups.json` only; the backups have the files | proposed |
| 11 | A KV store lookup is a lookup with a `_key` field | the same CSV document and ClickHouse table; each row write rewrites the file, and the table is pushed at the next search that uses it | proposed |
| 12 | URL fetches stay off this host and link-local addresses | loopback, link-local, multicast and unspecified refused at dial time, private allowed; 60 s, 50 MiB, five redirects, no proxy | proposed |
| 13 | A URL lookup is made from its first fetch, kept on a failed one | nothing stored when the first fetch fails; a later failure keeps the rows and records the error; the leader runs the schedule | proposed |

## 1. A definition belongs to its lookup

Splunk separates the file from a lookup definition that names it, so one
file can be read under two definitions. Here a lookup has one
definition, stored with its description and fields, edited on its page
and sent with the CSV or alone. One object is one name in a search and
one row on the page; the cost is that a table needed under two
definitions is uploaded twice. A named definition over another lookup's
table is a small addition if it is ever asked for: a lookup whose
contents are another's.

## 2. What compiles to SQL

The plain lookup is a `LEFT ANY JOIN` on string keys (D87-3). A
case-insensitive key is the same join on `lower()` of both sides, and a
default for no match is an `if()` on the matched flag, so both stay in
ClickHouse. Wildcard and CIDR keys would need a join on a condition that
is not equality: a cross join filtered by `like()` or
`isIPAddressInRange()`, which reads every pair of rows. Several matches
per row need the matching rows in the table's order, which an `ANY` join
does not keep. A time-based lookup needs the closest earlier row per
event, an `ASOF` join on the time, which ClickHouse has, but with the
offsets and `max_matches` on top. These run in the engine, after the
query, with one implementation (`lookup.Matcher`). The cost is the
event cap when the lookup comes right after the search terms; after a
`stats`, as lookups usually are, the rows are few. An `ASOF` join for the
time-based kind, with one match and no offsets, is the first candidate
to move into SQL if a measured search needs it.

## 3. Lookup tables carry a row number

`inputlookup start=` and `max=` count rows of the file, and Splunk reads
a lookup in its file's order. A `MergeTree` table returns its rows in no
set order, so each table gets a `__row` column, and `inputlookup` orders
by it and limits on it. The column is not in the results. The tables'
comment now carries a layout version, and a table in the old layout
counts as stale, so the next search or the start's reconcile pushes it
again: no step for an operator to take.

## 4. A time-based lookup takes the closest earlier rows

A row matches an event when the row's time is at or before the event's
`_time`, at least `min_offset_secs` and at most `max_offset_secs`
before it, and the closest rows come first, up to `max_matches`. A
row whose time does not parse never matches, and an event without a
`_time` matches nothing. The time format is a strptime format, as
`strptime()` in `eval` takes, read in the search's time zone; without a
format the field is epoch seconds.

## 5. `outputlookup` with no results

Splunk's options decide what an empty result does. Here: a lookup that
exists is emptied, keeping its fields so later searches still name
them, unless `override_if_empty=false`; a lookup that does not exist is
made with the result's columns, unless `create_empty=false`; a result
with no columns and no lookup to take them from is an error, since a
lookup needs at least one field. `append=true` with no results changes
nothing and is not audited.

## 6. An in-process `lookup` with no match clears its outputs

The SQL join gives an `OUTPUT` field null where nothing matched, also
when the row had a value. The in-process form left the row's value. They
now agree: no match clears `OUTPUT` fields, and `OUTPUTNEW` keeps what
was there. No corpus result changed.

## 7. Automatic lookups are part of a sourcetype's search time

Splunk ties an automatic lookup to a sourcetype in its search-time
settings, beside the extractions and calculated fields. The engine
already keeps those in the sourcetype's `search_time` half, and the
planner already applies them as guarded layers over that sourcetype's
rows, so an automatic lookup is one more layer there: the text of a
`lookup` command, checked when the sourcetype is saved. It must name its
outputs, because the planner decides from the names in a search whether
the layer is needed, and a lookup's fields are only known once its table
is read. One whose lookup has been deleted is left out rather than
failing every search of the sourcetype; the sourcetype editor still
shows it, and a search that names its outputs gets none.

## 8. A search term on a multivalue field matches any value

A lookup with `max_matches` above 1 gives multivalue fields, and a term
on one (`zone=lab`) was refused, in SQL and in the engine. Splunk
matches a multivalue field when any value matches, so the engine does
the same: `=` and the ordering comparisons hold when one value does,
through `arrayExists` in SQL, and `!=` holds when the field has values
and none is equal, so it is the opposite of `=` on a field that is
there. A field with no values matches neither, as a missing field does.

## 9. Row edits are made against the hash read

Editing cells is a small change to a table that may be large, and two
people may have the page open. An edit carries the hash of the lookup
as the editor read it, and the store applies it only when that is still
the lookup's hash, under the store's lock; otherwise it is refused with
409 and the page says to open the lookup again. Rows are addressed by
their number in the file, which an earlier edit may shift, and the
hash is what makes that safe. The edit then rewrites the whole CSV and
pushes the table, as an upload does: a lookup is at most 50 MiB, and one
write path keeps the file, its hash and the ClickHouse table in step.
Row-level storage is what KV store lookups are for.

## 10. The support bundle lists lookups without their contents

The issue asks for lookups in the backup and the support bundle. They
are in the backups already, with the data directory. The support bundle
goes to whoever helps with a problem, and a lookup holds the customer's
own data (assets, users, threat lists), so it carries `lookups.json`:
the names, fields, sizes and hashes, enough to see what a search would
join, and not the rows. Someone who needs a lookup for a support case
downloads it from the page and sends it on purpose.

## 11. A KV store lookup is a lookup with a `_key` field

Splunk keeps its KV store in a separate database. Here a KV store lookup
is a lookup like the others whose first field is `_key`, stored as the
same CSV document, mirrored into the same kind of ClickHouse table, and
read by `lookup` and `inputlookup` as any lookup is, with definitions,
backups and the cluster's shared store for free. What makes it a KV
store is the row API and `outputlookup key_field=`, which change one row
by its key under the store's lock. Each write rewrites the file, which
is cheap at the sizes lookups have (at most 50 MiB) and keeps one write
path; the ClickHouse table is not pushed on each write but at the next
search that uses the lookup, which finds the hash changed, so a burst of
writes from an alert costs one push. A database of its own for rows
(SQLite, or ClickHouse itself as the store) is the step to take if
lookups with many writers and millions of rows are asked for.

## 12. URL fetches stay off this host and link-local addresses

A URL lookup makes the engine send requests to an address someone with
`lookups.write` chose, which could be used to reach what only the
engine can: its own ClickHouse and helper on loopback, or a cloud's
metadata service on 169.254.169.254, which hands out credentials. So a
fetch refuses those addresses when it connects (after the name is
resolved, so a name that points at them is refused too), with
multicast and unspecified addresses, and follows at most five redirects,
each checked the same way. Private addresses are allowed: an asset
export on the company network is the point. The alternative was an
allow list of hosts on the Settings page; it is the tighter rule, and a
small addition if it is asked for. The capability stays
`lookups.write`, as for every other way of writing a lookup.

## 13. A URL lookup is made from its first fetch, kept on a failed one

A lookup needs fields, which only a fetch gives, so a URL lookup is made
from its first fetch, and a first fetch that fails stores nothing and
says why. Later fetches replace the contents whole, so a list that
shrinks at its source shrinks here; one that fails keeps the rows the
lookup had, so a source that is down for an hour does not empty a
lookup alerts depend on, and the page shows the error and when the
rows were last fetched. The schedule runs on the leader, as the
scheduled searches do, since the lookups are shared by the cluster;
each fetch pushes the table, and the other nodes follow at their next
search (D128-8, #184).
