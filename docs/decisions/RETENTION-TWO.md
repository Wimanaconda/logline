# Retention round two: decisions for review (#133)

Written for the owner with the pull requests that build #133, the leftovers
of [RETENTION.md](../RETENTION.md)'s *Not yet* list: retention by
sourcetype or host within an index, exporting expiring events instead
of only deleting them, and `ttl_only_drop_parts`. Each decision says
what was built, why, and what else was possible. Numbered D133-n and
indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md). The
first round's decisions are in [RETENTION.md](RETENTION.md); the cold
tier's in [COLD-TIER.md](COLD-TIER.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Rules within an index, the first match decides | `rules`: an index with a sourcetype, a host or both, and days; read in order, each rule's TTL clause leaves out what earlier rules matched, and the index's own clause leaves out every rule's events | built |
| 2 | Drop whole parts only when every event expires alike | `ttl_only_drop_parts` on when the policy has one retention for everything, off otherwise; measured | built |
| 3 | Exported days go to the backup target, as Parquet | `export` names the indexes; each day past its retention is written by ClickHouse as Parquet and copied, sealed when backups are, to `exports/<index>/<day>.parquet` on the target | built |
| 4 | The export runs with the nightly backup, and the TTL waits for it | the root `logline backup` run exports after its copy; an exported index's TTL is its retention plus three days, so a missed night is caught up | built |
| 5 | An export is read back with ClickHouse | `logline retention exports` lists them, `logline retention export-get` fetches and opens one; `clickhouse local` (shipped in /opt/logline/bin) queries it, or ClickHouse's `s3()` over an unsealed bucket | built |

## 1. Rules within an index, the first match decides

A rule is an index with a sourcetype, a host or both, and its own
number of days: `web` keeps 30 days but `nginx:access` debug lines 7,
`os` keeps 90 days but host `build-01` 3. Rules are a list, read in
order, and the first rule that matches an event decides its days; an
event no rule matches keeps its index's days (or the default's). In the
TTL each rule is one `DELETE WHERE` clause whose condition leaves out
what earlier rules matched, and the index's clause (or the default's)
leaves out every rule's events, so a rule longer than its index works
as well as a shorter one, and 0 keeps those events forever. Values are
matched exactly, as the events carry them.

Also possible: "the shortest wins" when rules overlap, which needs no
order but makes a longer rule meaningless; or wildcards in the values,
which would make the clauses `LIKE` scans over two columns at every
merge. Order is how people read such a list, and exact values are what
the pickers on the Indexes page offer.

Not built: a hot window per rule. A part holds a day of every index, so
a day moves when the longest window in it passes; a per-host window
would almost never move anything earlier.

## 2. Drop whole parts only when every event expires alike

The events table is partitioned by day and ordered by index and
sourcetype. Measured on ClickHouse 26.8 (ten days of three indexes, a
five-day TTL, `merge_with_ttl_timeout` at 0 to see a day of merges at
once):

- Days whose every row has expired are dropped whole either way
  (`TTLDropMerge`, nothing read), so the setting changes nothing there.
- The day that is partly expired is the cost: without the setting
  ClickHouse rewrites it whenever it may run a TTL merge (24 rewrites,
  3.4 GiB read over the run; at the default `merge_with_ttl_timeout` of
  four hours, up to six rewrites of that day's data a day). With
  `ttl_only_drop_parts = 1` it waits and drops the day whole once all of
  it has expired; regular merges still leave expired rows out as they
  pass.

So with one retention for everything (a default and no index, rule or
export of its own), the setting saves those rewrites and keeps a day's
first events up to a day longer than asked. With different retentions
a day's parts mix indexes, and the setting would keep a short index's
events until the longest index in the day expires, so it is off. The
engine sets it with the TTL and records it in the state; `retention
list` says which.

Also possible: partitioning by index as well as day, so parts never mix
indexes. That rebuilds the events table and multiplies the parts by the
number of indexes; not worth it for the boundary day.

## 3. Exported days go to the backup target, as Parquet

`export` lists the indexes whose events are kept after they leave the
table. ClickHouse writes each day of such an index as Parquet
(`SELECT * ... FORMAT Parquet`, its own columns, `fields` as JSON
text), and the copy goes to the backup target (a path, S3 or SFTP; see
[BACKUP.md](../BACKUP.md)) under `exports/<index>/<YYYY-MM-DD>.parquet`
(`.shard-<n>` before `.parquet` on a cluster of shards), sealed as the
backups are when a passphrase is set. A day is exported once: the
target's listing is the record.

The cold tier was the other place the issue named. It is ClickHouse's
own disk: what sits there is still in the table, and writing files
beside ClickHouse's parts would be ours to clean up behind its back.
The backup target is already where things go to outlive the host.

## 4. The export runs with the nightly backup, and the TTL waits for it

The target's credentials and the backup passphrase are root's
(`/etc/logline`), and the nightly `logline backup` run already reads
the table as root on each shard's backup node. It exports after its
copy: every day of an exported index that is past its retention, still
in the table, and not on the target. To give it room, an exported
index's TTL is its retention plus three days: a day is due once all of
it is past retention, so the two nights after are whole days of slack,
and a day the run first meets in the third night is already leaving
(its first hours went at the merge) and is exported with what is left
and reported. An exported index takes no rules for now, since a day is
exported at its index's retention and a shorter rule would delete its
events first. `logline
retention export` runs it by hand. A day that left the table before it
was exported is lost and the `retention export` check says so.

Also possible: the engine exports every day as soon as it ends. That
copies days that will sit in the table for months, misses late events,
and needs root's secrets in the engine.

## 5. An export is read back with ClickHouse

`logline retention exports [index]` lists the exported days with their
sizes; `logline retention export-get <index> <day> [-o file]` fetches
one, opens a sealed one with the passphrase, and writes the Parquet
file. ClickHouse reads it as it is:
`/opt/logline/bin/clickhouse local -q "SELECT host, count() FROM file('web-2026-10-01.parquet') GROUP BY host"`,
and on an unsealed S3 bucket `SELECT ... FROM s3('https://.../exports/web/2026-10-*.parquet')`
reads a month without fetching it. Loading a day back into the events
table is an `INSERT INTO logline.events SELECT * FROM file(...)`, left
to an administrator: a reloaded day expires again at the next merge
unless its index's retention allows it.
