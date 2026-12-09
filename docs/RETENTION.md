# Retention

How long each index keeps its events. The policy is a default in days
and, per index, its own number of days; 0 is forever. It becomes the
events table's TTL, so ClickHouse removes the expired events itself, in
the background, and keeps removing them as the days pass. Expired
events are deleted, unless their index is exported: then each day is
written to the backup target as Parquet before it leaves (see
"Exporting expiring events"). On a host with a cold tier
([INSTALL.md](INSTALL.md), "A cold tier") the policy also carries the
**hot window**: how many days events stay on the host's own disks
before the tier takes them. A tier in a bucket is reached by ClickHouse
itself, through the outbound proxy and with the trusted CA bundle when
they are set ([OUTBOUND.md](OUTBOUND.md), "The cold tier").

```bash
logline retention list                     # the policy, and what the events table carries
sudo logline retention set default 90      # every index not named below: 90 days
sudo logline retention set web 30          # one index
sudo logline retention set audit forever   # keep until the disk fills (0 does the same)
sudo logline retention unset web           # back to the default
sudo logline retention set default --hot 14   # with a cold tier: 14 days on the host's disks, then the tier
sudo logline retention set audit --hot 0   # audit never leaves the host's disks
sudo logline retention unset audit hot     # back to the default hot window
sudo logline retention set web 7 --sourcetype nginx:access   # a rule: these events of web for 7 days
sudo logline retention set os 3 --host build-01              # a host's events within os
sudo logline retention unset web --sourcetype nginx:access   # the rule goes; the index's retention again
sudo logline retention set audit --export  # write audit's expiring days to the backup target as Parquet
sudo logline retention exports audit       # the exported days on the target
sudo logline retention export-get audit 2026-10-01   # fetch one (opened with the backup passphrase)
sudo logline retention apply               # put the policy on the table now (the engine does it on its own)
logline retention preview                  # what each rule, index and the default removes now and within a day
```

The Indexes page under Settings (`settings.write`, "The Indexes page"
below) shows every index with what it holds and how long it keeps its
events (and, with a cold tier, how long on the host's disks), and edits
the same policy; the change is applied as it is saved. Until a policy says otherwise everything is
kept forever, except `index=_metrics`, which starts at 30 days: the
samples are about a hundred thousand events a day and nobody wants them
for years. `_internal` and `_audit` follow the default like any other
index.

## How it works

The policy is `retention.json` in the engine's data directory:

```json
{
  "default_days": 90,
  "indexes": {
    "_metrics": 30,
    "web": 30,
    "audit": 0
  },
  "hot_days": 14,
  "hot": {
    "audit": 0
  },
  "rules": [
    {"index": "web", "sourcetype": "nginx:access", "host": "keep-1", "days": 0},
    {"index": "web", "sourcetype": "nginx:access", "days": 7},
    {"index": "os", "host": "build-01", "days": 3}
  ],
  "export": ["audit"]
}
```

`hot_days` and `hot` are the hot window, present once one is set; they
change nothing until the host has a cold tier. `rules` are present once
there is one (see "Rules within an index"), and `export` once an index
is exported.

The engine turns it into one `ALTER TABLE events MODIFY TTL`: a
`DELETE WHERE index IN (...)` clause per distinct number of days, and
the default's clause over every index not named (`NOT IN`). An index
set to forever is named so the default's clause leaves it alone. A
policy under which nothing expires removes the table's TTL instead. The
expression is `toDateTime(_time) + toIntervalDay(N)`, so an event's age
is its own time, not when it arrived; a late event older than its
index's retention is removed at the next merge. A number of days goes
up to 18250 (50 years): ClickHouse's `DateTime` ends in 2106 and a sum
past it wraps into the past, which would expire the index at once.
Releases before 1.2.0 accepted up to 36500. A policy stored with more
than 18250 days for the default or an index is read as forever for it:
nothing is deleted, and the next save of the policy writes forever.
`logline doctor` (`retention maximum`) and `logline upgrade --check`
name the indexes, `GET /api/retention` lists them as `over_max`, and
`logline retention set <index|default> <days>` gives one a number of
days again.

The engine applies the policy when it starts, right after a change
(through the API or a restore it is told; a change by `logline
retention set` or by hand it sees within ten seconds, by the file's
size and time), and every fifteen minutes regardless. On a cluster
node the leader's engine does this and the others leave the table to
it; on a cluster of shards it does it on one replica of every shard
([CLUSTER.md](CLUSTER.md), "Shards"). What was applied is recorded in
`retention-state.json` beside the policy: the policy's
hash and the TTL as ClickHouse prints it. An `ALTER` only runs when the
policy changed since, or the table's TTL no longer reads as recorded
(someone changed the table by hand; the policy wins). The `ALTER` can
take minutes on a large table: ClickHouse waits for running merges and
earlier mutations, then materializes the changed TTL as a mutation that
rewrites the parts holding expired rows, in the background. So nothing
waits for it except the engine's own loop (up to an hour) and `logline
retention apply`, which is for a host whose engine is not running: the
API answers "applying", the Indexes page refreshes itself until the
state settles, `retention list` and the `retention` check say
"applying since" and how many TTL mutations still run. The first apply
of a short retention on a table with history is the one that takes a
while; later changes touch less.

**Whole days.** When the policy has one retention for everything (a
default, and no index or rule with days of its own), every event of a
day expires within the same day, and the engine sets the table to drop
a day only once all of it has expired (`ttl_only_drop_parts`), the day
whole, instead of rewriting the day that is partly expired every time
ClickHouse may run a TTL merge (up to six times a day at its default
`merge_with_ttl_timeout` of four hours). The first events of a day may
stay up to a day longer than the retention; regular merges still leave
expired events out as they pass. With different retentions a day's parts
mix them, so the setting is off and the expired rows are rewritten out
as before. The engine sets or resets it as it applies the policy, and
puts it back if it was changed by hand; `retention list` says when it is
on, and the API's `state.drop_parts`. Measured in
[the decision](decisions/RETENTION-TWO.md) (D133-2): days that have
fully expired are dropped whole either way.

Retention is a configuration change: `retention.update` in the audit
log (`index=_audit`), `retention.json` in the configuration history
([CONFIG-HISTORY.md](CONFIG-HISTORY.md)), restored with everything or
by its path (the engine applies a restored policy at once; from the
command line, within fifteen minutes or with `retention apply`), in
every backup by way of the data directory, and in the support bundle
with its state file.

## When the disk fills first

Retention keeps what the policy says for as long as the disks hold it.
When a disk fills first, resource protection
([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)) halts new events by
default, or, when an administrator chose to roll off old logs, deletes
the oldest whole days (oldest first, never today, never below an
index's minimum days, protected and exported indexes kept) until the
disk is back at its resume point. A roll-off drops whole partitions,
which frees space at once; the TTL above keeps going as it was.

## Rules within an index

A rule keeps some of an index's events for their own number of days:
those of a sourcetype, of a host, or of both (`index`, `sourcetype`,
`host`, `days`; 0 is forever). Rules are a list, read in order, and the
first rule that matches an event decides how long it is kept; an event
no rule matches keeps its index's retention, or the default's. So a
rule may be shorter than its index (a noisy sourcetype for a week) or
longer (one host's events for a year in an index kept a month), and a
specific rule above a broader one carves out an exception, as
`keep-1` above `nginx:access` does in the example. Values match exactly,
as the events carry them; the Indexes page offers the sourcetypes and
hosts each index had in the last day.

In the TTL each rule with days is one `DELETE WHERE` clause on its
index, sourcetype and host that leaves out what earlier rules of the
index matched; the index's own clause, and the default's, leave out
every rule's events. A forever rule writes no clause of its own and
keeps its events out of the others. Up to 100 rules; the CLI adds a rule
at the end of the list, or changes the days of the one that names the
same index, sourcetype and host where it stands, and the Indexes page
orders them. Rules set no hot window: a day's parts move as a whole
(below).

## Exporting expiring events

An exported index's days are not only deleted: each is written as a
Parquet file to the backup target ([BACKUP.md](BACKUP.md), "Copies off the
host": a directory, S3 or SFTP) before it leaves the events table. Turn
it on with `logline retention set <index> --export` or the export box on
the Indexes page; `--no-export` turns it off.

The nightly `logline backup` does the export, as root, after its copy:
the target's credentials and the backup passphrase are root's. For each
exported index it takes every day that is wholly past the index's
retention, still in the table and not on the target yet, has ClickHouse
write it as Parquet (`SELECT * ... FORMAT Parquet`: every column,
`fields` as JSON text, ordered by time), checks the file is whole, and
puts it under `exports/<index>/<YYYY-MM-DD>.parquet` (days in UTC),
sealed as the backups are when a passphrase is set ([BACKUP.md](BACKUP.md),
"Encryption"), and read back. The target's listing is the record: a day
on it is not exported again. On a cluster of shards each shard's backup
node exports its own events, as `<day>.shard-<n>.parquet`.

To give the night room, an exported index's TTL is its retention plus
three days (the table carries `toIntervalDay(N+3)` for it), so a night
or two the backup did not run, or could not reach the target, are caught
up. A day the run first finds already leaving the table is exported with
what is left and reported. `sudo logline retention export` runs the
export now. The outcome goes to `/var/lib/logline/export-status.json`,
and `logline doctor` has a `retention export` check: what was exported
and when, a warning when the last run failed, ran more than two days
ago, or found a day already leaving. An exported index takes no rules
for now: a day is exported at its index's retention. An index kept
forever exports nothing, since nothing leaves.

**Reading an export.** `logline retention exports [index]` lists the
exported days with their sizes; `logline retention export-get <index>
<day> [-o file]` fetches one (each shard's, on a cluster) and opens a
sealed one with the passphrase. ClickHouse reads Parquet as it is, and
the host has it:

```bash
sudo logline retention export-get audit 2026-10-01 -o /tmp/audit.parquet
/opt/logline/bin/clickhouse local -q "SELECT user, count() FROM file('/tmp/audit.parquet') GROUP BY user"
```

On an S3 target without a passphrase ClickHouse reads the bucket
directly, a month at a time:
`SELECT count() FROM s3('https://bucket.s3.amazonaws.com/<prefix>/exports/audit/2026-10-*.parquet', '<key>', '<secret>', 'Parquet')`.
To search a day again, load it into the events table under an index
whose retention keeps it:
`INSERT INTO logline.events SELECT * FROM file('/tmp/audit.parquet')`
(through `clickhouse client` as the engine's ClickHouse user); a
reloaded day under its old index expires again at the next merge.

## The hot window

With a cold tier, the same `ALTER` carries one more clause: `... TO
VOLUME '<tier>'`, with the expression `toDateTime(_time) +
toIntervalDay(hot_days)`, or a `multiIf` over the indexes when some
have a window of their own; an index set to 0 gets an expression far in
the future, so it never moves. ClickHouse moves a part once every row
in it is past its window, and a day's part holds every index with
events that day, so a day moves when the longest window among them has
passed, and an index that never moves keeps on the host's disks every
day it has events in. The windows are coarse for that reason:
`EffectiveHot` in the forecast is the longest window, or none when any
index never moves (the host's disks are then sized by retention, as
without a tier). `retention list` says which volume the table moves
to, or that the tier takes nothing until a window is set, or that the
host has no tier; `storage add-tier` sets a first window when none is
set. The window a tier was added or retired under is part of what was
applied, so adding or retiring one re-applies the policy and the move
clause comes and goes with the tier.

## The preview

`logline retention preview` (`--json` for a script) reads the events
table and says what the policy removes: for each rule in its order, each
index with a retention of its own and the default, how many of the
events in the table it decides (the first rule that matches decides, as
in the TTL), how many of them are past its days now, so ClickHouse
removes them at its next merge of their part, and how many reach them
within the next day, with the oldest event. An exported index counts its
retention plus the export margin, as the table does. It changes nothing;
on a cluster node it reads the distributed table, so every shard is
counted. When the table drops whole days, the first events of a day may
stay up to a day past the numbers, and the preview says so.

```
$ logline retention preview
policy: default forever; _metrics 30 days; rules: web sourcetype nginx:access 10 days

                                             keeps            events      past it within a day  oldest
rule 1: web sourcetype nginx:access          10 days             903          903            0  2026-11-01 00:05:07
index _metrics                               30 days              24            0            0  2026-11-16 18:06:35
every other index                            forever             603            0            0  2026-11-01 00:02:53

903 events are past their retention and leave at ClickHouse's next merge of their part; 0 more reach it within a day.
```

## From the UI

Settings, **Retention** (the `settings.write` capability, as the
Indexes page) shows the policy's state in tiles (applied to the events
table or not, the default, what leaves within a day, the cold tier),
**Each index** as a card with its days and a bar of its events' life
(on the host's disks, on the cold tier, deleted), and **What leaves
when**: the preview below, each rule, index and the default with a bar
of its events' age from today to the oldest, its retention marked and
what is past it shown as leaving. It edits the same policy as `logline
retention set` and `unset`: the rules as a table (index, sourcetype, host, days), added,
changed, removed and moved up or down, since the first that matches
decides; the default; and the cold tier's hot window, the default and
the indexes with one of their own, with whether the host has a tier. The
indexes, sourcetypes and hosts of the last day are offered as you type.
**Preview the edits** runs the preview above on the policy as edited,
before it is saved; the page shows the stored policy's preview when it
opens. **Save** writes the whole policy through `PUT /api/retention`:
`retention.update` in the audit log and `retention.json` in the
configuration history, as the CLI's changes are, and the engine applies
it at once; the first tile follows the `ALTER` until the table
carries it. The retention of each index stays on the Indexes page.

## The Indexes page

Settings, **Indexes** is where an index is looked at and made. It opens
on five tiles: how many indexes there are (yours and the platform's
own), the events in the table and how many arrived in the last 24
hours, the size on disk with how much smaller that is than the data
uncompressed, the newest event anywhere, and whether the retention
policy is on the events table. Under them, **Where the space goes** is
one bar of every index's share of the disk.

**Create index** is the big button in the middle of the page. It opens
five steps, and nothing is made until the last: the name, checked as it
is typed (lowercase letters, digits, `-` and `_`, starting with a letter
or digit, up to 63 characters, not taken; names that start with `_` are
the platform's own), with examples to pick; what the index is for, in a
line others read on its card; how long to keep its events (the default,
30 or 90 days, a year, or a number of its own, said in plain words), the
export box and, with a cold tier, its hot window; rules within it, if
any; and the whole of it in sentences, then **Create index**. An index
needs no making to take events (an input's first event makes the index
it names); one made here is listed before its first event arrives,
waiting for it, with how to point an input at it.

**Your indexes** are then one card each, the biggest first, with a
filter once there are more than four: the name, what it is for and
whether events are arriving; its events in total and in the last 24
hours, its size on disk and its raw text, its first and last event (how
long ago, and when); the last 24 hours as a bar an hour; its retention,
its own or the default, with a bar from today to the day events leave
and how near the oldest one is to it; the sourcetypes and hosts of the
last day; the roles that may search it (they hold `search` and their
index list reaches it) and the accounts with an index list of their own
that does; and its rules as sentences, each with its place among every
index's rules, since the first that matches decides. **Search** opens
the index in a search over the last day. **Edit** opens in the card:
what it is for, its retention (the default or its own), the export box,
its hot window and its rules, added, changed, moved up or down and
removed; **Save** writes the whole policy through `PUT /api/retention`,
as the Retention page does, and keeps the other indexes' rules where
they stand. An index made here that never took an event can be
forgotten from its editor, with its own retention and rules.

**The platform's own indexes** (`_internal`, `_audit`, `_metrics`,
`_alerts`) are the same cards in a section of their own, each said in a
sentence. **The default for every index** sets the default retention
(and the default hot window, with a cold tier) and names the indexes
that follow it.

The figures cost ClickHouse little, and never a scan of the table per
look: the totals come from `system.parts`, and each part of the table is
counted once per index (its index column, the lengths of `_raw` and its
`_time`) and remembered, since a part never changes once written; a
later look counts only the parts written or merged since. A first look
at a large table counts the newest parts first, up to 300 million rows,
says how much of the table it has counted, and the page carries on
until all of it is. The answer is kept for a minute and a half. The
size on disk of an index is an estimate (a part holds every index's
events compressed together, so its bytes are shared out by each index's
share of the raw text in it); the totals are exact. On a cluster whose
events are split across shards, the parts and events of every shard are
read.

## Checking it

`logline doctor` and the Health page carry a `retention` check: the
policy in a sentence and when it was applied; a warning when the
events table does not carry the policy yet (the engine applies a
change within fifteen minutes; `retention apply` does it now), when
the last apply failed and why, or when the table's TTL was changed by
hand. The Storage page's disk forecast reads the events table's growth,
so it reflects retention once the expired events are gone.

```bash
logline retention list
logline doctor | grep retention
```

## API

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/retention` | `settings.write` | `policy` (`default_days`, `indexes`, `rules` once there is one, and `hot_days` and `hot` once a hot window is set), `state` (what was applied, when, `drop_parts`, an error; `applying` and `started_at` while an `ALTER` runs), `table_ttl` as ClickHouse prints it, `in_sync`, `applying`, `mutations_running`, `over_max` (what the stored policy keeps past the maximum and is read as forever), `cold_volume` on a host with a cold tier, and `shards` on a cluster of shards (each shard's `ttl` on the replica the leader applies on, its `node`, or an `error`) |
| `PUT /api/retention` | `settings.write` | the whole policy: `{"default_days": 90, "indexes": {"web": 30}, "hot_days": 14, "hot": {"audit": 0}, "rules": [{"index": "web", "sourcetype": "nginx:access", "days": 7}]}`; saved and handed to the engine, and the same answer as `GET` with `applying` true until the table carries it. 400 names what is wrong (a bad index name, days or a hot window outside 0 to 18250, a rule with neither sourcetype nor host, the same rule twice) |
| `GET /api/indexes` | `settings.write` | the Indexes page's figures: `indexes` (each with `name`, `events`, `raw_bytes`, `disk_bytes` (an estimate), `first`, `last`, `builtin`, `readers` (roles) and `accounts`, and for one made on the page `made`, `description`, `created_at`, `created_by`; the indexes the policy names are listed too), `totals` (`events`, `disk_bytes`, `data_bytes` uncompressed, `raw_bytes`, `parts`, `oldest`, `newest`), `counted` (the share of the table counted so far, 1 once all of it is) and `checked_at`; `error` when ClickHouse cannot be read, the made indexes still listed. `refresh=1` skips the kept answer |
| `PUT /api/indexes/{name}` | `settings.write` | makes an index, or changes what it is for: `{"description": "..."}` (one line, up to 300 characters); 400 for a name that starts with `_` or breaks the rule below. Audited as `index.create` or `index.update`; kept in the state store, not yet in the configuration history |
| `DELETE /api/indexes/{name}` | `settings.write` | forgets an index made on the page (its events, if any arrived, stay); 404 for one that was not. Audited as `index.delete` |
| `POST /api/retention/preview` | `settings.write` | the preview ("The preview") of `{"policy": {...}}`, the same shape as `PUT`, or of the stored policy with no body: `entries` (each rule, index and the default with `kind`, `describe`, `days`, `events`, `due`, `next_day`, `oldest`), the totals, `whole_days`; 400 names what is wrong with the policy, as `PUT` does |

An index name is lowercase letters, digits, `_` and `-`, up to 63
characters, as inputs name them.

## Not yet

- What an index is for (made on the Indexes page) in the configuration
  history.

- A hot window by sourcetype or by host within an index.
- A hot window finer than a day: a day's part moves when every index
  in it is past its window (above).
- Rules within an exported index; exporting to the cold tier (it is
  ClickHouse's own disk: the events there are still in the table).
- Dropping whole parts with several retentions: a daily part holds
  every index, so it would need the table partitioned by index too.
