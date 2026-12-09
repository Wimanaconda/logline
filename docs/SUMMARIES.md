# Summaries

A dashboard over ninety days runs its searches over ninety days of
events every time someone opens it. A summary keeps the answer to a
`stats` or `timechart` search per time bucket, as it goes, so the same
search over a long range reads a few thousand rows instead of every
event. On the 90-day dashboard of [BENCH.md](BENCH.md), "Summaries", the
four panels went from 1.8 s to 0.33 s, and the busiest one from 22.7
million events read to 20,674 rows.

Nothing about a search changes to use one. A search that matches a
summary reads it on its own; the times the summary does not cover are
read from the events, and the two are merged before the results are
finished, so the answer is the one the events give.

## What a summary is

A summary is a saved search that ends with `stats` or `timechart`, and
a span, its bucket:

```
index=web status>=500 | timechart count, avg(bytes) by host      span 5m
```

It keeps, for every 5-minute bucket and every `host`, the aggregate
*state* of each function: not the count but what a count is merged
from, not the average but its sum and number, not `dc` but its set of
values. States merge, across buckets and across a cluster's shards, to
the value the events give. They live in a ClickHouse
`AggregatingMergeTree` table of their own (`summary_<id>`), the same
states a cluster's shards send the node that runs a search
([CLUSTER.md](CLUSTER.md), "Shards").

What it keeps, and what it cannot:

| Function | Kept as | Size |
|---|---|---|
| `count`, `sum`, `avg`, `min`, `max`, `range`, `sumsq`, `stdev`, `var` | a few numbers per bucket | small |
| `earliest`, `latest`, `first`, `last`, `rate` | the value and its time | small |
| `dc` (and `estdc`), `values` | every distinct value in the bucket | as many as there are distinct values |
| `median`, `perc95`, `p99` and the other percentiles | every value in the bucket (exact, as the search without a summary) | as many as there are events; a summary of a percentile is no smaller than the events' column |
| `list`, `mode` | refused | `list` keeps the first hundred values in the order they come and `mode` a frequency sketch: neither merges to what the events give |

The search must name its indexes (`index=web`, `index IN (web, proxy)`,
`(index=web OR index=proxy)`): a summary holds those indexes, and only
someone who may read all of them reads it. It has no `earliest=` or
`latest=` (each search that reads it brings its range), one `stats` or
`timechart`, at the end, and before it only commands that work event
by event (`search`, `where`, `eval`, `rex`, `fields`, `rename`, `bin`,
`lookup`, `spath` and the like), all of which run in ClickHouse.

### The search it keeps

A summary keeps its search twice: as written (`query`, macros and all,
shown on the page) and with its macros expanded when it was made
(`expanded_query`). Its indexes, and with them who may read it, come from
the expanded text, the one the maker's access was checked against, and
every fill reads that text as it is: the backfill, the roll-ups, the
late events, and the materialized view when it is made again (resume,
rebuild). A backtick in it is text, never a macro call, so editing a
macro the search used changes nothing the summary reads; the page shows
it *stale*, and a rebuild takes the new definition.

Before each fill the indexes the expanded text names are compared with
the summary's. One that names another is not filled: it is paused, its
materialized view dropped, the reason shown on the Summaries page, and
Health warns (*the summary's search reads indexes its readers were not
checked for; rebuild it to check them again*). Resume does not clear
it. **Rebuild**, by its owner or someone with `summaries.admin`, expands
the search with today's macros, checks that the **owner** may read every
index it names (the summary fills as its owner, whoever rebuilds it),
and makes those the summary's indexes; a rebuild the owner's access does
not cover is refused. Someone other than the owner (`summaries.admin`)
changes, rebuilds or backfills a summary only when their own access
covers the owner's: every index the owner may read now ([AUTH.md](AUTH.md),
"Objects that run as their owner"); otherwise `403` with `kind:
"owner_access"`. When the owner is deleted, disabled, loses `search` or
may read no index, the summary keeps filling (its readers are checked
against its indexes themselves, so nothing reaches anyone it should
not), but its page says so (`owner_problem`), the Health page's
**run-as owners** check counts it, and a rebuild waits for an owner who
may.

A summary made before 1.5.1 has no expanded text. At the leader's first
tick after the upgrade it gets one from its search with the macros as
they are then, with an `INFO` line in `_internal` per summary
([SELF-LOGGING.md](SELF-LOGGING.md)); one whose expansion then names an
index outside its own is paused as above.

## When a search reads one

The planner reads a summary in place of the events when all of these
hold ([plan/summary.go](../internal/plan/summary.go)):

- **The same command.** The search's first `stats` or `timechart` is the
  summary's kind, with the same `BY` fields (in any order) or some of
  them (below); a `timechart` with the same `usenull` and `nullstr`.
  `top`, `rare` and `chart` read a `stats` summary: `top` and `rare` are
  a count by their fields (the summary keeps `count`), `chart` its
  functions by its row and column fields.
- **The same events.** The search up to that command compiles to the
  very query that fills the summary: the same filters, the same fields,
  the same search-time extractions and lookups. The match is on the SQL,
  not the text, so `status>=500` and `status >= 500` match, and a search
  whose field definitions changed since the summary was filled does not
  (the summary is then *stale*; see Rebuild).
- **Its functions.** Every function the search asks for is one the
  summary keeps, under any name (`count AS hits` reads `count`).
- **Its span.** A `timechart`'s span, or the one it picks for its range,
  is a whole number of the summary's buckets: a 5-minute summary serves
  `span=5m`, `15m`, `1h`, `1d`, not `span=7m`. A span of a day or more
  in a time zone needs the zone's offset to be a whole number of
  buckets too: an hourly summary serves days in New York, not in Kolkata
  (+5:30). A `stats` reads it over any range.
- **Its coverage.** The summary holds at least one whole bucket of the
  search's range.
- **Its reader.** The summary is the reader's own, or shared, and the
  reader may read every index it holds.

Several match: the one that covers most of the range is read, the
coarser one on a tie, then the one with the fewest fields to merge over;
when it lacks a function the search asks for, the next. Commands after
the `stats` or `timechart` run on its rows as always (`| sort -count |
head 10`).

### By some of its fields

A summary `by host, status` serves `stats ... by host`, its rows merged
over `status`: every function a summary keeps merges exactly, across
buckets and so across a field. What decides is the events *without* the
field. The summary's `stats` left them out (as `stats` does with an
event that lacks a `BY` field), and `stats ... by host` counts them. So
the planner merges over a field only when every event the search reads
has it:

- a search term before the `stats` that an event without the field
  cannot pass, which is any comparison on it: `status>=500`,
  `status=404`, `status=5*`, `status IN (500, 503)`, `status!=200`,
  `status=""`, `status=*` ([SEARCH.md](SEARCH.md), "Fields an event
  does not have"). Not `NOT status=200`, which the events without
  `status` pass;
- or one of the events' own columns, which every event has: `host`,
  `source`, `sourcetype`, `index` (unless a search-time field of that
  name replaces it);
- and nothing between that and the `stats` may change the field: only
  `search`, `where` and an `eval` of other fields.

Otherwise the search reads the events. The same rule covers `top`,
`rare` and `chart` by some of the fields; a `chart ... by <column>`
with `usenull` (the default) counts the events without the column field
under `NULL`, so it needs the field there too, and a `chart` with
`span=` or `bins=` reads the events. A `timechart` without a split reads
a summary split by a field when that summary counted the events without
it (`usenull`, the default) or there are none.

| Summary | Search | |
|---|---|---|
| `index=web status>=500 \| stats count by host, status` | `index=web status>=500 \| top host` | merged over `status`: the search keeps only events with a status |
| `index=web \| stats count, max(bytes) by status, sourcetype` | `index=web \| stats max(bytes) by status` | merged over `sourcetype`, a column of every event |
| the same | `index=web \| stats max(bytes) by sourcetype` | the events: some events have no `status`, and the summary left them out |
| the same | `index=web \| chart count over status by sourcetype` | the summary |
| `index=web status>=500 \| timechart count by host` | `index=web status>=500 \| timechart span=1h count` | merged over `host` |

Inspect says which: `merged over: status`, and the answer's `summary`
carries `merged`.

The search page says so: **From summary web_errors · 98%**, the share of
the range read from it, beside the result count, with **Read the events
instead**, which runs the search again over the events alone (the
bypass stays on, **Events only · Use summaries**, until it is turned
back). A dashboard panel that read one carries a small mark beside its
row count; clicking it reads that panel's events instead. Inspect shows
the SQL: the summary's rows `UNION ALL` the events' for the uncovered
times, then the `-Merge` of each state.

### Reading one by name

```
| from summary=web_errors
| from summary=web_errors span=1h | where count > 100
| from summary=web_status_1h | sort -count | head 5
```

`from summary=<name>` gives the summary's own `stats` or `timechart`
over the search's time range from the summary table alone, without the
events for times it does not cover. `span=` rolls a `timechart`
summary's buckets up into longer ones (a whole number of them). It is
a generating command, first after a pipe; the reader needs to be able
to read the summary as above.

## How it is filled

**A materialized view**, when the search reads the events table alone.
ClickHouse runs the summary's fill query over every block of events as
it is inserted and adds the states to the summary, so it is live: lag
none. The view starts at a *boundary*, the first bucket that begins at
least two minutes after the summary was made, so no event of a bucket it
fills went in before it existed.

**A roll-up**, when the search uses search-time fields, a lookup or a
dictionary. A materialized view sees only the rows being inserted; the
extractions, the lookup tables and the dictionaries are not in them.
The leader instead inserts each bucket once it has closed: two minutes
after it ends (`Settle`), a day at most a step, every ten seconds. Its
lag is a bucket and the settle time. A summary can be made a roll-up on
purpose (**Roll up instead of a live view**).

**A backfill** fills the past: the days before the boundary (or the
roll-up's start), one day a step, **newest first**, so the days next to
now serve searches first and every step lengthens what a search can
read. A step whose end has not settled (the part of today before the
boundary) waits and is filled once it has. Backfills run on the leader,
30 seconds of steps every ten seconds, beside the roll-ups; on the
benchmark's 22.7 million events four summaries backfilled 91 days in
21 s. A backfill can be cancelled (what it filled stays) and started
again further back.

### Late events

A view counts every event inserted after it exists, whatever its time,
in the buckets from its boundary on. A roll-up and a backfill read a
bucket when they fill it, so an event whose time falls in a bucket
already filled arrives *late*. Each summary keeps a **look-back** (an
hour unless set: none, 15 minutes, an hour, 6 hours, a day, or any
number of minutes up to a week) and an *index-time mark*, two minutes
behind now. A roll-up or a backfill reads the buckets within the
look-back of the mark with the events indexed (`_indextime`) before the
mark; on each step after, the summary adds to those buckets the events
indexed since the last mark, and moves the mark. The steps' index times
never overlap, so an event is counted once, however many steps run; an
event late by less than the look-back (less a bucket and a minute: the
oldest bucket leaves it first) is in the summary a minute or two after
it arrives (a roll-up steps when a bucket closes and once a minute in
between). Nothing is deleted or read again: the late events' states are
added to the bucket's, as the shards' are merged
([decisions](review/DECISIONS.md), D351-1 and D351-2).

What it does not take: an event later than the look-back, its bucket
having left it; and an event that reaches ClickHouse more than two
minutes after Vector indexed it (Vector holding events while ClickHouse
is down), or one indexed by a node whose clock is behind the engine's
by more than that. Those are in the events, and a rebuild takes them.
A view takes late events into its backfilled buckets next to its
boundary only; past that, its materialized view counts them as they
arrive, so agents that buffer for hours belong to a view. A longer
look-back reads more events on each step (the look-back's times,
filtered on when they were indexed). A summary made before 1.5 takes
late events from its first step on, into the buckets filled after it.

## The Summaries page

Settings, **Summaries** (`#summaries`), for everyone who may search.

- **The list**: the summaries the reader may read (an administrator with
  `summaries.admin` sees all), with a row of status tiles across the top
  (summaries filling live and backfilling, rows kept and their size,
  searches served and the last, the longest reach, what needs attention
  with **Show them**), then **Your summaries** with filters
  (filling live, backfilling, paused, needs attention, mine), a search
  box and a sort. Each row has the name, span and kind, the search, its
  **status** (Live, Rolling up, Backfilling with its progress, Starting,
  Paused, Needs a rebuild, Failed), its **coverage** drawn as a bar with
  how far it reaches, its **lag**, its **size** (rows and bytes), its
  **use** (searches served, when last, how many dashboard panels and
  saved searches read it) and a menu of actions. Under it, **How a
  summary works** opens a small drawing of events kept as a few rows a
  bucket; with no summary yet, **Get started** shows it with the three
  steps and **New summary**. **How they work** opens the guide.
- **A summary's page**: its status, how it is filled, its sharing and
  indexes; what needs attention (stale, stopped, failed) with its way
  out; status tiles (reach, with the backfill's progress; lag; rows and
  bytes; searches served; retention and late events); **Coverage**, a bar over the time it reaches with the
  filled buckets, what a running backfill still has to fill and what
  waits for its buckets to close, and the backfill's progress with
  Cancel; **Its search** with what it keeps, how it is filled, the
  `from` command to read it with a copy button, and what matches it;
  **Read by**, the dashboard panels and saved searches whose searches
  match it; and the details (owner, made and changed by whom and from
  where, rebuilds, table, id).
- **New summary**: four numbered sections, with an "i" tip on each
  choice. The search, checked as it is typed (what
  it keeps, from which indexes, filled live or rolled up and why, the
  summaries that already serve it, and, for a search with commands after
  its `stats`, the part a summary keeps); the bucket, with the one the
  search's span suggests; the reach of the backfill (none to a year),
  the retention (30 days to always) and how late an event may arrive
  and still be added (**Late events**, none to a day); the name, a
  description, sharing and the roll-up switch. **Estimate the speedup** measures the last day:
  the events the search reads, the rows the summary would keep, and the
  ratio over the range.
- **Summarize**, on the search page beside Save search, opens New
  summary with the search and its range.
- **Speed this up**, the lightning mark in a dashboard panel's tools,
  opens a dialog with the panel's search, what a summary of it would
  keep, the estimated speedup over the panel's range, a bucket and a
  name: **Make the summary** makes it with a backfill as long as the
  panel's range, and **More options** opens New summary.
- **Actions**, from a row's menu or a summary's page: Search it (`|
  from summary=<name>` over what it covers), Backfill (7 days to a year,
  or a number of days, with what it would fill), Pause and Resume,
  Rebuild and Delete, and Edit (name, description, retention, late
  events, sharing).
  Rebuild and Delete are previewed first (the rows and bytes that go,
  how far it reached, the steps, the dashboards and saved searches that
  will read the events meanwhile or from then on) and done once the
  summary's name is typed.

**Pause** stops filling. A view's materialized view is dropped and what
it covers ends at the last settled bucket; searches go on reading what
it holds. **Resume** empties the buckets from there on, makes the view
again from a new boundary and backfills the gap; a roll-up just catches
up. **Rebuild** drops the table and makes it again from the search as
it compiles now, under the owner's fields and macros as they are now
(how a stale summary follows a changed extraction or macro), once the
owner's access covers every index it then names ("The search it keeps"
above), and backfills back to where it reached; a paused summary is
filling again after it.

## Who may do what

| | |
|---|---|
| `search` | see the summaries one may read (one's own, and shared ones over indexes one may read all of); searches read them |
| `summaries.write` | make summaries of one's own; backfill, pause, resume, rebuild, delete and edit them. Power users and administrators |
| `searches.share` | needed as well to share one |
| `summaries.admin` | see and change anyone's. Administrators |

A summary is owned like a saved search ([ALERTS.md](ALERTS.md)). Its
fill query compiles under its owner's search-time fields (their roles'
field extractions included, [EXTRACTIONS.md](EXTRACTIONS.md)); a reader
whose fields compile the search differently does not match it and reads
the events. Every change is on the audit log (`summary.create`,
`summary.update`, `summary.pause`, `summary.resume`,
`summary.backfill`, `summary.cancel-backfill`, `summary.rebuild`,
`summary.delete`), and each search that read one names it in its audit
line (`summary`, and `no_summary` for the bypass).

## On a cluster

On a cluster of shards ([CLUSTER.md](CLUSTER.md)) the summary is one
table per shard, `ReplicatedAggregatingMergeTree` within the shard,
made `ON CLUSTER`, behind a Distributed table, `summary_<id>_all`. The
materialized view is made on every data node over its own `events`
table: an insert lands on one replica of a shard, the view fills that
replica's summary and replication carries it to the others. Ingest
nodes are not in the cluster's `remote_servers`, so they get no view
and count nothing twice. A backfill or a roll-up runs the fill query on
every shard (`cluster(view())`) and inserts the states through the
Distributed table, written before the step returns. A search reads the
Distributed table for the covered times and the shards' events
(`cluster(view())`, as every search on shards) for the rest. The table
sizes on the page are one replica of every shard. A node drained out of
`remote_servers` ([CLUSTER.md](CLUSTER.md), "Removing a node") misses
`ON CLUSTER` statements made while it is out; rebuild a summary made
then once it is back.

## Retention

A summary keeps its buckets for its own retention (the page and the
CLI offer 400 days; 0, which the API takes when none is sent, keeps
them), a `TTL` on its table, apart from the events'
([RETENTION.md](RETENTION.md)): a summary can outlive the events it was
made from, which is often the point. What a search reads from it starts
at the first whole bucket inside the retention. Backups do not carry
the summary tables: a restored host rebuilds them.

## API

| Request | Needs | |
|---|---|---|
| `GET /api/summaries` | `search` | the summaries one may read, with `status`, `covered_from`, `covered_to`, `lag_s`, `rows`, `bytes`, `progress`, `stale`, `can_edit`, `read_from`, `expanded_query`, `refused` (why its fills stopped, when they did), `look_back_minutes` (absent: the default, 60), `indexed_to` (the index-time mark) and `refill` (the times that take late events); `?users=1` adds `used_by` |
| `GET /api/summaries/{id}` | `search` | one, with `used_by` |
| `POST /api/summaries/check` | `search` | `{query, span, earliest, latest, tz, estimate}`: whether the search can be summarized and why not, the part kept (`summary_query`) and what comes after, the suggested `span`, `kind`, `by`, `indexes`, `mode` and `mode_why`, the summaries that already serve it (`existing`), and with `estimate` the last day's events and rows and the speedup |
| `POST /api/summaries` | `summaries.write` | `{name, description, query, span, shared, backfill_days, retention_days, look_back_minutes, mode, from}`; 201 |
| `PUT /api/summaries/{id}` | owner, `summaries.admin` | `{name, description, shared, retention_days, look_back_minutes}` |
| `POST /api/summaries/{id}/backfill` | owner, `summaries.admin` | `{days}`; `DELETE` cancels the running one |
| `POST /api/summaries/{id}/pause`, `/resume` | owner, `summaries.admin` | |
| `GET /api/summaries/{id}/preview?action=rebuild\|delete` | owner, `summaries.admin` | what it would do: `steps`, the summary with its size and `used_by`, and `confirm`, the name to send |
| `POST /api/summaries/{id}/rebuild` | owner, `summaries.admin` | `{confirm: <name>}`; 403 when the owner may not read an index the search names with today's macros |
| `DELETE /api/summaries/{id}` | owner, `summaries.admin` | `{confirm: <name>}` |
| `POST /api/search`, `/api/v1/jobs` | `search` | `no_summary` reads the events; the answer's `summary` (`id`, `name`, `span`, `covered`, `raw`, `explicit`, `merged`) says which was read, for which times, and the summary's `BY` fields it was merged over |

## CLI

```bash
logline summaries list [--json]
logline summaries show web_errors [--json]
logline summaries check --query 'index=web status>=500 | timechart count by host' --span 5m
logline summaries create --name web_errors --query '...' --span 5m --backfill-days 90 [--retention-days 400] [--look-back-minutes 60] [--shared] [--rollup] [--owner admin]
logline summaries backfill web_errors --days 180        # or --cancel
logline summaries pause|resume web_errors
logline summaries rebuild|rm web_errors --yes           # without --yes, says what it would do
logline summaries fill                                  # one round of the roll-ups and backfill steps, here
```

The engine runs the fills; the CLI changes the record and the tables
and audits as `cli`. A summary made from the CLI compiles under its
owner's search-time fields and the field extractions as the engine
does; one that uses a lookup is made from the page or the API.

## Decisions

D337-1 to D337-10 and D351-1 to D351-5 in
[review/DECISIONS.md](review/DECISIONS.md).

## Not yet

The rest of #351, with a run on a real
cluster of shards first: the cluster form, the late events' inserts
included, is checked by golden plans and fills on shards, not yet run on
containers.

- Dashboard panels that share a base search slice the base's job in the
  engine and never read a summary; a panel that matches one could run
  as its own search.
- Percentiles kept as exact states are as large as the events' column;
  a summary with an approximate percentile (a t-digest) would be small
  but answer differently from the search without it.
- A search by some of a summary's `BY` fields reads the events when it
  cannot tell every event has the others (a `where` on the field, or an
  `eval` that sets it, does not count); `top`, `rare` and `chart` read
  `stats` summaries only, not `timechart` ones.
- The summaries are not in the configuration history or the backups:
  their definitions are state-store documents and their tables
  ClickHouse's, rebuilt from the definitions.
- The backfill is an engine job shown on the Summaries page, not a step
  on the Operations page (it needs no root helper).
