# Unusual activity

A fixed threshold ("more than 50 failed sign-ins an hour") is too low
for the busy service account and too high for the person who signs in
twice a day. An **Unusual activity** alert compares every entity a
search names (a user, a host, an address, any field) with its own past
and fires when it leaves it:

- **Spike or drop**: a metric per entity and time bucket (events, the
  distinct values of a field, the sum or the average of a number field)
  against the band its own earlier buckets say is usual for that hour of
  the week, or of the day while the history is thin.
- **First time seen**: a value an entity has not had in the look-back,
  once the entity has been seen for the warm-up: a new country for a
  user, a new process on a host.
- **Rare value**: a value fewer than N entities have: a process that
  runs on one host of fifty.

The baselines are computed in ClickHouse on a schedule and kept
compactly; the alert is a saved alert whose firings become items in the
alert inbox ([INBOX.md](INBOX.md)), grouped by the entity, and can email,
post to chat or page ([NOTIFICATIONS.md](NOTIFICATIONS.md)). The same
comparison runs ad hoc in any search with the `baseline` command. Built
under #336; the
decisions are D336-1 to D336-9 in [review/DECISIONS.md](review/DECISIONS.md).

## The page

**Saved searches, Unusual activity** (and **Unusual activity templates**
on the Detections page) opens `#unusual`.

- **The list**: figures for the page (alerts and how many are on, the
  entities tracked, the runs that fired, what the builds keep in
  ClickHouse), the alerts with their kind, severity, entities tracked
  (a mark when the cap left some out), the baseline's state (watching,
  building with its progress, not built yet, failed), how often they
  fired, the owner and an on/off switch; a filter and chips by kind; and
  nine **templates**: sign-in failures per user, hosts gone quiet, data
  sent per source, destinations per source, errors per service, a new
  country for a user (through the GeoIP database, [LOOKUPS.md](LOOKUPS.md)),
  a new source address for a user, a new process on a host, a rare
  process across hosts.
- **The builder** (New alert, or a template): the kind; the search to
  watch, from which a sample is read and its fields offered as chips
  (the likely entities first: fields most events carry, with a few
  values each) for the entity, and as the metric's or the value's field;
  the **sensitivity**: low, medium or high, or custom with a threshold
  slider, the direction (spikes, drops or both), the least volume, a
  factor, the warm-up and the cap on entities; the bucket, the season
  and the weeks of history (or the look-back for values); and the
  alert's title, description, severity, hold and whether it is on.
  Beside the form, the **chart**: the metric for one entity (the busiest
  by default, any other picked or typed) against its expected value and
  usual band, the warm-up shaded, what would fire marked as spikes and
  drops, zoomable over the history; and **What would have fired**: the
  rule run over the past 7, 14 or 28 days of your data as you may
  search it, with the firings per day, how many a day, and the entities
  that would have fired most (a press charts one). The chart and the
  backtest follow the slider as it moves: the page applies the
  sensitivity to the preview's rows itself, with no search.
- **An alert**: its state and actions (on or off, Edit, Build now, its
  inbox items, its comparison in a search); the entities tracked of the
  ones seen, the build and its age, the history, what it keeps, how
  often its runs fired and the next run; then four tabs. **Chart and
  backtest**, with a threshold to try. **Entities**: every tracked
  entity with its state (ready, warming up, suppressed, reset), the
  expected value and spread for the hour now (or, for values, how many
  and the commonest), the volume, the samples, first and last seen;
  chips by state, a search, sorting and paging; selected entities are
  **suppressed** (with a note, for good or for 4 hours to 30 days), let
  **fire again**, or **reset** (their history forgotten; the baseline is
  built again without it and the page follows the build), each
  previewed first. **Builds**: each build with its window, rows,
  entities, time and error. **Settings**: the three searches (what it
  watches, the alert's comparison, the build's summary) to copy or open,
  the saved alert it runs as, the sensitivity and shape, and **Remove**:
  what goes (the saved alert and its runs, the builds and their rows and
  bytes), typing the id to confirm, then its progress.

## How the baseline is learned

| | |
|---|---|
| bucket | 5 minutes to a day (a span that divides an hour, a day, or a day); 1 hour by default |
| season | `auto`: the hour of the week (Monday 09:00 against earlier Mondays 09:00) once a bucket has three weeks of history, the hour of the day before; `week`; `day`; `none` (every bucket against the ones before). A day bucket compares weekdays, or every day |
| history | 1 to 12 weeks (4 by default); values remember 1 to 90 days (30) |
| center and spread | the **median** of the history and its **median absolute deviation** (MAD), times 1.4826; a bucket needs three earlier ones to be compared |
| floor of the spread | the square root of the expected value (at least 1) for counts, distinct counts and sums, a tenth of it for averages, so a perfectly steady entity is not paged for one event more |
| empty buckets | a count, distinct count or sum reads 0 for an hour with no events, from the entity's first event on; an average has no value there |
| score | how many spreads the value is from the median; **unusual** when at least the threshold, in the direction asked, with at least the least volume (a spike's value, a drop's expected value), with the factor when one is set, and once the entity has been seen for the warm-up |
| cap | the busiest entities by volume, up to the cap; the page says how many were left out |

Median and MAD rather than a mean and a standard deviation, or an
exponentially weighted average: they are not moved by the very
anomalies the alert is for, need no state carried from run to run, and
compute in ClickHouse in one pass (D336-1).

### Sensitivity

| Preset | Threshold | Least volume | Warm-up | Entities tracked | Rare under |
|---|---|---|---|---|---|
| low | 4.5 spreads | 20 | 14 days | 500 | 2 entities |
| medium (default) | 3.5 spreads | 10 | 7 days | 2,000 | 3 entities |
| high | 2.5 spreads | 5 | 3 days | 5,000 | 5 entities |

Each value can be set on its own over the preset; the cap goes to
20,000 entities.

## The alert

An Unusual activity alert runs as the saved alert `baseline-<id>`,
owned by whoever made it and run with that account's index access and
search-time fields. The Unusual activity page sets its search,
schedule, severity and hold; actions added on the Saved searches page
(an email, a webhook, a chat or paging message) stay, and the saved
search's page says it is managed here.

| Kind | Runs | Over | Compares |
|---|---|---|---|
| spike or drop, buckets up to an hour | every hour at :05 | the hour before (`-1h@h` to `@h`) | each bucket in it with the kept band |
| spike or drop, 2 to 12 hour buckets | every N hours at :05 | the bucket that ended | likewise |
| spike or drop, day buckets | daily at 00:10 UTC | the day before | likewise |
| first time seen, rare value | every hour at :05 | the 8 hours before, the last of which is reported | each pair with the kept values |

The five minutes let late events arrive. Its firings group in the inbox
by the entity (and the value, for the two value kinds), and the hold
(an hour by default) quiets the actions per entity; the inbox counts
every firing. An entity the build does not know yet (new, or past the
cap) does not fire a spike or a drop; first time seen is for that.

### Builds

The leader builds a band daily and the values every six hours, at once
after a change to what the alert watches or to its shape, after a reset,
and 15 minutes after a failed build; **Build now** builds at once. A
build runs the `baseline ... summary=true` search over the history as
the owner and inserts what it returns with one `INSERT ... SELECT` into
a partition of its own, so what an alert reads never changes under it;
the build before stays for a search planned against it, older ones are
dropped. Its progress (rows read, written) comes from ClickHouse's
`system.processes`. Builds are recorded in the alert (the last 30) and
the audit log (`baseline.build`).

**Storage.** `baseline_model` keeps one row per tracked entity and
season key (168 for the hour of the week, 24 for the hour of the day, 1
for none, whatever the bucket span), about 60 bytes before compression;
`baseline_values` one row per entity and value seen in the look-back.
Two builds are kept per alert. So a band of 2,000 users is at most
336,000 rows a build (on the test data 14 hosts took 2,352 rows and 26 KiB on disk,
about 11 bytes a row), and grows with the entities tracked, not with the
events; the values grow with the distinct pairs, bounded by the cap.
The page shows the total under **Kept in ClickHouse**, each alert its
own under **Kept**.

**On a cluster** the two tables are replicated under the first shard's
path on every data node, as the GeoIP and threat intelligence tables
are ([CLUSTER.md](CLUSTER.md)): the build reads the shards through the
distributed search (its first layer aggregates on each shard in two
stages), writes on the leader, and every node's replica follows; a
search's comparison runs on the node that runs it, after the shards'
rows are gathered, against its local replica, falling back to the build
before while the newest has not arrived.

**Backups and history.** The rules are state documents
(`baselines/<id>.json`) in the backups; the builds are data, made again
by the next build after a restore. The configuration history keeps each
rule (without its builds) as a record; its saved alert is under
`searches/` and is restored.

## In a search

```
baseline [<metric>] by <field>[, <field>...] [span=1h] [season=auto|week|day|none] [weeks=4]
         [sensitivity=low|medium|high] [threshold=n] [direction=both|up|down] [min_volume=n] [factor=n]
         [warmup=<span>] [max_entities=n] [recent=<span>] [only=true] [summary=true]
baseline new <field> by <field>... [warmup=<span>] [recent=<span>] [only=true] [summary=true]
baseline rare <field> by <field>... [entities=n] [warmup=<span>] [recent=<span>] [only=true]
baseline model=<alert id> [only=true] [recent=<span>] [threshold=n ...]
```

Logline's own command, not one from another dialect. The metric is
`count` (the default), `dc(field)`, `sum(field)` or `avg(field)`, with
`AS name`. Over the search's own range, each bucket is compared with the
same entity's earlier buckets of the range; the output is a row per
entity and bucket with the metric, `expected`, `spread`, `lower` and
`upper` (the band at the threshold), `score`, `direction` (`spike`,
`drop`), `unusual` (1 or 0), `state` (`ready`, `warming up`,
`partial` for a bucket the range cuts), `samples`, `first_seen` and a
`reason` in words. New and rare give a row per entity and value with
its first (`_time`) and last time, its events, and the entity's first
time (new) or the entities that have the value (rare). `only=true`
keeps the unusual rows, `recent=` keeps them to the last part of the
range, `summary=true` gives what an alert's baseline keeps, and
`model=` compares with an alert's kept baseline instead of the range.

```
index=auth action=failure earliest=-5w@h latest=@h | baseline count by user only=true
index=os earliest=-5w@h latest=@h | baseline count by host direction=down only=true
index=fw earliest=-4w@h latest=@h | baseline sum(bytes_out) AS sent by src span=15m season=week only=true
index=vpn earliest=-30d@h latest=@h | iplocation src_ip | baseline new Country by user recent=1d only=true
index=os earliest=-30d | baseline rare process by host entities=2 recent=1d only=true
index=auth earliest=-1h@h latest=@h | baseline model=sign-in-failures-per-user only=true
```

`baseline` runs in ClickHouse; it needs `_time` and must come before
the commands that run in the engine. A range whose start a kept
baseline of values does not reach is refused with the reason.

## Who may do what

Everyone who can search (`search`) previews a rule over their own data,
and sees the alerts, their entities and builds whose data their own
indexes reach: the indexes the rule's search names (`index=auth`), or,
when it names none or a wildcard, every index its owner may read now.
The owner always sees their own. Anyone else is told there is no such
alert, on the page, in the API (404) and in a search (`baseline
model=<id>`: "no Unusual activity alert has that id"), since its
entities (users, hosts, addresses) and their expected values come from
the owner's indexes (#412). Making one needs what an alert does:
`alerts.write` with `searches.schedule`, or `searches.admin`. Changing
one, its entities, building it or removing it is its owner's or an
administrator's, since its searches run as the owner (D336-8); an
administrator other than the owner changes its rule only when their
access covers the owner's, as for any object that runs as its owner
([AUTH.md](AUTH.md), "Objects that run as their owner").

## Endpoints

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/baselines` | `search` | the alerts with their builds, saved alert and runs, the presets, the templates, what the builds keep, `can_edit` |
| `POST /api/baselines` | alert capabilities | `{"rule": {...}, "build": bool}`: make one; the first build starts at once unless `build` is false or the rule is off |
| `GET`, `PUT`, `DELETE /api/baselines/{id}` | `search`; owner or admin | one alert with its builds and runs; change it (`{"rule": ..., "updated_at": ...}`, a stale one is 409; or `{"enabled": bool}`), a change of shape builds again; remove it, `?preview=1` first says what goes, then 202 and the progress |
| `POST /api/baselines/{id}/build` | owner or admin | build now in the background (202 and the progress), or `?wait=1` |
| `GET /api/baselines/{id}/progress` | `search` | the build or removal this engine runs or ran |
| `GET /api/baselines/{id}/entities` | `search` | `q`, `state` (`ready`, `warming`, `suppressed`, `reset`), `sort` (`volume`, `entity`, `first_seen`, `last_seen`, `samples`, `expected`), `desc=1`, `offset`, `limit`: a page with the counts per state |
| `POST /api/baselines/{id}/entities` | owner or admin | `{"action": "suppress"\|"unsuppress"\|"reset", "entities": [{"key"}], "note", "hours" or "until", "dry_run"}` |
| `POST /api/baselines/suggest` | `search` | `{"query", "earliest"}`: a sample's fields, how often each is set, its values, whether it is a number and whether it looks like an entity |
| `POST /api/baselines/preview` | `search` | `{"rule", "entity", "days", "parts"}`: the backtest's candidates, one entity's series, the busiest entities, run as the caller |

An entity's key is its fields' values joined by the unit separator
(`\x1f`), in the order of `by`.

## Command line

```
logline baselines list [--json]
logline baselines show <id> [--json]
logline baselines create --title t --query q --by f[,f] [--mode band|new|rare] [--metric count|dc|sum|avg] [--metric-field f]
                         [--field f] [--span 1h] [--season auto] [--weeks 4] [--lookback-days 30] [--sensitivity medium]
                         [--threshold n] [--direction both|up|down] [--severity medium] [--throttle 3600] [--off] [--as account]
logline baselines enable|disable <id>
logline baselines build <id>                       on one host; on a cluster, the page or the API
logline baselines entities <id> [--state s] [--q text] [--limit 50] [--json]
logline baselines suppress <id> <entity>... [--note text] [--hours n]
logline baselines unsuppress|reset <id> <entity>...
logline baselines remove <id>
logline dev load --db <db> --activity [--weeks 5]  a test dataset with anomalies put in on purpose
```

An entity of several fields is their values joined by commas.

## Not yet

- Seasons other than the hour and the weekday (month ends, holidays).
- A per-entity threshold, or a threshold learned from feedback in the
  inbox (false positives raising it).
- Comparing an entity with its peers (a user against their team).
- Detections page rules of this kind: the templates open the builder,
  and the alert lives on the Saved searches page.
