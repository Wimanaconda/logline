# Health trends and index=_metrics: decisions for review (#33, part of #5)

Written for the owner before the merge of the Health page trends. Each decision
says what was built, why, and what else was possible; the ones marked
**needs answer** are open. Numbered D33-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[HEALTH.md](../HEALTH.md), "index=_metrics" and "What the page shows".

The collector ran against ClickHouse 26.8.34.13 in a container, and so did
every chart search before it went on the page. The integration test
(`internal/e2e/metrics_test.go`) runs the collector and reads its events
back with the same searches.

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Where the samples live | events in the events table, `index=_metrics`, not a separate `metrics` table | settled in review: DESIGN.md now says so |
| 2 | The event shape | one event per thing measured, `source` names the kind; figures in `fields`, repeated as `key=value` in `_raw`; CIM Performance names where the model has one | proposed |
| 3 | The interval | 10 s, `serve --metrics-interval` / `LOGLINE_METRICS_INTERVAL`, `0` turns it off; sampling and the write budgeted apart; nothing buffered when a write fails, every streak logged | proposed |
| 4 | Service figures | the unit's cgroup (units now turn on CPU, memory and I/O accounting), else the processes by name | proposed |
| 5 | Which disks | the engine's data directory plus every local disk in ClickHouse's `system.disks` | proposed |
| 6 | The fill forecast | a straight line fitted in the page to each disk's used share over the day or week | **needs answer** (the issue asks for the storage issue's forecast) |
| 7 | Charts are searches | each chart runs through `/api/search` as the signed-in account; a 403 or an empty index is one notice for the section | proposed; the built-in roles read `_metrics` (D35-15) |
| 8 | Gaps | a bucket the engine filled with zeros is drawn as a gap | proposed (works around F5) |
| 9 | Left for later | Vector's metrics and per-input rates, latency percentiles, inodes, file descriptors, clock skew, alerts | proposed |

Found along the way, not changed here (each is a bug or a question in code
this issue does not own; see the end): F1 the search command's `OR`
precedence, F2 `min`/`max` over an evaluated value compare as text, F3
chart tooltips break the CSP on the search page and dashboards, F4 the
top bar overflows on a phone, F5 `timechart ... by` fills empty buckets
with 0 for every function.

## 1. Samples are events, not a metrics table

DESIGN.md section 6 said metrics "go in a separate `metrics` table and are
queryable as `index=_metrics`", and section 12 wanted that table designed so
an `mstats`-like command is possible later.

Built: the collector writes into the events table like Vector does, with
`index=_metrics`. Every search command, the field sidebar, dashboards and
the RBAC index filter (#37) work on it with no change to the planner, and
the Health page's charts are ordinary searches, which is what #33 asks.
The volume is small: about 100,000 events a day at the default interval, a
few megabytes on disk.

What it costs: the figures sit in the `fields` JSON column, so a numeric
aggregate reads them through a type conversion and is slower than a typed
column would be; and `_metrics` shares the events table's retention (there
is no per-index retention yet).

Options:

- **Events table** (built). A typed metrics table can come later, with an
  `mstats` command, when Vector's metrics are added (D33-9); `_metrics`
  would then move or be copied.
- **A separate table now**: `metrics(_time, host, source, name, value,
  tags Map)`, with the planner routing `index=_metrics` to it. More work in
  the planner (a second table shape for every command) before anything
  needs the speed.

Recommended: keep the events table until a metrics command is on the
roadmap. Settled in review: DESIGN.md sections 6 and 12 now say the
samples are events and a typed table can come with the metrics command.

## 2. The event shape

One event per thing measured each sample: `source=host`, one
`source=service` per service, one `source=disk` per disk, one `source=net`
per interface, `source=clickhouse`, `source=engine`. A chart then picks its
events with `source=` and splits with `by service`, `by disk`, `by iface`.
Where the CIM Performance model has a name for a figure the event uses it
(`cpu_load_percent`, `mem`, `mem_free`, `mem_used`, `storage`,
`storage_free`, `storage_used`, `mount`; a review finding, the first
names were `cpu_pct`, `mem_bytes`, `used_bytes` and the like), and the
other names carry their unit (`_bytes`, `_bps`, `_ps`, `_pct`, `_ms`). The
host event also carries the network totals (`net_rx_bps`, `net_tx_bps`) so
the network chart does not have to sum interfaces per sample, which the
search language makes awkward.

The other shape, one wide event per sample with every figure in it, makes
per-service and per-disk charts depend on field names (`clickhouse_mem`,
`vector_mem`), which a dashboard cannot split by.

## 3. The interval, and failures

Ten seconds, as the issue suggests ("every few seconds"). The ClickHouse
part is five small queries a sample. Sampling and the insert have an
interval each as their budget, so a slow server's queries cannot leave
the insert no time (review finding: they shared one budget, and the
insert then failed with a context error that was deliberately not
logged). When an insert fails the engine logs one warning, drops samples
until ClickHouse takes them again, then logs that it has resumed and how
many samples the streak dropped; a failing sampling query is logged the
same way, once per streak, and the sample is written without the
ClickHouse figures. There is no buffer: a gap in the charts is the honest
picture of an outage, and `index=_internal` always says why. On shutdown
the engine waits for an insert in flight rather than cutting it (review
finding: the collector goroutine was fire-and-forget).

## 4. Service figures come from cgroups

On an installed host each service's CPU, memory and I/O come from its
systemd unit's cgroup, which covers all its processes. Memory is
`memory.current`, which includes the page cache the unit is charged for,
the number `systemctl status` shows. To make sure the cgroup has the
figures, every unit now sets `CPUAccounting=true`, `MemoryAccounting=true`
and `IOAccounting=true` (systemd does the first two by default, I/O only
when asked). Without a cgroup (development, a container) the collector
sums `/proc/<pid>` for processes whose command name starts with `vector`
or `clickhouse`, and the engine is its own process; such events say
`via=proc`, and I/O is left out where `/proc/<pid>/io` is not readable.

The units change, so an installed host gets the accounting lines when
`logline install` runs again, which rewrites the units and restarts what
changed (see TESTS.md).

## 5. Which disks

The engine's data directory (`disk=data`) and each local disk ClickHouse
lists in `system.disks` whose path exists on this host. A disk added with
`logline storage add-disk` (#28) is charted without more setup, and #28 is
not a dependency of this branch.

## 6. Needs an answer: the fill forecast

The issue says the disk chart "carries the fill forecast from the storage
issue". The storage issue (#28, PR #44) forecasts from the events table's
growth: bytes a day over the last three complete daily partitions against
the space left. That code is on PR #44, not on main.

Built: the page fits a straight line to each disk's `storage_used_pct` over the
range shown (a day or a week), draws it dashed ahead of the last sample,
and names the disk that fills first and when. On the hour range it says
the forecast is drawn on the day and week. This needs nothing from #44 and
counts everything that fills the disk, not only the events table, but it
is noisier, and the two forecasts can disagree.

Options:

- **The page's fit** (built), and after #44 merges, `doctor`'s storage
  check keeps #44's forecast for the warning.
- **#44's forecast on the chart**: after #44 merges, the report endpoint
  returns `ReadStorage`'s figure and the chart draws that line instead.
  One number everywhere, but blind to growth that is not the events table.
- **Both**: the dashed line from the page's fit, the sentence from #44.

Recommended: both, after #44 merges (a small follow-up, noted in
MERGE.md).

## 7. Charts are searches

Each chart's search runs through `/api/search` as the signed-in account,
two at a time (the default per-user cap is two), retrying when the cap is
full; **Search** on a chart opens it on the search page. Six searches feed
eight charts (the ClickHouse search feeds three). The hour range refreshes
every 30 seconds with the rest of the page; the day every five minutes and
the week every fifteen, since their buckets change slowly.

Under RBAC (#37) a role sees the charts only if it may read `_metrics`.
D35-15 asked who may read the internal indexes and settled it: the
built-in roles read `_metrics`, implemented on #37. A custom role
without it, or an older build, fails every chart search alike with a 403,
so the page shows one notice for the trends section instead of an error
card per chart (review finding: it showed eight red cards); an index with
no samples in the range gets one notice the same way.

## 8. Gaps

`timechart ... by` fills a bucket without events with 0 for every series
(F5). On the page a row where every series is 0 is drawn as a gap (the
engine was down), and on the memory and disk charts, where a true zero
cannot happen, any 0 is a gap; the forecast skips gaps too. Without this a
week view shows a service's memory falling to zero whenever the engine
restarted, and the forecast line bends.

## 9. Left for later

- Vector's internal metrics (events in and out per input, errors, buffer
  fill, dropped events) and per-input ingest rates: they need Vector's
  metrics exporter on, which is D30-4 on the bench issue.
- Query latency percentiles (the average select time is there); inodes,
  file descriptors, clock skew, pending reboots; the engine's API error
  rates.
- Built-in alerts on these figures.

## Found along the way

These are in code #33 does not own. They are written down here for the owner
to decide whether each becomes an issue.

- **F1, `OR` precedence in the search command.** `index=a b=1 OR c=2`
  plans as `(index=a AND b=1) OR c=2`. In SPL's search command `OR` is
  evaluated before the implied `AND`, so it should mean
  `index=a AND (b=1 OR c=2)`. A search like `index=web error OR warn`
  therefore also returns `warn` events from every other index.
  `internal/spl/parser_test.go` pins the current reading, so this looks
  deliberate; the corpus case `search_or_group` uses parentheses and is
  not affected. The page's searches use parentheses.
- **F2, `min` and `max` over an evaluated value.** `eval m=if(source="host",
  mem_used, mem_bytes) | stats max(m) min(m)` returned `max=926724096`,
  `min=1011232768`: `if` over two JSON fields yields text, and the
  aggregate compares as text. A direct field (`max(mem_bytes)`) is numeric.
  The page wrapped the value in `tonumber()` until the host and service
  events both named the figure `mem_used` (D33-2), which made the `if`
  unnecessary.
- **F3, chart tooltips and the CSP.** On the search page (and dashboards)
  hovering a chart logs "Applying inline style violates ... style-src
  'self'": ECharts' HTML tooltip draws its colour dots as inline styles,
  so the dots are missing. The Health charts draw their tooltips on the
  canvas (`renderMode: "richText"`), which avoids it; the same change
  would fix the other charts.
- **F4, the top bar on a phone.** At 390 px wide the page scrolls
  sideways to 801 px: the nav and the account links do not wrap. The
  trend grid itself fits. *Fixed 2026-11-16 (#251): below 900 px the bar
  wraps, the navigation under the brand and the account controls, below
  760 px the search page stacks its rail above the query box, and no
  page scrolls sideways at phone or tablet width.*
- **F5, `timechart ... by` fills with 0.** Empty buckets of a split series
  read 0 for `avg` and `max` as well as `count`. Worth checking against
  the reference behavior with the corpus, since an average of nothing is
  not zero. *Fixed 2026-11-16 (#252): `count` and `dc` read 0, every
  other function null, with or without `by`
  ([review/DECISIONS.md](../review/DECISIONS.md) D252-1 to D252-3).*
