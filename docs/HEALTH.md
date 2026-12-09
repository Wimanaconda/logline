# Health page and service control

The Health page (`#health` in the UI, the `health.read` capability: roles `user`, `power` and `admin`) and
`logline doctor` run the same checks from one implementation in
`internal/install`. The page adds what a shell cannot show at a glance:
the three services with restart and logs, host resources, ClickHouse's
memory and table figures, and ingest volume.

## What the page shows

The page leads with an answer and says every figure against this host:
its cores, its memory, its disks, and the marks where resource
protection acts ([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)), so
"busy" and "high" on the page are where the engine itself warns and
acts. It shows; it does not change what the engine alarms on. A short
strip under the header says what is on the page, and the sections are
**Right now**, **Over time**, **Searches running**, **Ingest by input**,
**Checks** and **About this host**. The page refreshes itself every 30
seconds while open.

- **The verdict**: one word for the whole host, *All good*, *Needs a
  look* or *Problem*, with a sentence and the reasons (up to five, each
  with **Show** to jump to where it is): a failing check, held-back
  ingestion or a figure at high is a problem; a warning check or a
  figure past its warning mark is something to look at. A check a card
  already says in plain words (`resource guard`, `inputs`, `clickhouse
  errors`) is not repeated.
- **Right now**: a card each for CPU, memory, disk, ingest, search and
  ClickHouse. Each says where the figure stands in words (for example
  "8.9% of 16 cores: Normal: under 70% is normal here"), draws it on a
  bar tinted normal, busy and high at the marks with the usual range
  bracketed under it, and offers the one step when something needs
  doing. The marks: **memory** and **disk** use resource protection's
  (warning 85% and 95% for memory, 80% and 90% for a disk by default,
  and what is done at critical, halt, roll off or shed, from its
  settings); the memory figure is the guard's (the host's share in use,
  or ClickHouse's share of its own limit when that is higher), the disk
  the fullest filesystem it watches, with a forecast (the guard's, from
  the last minutes, when it fills fast, else a line fitted to the last
  week's hours). **CPU** is the share of the host's processors busy over
  the last half minute against the page's own guide, busy from 70% and
  high from 90%: the engine does not act on CPU, so a high CPU is
  something to look at, never a problem. **Ingest** is events indexed in
  the last hour, problem while ingestion is held back, something to look
  at while an input is silent, *Quieter* when the inputs received under
  a quarter of their usual hour. **Search** is the slots in use against
  the concurrency cap (full is something to look at). **ClickHouse** is
  its memory against its own limit, the events table, and the `clickhouse
  errors` check. Where resource protection does not run in the engine
  the page uses its default marks and says so. Under the cards are the
  **Services**: `clickhouse`, `vector`, `engine` with version, unit state,
  start time, PID, systemd restart count and cgroup memory. Admins get
  **Logs** (the unit's last 200 journal lines) and **Restart**. Restarting
  the engine answers first and restarts a second later; the page reconnects.
- **What is usual for this host**: one search over `index=_metrics` for
  the last week in hourly steps; a figure's usual range is the middle
  80% of its hours (the 10th to the 90th percentile), once there is a day
  of them, and is fetched again every 15 minutes. The cards and charts
  say it in words ("Usual for this host: 8.5% to 25%"), or why there is
  none yet.
- **Over time**: CPU, memory, disk used, disk I/O, network, ClickHouse
  queries, select time and rows inserted over the last hour, day or week
  (one-minute, ten-minute and one-hour steps), drawn from
  [`index=_metrics`](#index_metrics). Every chart is a search run through
  `/api/search` as the signed-in account, and **Search** opens it on the
  search page to change or save to a dashboard, so an account sees the
  trends only if its role may read `_metrics` (the built-in roles do);
  one without it sees one notice in place of the charts, as does anyone
  while the index has no samples in the range. A service has the same
  colour on every chart. The hour refreshes every 30 seconds, the day every
  five minutes, the week every fifteen; the charts move to the new values
  rather than redraw, unless the system asks for reduced motion. A gap is
  a time with no samples (the engine was down). On the day and week
  ranges the disk chart carries a fill forecast: a straight line fitted to
  each disk's used share over the range, drawn dashed ahead of the last
  sample, and a sentence naming the disk that fills first and when. The
  hour range is too short to forecast from. The CPU, memory and disk
  charts are drawn against the whole host (0 to 100%, or the host's
  memory) with their busy and high bands shaded from the same marks as
  the cards; every chart with a usual range has it as a dashed blue
  band; under each, a key says the bands and the range in words, and a
  line says what the figure means and what to do when it is high.
- **Checks**: every doctor check with its status, sentence and remediation,
  including `resource guard` (a failure while this node or another node
  of the cluster halts ingestion, sheds load or has a disk or the memory
  at critical, with what and since when, also one watched only since
  the guard's first start after an upgrade; a warning at a warning level,
  when the guard is off, and in doctor when the engine has not reported
  for two minutes; the built-in `resource-guard` alert rides on it; see
  [RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)),
  `outbound` (the outbound proxy's mode and where calls go; a
  warning for a trusted CA that expired or expires within 30 days, and
  for a manual proxy whose last update check through it failed;
  `outbound allow-list`, a warning for calls the allow-list blocked in
  the last day, naming the hosts and features, and in monitor the hosts
  enforcing would block; `outbound clickhouse`, a warning when
  ClickHouse's proxy and CA files for the cold tier lag the setting or
  when ClickHouse cannot follow part of it; see
  [OUTBOUND.md](OUTBOUND.md)), `self-logging` (is `index=_internal` receiving the platform's
  own logs; see [SELF-LOGGING.md](SELF-LOGGING.md)), `inputs` (is every
  input that normally receives data still receiving it: a warning names
  the silent ones, the ok line the idle ones, and a warning says when
  there are no Vector samples at all), `agents` (has every collection
  agent that checked in before done so within three of its intervals; a
  warning names the silent ones; the engine's own check, so the Health
  page and the alerts have it and `logline doctor` from a shell does
  not; see [AGENT.md](AGENT.md)), `summaries` (a warning names each
  summary paused because its search names indexes its readers were not
  checked for, until it is rebuilt; the engine's own check, shown when
  there are summaries; see [SUMMARIES.md](SUMMARIES.md)), `run-as owners`
  (a warning names the scheduled saved searches, dashboards with reports
  or embed links, and summaries whose owner is deleted, disabled, without
  the capability or reading no index, so that they no longer run as them;
  the engine's own check, shown when there are any; see
  [AUTH.md](AUTH.md), "Objects that run as their owner"), and `backup`, `backup target`, `backup target access`
  and `backup timer` (did last night's backup work, did its copy to the
  backup target work when one is set, is a target set at all, can the
  nightly backup's sandbox write to it at the last check, is the
  timer on; the Storage page's Backups panel lists the backups
  themselves; see [BACKUP.md](BACKUP.md)), `state store` (which backend
  holds the engine's state and how many documents; on `clickhouse` it
  fails when the table does not answer, since the engine then serves
  from memory and cannot write; see [STORE.md](STORE.md)), `config history` (is git installed, did the
  last commit of the configuration work) and `config mirror` (only when
  one is set: did the last push work, has the remote diverged; see
  [CONFIG-HISTORY.md](CONFIG-HISTORY.md)), `retention` (does the events
  table carry the retention policy, is an apply running, did the last
  one fail; see [RETENTION.md](RETENTION.md)), `scheduled searches`
  (how many searches and alerts run on a schedule, when the last ran,
  which failed their last run and which fired last with an action that
  failed; see [ALERTS.md](ALERTS.md)), `platform vulnerabilities` and
  `accepted risks` (open critical and high findings, a check that failed
  or is out of date, and every accepted risk while it lasts; skipped
  until the platform is first checked; see
  [VULNERABILITIES.md](VULNERABILITIES.md)), `search limits` (the limits every search
  runs under, and whether ClickHouse's search profile matches them; see
  [SEARCH-LIMITS.md](SEARCH-LIMITS.md)), `tune` (the RAM and profile the
  limits were sized for, a warning when the host's RAM differs by more
  than a tenth: run `sudo logline tune`), `clickhouse errors` (did
  ClickHouse count an insert, merge or write failure in the last hour,
  from `system.errors`; the same counters are events in `index=_metrics`,
  see below and [SELF-LOGGING.md](SELF-LOGGING.md), "How errors are
  reported"), and the firewall's: `firewall` (the scopes in force), `firewall store`
  (a failure when no rules are in force or the cached copy is, a
  warning when the store cannot be read and the last good rules hold),
  `firewall trial` (a change to the UI's rules on trial, with its end),
  `firewall disabled` (a scope turned off from the host, who and when,
  or `LOGLINE_FIREWALL=off` on the node), `firewall monitor` (what
  monitored scopes would have refused in the last day), `firewall
  names` (a DNS name that does not resolve), `firewall listener`
  (the UI on a non-loopback address without TLS and with no allow
  list), and on the page alone `firewall vector` (rules of Vector's
  inputs saved more than an hour ago and not applied on this node, or
  rules that cannot be rendered for Vector) and `firewall vector
  follow` (this node's Vector runs other rules than the cluster's last
  apply, a minute after it); the page reads the engine's live view,
  `logline doctor` the store and the node's peers file
  ([FIREWALL.md](FIREWALL.md)).
  Since 1.9.0 there is no `license` and no `license agreement` check:
  Logline needs no license ([LICENSING.md](LICENSING.md)).
- **About this host** (folded): host CPUs, load and CPU busy, memory, disk under the data root
  (Settings, Resource protection has a gauge per filesystem and what is
  done when one fills: [RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)),
  ClickHouse memory used against its configured limit, the events table
  (rows, bytes, compression ratio, parts, day range), engine uptime and
  per-search event cap, Vector's disk buffer, searches running now
  against the concurrency caps, and resource protection's marks.
- **Searches running**: the slots in use as a row of boxes, then who
  runs what and for how long, with **Cancel**; an admin sees everyone's,
  anyone else their own.
- **Ingest by input**: events indexed in the last hour and 24 hours, a per-minute
  chart for the last hour, and a per-index table with the last event time
  (`_internal` and `_audit` included). Then **By input**: every enabled
  input with its rate over the last five minutes (events and bytes a
  second), estimated events for the last hour and day, when it last
  received anything, and a status: *receiving* (events in the last 15
  minutes), *silent* (an input that normally receives data, at least an
  event a minute over the day with events in most hours of at least six
  hours of samples, and none in the last 15 minutes; these come first:
  a new engine's first hour, or a source that talks in bursts such as
  the engine's own logs, is never called silent), *idle* (a few events today, none in the last 15 minutes:
  a log that is quiet for hours is not a stopped input), *nothing
  today*, or *no samples* (Vector's metrics are not being read, or the
  input is new). The figures are Vector's own counters for the input's
  source component, sampled every ten seconds into
  [`index=_metrics`](#index_metrics) as `source=vector_component`; the
  input's name opens its rate over the day on the search page. Events do
  not record the input they came through, so this is the one place that
  knows. **By sourcetype** is the events table's count: events indexed in
  the last 24 hours and the last hour per sourcetype, with the last
  event's time.

In development (no install under `/etc/logline`) the page still works: the
checks that need an installed host are skipped and service control is off.

## The Cluster page

On a cluster node a Cluster page sits beside Health, for the same
`health.read` capability: the nodes and their Keepers, the replicas
the engine sends searches to, the replicated tables, the leader and
the backups. A single host never sees it. [CLUSTER.md](CLUSTER.md),
"Watching it", describes it and `GET /api/cluster`.

On a cluster node the cluster's checks are those of `doctor`
([CLUSTER.md](CLUSTER.md), "Watching it"), with `cluster tls` and
`cluster tls certificates` since 1.6.0: a warning while the Keepers'
traffic is plain or part way along the TLS steps (with the next step),
or a step is under way or stopped; ok once every node asks for a
certificate; and this node's certificates, a warning 30 days before
one expires ([CLUSTER.md](CLUSTER.md), "Encrypting the cluster's own
traffic").

## The helper

The engine runs unprivileged, so restarts and journal reads go through
`logline-helper.service`: the engine binary run as root with `logline
helper`, listening on `/run/logline/helper.sock` (root:logline, mode 0660;
nobody else can connect). On every connection it reads the peer's
credentials from the kernel (`SO_PEERCRED`) and answers only the
engine's user and root: another member of the `logline` group reaches
the socket and is refused, with a line in the helper's journal naming
its uid and pid. It accepts one JSON line per connection with
a few actions: `ping`, `status`, `start`, `stop`, `restart`, `logs`,
`cluster-apply` ([CLUSTER.md](CLUSTER.md)), `tune`
([SEARCH-LIMITS.md](SEARCH-LIMITS.md)), and `license-install`, kept
for compatibility, which since 1.9.0 answers ok and writes nothing
([LICENSING.md](LICENSING.md)). The
unit name comes from an allowlist of the platform's own units (`engine`,
`vector`, `clickhouse`, `helper`); nothing received is passed to a
shell, and the helper starts none: a restart it answers before doing
(the engine's own, the helper's) and the tune run in a transient unit
`systemd-run --on-active=1` starts a second later, its command given as
arguments. Every restart and log read from the page is audited
(`service.restart`, `service.logs`) with the actor, the target and the
result.

**The helper's own log.** The Settings pages ask for a restore, a
backup passphrase replaced, a node or a shard removed, and an upgrade
with `--force` after a confirmation the engine checks ("type the name"),
which would guard nothing if the engine itself were not the engine any
more. So the helper writes each of these steps, before it starts it, to
`/var/log/logline/helper.log`: one JSON line with the time, the step,
the command, the job, the account and the uid that asked, in a file
that is root's (mode 0640, group `logline` so this page can read it),
opened for appending only, which the engine's user cannot write. A step
the helper cannot record there does not start (a shell as root still
runs it). The `helper log` check, in doctor and on this page, lists the
last ten, newest first, and warns for 24 hours after one, so such a step
never runs unseen: check that whoever ran it should have.

`sudo logline service status|start|stop|restart|logs [name...]`
controls the units from a shell: as root the command runs `systemctl`
and `journalctl` itself, with their full output; `status` prints each
unit's state, PID, restarts and start time. Run as anyone else it asks
the helper, which answers the engine's user alone, so an operator uses
sudo (since 1.6.0; before, any member of the `logline` group got every
helper action, so joining operators to that group is no longer
suggested, and a membership that exists gains nothing). Without the
helper it says so and what to start.

```
GET  /api/health/report                  health.read       the whole page as JSON
POST /api/services/{name}/restart        services.control  name: engine | vector | clickhouse
GET  /api/services/{name}/logs?lines=200 services.control  text/plain, journal lines
```

Beside the doctor's figures the report carries `system.cpu_pct` (the
share of the host's CPU time busy since the report before, or over a
short sample taken before the report's own work on the first; absent
where `/proc/stat` cannot be read) and `guard`: resource protection's
marks (`disk`, `memory`, each `warn`, `critical`, `resume`), its
actions (`disk_action`, `memory_action`, `early_minutes`), whether it
runs (`running`; the defaults otherwise) or only watches (`off`), a
halt or a shed with its `reason` and `since`, and this node's
`resources`, each with `kind`, `name`, `total`, `used`, `free`, `pct`,
`level`, `full_in_min`, `headroom` and its `thresholds`. Settings,
Resource protection has the rest, for `settings.write`.

Without the helper (not an installed host, or the unit down) the report
says so in `helper_error`, the buttons are hidden and the endpoints return
503. `logline doctor` warns when the helper does not answer.

## index=_metrics

Every ten seconds the engine samples the host, its three services and
ClickHouse, and writes what it reads as ordinary events: `index=_metrics`,
`sourcetype=logline:metrics`, one event per thing measured, named by
`source`. The figures are in `fields`; `_raw` repeats them as `key=value`
pairs. Like `_internal` and `_audit`, the index starts with an underscore,
so a search has to name it.

| source | one per | fields |
|---|---|---|
| `host` | sample | `cpu_load_percent` (of the whole host), `load1`, `cpus`, `mem` (total), `mem_free` (available), `mem_used`, `mem_used_pct`, `swap_used`, `net_rx_bps`, `net_tx_bps` (all interfaces but loopback) |
| `service` | service | `service` (`engine`, `vector`, `clickhouse`), `cpu_load_percent` (of the whole host), `cpu_cores`, `mem_used`, `read_bps`, `write_bps`, `via` |
| `disk` | disk | `disk`, `mount`, `storage` (total), `storage_free`, `storage_used`, `storage_used_pct`, `read_bps`, `write_bps`, `busy_pct` |
| `net` | interface | `iface`, `rx_bps`, `tx_bps`, `rx_pps`, `tx_pps`, and `rx_errors`, `tx_errors`, `rx_drops`, `tx_drops` (counts in the interval) |
| `clickhouse` | sample | `memory_bytes`, `queries_running`, `queries_ps`, `selects_ps`, `inserts_ps`, `failed_ps`, `select_avg_ms`, `inserted_rows_ps`, `inserted_bps`, `read_rows_ps`, `parts`, `max_parts_per_partition`, `rows`, `bytes_on_disk`; `searches`, and when there were any `search_p50_ms`, `search_p95_ms`, `search_p99_ms`: the searches ClickHouse finished since the previous sample and the percentiles of their duration, from `system.query_log` for the search account (a search's subsearches and timeline left out; the query log is written every 7.5 seconds, so a search shows a sample or two after it ended) |
| `engine` | sample | `goroutines`, `heap_bytes`, `searches_running`, `jobs_queued`, `jobs_running` |
| `firewall` | per scope that saw traffic, per sample | `scope`, `allowed`, `refused`, `would_refuse`: the requests and connections since the sample before; for a Vector input, `refused` is what Vector refused (its own counters) ([FIREWALL.md](FIREWALL.md)) |
| `clickhouse_errors` | `system.errors` counter that grew since the previous sample | `name`, `code`, `value` (the counter), `delta` (how much it grew), `last_error_time`, `last_error_message` |
| `vector` | sample | `events_in_ps` (into all sources), `events_out_ps` (out of all sinks), `discarded_ps`, `errors_ps`, `buffer_events`, `buffer_bytes` (all sinks), `components`, `starts`, `reloads`, `reloads_refused` |
| `vector_component` | Vector component | `component` (its id in `vector.yaml`: `in_<input>`, the tagging and parsing stages, `clickhouse`), `kind` (source, transform, sink), `type`, `events_in_ps`, `events_out_ps`, `discarded_ps`, `errors_ps`, `bytes_in_bps` (sources), `bytes_out_bps` (sinks), `buffer_events`, `buffer_bytes`, `utilization_pct` (sinks) |

Where the CIM Performance model (`internal/ingest/model.go`, see
[INGESTION.md](INGESTION.md)) has a name for a figure, the event uses it:
`cpu_load_percent`, `mem`, `mem_free`, `mem_used`, `storage`,
`storage_free`, `storage_used`, `mount`. The other names carry their unit
(`_bytes`, `_bps`, `_ps`, `_pct`, `_ms`).

Where the figures come from:

- **Host**: `/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `/proc/net/dev`.
- **Services**: on an installed host, each unit's cgroup
  (`/sys/fs/cgroup/system.slice/<unit>/`: `memory.current`, `cpu.stat`,
  `io.stat`), so a service's figure covers all its processes and memory
  includes the page cache it is charged for, as `systemctl status` shows
  it. The units turn on CPU, memory and I/O accounting for this. Without
  the cgroup (development, a container) the collector sums the processes
  by name from `/proc` (`via=proc`); the engine is its own process, and I/O
  is left out where `/proc/<pid>/io` is not readable.
- **Disks**: the engine's data directory (`disk=data`) and every local disk
  ClickHouse lists in `system.disks` whose path exists on this host, so a
  disk added with `logline storage add-disk` or a `path` cold tier is
  charted without more setup. Space from `statfs`, I/O from `/proc/diskstats` for the device.
- **ClickHouse**: `system.metrics`, `system.events` (counters turned into
  per-second rates; the collector's own six queries a sample are in
  them), `system.asynchronous_metrics` and `system.parts`.
- **ClickHouse errors**: `system.errors`, the count of every error
  ClickHouse has raised since it started, by name. The first sample
  after the engine starts is the baseline; after that, every counter
  that grew is one `clickhouse_errors` event with the growth and
  ClickHouse's last message for it, so a search over them is the
  timeline of ClickHouse's failures. A ClickHouse restart resets the
  counters, and they count from zero again.

- **Vector**: its own `internal_metrics`, read from the Prometheus
  exporter every configuration renders on loopback
  (`127.0.0.1:9598`, see [INGESTION.md](INGESTION.md)): the counters of
  events received and sent by every component, discards and errors (summed
  over the reason they are split by), the sinks' buffer gauges and
  utilization, and Vector's starts and reloads. When the exporter does
  not answer (Vector down, or not on this host) the sample has no
  `vector` events and the engine logs it once.

Rates are over the ten seconds since the previous sample: the first sample
after the engine starts has none, and neither does one across a service
restart (a counter that went backwards). A figure this host cannot give is
left out of the event, not written as zero.

At the default interval a host writes about 100,000 events a day, a few
megabytes on disk. `logline serve --metrics-interval` (or
`LOGLINE_METRICS_INTERVAL` in `engine.env`) changes the interval; `0`
turns the collector off. Sampling and the write each get one interval:
five slow ClickHouse queries cannot use up the write's time. When
ClickHouse refuses the write, or takes longer than the interval, the
engine logs one warning and drops samples until it accepts them again,
then logs that it has resumed and how many samples were dropped; samples
are not buffered. The same goes for the ClickHouse figures themselves:
when the sampling queries fail the engine logs it once, writes the sample
without them, and logs when they answer again. A gap in `index=_metrics`
is therefore always explained in `index=_internal`. On shutdown the engine
waits for a write in flight to finish rather than cutting it.

The Engine health dashboard (Dashboards, built in) charts these over
the last 24 hours beside the engine's own logs
([DASHBOARDS.md](DASHBOARDS.md)). Searches to start from:

```
index=_metrics source=service | timechart avg(cpu_load_percent) by service
index=_metrics source=host | timechart max(mem_used_pct)
index=_metrics source=disk | timechart max(storage_used_pct) by disk
index=_metrics source=clickhouse | timechart avg(select_avg_ms) avg(inserted_rows_ps)
index=_metrics source=clickhouse searches>0 | timechart span=5m max(search_p95_ms) max(search_p99_ms) sum(searches)
index=_metrics source=clickhouse_errors | timechart sum(delta) by name
index=_metrics source=vector | timechart avg(events_in_ps) avg(events_out_ps)
index=_metrics source=vector_component kind=source | timechart avg(events_in_ps) by component
index=_metrics source=vector_component component=in_hec | timechart avg(events_in_ps) avg(bytes_in_bps)
index=_metrics source=vector_component component=clickhouse | timechart max(buffer_events)
index=_metrics source=clickhouse_errors | table _time, name, delta, last_error_message
```

## Not yet

- The helper's actions from the CLI are not audited (the engine audits
  the page's); the journal has them. The helper's own log holds the
  page's destructive steps only, not what root runs from a shell.
