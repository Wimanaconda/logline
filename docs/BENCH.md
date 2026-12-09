# Load and measurement: 10 million events an hour

The target in #30 is 10
million events an hour, about 2,800 a second sustained, with bursts above
it. `logline bench` gives the two halves of finding out what a host takes:

- `bench load` sends events at a set rate to the inputs, as real senders
  would.
- `bench measure` reports what the pipeline did with them.

The sizing table in [INSTALL.md](INSTALL.md) is filled from runs on real
hosts; a run in a development container proves the tools, not the host.

## Load

```bash
logline bench load --syslog-udp 127.0.0.1:5514 --tcp-json 127.0.0.1:5515 \
  --hec http://127.0.0.1:8088 --hec-token "$TOKEN" \
  --rate 2800 --duration 24h --burst 2 --burst-every 5m --burst-for 30s
```

| Target | Sends | Lands as |
|---|---|---|
| `--syslog-udp host:port` | sshd lines as RFC 3164 syslog datagrams | `linux_secure` (the input's sourcetype) |
| `--syslog-tcp host:port` | the same, newline-framed over TCP | `linux_secure` |
| `--tcp-json host:port` | an application's JSON lines | `json` |
| `--hec URL` | nginx access lines as HEC events, batched per 10 ms; repeat it for several nodes of a cluster, each a target of its own | `nginx:access` in `index=web` |

- The rate is split evenly between the targets. A target that cannot keep
  up (its input is slower) is sent to as fast as it takes; the shortfall
  shows in the achieved rate. A line every 10 seconds gives the last 10
  seconds (sent, failed, rate) and then the run's totals, so a stall
  shows as a zero interval while the total still averages the whole run.
- A TCP connection that breaks is dialed again (after a backoff from
  100 ms to 5 s) and the run goes on; the events that did not get out are
  counted as failed, and the line reports the reconnects.
- `--burst 2` doubles the rate for `--burst-for` out of every
  `--burst-every`.
- `--hosts N` spreads the HEC events over N host names (`bench-001`
  and on) instead of the fixture's three web hosts, so a cluster of
  shards takes them on every shard, as the hash spreads real senders.
- The lines are the fixture dataset's (`internal/devdata`), stamped with
  the time they are sent. The JSON lines, nginx lines and HEC events carry
  their zone; an RFC 3164 syslog stamp has none, so the syslog lines are
  stamped in UTC, and Vector reads a zone-less stamp in the zone it runs
  in (its `timezone` setting, the local zone unless set). Run the
  services' host on UTC, as the installer's container is, or the
  `linux_secure` lag reads off by the host's offset; the generator's own
  zone does not matter.
- The inputs need the sourcetypes above. On a fresh install the HEC input
  exists; add a syslog and a TCP input on the Inputs page or with
  `logline inputs add`.
- Ctrl-C or SIGTERM (from `timeout`, or a systemd unit stopping) ends the
  run early, and the totals are still printed; `--duration 0` runs until
  one arrives. The same ends `bench measure --every`.

## Measure

```bash
logline bench measure --window 5m                # once, readable
logline bench measure --window 5m --json         # once, one JSON object
logline bench measure --window 5m --every 5m > run.jsonl   # a JSON line every 5 minutes, for a long run
```

It reads the system tables with the engine's ClickHouse account
(`$LOGLINE_CH_DSN`; run it as the `logline` user on an installed host,
where `engine.env` has it) and times the searches as the engine runs them:
as the search account (`LOGLINE_CH_SEARCH_USER`, whose ClickHouse profile
bounds every search) with the engine's caps and deadline from `engine.env`
(`LOGLINE_MAX_EVENTS` and the rest, [SEARCH-LIMITS.md](SEARCH-LIMITS.md)).
Without a search account they run as the engine's own account, unbounded,
and the report says which it was. It reports:

| Section | What | From |
|---|---|---|
| Ingest | events indexed in the window, per second and per index; the lag from send to stored (`_indextime` minus `_time`): average, p50, p95, p99, max | the events table |
| ClickHouse | inserts into the events table per second and rows per insert; active parts and the most in one partition; merges running; delayed and rejected inserts (too many parts); bytes on disk and compression; free disk; memory | `system.query_log`, `system.parts`, `system.merges`, `system.events`, `system.disks`, `system.metrics` |
| Vector | events received and sent, discarded, errors, and the events and bytes waiting in each buffer | Vector's own metrics, when exposed (below) |
| Processes | CPU (percent of one core) and resident memory of ClickHouse, Vector and the engine, watched for `--sample` | `/proc` on the host it runs on |
| Searches | the time and rows of six searches like the corpus's, under the load, and any cap that cut one | the engine's search path: the search account and its limits |

Syslog and nginx times have whole seconds, so their lag reads up to a
second high; the JSON lines and HEC events carry milliseconds.

Each system table is read on its own. One the account may not read is
printed as `system.<table>: <error>` in place of its figures (`errors`
in the JSON), never as zeros; the account then needs a grant on that
table. The Processes section reports in the same way when `/proc` cannot
be read, that is anywhere but on the Linux host itself.

### Vector's metrics

Vector's figures come from its own metrics, which the generated
configuration exposes by default: an `internal_metrics` source and a
`prometheus_exporter` sink on `127.0.0.1:9598`, loopback only.
`LOGLINE_VECTOR_METRICS` in `/etc/logline/engine.env` (the installer
writes the default there) moves it to another loopback address; the
renderer refuses any other host, since the metrics are for this host.
`bench measure` reads the same address by default (`--vector-metrics`
overrides it; empty leaves Vector out). With Vector in Docker the exporter
answers inside the container only (`docker exec logline-vector wget -qO-
127.0.0.1:9598/metrics`), unless the container shares the host's network.

## Check

```bash
logline bench check --rate 2800 run.jsonl      # a long run's lines
logline bench check --rate 2800 bench.json     # one report
```

`bench check` reads what `bench measure` wrote (one report, or one per
line from `--every`), prints one line per report (events a second, lag
p95, parts, merges, rejected inserts, discards, the fullest buffer, the
slowest search) and judges the run by the checklist below: the indexed
rate reached 90% of `--rate` (the first and last of several reports are
exempt, their windows straddle the start and the end of the load), lag
p95 under 5 s, no partition over 100 active parts, every system table
readable, no Vector buffer over a minute's worth of events, every
search under 5 s and none failed; and over the run, no rejected
inserts, no Vector discards and no Vector errors (the counters the
services keep since they started are judged by their rise between the
first and the last report, so a host with history is not blamed for it;
a lone report is read as it is). Each failure is one `FAIL` line and
the exit status is 1. `--min-rate-share`, `--lag-p95`, `--max-parts`,
`--max-buffer` and `--search-ms` move the thresholds; memory and
restarts are not in the reports, so they stay a reading of your own.

## Searches over long ranges

```bash
sudo -u logline logline bench search            # plants needle events, searches with the skip indexes off and on
sudo -u logline logline bench search --clean    # the same, and deletes the planted events afterwards
sudo -u logline logline bench search --json     # the figures as one JSON object
```

The first thing a host feels as it grows is not ingest but a needle
search over a month: without an index ClickHouse reads every block of
`_raw` in the range, so the time is bytes over disk bandwidth. The
events table carries two skip indexes over `lower(_raw)`
(`internal/schema`): a token bloom filter (`tokenbf_v1`) that serves a
bare word, and a 4-gram bloom filter (`ngrambf_v1`) that serves a
phrase or a wildcard of four characters or more. The planner compiles
every term to a predicate over `lower(_raw)` so that the indexes apply
([COMPATIBILITY.md](COMPATIBILITY.md), "free-text terms"). An index
block covers four granules, 32,768 events; a search reads only the
blocks whose filter says the needle may be there. The filters are 32 KiB
(tokens) and 64 KiB (4-grams) a block with three hash functions: with
20,000 distinct tokens in a block about one block in a hundred is read
for nothing, with 50,000 about one in twelve; the generator's lines hold
far fewer distinct tokens than real logs, so the rates measured below
are the floor, not what a host with varied logs will see.

`bench search` measures what that is worth on a host's own table. It
plants a few events (sourcetype `bench:needle`, in the index with the
most events) carrying a word, a phrase and a wildcard target that
nothing else holds, spread over the days the table spans, then runs
each search over the whole table with `use_skip_indexes` off and on,
three times each, and reports the median time with the rows, bytes and
granules ClickHouse read for the last run (from `system.query_log`). A
common word (`--common`, `error` by default) goes with them: a term
that is in every block gains nothing from an index, and the row shows
it. The planted events stay in the table (retention removes them with
the rest) unless `--clean` deletes them.

### Measured on the test container (2026-11-10)

The table after the ceiling run below: 298,287,590 events over 6 days (2026-11-05 to 2026-11-10) from 26 sources, 19 hosts and 16 sourcetypes, 35 parts, 14.66 GiB on disk of which 373 MiB was the 1.1.0 index, 48,376 granules. Before the
reconcile, with the index 1.1.0 built over `_raw` itself, which none of
the planner's predicates could use:

| Search | Compiled to | Skip indexes off | Skip indexes on | Faster |
|---|---|---|---|---|
| `index=* bqz0a7b2137` (a word) | `hasToken(lower(_raw), ...)` | 3.75 s, 3 rows; read 297,459,130 rows, 34.3 GiB, 48,173 of 48,378 granules | 3.39 s, 3 rows; read 297,459,530 rows, 34.3 GiB, 48,175 of 48,378 granules | 1.1x |
| `index=* "cerulean kettle 0a7b2137"` (a phrase) | `lower(_raw) LIKE '%...%'` | 3.40 s, 3 rows; read 297,459,978 rows, 34.3 GiB, 48,174 of 48,378 granules | 3.34 s, 3 rows; read 297,460,426 rows, 34.3 GiB, 48,173 of 48,378 granules | 1.0x |
| `index=* cerulean*0a7b2137` (a wildcard) | `lower(_raw) LIKE '%cerulean%...%'` | 3.48 s, 3 rows; read 297,461,122 rows, 34.3 GiB, 48,174 of 48,378 granules | 3.43 s, 3 rows; read 297,461,570 rows, 34.3 GiB, 48,173 of 48,378 granules | 1.0x |
| `index=* error` (a common word) | `hasToken(lower(_raw), ...)` | 3.82 s, 1000 rows; read 297,494,469 rows, 35.7 GiB, 48,175 of 48,378 granules | 3.64 s, 1000 rows; read 297,495,365 rows, 35.7 GiB, 48,174 of 48,378 granules | 1.0x |

After `logline install` (a re-run, as `logline upgrade` does it)
replaced it with the two indexes over `lower(_raw)` and built them over
the existing events in the background, 189 s for 298 million events on the 16-core test host (four mutations: the old index dropped, the two new ones materialized, the codec of the two times changed), the indexes growing from 373 MiB to 985 MiB, 3.5 bytes an event and 6.3 % of the table's 15.26 GiB:

| Search | Compiled to | Skip indexes off | Skip indexes on | Faster |
|---|---|---|---|---|
| `index=* bqzf268d6fd` (a word) | `hasToken(lower(_raw), ...)` | 3.38 s, 3 rows; read 297,466,544 rows, 34.3 GiB, 48,178 of 48,387 granules | 228 ms, 3 rows; read 6 rows, 582 B, 3 of 48,387 granules | 14.8x |
| `index=* "cerulean kettle f268d6fd"` (a phrase) | `lower(_raw) LIKE '%...%'` | 3.38 s, 3 rows; read 297,466,944 rows, 34.3 GiB, 48,180 of 48,387 granules | 226 ms, 3 rows; read 6 rows, 582 B, 3 of 48,387 granules | 15.0x |
| `index=* cerulean*f268d6fd` (a wildcard) | `lower(_raw) LIKE '%cerulean%...%'` | 3.45 s, 3 rows; read 297,467,029 rows, 34.3 GiB, 48,180 of 48,387 granules | 593 ms, 3 rows; read 6 rows, 582 B, 3 of 48,387 granules | 5.8x |
| `index=* error` (a common word) | `hasToken(lower(_raw), ...)` | 3.96 s, 1000 rows; read 297,490,133 rows, 35.7 GiB, 48,181 of 48,387 granules | 2.12 s, 1000 rows; read 113,911,683 rows, 15.9 GiB, 17,793 of 48,387 granules | 1.9x |

A rare word or phrase goes from a scan of the whole table (3.4 s, 34 GiB
read) to 3 of 48,387 granules in about a quarter of a second, fifteen
times faster. The wildcard reads the same three granules and spends the
rest of its 593 ms in the `LIKE` over the candidates and in the n-gram
filter's lookups, six times faster. The common word `error` is in
17,793 of the 48,387 granules: the index skips 63 % of the table and the
search takes 2.1 s instead of 4, which is as much as an index can do for
a term that is in most blocks. The rows read with the indexes off are
the same before and after the reconcile, so the indexes cost a full scan
nothing. Before it, the 1.1.0 index over `_raw` itself gained nothing
(1.0x to 1.1x): the planner's predicates are over `lower(_raw)`, which
that index did not serve.

### Codecs

Measured on a copy of 18,478,483 events of the same table, one
table per codec, merged to one part each (`system.parts_columns`):

| table | `_time` | `_indextime` | `_raw` | `source` | on disk | insert |
|---|---|---|---|---|---|---|
| server default (LZ4) everywhere but `_raw` `ZSTD(3)`, as 1.1.0 | 1.08 MiB (131x) | 3.15 MiB (45x) | 266.3 MiB (8.4x) | 1.66 MiB (228x) | 900.70 MiB | 251 s |
| `Delta(8), ZSTD(1)` on the two times (the schema now) | 226 KiB (637x) | 813 KiB (178x) | 266.3 MiB (8.4x) | 1.66 MiB (228x) | 897.60 MiB | 246 s |
| as above, `_raw` `ZSTD(1)` | 226 KiB | 814 KiB | 265.9 MiB (8.4x) | 1.66 MiB | 897.21 MiB | 252 s |
| as above, `_raw` `ZSTD(6)` | 226 KiB | 812 KiB | 218.6 MiB (10.3x) | 1.66 MiB | 849.81 MiB | 271 s |
| as above, `source` `LowCardinality(String)` | 225 KiB | 810 KiB | 266.4 MiB (8.4x) | 101 KiB (180x of a 20x smaller dictionary) | 895.95 MiB | 263 s |

The copy is a ten-minute slice of the ceiling run. `fields`, the JSON
column, is 648 MiB (5.8x under LZ4) in every table: 72 % of the bytes on
disk. `host`, `index` and `sourcetype` do not move between the tables.

The delta codec on the two times is the one change that pays: 637x
against 131x for `_time` and 178x against 45x for `_indextime`, 3.3 MiB
of 900 saved, for inserts no slower. `_raw` under `ZSTD(1)` is the size
of `ZSTD(3)` within 0.2 % on these lines; `ZSTD(6)` takes 17 % off the
column (48 MiB, 5 % of the table) for inserts 8 % longer, and the
schema keeps level 3, which every installed table already carries.
`LowCardinality(String)` for `source` saves 1.6 MiB, 0.2 % of the table,
and would turn a host with many distinct sources into a dictionary
problem; `source` stays `String`. The JSON column was not measured under
`ZSTD`; at 72 % of the table it is the next lever.

### The ordering key and `host`

The key `(index, sourcetype, _time)` already prunes `index=` and
`sourcetype=` through the primary key, and a sorting key cannot change
on a table in place. A bloom filter on `host` was measured instead, on
the same copy: the filter read 4 of 3,080 granules for the rarest host (2,892 events;
81 ms without the index, 55 ms with it), 752 of 3,080 for the commonest
(4.6 million events; 79 ms against 64 ms) and none for a host that is
not there (78 ms against 57 ms), and the index was 439 bytes for 18.5
million events. It prunes, but what it skips is cheap: a `host=` filter
on a `LowCardinality` column costs 80 ms over 18 million events without
any index, and a search that also names a term is carried by the
raw-text indexes. Nothing was added for `host`; the
reconcile makes adding an index later a one-line change that an upgrade
applies.

## Summaries

A dashboard over ninety days, before and after its panels were given
summaries ([SUMMARIES.md](SUMMARIES.md)). The data: 22,750,000 made-up
nginx access events over 91 days (250,000 a day, six hosts, five
statuses, 32,000 client addresses, eight paths), generated by ClickHouse
itself into a scratch database on the shared test container
(ClickHouse 26.8.34.13), 1.07 GiB on disk. The dashboard, "Web traffic,
90 days", over `-90d@d` to now:

| Panel | Search | Summary |
|---|---|---|
| Requests by status, daily | `index=web \| timechart span=1d count by status` | `index=web \| timechart count by status`, 1h |
| Server errors by host, hourly | `index=web status>=500 \| timechart span=1h count by host` | `index=web status>=500 \| timechart count by host`, 5m |
| Bytes per day | `index=web \| timechart span=1d avg(bytes) AS avg_bytes, max(bytes) AS max_bytes` | `index=web \| timechart avg(bytes), max(bytes)`, 1h |
| Traffic by host | `index=web \| stats count AS requests, dc(clientip) AS clients, avg(duration_ms) AS avg_ms by host \| sort -requests` | the search up to its `stats`, 1h |

Each panel's search ran through `POST /api/search`, as the dashboard
runs it, three times with `no_summary` (the events) and three times
after the four summaries were made and backfilled 91 days; the table has
the medians of the engine's `elapsed_ms`, and what ClickHouse read for
the last run (`system.query_log`). The four backfills took 21.3 s
together, about 90 one-day steps each.

| Panel | Before | Read | After | Read | Faster |
|---|---|---|---|---|---|
| Requests by status, daily | 395 ms | 22,731,438 rows, 3.79 GiB | 20 ms | 20,674 rows, 1.96 MiB | 19.4x |
| Server errors by host, hourly | 137 ms | 22,731,438 rows, 585 MiB | 40 ms | 148,478 rows, 4.67 MiB | 3.4x |
| Bytes per day | 371 ms | 22,731,438 rows, 3.79 GiB | 16 ms | 11,943 rows, 1.81 MiB | 23.8x |
| Traffic by host | 943 ms | 22,731,438 rows, 3.81 GiB | 254 ms | 22,857 rows | 3.7x |
| The four, one after another | 1,845 ms | | 330 ms | | 5.6x |

A second run on the same data, with other agents' tests on the
container, gave 1,705 ms and 456 ms (3.7x), each panel between 2.2x and
19.5x. What the summaries hold:

| Summary | Rows | On disk |
|---|---|---|
| status by hour | 2,184 | 47 KiB |
| errors by host, 5 minutes | 148,482 | 453 KiB |
| bytes by hour | 10,920 | 56 KiB |
| traffic by host and hour (with `dc(clientip)`) | 13,104 | 337 MiB |

- A count, a sum, an average or a maximum per bucket is a few bytes: the
  daily and hourly panels read a few thousand rows of under 2 MiB where
  the events were 3.8 GiB, and run in 16 to 20 ms, most of it the
  engine's own work.
- `dc` keeps every distinct value of each bucket, so "Traffic by host"
  keeps the client addresses of every host and hour: 337 MiB, a third
  of the events' size, and merging the sets is most of its 254 ms. The
  query log's bytes for it leave the sets out. A summary of a
  percentile is the same (every value), so neither is worth it for
  speed alone at a fine bucket; at a day, or with few distinct values,
  it is.
- A 5-minute summary under an hourly chart reads twelve times the rows
  an hourly one would; the errors panel read 148,478 rows and gained
  3.4x, against a search that was already cheap (the filter on
  `status` reads one column, 585 MiB). The bucket to pick is the
  longest the searches allow.

The figures come from a test harness run against the shared container
(not part of the repository); `logline summaries` and the page make the
same summaries on a host.

## The 24-hour run

1. On the test host, add the inputs and apply; Vector's metrics are on
   by default.
2. Start `bench measure --every 5m --json > run.jsonl` in one terminal
   and `bench load --rate 2800 --duration 24h --burst 2` in another.
3. Afterwards, `logline bench check --rate 2800 run.jsonl`, and read:
   - the achieved rate held;
   - lag p95 stayed under a few seconds;
   - no rejected inserts;
   - parts per partition stayed bounded (merges keep up);
   - no Vector discards, and its buffer did not grow without end;
   - memory flat after the first hour;
   - no service restarted (`systemctl show -p NRestarts`);
   - the searches stayed fast.
4. Note the host (CPUs, RAM, disk) and the numbers in INSTALL.md's sizing
   table; `scripts/bench-ceiling.sh` (below) runs this day at one, four
   and ten times the rate and `bench report` writes the row.

## The ceiling run

The 24-hour run says a host takes the rate. The ceiling run says where
it stops: the same load at one, four and ten times the rate, one step
after another, with `bench measure --every` recording the pipeline
throughout and one `logline backup` taken halfway through each step so
what a backup costs the lag and the searches is in the reports.
`scripts/bench-ceiling.sh` runs it on an installed host, as root (the
backup needs it; the bench commands run as the `logline` user):

```bash
sudo BENCH_STEP_DURATION=24h scripts/bench-ceiling.sh          # a sizing row: a day at each step
sudo BENCH_STEP_DURATION=20m BENCH_OUT=/var/tmp/ceiling scripts/bench-ceiling.sh   # where this host gives
```

`BENCH_RATE` (2800) and `BENCH_STEPS` ("1 4 10") set the rates,
`BENCH_EVERY` (5m) the reports' interval, `BENCH_SETTLE` (2m) the pause
between steps, `BENCH_HEC_TOKEN` a token of the HEC input (without one
the script adds a token named `bench-ceiling` to the input named `hec`),
`BENCH_HOST` and `BENCH_PROFILE` the words for the row's first columns
(the host's cores, RAM and disk, and the profile RAM gives, by default),
`LOGLINE_BIN` the binary to run the bench with (so a newer bench can
measure an older host). The inputs are the bench's (above). Each step
lands in its own directory under `BENCH_OUT` (`/var/tmp/bench-ceiling`):
`step.json` (the rate asked for and the bursts), `run.jsonl` (the
reports), `load.log` (the generator's lines), `backup.json` (when the
backup ran and how long it took), `check.txt` (`bench check`'s verdict
on the step) and `restarts.txt` (each unit's restart count after it).

```bash
logline bench report --host "16 cores, 32 GiB, NVMe" --profile large /var/tmp/bench-ceiling/*x
```

`bench report` reads the steps and writes three things from the reports,
so the figures in INSTALL.md come from the data rather than from a
reading of it:

- **Sizing rows**, one per step, in the shape of INSTALL.md's "Events per
  hour a host takes" table: the rate asked for and the range indexed over
  the steady reports (every report but the first and the last, whose
  windows straddle the start and the end of the load), the lag, each
  service's CPU as a range in percent of one core against the host's
  cores, its memory, the disk a day (the events table's growth over the
  step, per event indexed, scaled to a day at the indexed rate, with the
  bytes an event and the compression), the run's length and events, and
  how long the backup halfway took.
- **Details** each row leaves out: inserts a second and rows per insert,
  the most parts in a partition and merges at once, rejected inserts,
  Vector's buffer at its fullest and whether it grew, discards and
  errors, every service's CPU and memory (the `logline` processes added
  together, the bench's own among them), the searches' range and the
  slowest, how many a cap cut or failed, and the backup's cost: the
  slowest search and the lag p95 in the reports measured while it ran
  against the rest of the step; and the restart counts.
- **A verdict**: each step *held* or *gave*, with what gave, judged by
  the checklist's thresholds (`--min-rate-share`, `--lag-p95`,
  `--max-parts`, `--max-buffer`, `--search-ms`, the same as `bench
  check`'s) and by the trends across the reports: the rate not held
  (ingest did not keep up), the lag p95 growing over the step
  (queueing), parts over the limit (merges did not keep up), Vector's
  buffer over a minute's worth or growing (ClickHouse inserts fell
  behind), a service at 90% of the host's cores (CPU), ClickHouse's
  memory growing by half over the step, a search over the limit or
  failed, a unit restarted. The last line names the highest step that
  held and the first thing that gave at the lowest step above it; that
  is the host's measured ceiling and the resource that sets it. A step
  below the ceiling that gave is named apart, as something other than
  the load (a rate a higher step held cannot have been too much): look
  at the step, not the host.

The checklist is the 24-hour run's, so a step that gave is one the host
should not be sized for, not one where the pipeline broke: at the step
above a host's ceiling the lag grows for the whole step and the backlog
drains after the load ends; the step below it is the sizing row.

The measurer's searches run as the search account over every index, as
an admin's do. One more report is taken after each step's load, so the
last window shows the drain, and the script waits a minute past it
before stopping the measurer: a measurement the stop cuts short (its
searches abandoned) is not written.

### Measured on the test container (2026-11-10)

The run below is the ceiling run with twenty-minute steps at one, four,
ten, twenty and forty times the rate (`BENCH_STEPS="1 4 10 20 40"`,
`BENCH_STEP_DURATION=20m`, a minute's settle between steps), on the
systemd container the engine is tested in: Docker Desktop on a 16-core,
32 GiB workstation (29 GiB visible to the container), the overlay disk
on NVMe, the `large` profile. It is the shape of the run, not the row a
bare host gets: a workstation shares its cores and its disk with
everything else on it, and twenty minutes shows where the pipeline
gives but not whether it holds a day (the 24-hour steps are the sizing
rows still wanted, one host at a time). `bench report` wrote everything
below from the step directories; nothing in it is a reading.

**The verdict `bench report` wrote:** the host holds 28,000 a second
(100.8 million an hour) and gave at 56,000 a second; the first thing to
give was lag p95, 6.34 s against the five-second rule, with the slowest
search at 6.92 s. Asked for 112,000, the generator itself sent 105,000 a
second, the pipeline indexed 69,000 to 86,000 of them, lag p95 reached
8.02 s, the slowest search 12.9 s, Vector logged 36 errors and the
generator could not deliver 20.6 million events over the step. Nothing
restarted at any step, and no step rejected or discarded an event.

| Host (CPUs, RAM, disk) | Profile | Sustained rate | Lag p95 | CPU (ClickHouse, Vector) | Memory (ClickHouse, Vector) | Disk a day | Run | Measured |
|---|---|---|---|---|---|---|---|---|
| systemd container under Docker Desktop on a 16-core, 32 GiB workstation (29 GiB visible), overlay disk on NVMe | large | 2,800 a second asked with 30s bursts at 5,600 every 5m, 3,120 to 3,129 indexed (11.3 million an hour) | 965 ms (p50 up to 432 ms, max 9.18 s) | 5 to 491% of a core; 1 to 72% of a core (of 16 cores) | 842.3 MiB to 1.1 GiB; 199.9 MiB | about 13.9 GiB (55 bytes an event, compressed 6.9x) | 25m0s, 3,779,032 events, a backup of 20s halfway | 2026-11-10 |
| systemd container under Docker Desktop on a 16-core, 32 GiB workstation (29 GiB visible), overlay disk on NVMe | large | 11,200 a second asked with 30s bursts at 22,400 every 5m, 12,345 to 12,395 indexed (44.6 million an hour) | 973 ms (p50 up to 407 ms, max 8.73 s) | 12 to 184% of a core; 1 to 135% of a core (of 16 cores) | 914.4 MiB to 1.4 GiB; 253.0 MiB | about 54.2 GiB (54 bytes an event, compressed 6.9x) | 25m0s, 14,876,980 events, a backup of 5s halfway | 2026-11-10 |
| systemd container under Docker Desktop on a 16-core, 32 GiB workstation (29 GiB visible), overlay disk on NVMe | large | 28,000 a second asked with 30s bursts at 56,000 every 5m, 30,761 to 30,828 indexed (111.0 million an hour) | 951 ms (p50 up to 433 ms, max 8.24 s) | 10 to 379% of a core; 1 to 324% of a core (of 16 cores) | 956.1 MiB to 2.1 GiB; 351.9 MiB | about 133.8 GiB (54 bytes an event, compressed 6.9x) | 25m0s, 36,990,190 events, a backup of 7s halfway | 2026-11-10 |
| systemd container under Docker Desktop on a 16-core, 32 GiB workstation (29 GiB visible), overlay disk on NVMe | large | 56,000 a second asked with 30s bursts at 112,000 every 5m, 56,499 to 59,742 indexed (215.1 million an hour) | 6.34 s (p50 up to 3.24 s, max 15.7 s) | 57 to 611% of a core; 1 to 523% of a core (of 16 cores) | 1.0 GiB to 3.0 GiB; 900.3 MiB | about 255.2 GiB (55 bytes an event, compressed 6.9x) | 25m0s, 69,748,617 events, a backup of 12s halfway | 2026-11-10 |
| systemd container under Docker Desktop on a 16-core, 32 GiB workstation (29 GiB visible), overlay disk on NVMe | large | 112,000 a second asked with 30s bursts at 224,000 every 5m, 69,011 to 85,835 indexed: not held | 8.02 s (p50 up to 4.40 s, max 17.9 s) | 146 to 722% of a core; 1 to 500% of a core (of 16 cores) | 1.7 GiB to 4.4 GiB; 1.1 GiB | about 360.6 GiB (58 bytes an event, compressed 6.9x) | 25m0s, 95,357,573 events, a backup of 27s halfway | 2026-11-10 |

```
1x (2,800 a second asked)
  6 reports over 25m0s; 4 steady; 3779032 events indexed; the generator sent 3,080 a second over the step
  inserts 1.1 to 1.1 a second, 2,845 to 2,854 rows each; at most 13 parts in a partition, 0 merges at once; rejected 0
  Vector buffer 0 to 2,716 events (first 200, last 0); discarded 0; errors 0
  clickhouse  cpu 5 to 491% of a core, memory 842.3 MiB to 1.1 GiB
  logline     cpu 0 to 31% of a core, memory 77.6 MiB to 323.2 MiB
  vector      cpu 1 to 72% of a core, memory 170.8 MiB to 199.9 MiB
  searches 30 ms to 1.33 s (slowest: index=web | stats count by status); 0 cut by a cap, 0 failed
  backup halfway took 20s; while it ran (1 report) searches up to 648 ms and lag p95 936 ms, otherwise up to 1.33 s and 965 ms
  restarts: logline 0, logline-clickhouse 0, logline-vector 0
4x (11,200 a second asked)
  6 reports over 25m0s; 4 steady; 14876980 events indexed; the generator sent 12,320 a second over the step
  inserts 2.4 to 2.4 a second, 5,100 to 5,100 rows each; at most 19 parts in a partition, 1 merges at once; rejected 0
  Vector buffer 0 to 5,078 events (first 0, last 0); discarded 0; errors 0
  clickhouse  cpu 12 to 184% of a core, memory 914.4 MiB to 1.4 GiB
  logline     cpu 0 to 30% of a core, memory 73.4 MiB to 160.5 MiB
  vector      cpu 1 to 135% of a core, memory 211.8 MiB to 253.0 MiB
  searches 44 ms to 1.40 s (slowest: index=os action=failure | stats count by src | sort -count | head 10); 0 cut by a cap, 0 failed
  backup halfway took 5s; while it ran (1 report) searches up to 984 ms and lag p95 932 ms, otherwise up to 1.40 s and 973 ms
  restarts: logline 0, logline-clickhouse 0, logline-vector 0
10x (28,000 a second asked)
  6 reports over 25m0s; 4 steady; 36990190 events indexed; the generator sent 30,800 a second over the step
  inserts 5.8 to 5.9 a second, 5,226 to 5,229 rows each; at most 28 parts in a partition, 2 merges at once; rejected 0
  Vector buffer 0 to 4,620 events (first 0, last 0); discarded 0; errors 0
  clickhouse  cpu 10 to 379% of a core, memory 956.1 MiB to 2.1 GiB
  logline     cpu 0 to 61% of a core, memory 74.0 MiB to 158.8 MiB
  vector      cpu 1 to 324% of a core, memory 289.7 MiB to 351.9 MiB
  searches 104 ms to 3.08 s (slowest: index=os action=failure | stats count by src | sort -count | head 10); 0 cut by a cap, 0 failed
  backup halfway took 7s; while it ran (1 report) searches up to 2.87 s and lag p95 943 ms, otherwise up to 3.08 s and 951 ms
  restarts: logline 0, logline-clickhouse 0, logline-vector 0
20x (56,000 a second asked)
  6 reports over 25m0s; 4 steady; 69748617 events indexed; the generator sent 60,318 a second over the step
  inserts 10.7 to 11.4 a second, 5,207 to 5,236 rows each; at most 42 parts in a partition, 4 merges at once; rejected 0
  Vector buffer 200 to 10,016 events (first 200, last 200); discarded 0; errors 0
  clickhouse  cpu 57 to 611% of a core, memory 1.0 GiB to 3.0 GiB
  logline     cpu 0 to 98% of a core, memory 74.7 MiB to 330.2 MiB
  vector      cpu 1 to 523% of a core, memory 433.3 MiB to 900.3 MiB
  searches 181 ms to 6.92 s (slowest: index=os action=failure | stats count by src | sort -count | head 10); 0 cut by a cap, 0 failed
  backup halfway took 12s; while it ran (1 report) searches up to 5.46 s and lag p95 2.64 s, otherwise up to 6.92 s and 6.34 s
  restarts: logline 0, logline-clickhouse 0, logline-vector 0
40x (112,000 a second asked)
  6 reports over 25m0s; 4 steady; 95357573 events indexed; the generator sent 105,276 a second over the step
  inserts 14.0 to 17.3 a second, 4,828 to 4,960 rows each; at most 64 parts in a partition, 5 merges at once; rejected 0
  Vector buffer 0 to 14,480 events (first 0, last 0); discarded 0; errors 36
  clickhouse  cpu 146 to 722% of a core, memory 1.7 GiB to 4.4 GiB
  logline     cpu 0 to 120% of a core, memory 73.0 MiB to 726.1 MiB
  vector      cpu 1 to 500% of a core, memory 458.0 MiB to 1.1 GiB
  searches 369 ms to 12.9 s (slowest: index=os action=failure | stats count by src | sort -count | head 10); 0 cut by a cap, 0 failed
  backup halfway took 27s; while it ran (1 report) searches up to 12.3 s and lag p95 6.95 s, otherwise up to 12.9 s and 8.02 s
  restarts: logline 0, logline-clickhouse 0, logline-vector 0

1x (2,800 a second): held
4x (11,200 a second): held
10x (28,000 a second): held
20x (56,000 a second): gave
  - lag p95 reached 6.34 s, over 5s
  - a search took 6.92 s, over 5.00 s: index=os action=failure | stats count by src | sort -count | head 10
40x (112,000 a second): gave
  - indexed 69,011 to 85,835 a second of the 105,276 sent (ingest did not keep up)
  - lag p95 reached 8.02 s, over 5s
  - a search took 12.9 s, over 5.00 s: index=os action=failure | stats count by src | sort -count | head 10
The host holds 28,000 a second (100.8 million an hour) and gave at 56,000 a second; the first thing to give: lag p95 reached 6.34 s, over 5s.
```

What the numbers say. Through 28,000 a second the pipeline is where it
was at 2,800: lag p95 between 951 and 973 ms, which is the sink's
one-second batch and not the load; ClickHouse under four cores at its
busiest and Vector under three and a half; inserts of about 5,200 rows
nearly six times a second; a backup halfway through each step cost
nothing the reports could see. At 56,000 the inserts rose to eleven a
second, four merges ran at once, Vector's buffer held up to 10,000
events and its CPU reached five cores, ClickHouse six, and lag p95 went
to 6.34 s with the slowest aggregation (a `stats` over a day of the
`os` index's failures) at 6.92 s: the host indexed within the 90% rule
but behind the five-second one, so the row below it is the one to size
by. At 112,000 the generator shared the sixteen cores with the pipeline
and sent 105,000; the pipeline indexed 69,000 to 86,000 of those,
ClickHouse reached 7.2 cores and 4.4 GiB, and 20.6 million events never
left the generator, so that step measures the container as much as the
pipeline. Disk grows with the rate alone: 54 to 58 bytes an event on
disk, compressed 6.9 times, 13.9 GiB a day at 2,800 a second and 134
GiB a day at 28,000.

## Two shards

On a cluster of shards the load goes to the HEC port of more than one
node, over enough hosts that the hash gives every shard a share:

```bash
logline bench load --hec http://10.0.0.11:8088 --hec http://10.0.0.13:8088 \
  --hec-token "$TOKEN" --hosts 64 --rate 30000 --duration 24h
```

Every event a node's Vector takes goes through `events_all` to the shard
its host's hash picks, so each shard writes its share whichever node
took it in. What to read is the same as on one host (lag, the
pipeline's figures on each node, `bench report` per node) plus how the
events split: `SELECT _shard_num, count() FROM logline.events_all
WHERE host LIKE 'bench-%' GROUP BY 1`.

### Measured on the test containers (2026-11-10)

Two shards (A and B the replicas of shard 1, C shard 2), a witness and
an ingest node, all containers on the workstation of the ceiling run
above, with the generator on a sixth; two-minute steps, the HEC load
split between A and C over 64 hosts:

| Rate asked | Sent | Shard 1 | Shard 2 | Lag p99 | Failed |
|---|---|---|---|---|---|
| 10,000 a second | 1,200,000 | 506,531 (27 hosts) | 693,469 (37 hosts) | 1 s | 0 |
| 30,000 a second | 3,600,000 | 1,518,498 | 2,081,502 | 1 s | 0 |

Every event reached its shard, the split followed the hosts (27 of the
64 hash to shard 1), and the lag stayed at a second. This shows the
split and that the routing through `events_all` keeps up; it does not
show a higher ceiling than one host's. The containers share the one
workstation's cores and disk, so the cluster cannot take more than that
machine does, and two-minute steps say nothing of a day. The issue's
run at four times the single-host rate across shards is for bare hosts,
one per node, with the 24-hour runs.

## The nightly run

`scripts/bench-ci.sh` is the short version, and the GitHub Actions
workflow `nightly-bench` runs it every night at 03:17 UTC and on demand
(*Run workflow*, with a rate and a duration): a throwaway systemd
container (`jrei/systemd-ubuntu:24.04`) on the runner, Logline
installed in it from the branch's binary with `logline install`, a
syslog-over-TCP and a JSON-over-TCP input added beside the installer's
syslog and HEC inputs, three minutes at 2,800 events a second with a
15-second burst at twice that every minute, `bench measure` over those
three minutes, and `bench check --rate 2800` as the verdict. The
report, the measure's text, the generator's log, the installer's log
and the services' journal are kept as the run's artifact. A regression
in ingest, the rendered Vector configuration, the installer or the
search path fails the night's run; a runner's two cores are enough for
the rate, as the development container's run showed. The script runs
the same on any machine with Docker:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/logline-linux-amd64 ./cmd/logline
scripts/bench-ci.sh                       # BENCH_RATE, BENCH_DURATION, BENCH_KEEP=1 to keep the container
```

## A run in the development container (2026-11-08)

Not a sizing figure. This is the tools working end to end, with Vector
0.61.0 and ClickHouse 26.8.34.13 in Docker on a shared development
machine, three inputs (syslog over UDP, JSON over TCP, HEC), 2,800 events
a second.

| | |
|---|---|
| Achieved rate | 2,800 a second (the generator's own count) |
| Indexed, one steady minute | 169,092 events, 2,818 a second (10.1 million an hour), an equal third per index |
| Lag, send to stored | p50 0.26 s, p95 0.93 s, p99 0.99 s, max 1.0 s |
| Inserts | 0.9 a second, about 2,820 rows each (the sink's 1-second batch) |
| Parts | at most 3 in a partition, no merges queued, no delayed or rejected inserts |
| Vector | no discards, no errors; about 900 events (580 KiB) waiting in the ClickHouse sink's disk buffer |
| CPU, memory | Vector about 39% of a core and 118 MiB; ClickHouse about 14% and 924 MiB |
| Searches under load | 17 to 95 ms each |

The lag is set by the ClickHouse sink's batch timeout (1 second) rather
than by load, so lowering it trades more, smaller inserts for less lag.
That, Vector's batch size and buffers, and ClickHouse's async inserts are
what to tune once a real host's numbers show where the pressure is.

## A run on the test host (2026-11-08)

The test host is the systemd container `logline install` is verified in
(Ubuntu 24.04 under Docker Desktop on a 16-core, 32 GiB workstation, 29
GiB visible to the container, profile large), so this is a container on
a shared machine and a 30-minute run, not the bare-host 24-hour run
above; the owner chose to skip that one for now. The inputs were the
host's own (syslog over UDP and TCP, JSON over TCP, HEC), the engine the
build under test, `bench measure --window 5m --every 5m --json` in one
shell and `bench load --rate 2800 --duration 30m --burst 2 --burst-every
1m --burst-for 15s` in another; `bench check --rate 2800 run.jsonl`
passed all seven reports.

| | |
|---|---|
| Sent | 5,543,986 events in 30 minutes: 2,800 a second, 5,600 for 15 seconds every minute (3,080 a second over the run) |
| Indexed, each steady 5-minute window | 3,110 to 3,130 a second (11.2 million an hour): half `os`, a quarter each `app` and `web`, plus `_metrics` |
| Lag, send to stored | p50 0.33 s, p95 0.94 s, p99 0.99 s, max 1.0 s, the same in every window |
| Inserts | 1.1 a second, about 2,800 rows each (the sink's 1-second batch) |
| Parts | 8 to 11 in the day's partition, one merge running at times, no delayed or rejected inserts |
| Vector | no discards, no errors; the ClickHouse sink's disk buffer peaked at 4,872 events (3 MiB) during a burst and was empty at the end |
| CPU | ClickHouse 15 to 35% of a core, 114% in the window a merge ran; Vector 40 to 54%; the engine 5% |
| Memory | ClickHouse 0.9 to 1.5 GiB RSS; Vector 185 to 200 MiB; the engine 33 MiB; all flat |
| Disk | the events table grew 307 MiB to 616 MiB over the run (about 56 bytes an event, compressed 8.7 to 10x), which is about 13 GiB a day at the rate |
| Restarts | none (`NRestarts=0` for the engine, Vector and ClickHouse) |
| Searches under load | 3 to 27 ms each, as `logline_search` under the search profile's limits |

The pipeline is nowhere near its limit on this hardware: ClickHouse and
Vector together used under one core of the sixteen, and the lag is the
sink's batch timeout, not queueing. What the run does not show is a
smaller host, a slow disk, or a day of merges and daily partitions
rolling over; the INSTALL.md sizing row says so, and a bare host with
the 24-hour run is the row still wanted.

## Not yet

- Sizing rows from bare hosts with the 24-hour run; the one row so far
  is the container above.
- The run across shards on bare hosts, at four times the single-host
  rate; the containers above show the split, not the ceiling.
