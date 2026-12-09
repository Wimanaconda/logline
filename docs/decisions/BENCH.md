# Load and measurement: decisions for review (#30)

Written for the owner before the merge of `logline bench`. Each decision says
what was built, why, and what else was possible; the ones marked
**needs answer** are open. Numbered D30-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The tools are in
[BENCH.md](../BENCH.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Where the generator lives | `logline bench load` and `bench measure`, in the binary | proposed |
| 2 | What is sent | the fixture's lines stamped with the send time; syslog (UDP or TCP), JSON over TCP, HEC batches; the rate split evenly | proposed |
| 3 | Lag | `_indextime` minus `_time`: send to stored | proposed |
| 4 | Vector's metrics | an `internal_metrics` source and a `prometheus_exporter` sink, on by default at `127.0.0.1:9598`; `LOGLINE_VECTOR_METRICS` moves it to another loopback address, any other host is refused | agreed |
| 5 | Processes | CPU and memory from `/proc`, by process name | proposed |
| 6 | Tuning | none yet; the container run says lag is the sink's 1-second batch | proposed |
| 7 | The sizing table | measured hosts only, no estimates | proposed |
| 8 | A nightly short run | not built; the repository has no CI | **needs answer** |

## 1. Where the generator lives

In the `logline` binary, as `bench load` and `bench measure`. The binary is
on every host and test container already, the generator reuses the fixture
lines (`internal/devdata`) and the search path, and it needs no second
tool. *Alternative:* the shipper container made parametric. That needs
Docker on the load host, and it keeps its line formats apart from the
fixture the corpus tests use.

## 2. What is sent

- **Lines:** the fixture's three kinds, each stamped with the moment it
  is sent:
  - sshd lines as RFC 3164 syslog (`linux_secure`);
  - an application's JSON lines (`json`);
  - nginx access lines as HEC events (`nginx:access`, `index=web`).
- **Rate:** split evenly between the targets. Each sender wakes every
  10 ms and sends what is due, so the rate holds without a timer per
  event. A slow input is sent to as fast as it takes, and the achieved
  rate shows the shortfall.
- **Bursts:** a multiple of the rate for a slice of every period.

## 3. Lag

Lag is `_indextime` minus `_time`: from the moment the generator sent the
event to the moment Vector's finalize stamped it for ClickHouse. Syslog and
nginx times have whole seconds, so their lag reads up to a second high;
JSON and HEC carry milliseconds. An RFC 3164 stamp has no zone either, and
Vector reads one in the zone it runs in, so the syslog lines are stamped
in UTC: the generator's zone cannot skew the lag, and the services' host
is expected on UTC (the installer's container is). *Alternative:* stamp
in the generator's local zone, which is right only when both hosts share
it.

## 4. Agreed: Vector's metrics on by default, on loopback

Vector 0.61's API is gRPC; the GraphQL API that once gave component
metrics is gone (checked here; its `/health` still answers over HTTP). The
dependency-free way to read Vector's figures (events in and out, discards,
buffer depth) is its own `internal_metrics` source exported by a
`prometheus_exporter` sink.

Decided **on by default**: the renderer adds both to every configuration,
at `127.0.0.1:9598` unless `LOGLINE_VECTOR_METRICS` (or `vector apply
--metrics`) names another loopback address, and refuses an address on any
other host at render time, since the metrics are for this host only. The
installer writes the default into `engine.env` and lists the port in its
preflight; `bench measure` reads the same default. The golden file carries
the two components. The exporter costs little, and #5's `_metrics`
collector and the Health trends (#33) will read it too. *Alternative,
not taken:* off unless set, which left the exporter out of every host
that had not been told about it.

*With #42 (Inputs page):* the page's Apply renders from the environment
as `vector apply` does. With the default inside the renderer, the page
needs no `MetricsAddress` of its own for the exporter to be there; only
a non-default `LOGLINE_VECTOR_METRICS` would need
`MetricsAddress: os.Getenv("LOGLINE_VECTOR_METRICS")` in the page's
render settings to be honored there too.

## 5. Processes

`bench measure` finds ClickHouse, Vector and the engine in `/proc` by
process name and reads their CPU time twice, `--sample` apart, and their
resident memory. It has to run on the host the services run on. The
`bench` processes themselves are named `logline` too, so they show as
extra `logline` lines (near 0% for `measure`, about 10% of a core for
`load` at 2,800 a second).

## 6. Tuning

Nothing is tuned yet; the issue says to tune what the numbers say, and
the numbers that count are the host's. The container run shows lag set
by the ClickHouse sink's 1-second batch timeout, with about one insert a
second and parts well bounded. A lower timeout means less lag, more
inserts and more parts. That, Vector's batch size and buffers,
ClickHouse's async inserts and merge settings are the levers once a host
shows pressure.

## 7. The sizing table

INSTALL.md gains the table's frame, empty. Rows come only from a measured
24-hour run, with the host's CPUs, RAM and disk. Nothing in it is an
estimate.

## 8. Needs an answer: a nightly short run

The issue suggests a nightly short run to catch regressions. The
repository has no CI today. A GitHub Actions workflow could start
ClickHouse and Vector in containers, run `bench load` for five minutes at
the target rate and `bench measure --json`, and fail on lag p95 over a
bound, on rejected inserts or on discards. Adding CI is your call: it
needs Actions enabled and minutes.

Recommended: yes, once #30 merges, as its own small pull request.

## For the owner to test

1. **Permissions on the host.** As the `logline` user with `engine.env`
   loaded, `logline bench measure --window 5m` reads `system.query_log`,
   `system.parts`, `system.merges`, `system.events`, `system.disks` and
   `system.metrics` with the engine's ClickHouse account, each on its
   own. A table it may not read prints as `system.<table>: <error>` in
   place of its figures, never as zeros; the account then needs a grant
   on that table.
2. **Vector's metrics.** After `logline install` (or
   `sudo -u logline logline vector apply` on a host installed before
   this), `curl 127.0.0.1:9598/metrics` answers and `bench measure`
   shows the Vector section with nothing set. `LOGLINE_VECTOR_METRICS=0.0.0.0:9598`
   in `engine.env` makes `vector apply` refuse to render.
3. **The 24-hour run** in BENCH.md, "The 24-hour run": the inputs, then
   `bench measure --every 5m --json > run.jsonl` and
   `bench load --rate 2800 --duration 24h --burst 2`. Afterwards, check
   the list there, and fill a row of INSTALL.md's sizing table from it.
4. **A burst above the host.** A short run at a rate the host cannot
   take (say 20,000 a second for five minutes) shows what breaks first:
   Vector's buffer growing, lag climbing, ClickHouse parts or delayed
   inserts. That is the first thing to tune.

### What already ran

- `gofmt -l .` empty, `go vet ./...`, `go test -count=1 ./...`:
  - the generator against local UDP, TCP and HEC listeners, holding its
    rate, sending the HEC token and reporting a refused one; a TCP
    receiver that drops the connection, redialed, with the reconnect
    and the lost lines in the totals; the RFC 3164 stamp in UTC;
  - the Prometheus parser;
  - `measure` against a fake ClickHouse: a system table it may not read
    recorded by name while the rest fill, and the searches sent as the
    search account under a `bench-` query id;
  - the renderer: the exporter on by default, on another loopback
    address when asked, refused on any other host.
- A real run in the development container: Vector 0.61.0 in Docker with
  three inputs and the exporter on, ClickHouse 26.8.34.13, 2,800 events a
  second. One steady minute indexed 2,818 a second (10.1 million an hour)
  with lag p95 0.93 s, no discards, at most 3 parts in a partition and
  searches of 17 to 95 ms (BENCH.md has the table). Not a sizing figure.
- Not run: anything on a systemd host, a 24-hour run.
