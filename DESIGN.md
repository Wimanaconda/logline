# Logline: design and phase-one plan

*The product's name is Logline. Its name and branding contain no Splunk mark; "SPL-compatible" describes the search syntax it accepts, like "S3-compatible".*

Status: 1.5.0 (2026-11-20), after 1.0.0 and 1.1.0 (2026-11-09),
1.2.0 (2026-11-15), 1.3.0 (2026-11-16) and 1.4.0 (2026-11-19). Everything in sections 1 to 3.2 is built and on
`main`, and so is section 3.3 (the cluster) but for incremental backups;
[docs/VERSIONING.md](docs/VERSIONING.md) says what the version number
promises, and TODO.md's roadmap sections say what comes next. The phase
plan below is kept as the record of how it was built.

## 1. Goal

A single-host centralized logging platform for Ubuntu that:

- accepts logs over the common transports (syslog TCP/UDP, Splunk HEC, HTTP, files, journald, OTLP),
- parses and indexes them with Splunk-style sourcetypes and CIM field normalization,
- is searched with real SPL syntax, not an SPL-flavored dialect,
- installs from one binary with no hand-holding,
- monitors its own health aggressively and lets the operator restart individual services from the UI or CLI,
- treats security, secrets and SSO as first-class from day one,
- is built from reliable open-source pieces rather than reinventing storage or ingestion, and is itself open source under the Apache License 2.0 (section 16).

### Non-goals (for now)

- Multi-node clustering, search head pooling, HA. Single host only. Design so it is not impossible later, but do not spend time on it.
- The proprietary Splunk-to-Splunk forwarder protocol (S2S, port 9997). Nobody open implements it. Agents are Vector or Fluent Bit, or Logline's own collection agent over HTTPS ([docs/AGENT.md](docs/AGENT.md), #118).
- Data models, `tstats`, summary indexing (`collect`), SPL2, the Splunk app framework. Summaries of `stats` and `timechart` searches, read in place of the events, are in (docs/SUMMARIES.md, #337).
- Being a full SIEM. Detection content (Sigma rules) should run on it; SOAR is out of scope. *(The owner's 1.4.0 round brought in the alert inbox and cases, #332, and threat intelligence feeds matched against events, #334, docs/INTEL.md.)*

## 2. Premises to get right

- **SPL is Splunk's language.** Splunk has never released SPL under an open license. Logline implements its syntax from Splunk's public documentation, paraphrased in our own words, and from our own reasoning; it does not copy Splunk documentation, uses no Splunk software to build or test the engine (5.5), and keeps Splunk trademarks out of its name and branding. It adds no Splunk-named identifiers; the HEC wire format (the `Authorization: Splunk` header and the `splunk_*` metadata keys of Vector's `splunk_hec` source) is the one exception. The rules for contributors are in [CONTRIBUTING.md](CONTRIBUTING.md).
- **CIM is free, not open source.** The Splunk Common Information Model add-on is a free download under Splunk's terms. The thing worth copying is the field vocabulary (`src`, `dest`, `user`, `action`, `app`, the Authentication / Network Traffic / Web / Change / Endpoint models). Field names and schemas are not meaningfully protectable, and using them buys compatibility with Sigma rules and existing SPL muscle memory. Do not download, install or vendor the add-on for this project; the vocabulary comes from public documentation, in our own words. If a truly open schema matters later, OCSF (Apache-2.0, Splunk is a contributor) is the one to map to.
- **No maintained open SPL engine exists.** Teragrep has the most complete grammar but is AGPL and runs on Spark. Everything else is a partial parser or abandoned. The SPL compiler is the project; everything else is assembly.

## 3. Architecture

Three off-the-shelf binaries plus one we write. All four run as systemd services on one host.

```
agents / apps / devices
        |
        v
+-------------------+      +---------------------+
|  Vector            | ---> |  ClickHouse          |
|  (ingest, parse,   |      |  (storage, SQL,      |
|   HEC/syslog/HTTP) |      |   text index, TTL)   |
+-------------------+      +---------------------+
        ^                            ^
        | generates config,          | SQL
        | reloads, scrapes metrics   |
        |                            |
+------------------------------------------------+
|  logline (Go, single binary)                    |
|  - SPL parser, planner, streaming executor      |
|  - web UI + REST API (native jobs API)          |
|  - input/sourcetype/CIM management              |
|  - health, self-metrics, service control        |
|  - auth: local, LDAP, OIDC (Okta, Entra)        |
|  - installer, doctor, upgrade                   |
+------------------------------------------------+
```

### 3.1 Why these pieces

| Piece | Choice | Why | Alternative considered |
|---|---|---|---|
| Ingest | Vector | Single Rust binary. Native sources for Splunk HEC, syslog, TCP/UDP socket, HTTP, file, journald, OTLP, Kafka. Native ClickHouse sink. VRL for transforms. Config reload without restart. | Fluent Bit (lighter, weaker transforms). Writing our own listeners (reinventing the wheel). |
| Storage | ClickHouse | Single binary, excellent compression, full SQL as a pushdown target, text (inverted) index GA since 26.2, native TTL to S3-backed disks, encrypted disks, rich `system.*` tables for self-monitoring. | VictoriaLogs (far lighter, native HEC, but LogsQL is a weaker compile target). DuckDB + Parquet (no concurrent ingest story). |
| Engine | Go | One static binary, strong ClickHouse and LDAP/OIDC libraries, goroutines fit a streaming command pipeline, easy cross-compile. | Rust (fine, slower to iterate). Python (too slow for the in-process pipeline). |
| UI | Web SPA served by the engine | No separate service. | Grafana (would not speak SPL). |

Resource baseline to design for: 2 vCPU, 4 GB RAM, ClickHouse taking roughly 1-2 GB of it. Document a sizing table in the installer.

### 3.2 Processes and ports

| Service | systemd unit | Listens | Runs as |
|---|---|---|---|
| logline | `logline.service` | 443 (UI/API, TLS), 8088 HEC (the HEC front, forwarding to Vector on loopback) | `logline` user |
| vector | `logline-vector.service` | 514/tcp+udp syslog, 127.0.0.1:28088 HEC (behind the engine), user-defined inputs | `logline-vector` user, `CAP_NET_BIND_SERVICE` only |
| clickhouse-server | `logline-clickhouse.service` | 127.0.0.1:9000 and :8123 only; on a cluster node also the node's private address: 8443 (HTTPS), 9440 (native, TLS), 9010 (interserver, HTTPS), 9181 and 9234 (Keeper), with a certificate from the tenant's CA and the accounts admitted from the nodes' addresses alone | `clickhouse` user |

Nothing but Vector and the engine is reachable from the network. ClickHouse never listens on a non-loopback interface on one host; on a cluster node it listens on the private address the nodes share, over TLS (docs/CLUSTER.md, "Ports").

### 3.3 Scaling beyond one host

One host is the product's identity and stays the default: `logline
install` on one Ubuntu host, nothing to choose, and the sizing page says
how big a host for what is logged. The same binary scales past that in
steps, each one taken later, without reinstalling, and without a new
kind of thing to operate until the step that needs it. Written down
2026-11-09 as the fourth roadmap round (TODO.md).

```
one host                      step one: replicas             step two: shards
+------------------+          +----------+ +----------+       +---------+ +---------+
| engine           |          | engine   | | engine   |       | engine  | | engine  |
| vector           |   -->    +----------+ +----------+  -->  +---------+ +---------+
| clickhouse       |          | data (1) |=| data (2) |       | ingest  | | ingest  |
| state: files     |          | replicas, keeper      |       +---------+ +---------+
+------------------+          | state: clickhouse     |       | shard A |=| shard A'|
   backups -> target          +-----------------------+       | shard B |=| shard B'|
   cold tier -> bucket                                        | distributed table   |
                                                              +---------------------+
```

- **What stays on one host and makes it last longer.** Backups off the
  host by default and incremental (#123) and a cold tier for older parts
  (#124) take the disk figure from *every day kept, seven times over* to
  *the hot window*. Skip indexes and an ordering key that prunes (#126)
  keep a needle search over a month in seconds. The sustained runs
  (#127) say where one host gives, as a number. *Measured 2026-11-10 on
  the test container with twenty-minute steps: the host held 28,000 events a second (100.8 million an hour) with lag p95 under a second and gave at 56,000, where lag p95 reached 6.34 s and a search took 6.92 s; asked for 112,000 it indexed 69,000 to 86,000 a second of the 105,000 the generator managed to send
  (docs/BENCH.md, "The ceiling run"); the 24-hour steps on a bare host
  are still to run, one host at a time.*
- **The groundwork: a stateless engine** (#125, built). Every piece of
  tenant state sits behind one store interface with a `files` backend
  (one host, the default) and a `clickhouse` backend (`logline_meta`),
  so a second engine can serve the same tenant; `logline store migrate`
  moves between them (docs/STORE.md). Nothing an operator sees changes
  on one host.
- **Step one, replicas** (#128, built 2026-11-10): a second data node
  with `ReplicatedMergeTree` and Keeper, a witness for the quorum,
  each node taking events into its own replica, searches bound to the
  fittest replica (the local one first), two engines on the
  `clickhouse` store with a leader lease for the singletons, backups
  on the leader and restores that know a replica. This is *what if the
  host dies* and *more people searching*, and it is the step most
  customers stop at (docs/CLUSTER.md, docs/decisions/CLUSTER-STEP-ONE.md).
- **Step two, shards** (#129, built 2026-11-10): the events table split
  across shards with a `Distributed` table in front and stateless ingest
  nodes, retention and backups per shard, and a rebalance. This
  is ingest and storage beyond one host, the shape for ten terabytes a
  day. The SQL generator compiles a search in two parts for it: the
  shard-side query, read from every shard with `cluster(view())`, and
  the initiator's, which merges the shards' aggregate states; no
  `GLOBAL` forms are needed, since subsearches are literals and `join`
  runs in the engine (docs/decisions/CLUSTER-STEP-TWO.md).
- **Node roles, not editions.** A node runs `all` (one host), or `data`,
  `engine`, `ingest`. `logline cluster init|join|add-shard` are the only
  new commands; the Cluster page beside Health is the only new page;
  `doctor` learns the cluster. The installer's single-host path is not
  touched by any of it.
- **Decided now so the steps stay possible.** The events table is
  partitioned by day and ordered so a shard key by host can be added
  without re-ingesting; tenant state is JSON documents with versions,
  which is what both store backends hold; the audit log is append-only
  per host and shared through `index=_audit`.

## 4. Data model

ClickHouse table per index is unnecessary. One `events` table, partitioned by day, with `index` as a low-cardinality column, plus per-index TTL (built as the retention policy's `DELETE WHERE` clauses, below). The table as `internal/schema` creates it:

```sql
CREATE TABLE events (
    _time        DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),
    _indextime   DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),
    index        LowCardinality(String),
    host         LowCardinality(String),
    source       String,
    sourcetype   LowCardinality(String),
    _raw         String CODEC(ZSTD(3)),
    fields       JSON,             -- index-time extracted fields, CIM names where mapped
    INDEX raw_tokens lower(_raw) TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4,
    INDEX raw_ngrams lower(_raw) TYPE ngrambf_v1(4, 65536, 3, 0) GRANULARITY 4
) ENGINE = MergeTree
PARTITION BY toDate(_time)
ORDER BY (index, sourcetype, _time);
```

The two skip indexes are over `lower(_raw)` because every term the planner compiles is a predicate over `lower(_raw)` (`hasToken` for a word, `LIKE` for a phrase or a wildcard); an index over `_raw` itself served none of them. The installer reconciles an existing table with this definition on install and upgrade (`schema.Reconcile`), so a host never keeps an older table's indexes or codecs; `docs/BENCH.md` ("Searches over long ranges") has what the indexes and codecs measured, and why `host` has no index and the key is unchanged (#126).

Principles:

- `_raw` is sacred. Index-time parsing adds fields; it never rewrites the raw event.
- Schema-on-read is what makes it feel like Splunk. Search-time extraction (`rex`, automatic key=value, sourcetype regex fields, lookups, calculated fields, aliases) runs in the engine over `_raw` and `fields`. Simple extractions push down to ClickHouse `extract` / `extractAllGroups` / `JSONExtract`.
- Index-time parsing (in Vector, driven by sourcetype definitions) does: line breaking, timestamp extraction and time zone, charset, structured decode (JSON, CEF, LEEF, key=value, CSV, syslog RFC3164/5424), and CIM field mapping. That is enough to make `stats` on CIM fields fast without a full Splunk props/transforms clone.
- Metrics (host and platform health) are events in the events table, queryable as `index=_metrics` with every search command (a typed metrics table can come with a metrics search command later; see `docs/HEALTH.md`). Platform logs go to `index=_internal`. Audit events go to `index=_audit`. Exactly like Splunk, the platform is just data in itself.

Retention: per index, configured in the UI. Hot on local disk, optional cold tier on S3-compatible storage via ClickHouse storage policies and TTL MOVE. Frozen = deleted, or exported to object storage as Parquet.

*Status: retention per index is built as `docs/RETENTION.md` describes (#82): a policy file (a default and days per index, 0 forever; `_metrics` starts at 30 days) applied as the events table's TTL with one `DELETE WHERE` clause per distinct number of days, instead of the `ttl_at` column sketched above (a change is then one `ALTER`, no column rewrite). The engine reconciles the table with the policy at start, after every change and every fifteen minutes; the Indexes page, `logline retention` and `PUT /api/retention` edit it; it is in the configuration history and the backups. The cold tier is built (#124, `docs/INSTALL.md` "A cold tier"): one tier at a time, a bucket or a mounted volume, and a hot window in the same policy (`hot_days`, `hot` per index) that becomes a `TO VOLUME` clause of the same TTL; ClickHouse moves a day's part once every index in it is past its window. Retention round two is built (#133): rules that keep a sourcetype's or a host's events within an index for their own number of days, whole days dropped when every event in them has the same retention, and expiring days of chosen indexes exported as Parquet to the backup target with the nightly backup. Not yet: a hot window by sourcetype or host, and exporting to the cold tier.*

## 5. SPL engine

### 5.1 Pipeline

```
SPL text
  -> lexer / parser (hand-written recursive descent; grammar owned by us, Apache-2.0 or MIT)
  -> AST
  -> semantic pass (resolve time modifiers, macros, lookups, field aliases, subsearches)
  -> planner: splits the pipeline at the first non-pushable command
       prefix  -> one ClickHouse SQL query
       suffix  -> in-process streaming command chain
  -> executor: streams rows from ClickHouse through the suffix chain into the job's result store
```

This mirrors Splunk's own streaming vs. transforming split. Each command declares: `pushable` (can compile to SQL given its inputs), `streaming` (per-event, order-independent), `transforming` (needs all events), `stateful-streaming` (order-dependent, e.g. `streamstats`).

Subsearches run first, materialize to a value list or a filter, and are substituted into the outer plan, with a configurable result cap exactly like Splunk's.

### 5.2 Search semantics to replicate exactly

- Implicit AND, explicit `OR`, `NOT`, parentheses, `field=value`, `field!=value`, comparison operators, wildcards `*`, quoted phrases, `IN (...)`.
- Time: `earliest`, `latest`, relative time modifiers (`-15m@m`, `@d`, `-1w@w1`, `now`), absolute formats, `_time` is always the primary axis.
- Default fields: `_time`, `_raw`, `host`, `source`, `sourcetype`, `index`, `_indextime`, `splunk_server`. Logline has no `splunk_server` field and no alias for it.
- Case-insensitive terms, case-sensitive field values, exactly as Splunk does it.
- Results table vs. events view: a search that ends in a transforming command returns a results table; otherwise it returns events with a field sidebar.

### 5.3 Phase-one command set

Pushable to ClickHouse SQL:

`search`, `where`, `fields`, `rename`, `eval` (core functions below), `stats`, `top`, `rare`, `sort`, `head`, `tail`, `dedup`, `timechart`, `chart`, `bin`/`bucket`, `table`, `fillnull`, `rex` (simple cases via `extract`), `regex`, `count` shorthand, `addtotals`.

In-process streaming:

`rex` (full), `eval` (remaining functions), `eventstats`, `streamstats`, `lookup`, `inputlookup`, `outputlookup`, `spath`, `transaction` (phase 1b), `append`, `join` (phase 1b), `convert`, `makemv`, `mvexpand`, `nomv`, `replace`, `reverse`, `strcat`, `transpose`.

Eval functions, phase one: `if`, `case`, `coalesce`, `null`, `isnull`, `isnotnull`, `len`, `lower`, `upper`, `trim`, `substr`, `replace`, `split`, `mvindex`, `mvcount`, `mvjoin`, `mvfilter`, `round`, `abs`, `ceil`, `floor`, `pow`, `sqrt`, `exact`, `tonumber`, `tostring`, `strftime`, `strptime`, `now`, `relative_time`, `match`, `like`, `cidrmatch`, `md5`, `sha1`, `sha256`, `urldecode`, `json_extract`, `spath`.

Stats functions, phase one: `count`, `dc`, `sum`, `avg`, `min`, `max`, `median`, `perc<N>`, `stdev`, `var`, `first`, `last`, `earliest`, `latest`, `values`, `list`, `range`, `mode`, `rate`.

Explicitly later: `map`, `foreach`, `tstats`, `datamodel`, `collect`, `sendemail`, `iplocation` (needs a GeoIP DB), `geostats`, `predict`, `anomalydetection`, `cluster`, `kmeans`.

*Status: the commands above are built except the `count` shorthand, `replace` and `transpose`; `tail`, `regex`, `addtotals`, `convert`, `makemv`, `nomv`, `reverse` and `strcat` came with #276, with `foreach` from the later list, then `iplocation` (#319), `fieldsummary` and `spath` over XML (`lookup`, `inputlookup`, `outputlookup`, `join`, `append` and subsearches landed with #87, `docs/LOOKUPS.md`: `lookup` and `inputlookup` compile to SQL against a ClickHouse mirror of each CSV, subsearches are run by the planner and become search terms, `join` and `append` run in-process; `transaction`, `appendcols`, `appendpipe`, `union`, `multisearch`, `selfjoin`, the rest of `join`'s and `append`'s options and subsearches in `eval` and `where` came with #119); `docs/COMPATIBILITY.md` is the matrix. Four of the in-process list turned out pushable: `eventstats` and `streamstats` compile to ClickHouse window functions, `mvexpand` to `ARRAY JOIN`, and `spath` to JSON functions (without a path it merges the JSON into the search-time field column). What runs in-process is the `timechart` and `chart` pivot, `fillnull` without a field list on events, and `spath` without a path once the field column is gone, and after those every built command, in an in-process form with the semantics of its SQL form: the executor has its own expression evaluator and aggregation (`docs/COMPATIBILITY.md` "In-process execution").*

### 5.4 Knowledge objects

Phase one: saved searches, scheduled searches with alert actions (webhook, email, write to `_alerts` index), lookups (CSV upload, editable in UI), macros, field aliases, calculated fields, tags, event types. Stored in SQLite inside the engine's data directory, not in ClickHouse, so they survive storage resets and are easy to back up.

*Status: saved searches, schedules and alerts are built (#85, `docs/ALERTS.md`): one record with an optional schedule (cron, time zone) and an optional alert (results, no results, a count, or a Health check at warning or failure; throttle; actions: an event in `index=_alerts`, a webhook, an email through the SMTP settings under Settings, Email), run as search jobs of the owner by the engine's scheduler, with the last twenty runs kept, a `scheduled searches` check, and the capabilities RBAC reserved for them. Stored as JSON files in the data directory like everything else, not SQLite. Lookups are built (#87, `docs/LOOKUPS.md`): CSV files uploaded under Settings or written by `outputlookup`, mirrored into ClickHouse tables; lookups round two (#120) added definitions (case, wildcard, CIDR, several matches, defaults, time-based), automatic lookups per sourcetype, KV store lookups and lookups fetched from a URL, and put lookups in the configuration history (the definition, and the rows of a table of 1 MiB or less). Alerts round two (#130) added throttling per field value, reports, and one run for a schedule missed while the engine was down. Macros are built (#131, `docs/SEARCH.md` "Macros"), and field aliases and calculated fields are part of a sourcetype's search-time half (section 6.2). Not yet: tags, event types. What exists (inputs, sourcetypes, dashboards, users, roles, the SSO settings, saved searches, the mail settings) has a configuration history: every change is a commit in `config.git` under the data directory, with the account as author and the audit request id in the message, read with `logline config log | diff` and restored whole or by path with `logline config restore`, and the same on the API (`docs/CONFIG-HISTORY.md`, #29). A push-only mirror on a git server of the owner's and the Configuration page under Settings complete it; the knowledge objects above join the repository as they are built.*

### 5.5 Fidelity testing

The single most valuable investment. Maintain a corpus of `(query, fixture dataset, expected results)` triples. Track a public compatibility matrix per command and function.

No Splunk software is installed, run or inspected for development or testing: no Splunk Free, developer, trial or cloud instance, no forwarder or add-on, and no Splunk account used to check how a query behaves. Expected results come from two sources only:

- Splunk's public documentation, read and then paraphrased in our own words with a link, never copied;
- our own reasoning about what a query over the fixture dataset must return.

Each corpus `expected.json` is produced by a real ClickHouse run and reviewed against those two sources before it is committed. Where the documentation leaves a semantic open (null handling, ordering, defaults, edge cases), the corpus records our best reading, the code comment says it is a reading, and the pull request flags it as uncertain so a reviewer can challenge it. Once a difference from Splunk is known, it goes into `docs/COMPATIBILITY.md` as a known deviation.

Logline is not tested against a real Splunk: no Splunk software or account is used to build or test it. See [CONTRIBUTING.md](CONTRIBUTING.md) for the contributor rules.

## 6. Inputs, parsing, CIM

### 6.1 GUI-managed inputs

The engine owns the Vector configuration. Inputs are rows in SQLite; the engine renders `vector.yaml` from them, validates with `vector validate`, writes atomically, and signals reload. A bad input never takes down ingestion because validation happens before the swap.

*Status:* built as `internal/ingest` with a CLI front end and JSON files instead of SQLite (see `docs/INGESTION.md`); the web UI and SQLite store come with the HTTP server. Two findings changed details here: Vector 0.61 no longer interpolates environment variables into its config by default, so secrets reach Vector through its `file` secret backend (`secrets.json`, mode 0600, `SECRET[logline.<key>]` references in the YAML); and Vector's HEC `/raw` endpoint ignores Splunk's `host`/`index`/`source`/`sourcetype` query parameters, which is one more reason for the engine to front HEC itself in phase 1b. Inputs became editable from the web UI with the Inputs page (#34): forms per type, a sample trial through Vector, and Apply with the diff of the configuration; Vector reloads on its own. One kind of input is not Vector's: connector inputs poll cloud and SaaS APIs from the engine itself and hand their events to a loopback HEC input, and they come in apps with their sourcetypes, dashboards and saved searches (#117, [docs/APPS.md](docs/APPS.md)).

Input types in the UI, phase one:

| Type | Vector source | Notes |
|---|---|---|
| Syslog UDP / TCP | `syslog`, `socket` | RFC3164 and 5424 auto-detect, optional TLS on TCP |
| Raw TCP / UDP | `socket` | line-delimited, assign sourcetype |
| Splunk HEC | `splunk_hec` | token management in UI, per-token default index/sourcetype, `/services/collector` paths exactly as Splunk |
| HTTP (custom) | `http_server` | path, method, auth header, body decoding (JSON, NDJSON, text), optional VRL snippet |
| File / directory | `file` | glob, multiline rules, position tracking |
| journald | `journald` | local only |
| OTLP | `opentelemetry` | logs only in phase one |

Each input: enabled flag, default index, default sourcetype, host override, TLS settings, rate limit, and a live "last 100 events / events per second / last error" panel.

### 6.2 Sourcetypes

A sourcetype is a parsing recipe with both index-time and search-time halves:

- Index time (compiled to VRL): line breaking, timestamp regex + format + timezone, charset, structured decoder, index-time field extractions, CIM mapping, event truncation limits.
- Search time (kept in engine): regex field extractions, automatic key=value, field aliases, calculated fields, lookups, tags, event types.

Ship a curated starter set with CIM mappings: `syslog`, `linux_secure`, `linux_messages_syslog`, `nginx:access`, `apache:access`, `cef`, `json`, `windows:eventlog` (via HEC/agent), `cisco:asa`, `pfsense`, `sshd`, `sudo`, `journald`, `docker`, `kubernetes`. Each starter sourcetype ships with sample events and a test that asserts the CIM fields it produces.

A "sourcetype workbench" in the UI: paste sample events, see line breaking, timestamps, extracted fields and CIM compliance in real time before saving. This is the single UI feature that will make or break adoption.

*Status: the starter set became the sourcetype library (#31, `internal/ingest/library/`, `docs/INGESTION.md`): fifteen entries with samples, docs links, CIM mappings and a Vector test of every sample, imported as versioned copies with an upgrade path. The workbench is a page (#49, Settings, Workbench): a sourcetype as a form, run on sample lines through Vector unsaved, saved as the host's own or as an imported copy of a library entry; "which sourcetype is this?" ranks the host's and the library's against pasted lines without Vector; `cisco:asa` and `pfsense:filterlog` are entries. The search-time half is the sourcetype's `search_time`: regex extractions over `_raw`, aliases and calculated fields, applied by the planner as SQL over that sourcetype's events and previewed in the workbench next to the index-time fields (`docs/SEARCH.md`, "Search-time fields"). Automatic lookups per sourcetype are part of that half too (#120, `docs/LOOKUPS.md` "Automatic lookups"). Still to come there: automatic key=value, tags and event types. Search-time extractions are also made by pointing at values with the field extractor (#335, `docs/EXTRACTIONS.md`), kept as a layer beside the sourcetypes.*

### 6.3 CIM compliance

Implement the CIM field vocabulary and data model constraints as a built-in, versioned schema: for each model (Authentication, Change, Endpoint, Network Traffic, Network Sessions, Web, Email, Malware, Vulnerabilities, Alerts, Performance, Inventory), the required and recommended fields, their types, and allowed values (e.g. `action` in `success|failure`). Provide:

- a compliance report per sourcetype: which models it claims, which fields are present in what percentage of events,
- `index=... | cimcheck model=Authentication` style command (our extension, clearly marked as non-standard),
- tags and event types that mirror the CIM's expectations so Sigma rules converted with the Splunk backend run unchanged.

## 7. System health and service control

This is a headline feature, not an afterthought. The health section of the UI has one page per concern and every number on it is also a searchable metric in `index=_metrics`.

Collected by the engine itself (gopsutil, no extra exporter):

- Host: CPU, load, memory, swap, per-mount disk usage and inode usage, disk I/O, network I/O, open file descriptors, clock skew against NTP, uptime, kernel, pending reboots.
- ClickHouse: from `system.metrics`, `system.asynchronous_metrics`, `system.parts`, `system.disks`, `system.query_log`, `system.errors`: parts per partition, merge backlog, memory, query latency percentiles, failed queries, disk per index, compression ratio, TTL activity.
- Vector: from its internal metrics API: events in/out per input, errors, buffer fill, backpressure, dropped events.
- Engine: search job queue depth, job latency, concurrent searches, scheduler lag, auth failures, API error rates, Go runtime stats.
- Ingest: events per second and bytes per day per index, sourcetype, host, input. Daily volume page even though there is no license, because people still need it.

Health checks (`logline doctor` CLI and the Health page share one implementation): each check returns `ok|warn|fail`, a human sentence, and a remediation. Examples: disk under threshold, ClickHouse reachable and not read-only, Vector config valid and all inputs bound, time sync, TLS certificate expiry, backup freshness, index TTL sanity, memory pressure, too many parts, last upgrade status.

Service control: the Health page and `logline service restart <name>` can restart `logline-vector`, `logline-clickhouse`, and the engine itself. The engine does not run as root. Restarts go through a tiny root-owned helper (`logline-helper`) listening on a Unix socket with a strict allowlist of actions, installed with a matching polkit rule. Every action is audited to `index=_audit` with who, what, when, and result. Logs of the restarted service's last 200 lines are shown next to the button. *Status: built; the CLI goes through the helper too when not run as root (#91), so the `logline` group is enough to operate the services.*

*Status: the Health page, the shared checks, the helper (`logline-helper.service`, a Unix socket reachable by the engine's group, allowlisted `restart` and `logs`, audited) and service status with restart and journal from the UI are implemented; see `docs/HEALTH.md`. Backup freshness is one of the shared checks (`docs/BACKUP.md`). The helper runs as root itself, so no polkit rule is needed. The engine samples the host, the three services (by their units' cgroups) and ClickHouse every ten seconds into `index=_metrics` (as events in the events table, not a separate table; see `docs/HEALTH.md`), and the Health page's trend charts (CPU, memory, disk with a fill forecast, disk I/O, network, ClickHouse queries and latency, rows inserted; hour, day, week) are searches over it. Vector's internal metrics are sampled too (`source=vector` and `source=vector_component`), and the Health page shows per-input rates from them (rate now, hour and day estimates, last received, receiving/silent/quiet) and per-sourcetype volumes from the events table, with an `inputs` check that warns when an input that received events today has gone silent (#5). ClickHouse's search latency percentiles are sampled as well (`search_p95_ms`, `search_p99_ms`; #135). Resource protection is built (#448, `docs/RESOURCE-PROTECTION.md`): every engine watches its node's filesystems and memory every five seconds and, at critical, halts new events (HEC 503 with Retry-After, agents paused, Vector's inputs held, UDP drops counted) or rolls off the oldest whole days, or sheds search load, as the administrator chooses; a banner, a built-in alert and the `resource guard` check tell everyone, and ingestion resumes by itself once there is room. Not yet: inode, file-descriptor and clock-skew figures, and the engine's API error rates.*

Built-in alerts (enabled by default, editable): disk above 80 and 90 percent, ingestion stopped for an input that normally receives data, ClickHouse read-only, search latency regression, certificate expiring in 14 days, failed backup, auth brute force.

*Status: twelve built-in alerts are seeded at the first start (`docs/ALERTS.md`, "The built-in alerts"), each watching a Health page check with its own thresholds (disk at 15% and 5% free, the certificate at 30 days, inputs silent 15 minutes, ClickHouse unreachable or counting errors, backups stale, retention not applied, the configuration history failing, a collection agent silent for three of its check-in intervals), one query over `index=_audit` for ten failed sign-ins from one address in 15 minutes, the disk fill forecast (`forecast`, full within 30 days), and the search latency regression as a query over `index=_metrics` (the last hour's average select time more than twice the week's and above 500 ms; #130); each writes to `index=_alerts`, and the owner adds a webhook or an email.*

## 8. Installer and operations

One binary, `logline`, with subcommands. The installer is a state machine with explicit, logged, resumable steps and a rollback for each.

```
logline install            # interactive or --yes with flags/env
logline doctor             # health checks, prints and exits non-zero on fail
logline status             # services, ports, versions, disk, ingest rates
logline service <restart|stop|start|logs> <name>
logline upgrade            # engine and pinned ClickHouse/Vector versions
logline backup | restore
logline support-bundle     # redacted tarball for bug reports
logline user ...           # local admin management, break-glass reset
```

Install steps: preflight (Ubuntu 22.04/24.04, amd64/arm64, RAM, disk, free ports, systemd, time sync, existing installs) -> create system users -> download pinned, checksum-verified ClickHouse and Vector releases (or use an offline bundle for air-gapped hosts) -> write configs and systemd units with hardening (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, resource limits) -> generate a local CA and server certificate, or configure ACME -> initialize ClickHouse schema and SQLite -> create the admin account, printing a one-time password once -> start services -> run `doctor` -> print the URL.

Every step logs to `/var/log/logline/install.log` and to the terminal with the exact command it ran and the exact error if it failed. "Just works" means the error message tells you what to do.

*Status: `install`, `doctor`, `service` and `uninstall` are implemented (see `docs/INSTALL.md`). Steps are idempotent rather than individually rolled back: a re-run repairs, `uninstall` is the rollback. ClickHouse comes from the static tarball, Vector from the musl tarball, both pinned with checksums in `internal/install/layout.go`. `backup` and `restore` are implemented (see `docs/BACKUP.md`), and so is the master key (`docs/INSTALL.md` "The master key"). `upgrade` is its own command (`docs/INSTALL.md` "Upgrading"), ACME is in (`--acme-email`; "A public certificate with ACME"), and `cmd/mkdeb` builds the `.deb` of the binary ("From a Debian package").*

Versions are pinned in the engine binary. `upgrade` upgrades the three components together, with a pre-upgrade backup of SQLite and config, a ClickHouse version compatibility check, and a rollback path.

Backups: SQLite plus configs nightly to a local path or S3; ClickHouse via `BACKUP TABLE ... TO S3/Disk` on a schedule. Restore is tested by `doctor`, not assumed.

*Status: `logline backup | restore` and a nightly `logline-backup.timer` with retention are implemented (see `docs/BACKUP.md`): `/etc/logline` and the engine's data directory (JSON files, not SQLite) into one root-only archive with a checksummed manifest, the events table through `BACKUP TABLE ... TO Disk('backups', ...)`, full backups only. Restore verifies everything before it writes, keeps a pre-restore copy, swaps the table and the files in and runs doctor; doctor reads the latest archive back on every run, and a freshness check is shared with the Health page. Every backup is copied to a backup target when one is set: an S3-compatible bucket, a directory on a mount or a second disk, or another host over SFTP, behind one store interface (`docs/BACKUP.md` "Copies off the host"). The copies at the target can be encrypted with a passphrase kept apart from the master key (#140); the archives on the host itself are not. Not yet: incremental ClickHouse backups, encrypting the backups on the host, the target asked for at install (#123).*

Packaging: a `.deb` too, so people who prefer apt can have it, but the single binary stays the primary path. *Built: `go run ./cmd/mkdeb` packages the binary and the docs; the host is still set up by `logline install`.*

### 8.1 Growing storage and memory without reinstalling

Storage and memory must be expandable by an operator who does not know ClickHouse. Design rules:

- **Everything under one data root**, `/var/lib/logline`, with ClickHouse data, SQLite, lookups, buffers and backups in named subdirectories. Mounting a bigger volume at that path is the simplest expansion and the installer documents it.
- **Add a disk, not a migration.** `logline storage add-disk /mnt/data2` registers a new ClickHouse disk, adds it to the default storage policy as a JBOD volume, and new parts start landing there. Existing parts are rebalanced in the background with `ALTER TABLE ... MOVE PART` under `doctor` supervision. No downtime, no reinstall. `storage remove-disk` drains a disk first and refuses while data remains.
- **Tiers are a policy edit.** Hot local disk, warm second disk, cold S3-compatible bucket. Each is a ClickHouse storage policy volume and the Storage page shows per-index bytes per tier plus a TTL slider per index for hot-to-warm and warm-to-cold moves. Adding S3 is a form: endpoint, bucket, credentials, test button, then a background move.
  *Status (#124, docs/INSTALL.md "A cold tier", decisions in docs/decisions/COLD-TIER.md): two tiers, not three: the host's disks and one cold tier, a bucket (`add-tier s3`, a reload) or a mounted volume (`add-tier path`, a restart like a disk). The hot window is a number of days in the retention policy, a default and per index, set with `retention set --hot` or on the Indexes page, rather than a slider on the Storage page, and it is applied by the retention reconciler as a `TO VOLUME` clause of the same TTL. ClickHouse moves a part once every row is past its window, so with the table partitioned by day a per-index window acts at day granularity and an index that never moves pins its days; the documentation says so instead of splitting the table. The bucket is added from the command line, the secret from a file or the environment and sealed with the master key in `storage.json`, not from a form, so the secret never crosses a page. A retired tier stays in the policy taking nothing, as a retired disk does. The forecast with a tier sizes the hot window against the host's disks.*
  *Status (#28, docs/INSTALL.md "Growing the disk"): `logline storage add-disk`, `rebalance` and `remove-disk` are built and verified against ClickHouse 26.8; two details differ from the plan. Adding a disk restarts ClickHouse once (agreed in review), because its systemd sandbox only sees a new path after a restart; if ClickHouse does not come back with the disk, the previous configuration goes back and ClickHouse restarts on it. And ClickHouse never lets a disk leave a table's policy, so `remove-disk` drains the disk and retires it (it takes nothing new) rather than deleting it, and reports it empty only once no part, outdated ones included, and no move remains; a move ClickHouse refuses fails the run rather than being skipped. `doctor` checks that each added disk's directory exists, is ClickHouse's to write and is a mounted volume (ClickHouse cannot create a missing one inside its sandbox), and that the table is on the policy the disks are in. The disk-full forecast is in `doctor` and on the Health page, naming how much of the free space is the data filesystem shared with logs, Vector's buffer and backups.*
- **Move the data root.** `logline storage move /new/path` stops services, rsyncs with verification, updates configs, restarts, and verifies with `doctor`. Rollback keeps the old copy until the operator confirms. *Status: a documented procedure in INSTALL.md (stop, rsync, verify, repoint, start, doctor) rather than a command, as #28 asks.*
- **Memory is derived, not hand-edited.** ClickHouse `max_server_memory_usage`, mark and uncompressed caches, merge limits, Vector buffer sizes and the engine's search concurrency are all computed from host RAM by one tuning function. After adding RAM, `logline tune` (also run automatically on boot and shown as a `doctor` warning when host RAM changed) recomputes and applies them with a restart window the operator chooses. The Health page shows the current budget split: ClickHouse, Vector, engine, OS reserve.
- **Resource profiles**: `small` (2-4 GB), `medium` (8-16 GB), `large` (32 GB+), selectable at install and switchable later. Profiles set the same tunables plus search concurrency and query memory caps so a 2 GB host stays alive and a 64 GB host actually uses its RAM. *Status: `install.Tune` derives the search limits with the rest (`docs/SEARCH-LIMITS.md`); `logline tune` recomputes them from the RAM, a forced profile and the overrides and restarts the services, and the Search limits page runs it through the root helper (#135, `docs/decisions/OPERATIONS-TWO.md`). It does not run at boot: a restart the operator did not choose is worse than limits a tenth off, so `doctor`'s `tune` check warns instead.*
- **Capacity forecasting.** From daily ingest volume and compression ratio per index, the Storage page predicts days until each tier is full, and `doctor` warns at 30 and 14 days. That is what tells the operator to add a disk before it hurts.
- **Never block on full disk silently.** When free space drops below the floor, ingestion applies backpressure to Vector's disk buffers and raises an alert rather than letting ClickHouse go read-only unexpectedly.

## 9. Self-observability

- Engine logs are structured JSON with request IDs, written to stdout for journald and also ingested into `index=_internal`.
- Vector and ClickHouse logs are tailed into `index=_internal` with proper sourcetypes.
- Every search job records its SPL, plan, SQL, timing per stage, rows per stage, and errors to `index=_audit` and to the job detail page (an "inspect job" view).
- `support-bundle` collects `doctor` output, recent `_internal`, configs with secrets redacted, versions, and system facts.
- Panics and fatal errors are caught, logged with stack traces, and surfaced in the UI as a banner with a "copy bug report" button. Opt-in crash reporting only; never phone home by default.

*Status: implemented as `docs/SELF-LOGGING.md` describes: JSON engine and helper logs with request ids (the same id on the audit line and the `X-Request-Id` header), panics caught and logged with the stack, four installer-created inputs feeding `index=_internal` (engine, helper, Vector, ClickHouse, with sourcetypes for each) and `index=_audit`, searches that name no index skipping both, and a `self-logging` check in doctor and the Health page. The search record has SPL, SQL, timing, rows, errors and the per-stage figures (parse, plan, the query, each in-engine command, the field summary and the timeline), shown on the search page under Inspect; `logline support-bundle` collects doctor, the facts, the versions, the configuration and stores with every secret redacted, the journals, recent `_internal` and ClickHouse's parts and errors into one tar.gz; a caught panic raises a banner in the UI with a "Copy bug report" button (#4). Nothing phones home on its own: a bundle, a bug report or a message goes to the maintainers as a support case only when a person clicks Send on Settings, About (or the panic banner, or a failing check) or runs `logline support-bundle --send` (`docs/SELF-LOGGING.md`, "Sending a bundle"; #284).*

## 10. Security

- Secrets: one master key, generated at install, stored at `/etc/logline/master.key` mode 0400 owned by root, handed to the engine at start through systemd `LoadCredential`. Every stored secret (HEC tokens, LDAP bind password, OIDC client secrets, S3 keys, SMTP) is encrypted with it (XChaCha20-Poly1305) in SQLite. Secrets never appear in logs, API responses, or support bundles; a redaction layer sits in the logger.
  - *Status: built (#8), with two changes: the key is root:logline 0440, not 0400, because the CLI runs as the logline user and needs it too (the engine still gets its copy through LoadCredential); and the stored secrets are the ClickHouse passwords, HEC tokens, OIDC client secrets and LDAP bind passwords in the JSON files and engine.env, there being no SQLite. Vector's secrets.json stays a clear working copy. See `docs/INSTALL.md` "The master key".*
- Passwords: argon2id. Local accounts exist for break-glass and initial setup only; encourage SSO.
- TLS everywhere external. Local CA generated at install, with a clearly documented way to install the CA on clients, or ACME for public hosts. Internal ClickHouse traffic is loopback only.
- Outbound: one setting for every call the engine and its commands make to the outside, the environment's proxy (the default), a manual one or none, with a no_proxy list and extra trusted CAs; internal traffic never proxied. *Status: built (#404): `internal/egress` gives every outbound HTTP client by purpose, `egress.json` in the state store with the password sealed, a test that names a TLS-inspecting proxy's issuer, the destinations list, `logline egress`; SMTP, LDAP, SFTP and SSH stay direct. The domain allow-list (off, monitor, enforce; a save that would block a configured destination needs it named) and the cold tier's bucket through ClickHouse's own proxy and a combined CA file are built (#405). See `docs/OUTBOUND.md`.*
- Encryption at rest: optional ClickHouse encrypted disk (AES-256), key derived from the master key. SQLite via SQLCipher or file-level encryption. Off by default on first release, on by a flag, documented.
- API tokens: hashed at rest, scoped, expiring, revocable, shown once.
- Audit log of every login, token use, config change, service control action, search run, and data export, in `index=_audit`, non-deletable from the UI.
- RBAC: roles with capabilities (admin, power, user, read-only per index). Index-level access control enforced in the planner, not the UI, so the API cannot bypass it. *Status: built (#35): a flat list of capabilities, the four built-in roles and custom ones, index lists per role or per account put into the base WHERE of every query, a Roles page, the SSO group mapping stored for #7; see `docs/AUTH.md`.*
- Web: CSRF tokens, strict CSP, secure cookies, login rate limiting and lockout, no inline scripts, dependency pinning.
- Who may connect: allow and deny lists by address, network and DNS name per listener, enforced in Logline's own listeners and in the configuration it writes for Vector, never in the host's firewall. *Status: the core is built (#401, part of #400): one cluster-wide document in the state store with the scopes all, ui, agents and input:<id>; off, monitor and enforce; enforced on the main listener (the UI, the API and the agent API, judged after the trusted proxies) and the HEC inputs, a denied peer closed before TLS; a TLS minimum and, on HEC, a connection limit; the caller's own address checked on every change, a three-minute trial for the UI's rules that reverts on every engine without a confirm, loopback always allowed, `logline firewall disable` and `LOGLINE_FIREWALL=off` as break-glass; peers per node, a preview, rate-limited refusal lines, counts in `_metrics`, Health checks; see `docs/FIREWALL.md`. Vector's inputs are built too (#402): the rules of the syslog, tcp, udp and http inputs go into Vector's configuration with the inputs (permitted origins on TCP listeners, a custom authorization on http, a drop stage on UDP, connection limits), applied with them and followed by every node. The page (#403) follows.*
- Services run unprivileged with systemd hardening. The only root code is `logline-helper` with its action allowlist.
- Supply chain: reproducible builds, signed releases (cosign), SBOM published with each release, pinned and checksum-verified ClickHouse and Vector downloads.

## 11. SSO and identity

- **OIDC** covers Okta and Microsoft Entra. One implementation, two presets with the right discovery URLs and claim names. Library: `coreos/go-oidc`. PKCE, state and nonce checks, group claims to roles mapping, just-in-time user provisioning.
- **LDAP / Active Directory**: `go-ldap`. Bind-as-service-account search then user bind, or direct bind with a DN template. StartTLS or LDAPS, CA pinning. Group membership (including nested groups via Active Directory's `LDAP_MATCHING_RULE_IN_CHAIN`) mapped to roles.
- **SAML** later if someone needs it; most Okta and Entra tenants are fine with OIDC. *Status: built (#101) without a library: SP-initiated Web Browser SSO, the XML signature verified in `internal/sso` against pinned certificates, presets for Okta and Entra, verified against a SimpleSAMLphp identity provider; see `docs/AUTH.md` "SSO sign-in".*
- Mapping rules: `group -> role` with a default role for unmapped users, and an option to deny unmapped users. Test button in the UI that performs a real bind or discovery fetch and shows the result.
- Sessions: server-side, revocable, idle and absolute timeouts. Local admin always works even if the IdP is down.
- *Status: OIDC (presets for Okta, Entra and any issuer) and LDAP (Active Directory with nested groups, OpenLDAP) are built (#7), with just-in-time accounts, the group mapping applied at every sign-in, a test per provider and a real sign-in try; see `docs/AUTH.md` "SSO sign-in". SAML followed (#101); the secrets are under the master key (#8).*

## 12. Vulnerability management

Two different things hide under this phrase. Scope them separately.

### 12.1 Vulnerabilities in the platform itself (phase one)

- Each release ships an SBOM (CycloneDX) for the engine, plus the pinned versions of ClickHouse and Vector.
- The engine checks its SBOM and component versions against OSV.dev (and the GitHub Advisory Database) on a schedule, offline-tolerant, with the feed cached. No telemetry about the install is sent beyond package names and versions; document exactly what is sent and provide an air-gapped manual import.
- A Vulnerabilities page lists findings: component, CVE, CVSS, exploitability where known (EPSS, CISA KEV flag), fixed-in version, and one of three actions per finding:
  - **Patch**: if a release containing the fix is available, one click runs `upgrade` for that component.
  - **Accept risk**: requires a justification, an owner, and an expiry date; shows up again when it expires; appears in the audit log and in `doctor` output as a warning, never silently hidden.
  - **Mitigate**: record a compensating control with the same metadata.
- A risk summary: counts by severity, oldest unaddressed, accepted-risk register, and a plain-language "what this means" paragraph per finding generated from the advisory data.

### 12.2 Vulnerabilities in the user's environment (phase two)

Ingest scanner output (Greenbone/OpenVAS, Trivy, Grype, Nessus, Qualys) as CIM Vulnerabilities data model events, then provide the same page over that data: per asset, per CVE, status tracking, accept-risk register. This is a SIEM feature and should be built as an app on top of the platform once the platform is solid, not inside it.

## 13. Things not yet in the list that need decisions

- **Project license.** Apache-2.0 or MIT keeps it adoptable. AGPL prevents a cloud vendor from reselling it but scares contributors and makes the Teragrep grammar unusable anyway. Recommendation: Apache-2.0.
  *Decided otherwise on 2026-11-09: Logline became licensed software under its own agreement, with a license-key mechanism, and stayed so from 1.1.0 to 1.8.x. Superseded in 1.9.0: Logline is open source under Apache-2.0 (section 16).*
- **Name.** *Settled: Logline; the name and logo are trademarks, used as [TRADEMARKS.md](TRADEMARKS.md) says.*
- **Agent story.** Ship a documented Vector config generator ("add a host" wizard produces a ready `vector.yaml` and install one-liner for Linux and Windows). Windows Event Log needs an agent that speaks HEC; Vector has no Windows event log source, so recommend Fluent Bit or winlogbeat-style agents there and document it.
  *Decided otherwise (#118, 2026-11-10): Logline has its own collection agent, `logline-agent`, for Linux, Windows and macOS. It reads files, the journal and the Windows event logs, is configured from the engine's Agents page through groups, downloaded from there, and upgraded by the engine ([docs/AGENT.md](docs/AGENT.md), decisions in [docs/decisions/AGENT.md](docs/decisions/AGENT.md)). Vector and Fluent Bit still send to the HEC and syslog inputs as before.*
- **Backpressure and durability.** Vector disk buffers on, sized in the installer, so a ClickHouse restart drops nothing. Dead-letter index for events that fail parsing rather than silently dropping them.
- **Timestamps and time zones.** The number one source of wrong search results. Per-sourcetype timezone, per-input default, and a "future event" / "too old" guard that routes to the dead-letter index with a reason.
- **Multiline and line breaking.** Stack traces. Solve in the sourcetype workbench with explicit rules and tests.
- **Search concurrency and quotas.** Per-user concurrent search limits, job TTL, result size caps, query timeout, memory limits in ClickHouse per query. Otherwise one bad search takes the host down.
  *Status: built as `docs/SEARCH-LIMITS.md` describes (#12): searches run as a ClickHouse account whose profile bounds time, memory, rows and bytes read, result size and threads, pinned by constraints; every search has a query id the engine kills on timeout, cancel or a client that went away; a global and per-account cap on running searches answers 429 with `Retry-After`; results tables are capped in rows and bytes. All derived from host RAM by the tuning function, with overrides in `engine.local.env`. The search jobs API (`docs/JOBS.md`, `/api/v1/jobs`) queues searches under the same caps in submission order, keeps results for a TTL and is described in OpenAPI 3.1 at `/api/v1/openapi.json`; it is the native API; a Splunk-shaped jobs endpoint is not planned. The search page runs its searches as jobs, with the queue position or the progress from `system.processes` and a Cancel while one runs, the rows read in pages, and the Jobs page listing every job (#89). Finished jobs are kept in ClickHouse and outlive the engine (#134), and a done one is shared by link, kept a week from the share (#358); `logline tune` applies changed limits (#135). Quotas over an hour per role and account, counted from ClickHouse's query log, and a queue that shares slots between accounts (#135).*
- **Dashboards.** Even minimal dashboards (saved search panels on a grid) matter a lot to the people who love Splunk. Phase 1b.
  *Status: built in phase 1 as `docs/DASHBOARDS.md` describes: base searches defined once and extended by panels, a 12-column grid of draggable, resizable panels drawn with ECharts (pie, bar, line, area, table, gauge, single value), a panel editor with a live preview, a server-side JSON store with validation and a version check on save, audited. Inputs (text boxes and dropdowns, fixed or fed by a search) feed `$tokens$` into the searches, a click on a chart can set one, and a dashboard exports and imports as JSON. Panels that share a base over the same range run it once as a search job and slice its result in the engine (`POST /api/v1/jobs/{id}/search`); a panel alone on its base, one whose commands cannot run in the engine, or the panels of a raw-events base the event cap cut, run their own search. Then the Dashboards page (#32): four built-in self-monitoring dashboards shipped in the binary, read-only with Clone to edit, and the tenant's with layout thumbnails, tags and favorites. Private dashboards behind `dashboards.share` (#103); multi-select and time-range inputs (#104); a base's job kept between the runs that cannot change its result (#105). Not yet: more visualizations.*
- **Export.** CSV, JSON, Parquet from any search result. Scheduled exports to S3.
- **Data deletion.** Per-index purge, and a GDPR-style targeted delete via ClickHouse lightweight deletes, audited.
- **Field sidebar performance.** Splunk's sidebar shows top values for every field. Compute over a sample, not the full result, and say so.
- **Upgrade safety for ClickHouse schema.** Versioned migrations with a dry-run.
- **Documentation and a demo dataset** shipped in the binary, so `logline demo` loads sample data and the first search works in under a minute.
- **Resource-limited mode** for a 2 GB host: smaller ClickHouse caches, lower concurrency, documented.
- **Time-series metrics beyond host health.** Users will want `mstats`-like metrics search eventually. `index=_metrics` is events for now; a typed metrics table, when one comes, should be designed so that is possible.

## 14. Phases

1. **Phase 0, spike (weeks):** SPL parser and planner for `search | stats | sort | head | timechart` over a hand-loaded ClickHouse table. Prove the pushdown split and the fidelity test harness. No UI, CLI only. *Done 2026-11-05.*
2. **Phase 1, usable:** installer, Vector-managed inputs for syslog/HEC/HTTP/file, starter sourcetypes with CIM mapping, phase-one command set, web UI with timeline and field sidebar, local auth, health page, `doctor`, self-logging, backups. *In progress: Vector-managed inputs and starter sourcetypes landed first (CLI), then the search web UI and JSON API (timeline, field sidebar, events, tables, charts), then local auth (argon2id, sessions, scoped API tokens, lockout, audit log, forced first-login password change; see `docs/AUTH.md`), then the installer with `doctor`, `service` and `uninstall`, verified end to end on an Ubuntu 24.04 systemd host (see `docs/INSTALL.md`), then the Health page with service control through the root helper (see `docs/HEALTH.md`). Then self-logging: structured engine logs with request ids, the platform's own logs and audit trail in `index=_internal` and `index=_audit` (see `docs/SELF-LOGGING.md`). Then backups: `logline backup | restore` with a nightly timer, retention, a freshness check and a tested restore (see `docs/BACKUP.md`). Then dashboards, pulled forward from phase 1b (see `docs/DASHBOARDS.md`). Still to come in phase one: the rest of the command set.*
3. **Phase 1b:** `transaction`, `join`, subsearches, saved searches and alerts, lookups, OIDC and LDAP, RBAC, platform vulnerability page, service control from UI. *RBAC is in (`docs/AUTH.md`); OIDC and LDAP are in and apply its group mapping; saved searches and alerts are in (`docs/ALERTS.md`); lookups, `join`, `append` and subsearches are in (`docs/LOOKUPS.md`). `transaction` is in (`docs/TRANSACTION.md`, #119). The platform vulnerability page is in (`docs/VULNERABILITIES.md`, #316, 2026-11-17).*
4. **Phase 2:** cold storage tiering, environment vulnerability management on CIM data, Sigma rule runner, metrics search, `.deb` packaging, encrypted-at-rest by default. *The cold tier was built 2026-11-10 (#124); `.deb` packaging is in (`cmd/mkdeb`); `index=_metrics` is in (`docs/HEALTH.md`), a metrics search command is not. The Sigma rule runner was built 2026-11-17 (#317, the Detections page, `docs/DETECTIONS.md`): rules converted in-house to searches over the CIM fields, each enabled rule a scheduled alert; correlation rules (counts over a time window) and suppression windows followed (#382). The rest is not started.*
5. **Phase 3, beyond one host (section 3.3):** backups off the host and incremental (#123), the stateless engine (#125), search indexes for long ranges (#126), the measured ceiling (#127), then replicas (#128) and shards (#129). One host stays the default throughout. *Built 2026-11-10 and 11: backup targets off the host (#123; incremental backups are not), the state store and the stateless engine (#125, `docs/STORE.md`), the skip indexes (#126), the measured ceiling and the sizing table (#127, `docs/BENCH.md`), replicas and failover (#128), shards, ingest nodes and rebalance (#129); `docs/CLUSTER.md` describes the cluster. Upgrading a cluster was written and run for 1.2.0 (#240) and `logline upgrade` checks its order and refusals since 1.3.0 (#295). Not yet: incremental backups, and removing a node (#318).*

## 15. Open questions for the owner

1. *Settled: no differential testing against Splunk.* No Splunk software is installed, run or inspected for development or testing. Expected results come from public documentation, paraphrased, and our own reasoning, and uncertain semantics are flagged in pull requests.
2. Go is the recommendation. Is that acceptable given your current Python and TypeScript stack, or should the engine be Python with the hot paths later rewritten? (Recommendation stays Go.)
3. Target first users: just you, a homelab crowd, or small businesses? It decides how much the installer must handle (ACME, SMTP, proxies).
4. *Settled: the native API ([docs/JOBS.md](docs/JOBS.md)) is Logline's API; a Splunk-shaped REST API is not planned.*

## 16. Licensing and distribution

Logline is open source under the Apache License 2.0 since 1.9.0
(`LICENSE`, `NOTICE`, [TRADEMARKS.md](TRADEMARKS.md),
[docs/LICENSING.md](docs/LICENSING.md)). The source is public at
[github.com/Wimanaconda/logline](https://github.com/Wimanaconda/logline),
where development continues in the open; the Go module path is the same
as before. Anyone may use, change, share and host the code; the Logline
name and logo are trademarks, and a changed version takes a name of its
own.

- **No license.** There is no license key, agreement, check-in, beacon,
  grace period or limited mode: every feature works on every host. The
  `logline license` commands, `--accept-license`, `install --license`,
  `serve --license` and `--license-server`, the `/api/license*`
  endpoints and the `license` status objects stay through 1.x as shims
  that change nothing, and go in 2.0
  ([docs/VERSIONING.md](docs/VERSIONING.md), "Deprecated in 1.9.0").
- **What the engine sends.** The update check (a `GET` of the public
  release manifest every twelve hours, which can be turned off), support
  cases when someone sends one (proven by claim codes, naming no
  license and no host) and the app library when someone opens it;
  nothing else ([docs/LICENSING.md](docs/LICENSING.md), "What Logline
  sends").
- **Distribution.** The packages and binaries are served from
  logline.cloud to anyone, and each release's manifest is signed with
  the offline release key ([docs/VERSIONING.md](docs/VERSIONING.md),
  "The release key"). The online issuer key (`internal/signing`) signs
  the library's app envelopes, and signed release manifests up to 1.6.0.
- **Hosts on 1.8 and older** keep checking in until they upgrade;
  logline.cloud answers every 1.x license with a lease to 31 December
  2036 and keeps nothing they send.

*History: decided 2026-11-09 and built in 1.1.0
(#149), Logline was
licensed, closed-source software from 1.1.0 to 1.8.x: a signed license
file, a daily check-in for a fourteen-day lease, and a limited mode that
refused search without one. Agreement 2.0 made it free to use in 1.3.0
(#282), with
self-service keys, a daily health beacon (#283), the License page (#274)
and the recorded acceptance of the agreement (#313). 1.9.0 removed all
of it and published the source under Apache-2.0.*
