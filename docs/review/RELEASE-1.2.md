# Release 1.2.0: the promise check

Step 1 of the 1.2.0 plan ([TODO.md](../../TODO.md), "Release 1.2.0",
#234): `v1.1.0..main`
(at `9b6cb47`, 2026-11-11) read against
[VERSIONING.md](../VERSIONING.md), "What the promise covers". The draft
of the release notes (step 6) is at the end of this file.

## The result

Nothing the promise covers was removed or renamed. Two things break it
all the same and want a fix before the tag (P1, P2), one is a choice for
the owner (P3), and seventeen behaviours changed and belong in the notes
(C1 to C17). Nothing is deprecated.

| | What | Proposed |
|---|---|---|
| **P1** | `GET /api/v1/jobs/{id}/results?format=csv` no longer pages: `offset` and `count` are ignored and every row is streamed | put it back: page when either is given, stream when neither is |
| **P2** | A retention of 18,251 to 36,500 days stored by 1.1.0 is still read and applied by 1.2.0, and blocks every later policy change | read a stored value over the maximum as forever, and say so in `doctor` and `upgrade --check` |
| **P3** | Restoring a 1.1.0 archive leaves the events table with 1.1.0's index and no codecs until the installer runs again | have `restore` run the schema step itself, or say it in the notes |

What this check could not do is run anything on a host. Whether a 1.1.0
archive restores is read from the code here (it should, see "The backup
format"); the rehearsal in step 2 is what proves it.

## How it was checked

Both trees were checked out side by side and compared mechanically, then
every deleted line outside the tests (about 1,000 in Go, 1,800 with the
docs) was read.

| Covered by the promise | Compared | 1.1.0 | main | Removed |
|---|---|---|---|---|
| The events table | `internal/schema`: columns, types, partition and ordering key | 8 columns | the same 8 | none; the skip indexes and codecs changed (C1) |
| `_audit` events | event names passed to the audit log | 56 | 83 | none |
| `_metrics` fields | the collector's field names | | | none |
| HTTP API: paths and methods | routes registered | 111 | 156 | none |
| HTTP API: who may call | the guard on each route present in both | 102 | 102 | none changed |
| HTTP API: shapes | JSON field names per source file, the keys of map responses, `openapi.json` | 985 | 1,709 | none; one behaviour behind a parameter (P1) |
| Capabilities and roles | names, the built-in roles' sets | 21 | 24 | none; `power` gains `agents.read` |
| Command line | subcommands, flag definitions | 190 flags | 249 | none (`bench load --hec` became repeatable) |
| `engine.env` variables | `LOGLINE_*` names read | 47 | 58 | none |
| Files | file names written under the data directory and `/etc/logline`, `internal/install/layout.go` | 121 | 182 | none; the layout and the pinned ClickHouse and Vector are untouched |
| Backup archive | `FormatVersion`, the manifest | 1 | 1 | none; `node`, `cluster`, `shard`, `replicated` added |
| The SPL dialect | the corpus cases that existed in 1.1.0 | | | 2 results changed, both the order of ties under `sort` (C2); 14 plans changed (the SQL is not covered) |
| The generated Vector configuration | `testdata/vector/vector.yaml` | | | lines added only (C6) |

No file was deleted or renamed between the two tags.

## To fix before the tag

### P1. CSV job results no longer page

1.1.0's [JOBS.md](../JOBS.md) said of `GET /api/v1/jobs/{id}/results`:
"`offset` and `count` paging the rows ... `format=csv` returns the page as
a CSV file". In 1.1.0 the handler cut the page first and then wrote it as
CSV. On main `format=csv` (and the new `format=ndjson`) is handled before
the paging and streams every row (`internal/server/jobs.go`,
`handleJobResults` and `streamResults`). A script that fetched a large
result as CSV a page at a time now gets the whole result for every page
it asks for.

This is a documented request shape that changed its meaning, so it is a
break in a minor release.

Proposed: put it back. With `offset` or `count` in the request,
`format=csv` and `format=ndjson` write that page; with neither they
stream every row, which is what 1.1.0 did too when neither was given
(`count` 0 meant all). Both behaviours are then true to their docs, and
JOBS.md says "streams every row unless `offset` or `count` asks for a
page". A small change with a test; it can be its own pull request.

### P2. A retention over the new maximum, stored by 1.1.0

#155 lowered `MaxDays` from 36,500 to 18,250, because the table's TTL
wraps past 2106 and a larger value expires an index at once. The check is
in `Policy.Validate`, which runs when a policy is written. It does not
run when the stored policy is read (`retention.Read`), and nothing in the
upgrade looks at the stored one. So on a host upgraded from 1.1.0 with,
say, `"indexes": {"audit": 36500}` in `retention.json`:

- the value is still applied as it is. For 36,500 days that is the bug
  #155 fixed, still live for that host: the index's events are expired
  at the next merge;
- every later change to the policy (`PUT /api/retention`,
  `logline retention set` for any index, a rule, the hot window) is
  refused, because the whole policy is validated and the old value fails,
  until someone lowers it. The message names the index, so it is
  findable, but a change to `web` failing over `audit` is a surprise;
- a restore of a 1.1.0 archive brings the value back.

Values of 18,251 to about 29,000 days worked in 1.1.0 (they stay short of
2106 for events of today), so for those hosts this is a setting 1.1.0
accepted that 1.2.0 refuses to keep.

Proposed: when a stored policy is read, a number of days over `MaxDays`
is read as 0, forever. That is what an operator who wrote "100 years"
meant, it never deletes anything, and it lets the next write succeed.
`doctor`'s retention check and `upgrade --check` name the indexes it
applies to, and the notes say it under *Changed*. The other choice is to
clamp to 18,250, which silently turns "keep forever" into a deletion
fifty years out; forever is the safer reading.

## For the owner to choose

### P3. A restored 1.1.0 archive keeps 1.1.0's index definitions

On a single host `restore` creates the scratch table from the definition
in the backup and exchanges it with the live one
(`internal/install/restore.go`, `stageClickHouse`). A 1.1.0 archive's
table has `raw_tokens` over `_raw` and no `raw_ngrams` or codecs. The
schema step that brings a table to this version
(`schema.Reconcile`) is only called by the installer, so after the
restore the table is as 1.1.0 made it. Searches are correct: the 1.2.0
planner's `hasToken(lower(_raw), ...)` simply finds no index to use, and
long ranges are as slow as they were on 1.1.0. `doctor` runs at the end
of a restore and its `events schema` check warns, with the fix
(`sudo logline install`).

So the promise ("a backup from any 1.x restores on any later 1.x") holds,
with a warning and a second command. Options:

- **`restore` runs the schema step after the swap** and says the index
  build runs in the background. One command, and the same code the
  installer runs. Recommended.
- **Leave it and say it** in BACKUP.md and the notes: after restoring an
  archive from before 1.2.0, run `sudo logline install`.

## Changed behaviours, for the notes

Each is written as the line the notes could carry. None is a removal.

**Upgrading**

- **C1.** The upgrade changes the events table's skip indexes:
  `raw_tokens` is rebuilt over `lower(_raw)` and `raw_ngrams` is new, and
  `_time` and `_indextime` get a `Delta, ZSTD` codec. The index build is
  a background mutation over every stored event; it costs CPU and disk
  for a while (189 s for 298 million events on the 16-core test host),
  searches are correct meanwhile and use the indexes once it is done, and
  `logline doctor` shows it under `events schema`. The codecs apply to
  parts as they are merged. After `upgrade --rollback` the table keeps
  the new indexes, which 1.1.0 does not use and is not harmed by.
- **C7.** Finished jobs are kept in ClickHouse: the engine makes two
  tables beside the events table, `jobs` and `job_rows`, when it starts.
- **C10.** Two built-in alerts are added, the disk fill forecast and
  slower searches, and an upgraded engine gets them once, as the others
  were seeded. Disable or delete them on the Saved searches page.
- **C11.** Every search of the search account together is now bounded by
  ClickHouse's `max_memory_usage_for_user`: half of ClickHouse's memory,
  never under one search's (`LOGLINE_SEARCH_MAX_MEMORY_ALL`). Until now
  only the server-wide limit held them. Several heavy searches at once
  that fitted on 1.1.0 can now fail with a memory error where before
  they slowed the host; raise the variable in `engine.local.env` and run
  `logline tune`.
- **C16.** The search account is granted `REMOTE` in `users.xml`, which a
  cluster's searches need; on one host it changes nothing.

**Changed**

- **C3.** `timechart` and `bin` spans of a day or longer start at
  midnight in the search's time zone (`tz`), not UTC midnight. This
  closes a difference COMPATIBILITY.md listed. A search with `tz` set
  and `span=1d` gives different buckets than on 1.1.0; without `tz`
  nothing changes.
- **C4.** A search term on a multivalue field matches when one of its
  values does; `!=` matches when it has values and none is equal.
- **C7.** A finished job outlives the engine: after a restart
  `GET /api/v1/jobs` lists it and its results are read back, with
  `"kept": true`. A done job whose rows have expired stays listed for
  seven days and answers its results with 410, kind `expired`. In 1.1.0
  a restart emptied the list and the id answered 404.
- **C8.** When a slot frees, it goes to the waiting job whose account
  runs the fewest searches, the oldest among equals; 1.1.0 started jobs
  in submission order.
- **C9.** A schedule that was due while the engine was down runs once
  when it is back, for its newest missed minute. An alert can therefore
  fire, and a report be mailed, just after a restart; 1.1.0 waited for
  the next time.
- **C12.** `logline spl run` takes one of a host-wide set of slots (as
  many as an admin may run in the engine). With all taken it waits up to
  a minute, then fails. A script that starts more searches than that at
  once now queues.
- **C13.** The longest retention is 18,250 days (50 years), not 36,500;
  `PUT /api/retention` and `logline retention set` refuse more (see P2
  for a value already stored).
- **C14.** Lookups are in the configuration history: each lookup's
  definition, and its rows when the table is 1 MiB or less. On a host
  with a mirror configured, those rows are pushed to the mirror from the
  first commit after the upgrade. An operator whose lookups hold data
  that should not leave the host needs to know before upgrading.
- **C15.** `logline retention list` and `logline storage list` print
  more columns (the hot window, rules, exports; tiers). Their `--json`
  output only gained fields.
- **C17.** The built-in `power` role gains `agents.read`.

**Fixed**

- **C2.** `sort` is stable: results that tie keep the order they came in
  (#170). `sort N` and `head` after a sort can keep a different one of
  several tied rows than 1.1.0 did.
- **C5.** A free-text term with an underscore (`error_code`) matches as a
  substring of the event; 1.1.0 compiled it as a single token, which
  ClickHouse's tokenizer splits at the underscore. A term with letters
  beyond ASCII folds case over the whole of Unicode. (The 1.1.0
  behaviour of an underscore term is read from the code, not run; the
  rehearsal host can confirm it with one search.)
- **C6.** Each event of a HEC batch is read on its own: one that leaves
  out its host, index, source, sourcetype or time no longer takes the
  value of the event before it in the same request (#196). A HEC
  event's `fields` object becomes the event's fields, searchable like
  the ones a sourcetype extracts; 1.1.0 did not keep them, so events
  from a sender that sets `fields` gain fields from the upgrade on.
- #155 (C13), #168 (the Windows state rename), #184 (a lookup on one
  cluster node), #198, as the plan lists them.

## What the promise holds for, item by item

- **The events table.** The eight columns, their types, the partition by
  day and the ordering key are as in 1.1.0. Only the two skip indexes and
  three codecs differ, and the installer brings an existing table to
  them (C1). `_audit` gained event names and `_metrics` fields; none
  went.
- **The SPL dialect.** Every corpus case of 1.1.0 gives the same result
  but for tie order (C2). What COMPATIBILITY.md says of existing commands
  changed in four places, all listed above (C2 to C5); the rest of its
  diff is additions (`join`'s and `append`'s options, `appendcols`,
  `appendpipe`, `union`, `multisearch`, `selfjoin`, `transaction`,
  subsearches in `eval` and `where`, `inputlookup` and `outputlookup`
  options, macros).
- **The HTTP API.** No path, method, guard or response field went. The
  documented shapes that changed their meaning are the CSV paging (P1),
  the jobs list and its 410 (C7) and the retention maximum (C13).
  `GET /api/lookups/{name}` still answers the first 100 rows by default
  and `?download=1` the CSV; `PUT /api/lookups/{name}` takes the bodies
  it took.
- **The command line.** No subcommand or flag went; C12 and C15 are the
  behaviours a script could notice.
- **The files.** Every document of 1.1.0 is still read under its name
  with its fields. A single host stays on the files backend
  (`LOGLINE_STORE` unset means files); only `logline cluster init` moves
  state into ClickHouse. `retention.json` gained `hot_days`, `hot`,
  `rules` and `export`; P2 is its one catch.
- **The backup format.** Format 1, read by the same check. The manifest
  gained optional fields a 1.1.0 archive does not have and 1.2.0 reads as
  a single host's. Encryption is of the copies at the backup target and
  is off until a passphrase is set, so a 1.1.0 archive and a 1.2.0
  archive on the host's own disk are the same format. From the code, a
  1.1.0 archive restores (P3 is what it leaves behind).
- **Upgrades, the layout, the service names.** `layout.go` is unchanged:
  the same paths, units, users and pinned versions.

## For the rehearsal (step 2)

Things only a host shows, to add to the owner's run:

1. Restore a 1.1.0 archive on the upgraded host: it restores, `doctor`
   warns under `events schema` (P3), and a re-run of the installer
   clears it.
2. Before upgrading, set an index to 20,000 days on 1.1.0; after the
   upgrade, change another index's retention (P2: it is refused on main
   as it stands).
3. On 1.1.0, run a search for a term with an underscore, and the same on
   1.2.0 (C5).
4. Fetch a job's results with `format=csv&offset=0&count=10` on both
   (P1).
5. With a configuration mirror set, upload a small lookup and see what
   reaches the mirror (C14).
6. Stop the engine across a scheduled alert's minute and start it: one
   run, for the missed minute (C9).

## The release notes (draft)

Step 6 of the plan, in the sections and the voice of the 1.1.0 release.
The text between the two rules is the draft; links point at the `v1.2.0`
tag, which does not exist yet.

The owner answered every open question on 2026-11-15 (the comments on
#237 to #246). The draft follows those answers:

- **P1 and P2** are fixed before the tag (#242, #243): the CSV paging
  line stays under *Added*, the retention line under *Upgrading*.
- **P3:** `restore` brings a restored table to this version's schema
  itself (#247), so *Upgrading* no longer tells the operator to run the
  installer after a restore.
- **C14:** a line under *Upgrading*, no opt-in, naming the lookups whose
  rows reach the mirror (file lookups of 1 MiB or less), so an operator
  can move a sensitive table first.
- **Fixed** leaves out #168, #184 and #198, which fix things 1.1.0 did
  not have.
- **Upgrading a cluster** ships unmarked: the lab run of 2026-11-15
  followed CLUSTER.md as written (D234-10; the results are in its "Tried
  on the test containers: an upgrade"). The *Upgrading* line below says
  the procedure is there and `upgrade` does not check a cluster yet.
- **F1 to F3** are fixed in 1.2.0 (#253, #254, #255; issues #248 to
  #250); F4 and F5 wait for 1.2.1 (#251, #252) and are not in the notes.
- The macOS collection agent has not been run on a Mac; the draft says
  so where it lists the agents.
- Every line below depends on its pull request merging before the tag.
  Drop a line whose pull request does not.

---

Logline 1.2.0 takes one host further and goes past one host: a cold
tier for older events, skip indexes that make searches over long ranges
fast, a measured ceiling for one host, and a cluster of replicas, shards
and ingest nodes for when one host is not enough. It adds collection
agents, connectors to cloud and SaaS APIs, the rest of `join`, `append`
and subsearches, `transaction`, lookups with definitions, and macros.
One host stays the default, and nothing a 1.1.0 host does was removed.

## Upgrading

`sudo ./logline upgrade` with the new binary moves a 1.0.0 or 1.1.0 host
to this release, with a backup first and `upgrade --rollback` as the way
back ([docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/INSTALL.md), "Upgrading"). The pinned ClickHouse and Vector
are the same as in 1.1.0, so only the engine moves. What is different
this time:

- **The events table gets new skip indexes, built in the background.**
  The upgrade rebuilds the token index over lower-cased events, adds an
  n-gram index, and sets codecs on the two time columns. ClickHouse
  builds the indexes over every stored event as a background mutation,
  which costs CPU and disk for a while (189 seconds for 298 million
  events on a 16-core test host). Searches are correct meanwhile and
  use the indexes once the build is done; `logline doctor` shows it
  under `events schema`. After `upgrade --rollback` the table keeps the
  new indexes, which 1.1.0 does not use and is not harmed by.
- **A backup from before 1.2.0 restores on this release.** `logline
  restore` brings the restored table to this version's indexes and
  codecs itself, with the index build running in the background, as
  after the upgrade (#247). The archive also brings back that release's
  `/etc/logline`, so the ClickHouse search profile in `users.xml` and
  the limits in `engine.env` are the older release's until `sudo logline
  tune` is run; `logline doctor` says so under `search limits`.
- **Lookups join the configuration history.** Each lookup's definition
  is committed there, and so are the rows of every file lookup of 1 MiB
  or less. If the history is mirrored to a remote, those rows are pushed
  to it from the first change after the upgrade: move a sensitive table
  out of the lookups, or shrink it below the cut, before upgrading ([docs/CONFIG-HISTORY.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/CONFIG-HISTORY.md)).
- **Every search together has a memory bound.** The search account is
  held to half of ClickHouse's memory across all its running searches
  (`LOGLINE_SEARCH_MAX_MEMORY_ALL`). Several heavy searches at once that
  fitted before can now fail with a memory error; raise the variable in
  `engine.local.env` and run `sudo logline tune`
  ([docs/SEARCH-LIMITS.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/SEARCH-LIMITS.md)).
- **Two built-in alerts are added**, the disk fill forecast and slower
  searches, and an upgraded engine gets them once. Disable or delete
  them on the Saved searches page.
- **Finished jobs are kept in ClickHouse**, in two small tables the
  engine makes beside the events table when it starts.
- **A retention of more than 18,250 days** (50 years) set on 1.1.0 is
  read as "forever" from this release; `upgrade --check` and `doctor`
  name the indexes.
- **Clusters.** No 1.1.0 host is a cluster. For the releases after this
  one, [docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/CLUSTER.md), "Upgrading a cluster", has the procedure: one
  node at a time, in a fixed order, with the configuration left alone
  meanwhile. `logline upgrade` does not check the other nodes yet, and a
  witness is upgraded by hand.

## Added

**Scale**

- A cold tier: events past a hot window move to a bucket or a mounted
  volume and stay searchable (`logline storage add-tier`,
  [docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/INSTALL.md), "A cold tier").
- Skip indexes and search terms compiled to use them, for searches over
  long ranges, and `logline bench search` to measure them
  ([docs/BENCH.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/BENCH.md)).
- The measured ceiling of one host and a sizing table ([docs/BENCH.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/BENCH.md),
  [docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/INSTALL.md)).
- A cluster: a second data node with replicated events and state, a
  witness, failover of searches and of the leader's duties; shards;
  ingest nodes that take events in and hold none; `cluster rebalance`.
  `logline cluster init|bundle|join|add-shard|rebalance|status`, the
  Cluster page and `GET /api/cluster` ([docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/CLUSTER.md)).
- The state store: on a cluster the engine's documents live in
  ClickHouse and the engines share them; one host keeps its files
  ([docs/STORE.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/STORE.md)).
- Encrypted copies at the backup target, with a passphrase kept apart
  from the master key ([docs/BACKUP.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/BACKUP.md)).

**Search**

- `join` with `max`, `usetime` and `earlier`; `append` with `maxout`
  and `maxtime`; `appendcols`, `appendpipe`, `union`, `multisearch`,
  `selfjoin`; `format`'s options; subsearches in `eval` and `where`
  ([docs/COMPATIBILITY.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/COMPATIBILITY.md)).
- `transaction` ([docs/TRANSACTION.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/TRANSACTION.md)).
- Lookups: definitions (case, wildcard, CIDR, several matches,
  defaults, time-based), automatic lookups per sourcetype, KV store
  lookups with a row API, lookups fetched from a URL, import and export
  as CSV and JSON, row edits, and `inputlookup` and `outputlookup`
  options ([docs/LOOKUPS.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/LOOKUPS.md)).
- Search macros, with a Macros page ([docs/SEARCH.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/SEARCH.md), "Macros").
- `logline spl run --token` searches through the engine as an account.

**Ingestion**

- Collection agents for Linux, Windows and macOS, downloaded from the
  Agents page: files, journald and the Windows event log, groups that
  say what an agent reads, enrollment keys, upgrades from the engine.
  The macOS agent has not been run on a Mac yet ([docs/AGENT.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/AGENT.md)).
- Connector inputs that poll cloud and SaaS APIs from the engine, and
  apps that bring a connector with its sourcetypes, dashboards and
  searches: Okta, the GitHub audit log, AWS CloudTrail and Google Cloud
  audit logs. `logline apps list|install|remove` ([docs/APPS.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/APPS.md)).
- A HEC event's `fields` object becomes the event's fields.
- Every event carries the input that took it in as the field `input_id`,
  and the Inputs page counts each input's events by it
  ([docs/INGESTION.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/INGESTION.md)).
- Syslog lines keep their RFC 5424 structured data as `structured_data`
  and their message id as `msgid`
  ([docs/INGESTION.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/INGESTION.md)).

**Alerts**

- Reports: a scheduled search that acts on every run, with its rows
  attached to the email as CSV.
- Throttling per field value, one firing per host or user rather than
  one per run.
- Two built-in alerts: the disk fill forecast and slower searches
  ([docs/ALERTS.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/ALERTS.md)).

**Accounts and sign-in**

- API tokens narrowed to some of their owner's capabilities, or to one
  saved search's results.
- Linking an SSO identity to a local account.
- SAML: signed requests, ECDSA signatures, encrypted assertions,
  sign-ins started at the identity provider (behind a switch), single
  logout and the artifact binding. Entra groups read from Microsoft
  Graph when a token says they did not fit ([docs/AUTH.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/AUTH.md)).

**Dashboards**

- Scatter, heatmap, map and event list panels.
- A dashboard's own time zone, inputs that belong to one panel, and a
  click that opens another dashboard.
- Sharing a private dashboard with chosen accounts and roles, folders,
  a home dashboard per account, sparklines.
- Base searches with a reuse age (`reuse_s` on the jobs API), so
  refreshes and other dashboards take a recent result.
- Downloads as PDF and SVG, reports mailed on a schedule, and a panel
  embedded by a secret link ([docs/DASHBOARDS.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/DASHBOARDS.md)).

**Retention**

- Rules that keep a sourcetype's or a host's events within an index for
  their own number of days.
- Expiring days of chosen indexes exported as Parquet to the backup
  target; `logline retention export|exports|export-get`
  ([docs/RETENTION.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/RETENTION.md)).

**Jobs and limits**

- Finished jobs kept in ClickHouse: they outlive a restart, and every
  engine of a cluster reads them.
- Job results streamed whole as CSV or as one JSON object a line
  (`format=ndjson`); with `offset` or `count`, `format=csv` returns
  that page as before ([docs/JOBS.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/JOBS.md)).
- `logline tune`, which re-sizes the limits from the host's RAM; the
  Search limits page writes them.
- Limits per account beside the role's, and quotas over an hour
  (searches started, rows read).
- ClickHouse's search latency percentiles in `index=_metrics`
  ([docs/SEARCH-LIMITS.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/SEARCH-LIMITS.md), [docs/HEALTH.md](https://github.com/Wimanaconda/logline/blob/v1.2.0/docs/HEALTH.md)).

## Changed

- `timechart` and `bin` spans of a day or longer start at midnight in
  the search's time zone (`tz`), not UTC midnight. A search with `tz`
  set and `span=1d` gives different buckets than on 1.1.0; without `tz`
  nothing changes.
- A search term on a multivalue field matches when one of its values
  does; `!=` matches when it has values and none is equal.
- After a restart, finished jobs are still listed and their results
  still read (`"kept": true`). A done job whose rows have expired stays
  listed for seven days and answers its results with 410, kind
  `expired`.
- A freed search slot goes to the waiting job whose account runs the
  fewest searches, not to the oldest job.
- A schedule that was due while the engine was down runs once when it
  is back, for its newest missed minute, so an alert can fire just
  after a restart.
- `logline spl run` takes one of a host-wide set of slots, as many as
  an admin may run in the engine, and waits up to a minute for one.
- The longest retention is 18,250 days (50 years), not 36,500.
- `logline retention list` and `logline storage list` print more
  columns; their `--json` output only gained fields.
- The built-in `power` role can see the collection agents
  (`agents.read`).
- `linux_secure` sudo lines no longer have a `src` (it was the host
  itself); `dest` is still the host.
- A sender's or a JSON event's own `input_id` field is replaced by the
  id of the input that took the event in. (An `input` object, as
  Filebeat sends, is kept.)

## Fixed

- `sort` is stable: results that tie keep the order they came in
  (#170). `sort N` and `head` after a sort can keep a different one of
  several tied rows than before.
- A retention long enough to pass the year 2106 expired its index at
  once; the maximum is now short of it (#155).
- A HEC batch: an event that leaves out its host, index, source,
  sourcetype or time no longer takes the value of the event before it
  in the same request (#196).
- A free-text term with an underscore matches as text within the
  event, and a term with letters beyond ASCII ignores case over the
  whole of Unicode.
- A HEC input removed or changed right after it was started could keep
  its port open for a moment, so starting it again failed with "address
  in use".
- **Search terms bind `OR` before the implied `AND`, as documented**
  (#248): `index=web error OR warn` is `index=web AND (error OR warn)`.
  Before, it read `(index=web AND error) OR warn` and also returned
  `warn` events from every other index. Searches that mix `OR` with
  other terms without parentheses now return fewer events: only those
  that match the terms on both sides of the `OR`'s group. Put
  parentheses where the old reading was meant.
- `stats min` and `max` over a value an `eval` made text compare as
  numbers when every value is one (#249).
- Chart tooltips on the search page and dashboards show their colour
  markers, and the browser no longer logs a security-policy error on
  every hover (#250).

## Deprecated

Nothing.

---
