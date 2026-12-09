# Release 1.3.0: the promise check and the rehearsal

The release checklist of 1.2.0 ([TODO.md](../../TODO.md), "Release
1.2.0") run for 1.3.0, issue
#314: `v1.2.0..main`
(at `3d69320`, 2026-11-16: 91 commits, pull requests #273 to #320,
and the release pull request's) read against [VERSIONING.md](../VERSIONING.md), "What the
promise covers"; the packages built as the release builds them; an
upgrade from the 1.2.0 package, a fresh install and the lab cluster's
upgrade run with them. The draft of the release notes is at the end.

## The result

Nothing the promise covers was renamed, and one thing was removed. Two
changes break the letter of the promise, both on purpose and allowed in
this minor release for the reasons below (V1, V2); one supported
behaviour changed as a fix (V3). The rehearsal found one bug, which
broke the first cluster upgrade from 1.2 and is fixed in the release
pull request (R1). Nothing is deprecated.

| | What | Decided |
|---|---|---|
| **V1** | `logline license sign --evaluation` is gone (the issuer's command; 1.2.0's LICENSING.md showed it) | allowed: see below |
| **V2** | `logline install`, `upgrade` and `cluster join` with `--yes` refuse until the license agreement is accepted, so an unattended 1.2 script stops once | allowed: see below; first under *Upgrading* in the notes |
| **V3** | an empty `timechart` bucket of `avg`, `sum`, `min`, `max` and the like reads null, not 0 (#252) | a fix, under *Fixed* with what it changes |
| **R1** | on a cluster still on 1.2, `upgrade` on the witness logged its version as recorded in Keeper and recorded nothing, so every data node's upgrade refused "the witness goes first" | fixed before the tag, with a test |

### V1. `license sign --evaluation`

`logline license sign` makes a license from Carbon Hammer LLC's private
signing key; nobody else can run it to any effect. Agreement 2.0
(#282) has no evaluation licenses, so the flag went with the clause. A
license file signed with `"evaluation": true` under agreement 1.0 is
still read (the field stays in `internal/license`), so no host loses
anything. The only caller who could notice is the issuer. Putting the
flag back would sign licenses for a grant the agreement no longer has;
the notes say it under *Changed*.

### V2. The agreement question

D313-3 (#313): `--yes` never accepts the license agreement; only
`--accept-license` or a yes at the question does. A script that runs
`sudo logline install --yes`, or `upgrade --yes` on a host that has no
acceptance record (every host installed before 1.3.0), stops with an
error that names `--accept-license`, and changes nothing. This is the
owner's decision: an acceptance has to be an act of the person
installing, and a flag that already meant "skip the confirmation" cannot
be read as agreement to a contract. It costs an unattended run one
changed line once per agreement version, the refusal says which, and
the notes put it first. The `.deb`'s postinst, the docs and the bench
script pass the flag.

### V3. `timechart` empty buckets

1.2.0 filled an empty bucket with 0 for every function in the pivot of
`timechart ... by` and in the in-process form, and with null in the SQL
form without `by`, so the same search gave different answers by shape.
#252 settled it by what a bucket with no events holds: 0 for `count`
and `dc`, since a count of nothing is zero, and null for the rest,
which have nothing to aggregate (D252-1 to D252-3).
The corpus case `exec_timechart_by` changed from 0 to null for that
reason. A dashboard that read the 0 sees a gap; `| fillnull value=0`
puts the 0 back. Under *Fixed*.

### R1. The witness's version record on a 1.2 cluster

`logline upgrade` on the witness writes the witness's versions at
`/logline/nodes/<name>` in its Keeper with keeper-client, touching the
parent and then the node. On a cluster whose data nodes all run 1.2,
nothing has made `/logline` (the membership copy of #271 is made by
1.3 engines), so the touch of `/logline/nodes` failed. keeper-client
reports a failed query on stderr with exit status 0, which the
installer did not read, so the upgrade logged "recorded" and went on.
The data nodes' `upgrade --check` then read no record for the witness
and refused every data node with "the witness goes first"; `--force`
was the only way past, and it passes the order check for every node.
The #295 lab run did not see it because its data nodes already ran 1.3
builds that had made `/logline`.

Fixed in this pull request: `keeperSet` makes every missing ancestor of
the path, and keeper-client's stderr is read (`Sys.RunStderr`), a failure
there being the query's error. Tests in
`internal/install/cluster_keeper_test.go` hold the ancestors and the
stderr lines ClickHouse 26.8's keeper-client prints. On the lab the
witness was rolled back and upgraded again with the fixed build, and A's
check then read "1.3.0: witness" and passed the order.

## How it was checked

Both tags were compared mechanically, then the removed lines outside the
tests were read.

| Covered by the promise | Compared | 1.2.0 | main | Removed |
|---|---|---|---|---|
| The events table | `internal/schema`: the DDL, partition and ordering key | 8 columns | the same 8, the same indexes and codecs | none; only how doctor names pending mutations changed (#268) |
| `_audit`, `_metrics` and other dotted names | string literals of the form `a.b` in the Go source (audit events, capabilities, metric names) | 233 | 269 | none |
| HTTP API: paths and methods | routes registered | 156 | 196 | none |
| HTTP API: shapes | JSON field names in the Go source | 813 | 910 | none (14 tags were moved, all re-added) |
| Capabilities and roles | `internal/auth/rbac.go` | | | unchanged; the new pages reuse `services.control`, `agents.write` and the rest |
| Command line | flag definitions under `cmd/` | 266 | 280 | `license sign --evaluation` (V1) |
| `engine.env` variables | `LOGLINE_*` names in the Go source | 50 | 54 | none; `LOGLINE_SUPPORT_SERVER`, `LOGLINE_APP_LIBRARY`, `LOGLINE_ACTOR` (root's, for helper jobs) and `LOGLINE_AGENT_HOME` (the agent's) added |
| Files | the state store's documents ([STORE.md](../STORE.md)), `internal/install/layout.go` | | | none; `agent-ca.json`, `agent-settings.json`, `agent-rollouts.json`, `agent-configs.json`, `agent-jobs/`, `cluster/nodes/`, `cluster/upgrade.json` and `license-acceptance.json` added; the layout, units and pinned ClickHouse 26.8.34.13 and Vector 0.61.0 untouched |
| Backup archive | `FormatVersion` | 1 | 1 | none |
| The generated Vector configuration | `testdata/vector` | | | unchanged on one host; on a cluster node the sink names the Distributed table (#270) |
| The sourcetype library | `internal/ingest/library` | | | entries added only (`google:workspace`, `cloudflare:audit`, `m365:audit`, `duo:admin`) |
| The SPL dialect | the 167 corpus cases of 1.2.0, and COMPATIBILITY.md's removed lines | 167 | 219 | none; 9 expected results changed: 7 because six syslog lines joined the fixture dataset for #269, 1 by the harness's rounding of negative numbers, 1 by V3 |

Two files were deleted: `internal/install/support.go` and its test,
moved to `internal/support` (#284). COMPATIBILITY.md's removed lines are
the rows of `fields`, `table`, `dedup`, `timechart`, `chart`,
`streamstats` and `spath`, each rewritten with more (the wildcard over
search-time paths, the three `dedup` options, `chart`'s `bins`,
`streamstats`' `allnum`, spath's `{}` names) and `timechart`'s fill rule
(V3).

New commands at the start of a search: `makeresults` is a generating
command now, so a search whose first word was the bare term
`makeresults` would now run the command; nothing else in the first stage
changed meaning.

## Changed behaviours, for the notes

Each is a line the notes carry; none is a removal.

**Upgrading**

- **C1.** The agreement question (V2), once per host; `doctor` gains a
  `license agreement` check, and the UI routes an administrator of a
  host without a record to the first-run page until they accept it.
- **C2.** The daily check-in of a license that needs a lease (every key
  made on logline.cloud) carries the health beacon of agreement 2.0's
  section 3.2: counts and states, never names of hosts, people or events
  ([LICENSING.md](../LICENSING.md), "The beacon"). An offline license
  sends nothing, as before.
- **C3.** One more built-in alert, `agent-silent`, seeded once. After
  `upgrade --rollback` to 1.2.0 its runs fail with "no health check named
  agents", since 1.2.0 has no such check, until it is disabled.
- **C4.** On a cluster, `upgrade` checks the order and refuses what the
  procedure forbids (#295); a 1.2 node has no version record and counts
  as older. A shard with one replica needs `--force`. The witness is
  upgraded with `logline upgrade` too, and gains a sync timer (#271).
- **C5.** The agents' records join the configuration history as
  `agents/<id>.json` (what operators set on an agent and its last
  action, no secrets), so a configured mirror receives them (D310-5).
- **C6.** A restore writes this version's configuration for the host
  (#267): after restoring an older archive, `logline tune` is no longer
  needed.

**Changed**

- **C7.** `logline license sign` no longer takes `--evaluation` (V1).
- **C8.** `logline apps list` prints a REVIEW column; `logline license
  show` prints the beacon and the agreement lines; doctor's `events
  schema` names each pending mutation (#268).
- **C9.** Settings, Agents opens the Agents page, a page of its own
  (`#agents`).
- **C10.** An agent before 1.3 is marked unsupported for the fleet's
  new actions and is never sent one; it collects as before.

**Fixed** (things 1.2.0 had)

- **C11.** `timechart` empty buckets (V3, #252).
- **C12.** An ingest node restarting under load lost the batches in
  flight (#270); a witness's files did not follow later joins (#271);
  an older archive's restore left that release's limits behind (#267).
- **C13.** The top bar at phone and tablet width (#251).
- **C14.** The Agents page lost every agent's last check-in when the
  engine restarted; an agent taken back after a refused configuration
  never restarted its inputs (#278); a file input that could open none of
  its files only said so in a note (#310).

## The rehearsal

### The build

At `3d69320` (main as the rehearsal began), exactly as "The build" in
TODO.md says, with `1.3.0`, into a scratch directory: `go run
./cmd/mkagents --version 1.3.0` (Linux, Windows and macOS agents), then
for amd64 and arm64 `go build -tags agents -trimpath -ldflags "-s -w -X
main.version=1.3.0"` and `go run ./cmd/mkdeb`, and `sha256sum` over the
four files. `logline version` said 1.3.0, and the Agents page's download
on the fresh host gave `logline-agent-1.3.0-linux-arm64`. The cluster
ran the same build with R1's fix (`d55a5b8`). The release files are
built again at the merge to be tagged; their checksums are on the
release pull request.

### The upgrade from 1.2.0

A fresh systemd container (`jrei/systemd-ubuntu:24.04`), the 1.2.0
package from `dist/release` (its `SHA256SUMS` checked), `logline install
--yes`; then an offline lab license signed with the issuer's key,
20,000 events by HEC over six hours across seven hosts, a saved search,
an alert every five minutes, the example dashboard
`web-and-app-overview`, a lookup of seven rows, a retention of 400 days
on `main`, and a 1.2.0 agent from the Agents page's download installed
on the host and reading a file through a group. A snapshot of all of it
through the API was taken before and compared after each step.

| step | what happened |
|------|---------------|
| `dpkg -i` the 1.3.0 package | the postinst named `logline upgrade` and `--accept-license` |
| `upgrade --check` | engine 1.2.0 to 1.3.0, ClickHouse and Vector stay; 4 ok |
| `upgrade`, answering the two questions | the agreement asked once, then "Proceed?" once; pre-upgrade backup (20,962 rows), the install steps, doctor 30 ok, 1 warning (no backup target, as on any lab host), 0 failures; 15 seconds |
| the snapshot after | identical but for the version, the agent's new lines (it kept sending across the upgrade) and the new built-in `agent-silent`; the lookup joined in a search, `addtotals` ran, the dashboard read back with its 10 panels |
| the new pages | `/` and every script it loads answered 200 (`editor.js`, `ops.js`, `agentconfig.js`, `agents.js` among them) and passed `node --check`; `GET` on the endpoints the new pages read (`/api/license/agreement`, `/api/license/beacon`, `/api/spl/vocabulary`, `/api/support/cases`, `/api/ops`, `/api/agent-fleet`, `/api/agent-configs`, `/api/backups`, `/api/cluster` and others) answered 200; `/api/parse` took `tail`, `reverse` and `makeresults`; the fleet listed the 1.2.0 agent |
| `upgrade --rollback` | 5 seconds, 1.2.0, doctor 0 failures, the snapshot as before but for the agent's lines and `agent-silent` (C3) |
| `upgrade` again | the agreement not asked again (the record survived the rollback); 5 seconds; the snapshot as after the first upgrade, with the agent's next line |

### A fresh install

Another fresh container, the 1.3.0 package, `logline install --yes
--accept-license --license <the lab license>`: no question, 15 seconds
with ClickHouse and Vector from the download cache, doctor 28 ok and 2
warnings at the end of the run (no Vector samples yet, no backup
target), 29 ok and 1 warning a minute later. The record says "version
2.0 accepted ... (install, --accept-license)". With the record moved
away, `install --yes` alone refused with the error V2 describes and
changed nothing. Events sent by HEC were searchable at once, and an
agent package downloaded for linux/arm64.

### The lab cluster

ubuntu2 (A) and ubuntu3 (B) on shard 1, ubuntu5 (C) alone on shard 2
and leading, ubuntu4 the witness, ubuntu6 an ingest node (I); the data
nodes and the witness on 1.2.0, I on a 1.3.0-dev build of #270. Each
node's binary was saved as `/usr/local/bin/logline.prev-131` first.
Throughout, a sender in another container posted one HEC event every two
seconds to I and to A (a retry after a second on a failure, as a sender
with retries would) and searched every six seconds on each of the four
engines. The steps and what they showed are in
[CLUSTER.md](../CLUSTER.md), "Tried on the test containers: 1.2.0 to
1.3.0"; in short:

- The order `upgrade --check` gave: the witness, A, B, then C (the
  leader, alone on its shard, with `--force`), then I. Each node asked
  for the agreement once; doctor had no failure after each, and
  `cluster status` showed the replicas active and zero seconds behind.
- R1 above was found at the second step and fixed; the witness was
  rolled back (which works) and upgraded again with the fix.
- Ingest: 320 events sent, 320 acknowledged, 320 searchable afterwards
  (one stored twice, through I).
- Search: 207 of 212 searches answered; the 5 that failed did so with
  502 on B's own engine while it restarted, and on every engine for the
  one round C restarted (shard 2 has one replica, which the procedure
  says).
- After I, "every node is on 1.3.0; the round is closed", and doctor's
  `cluster versions` was ok on every node. The cluster stays on 1.3.0.

### The full gate

On `d55a5b8`: `gofmt -l .` empty, `go vet ./...` and `go vet -tags
integration ./...` clean, `go test -count=1 ./...` and the integration
suite against ClickHouse 26.8.34.13 green, and CI on the pull request.

### Not verified here

- The arm64 package was built, not installed.
- The new pages were checked through their scripts and endpoints, not
  drawn in a browser; each was checked in a browser by the pull request
  that built it.
- The collection agents' round two and fleet features have not been run
  on Windows or macOS (#315); the macOS agent has never run on a Mac.
- The four new connector apps are verified against their vendors'
  documentation only.
- The beacon and support cases against the live site were verified in
  their round from the lab host, not from this build.

## The release notes (draft)

In the sections and the voice of the 1.2.0 notes. The text between the
two rules is the draft; links point at the `v1.3.0` tag, which does not
exist yet.

---

Logline 1.3.0 is free, closed-source software of Carbon Hammer LLC:
anyone may use it without charge, at home or in a business, on the hosts
a license key covers, and a key comes from your account on logline.cloud
in a minute, with nobody to approve it. What nobody but Carbon Hammer
LLC may do is sell it, host it for others or charge for access to it.
This release puts what an operator does every week on a page: the
license, backups and restore, retention, tune, the cluster's steps and
a fleet of collection agents. The search box now says what it
understands as you type, the command set covers the small commands
people type daily, and a host can send its diagnostics to the
maintainers from Settings. Nothing a 1.2.0 host does was removed.

## Upgrading

`sudo logline upgrade` with the new binary moves a 1.0, 1.1 or 1.2 host
to this release, with a backup first and `upgrade --rollback` as the way
back ([docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/INSTALL.md), "Upgrading"). The pinned ClickHouse and Vector
and the events table are the same as in 1.2.0, so only the engine moves
and no index is built. What is different this time:

- **The Logline Software License Agreement, version 2.0 (16 November
  2026).** This release comes with a new version of the agreement:
  free use for your own purposes on the licensed hosts, and no selling,
  hosting for others or charging for access by anyone but Carbon Hammer
  LLC. `logline install`, `upgrade` and `cluster join` say where to read
  it ([logline.cloud/legal/license](https://logline.cloud/legal/license), `logline license agreement`, or
  `/usr/share/doc/logline/copyright` from the package) and ask you to
  accept it, once per host and agreement version. **`--yes` alone no
  longer completes an unattended run**: add `--accept-license` (`sudo
  logline upgrade --yes --accept-license`); without it the run stops
  before changing anything and says so. `logline doctor` reports the
  acceptance under `license agreement`
  ([docs/LICENSING.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/LICENSING.md), "Accepting the agreement").
- **The daily check-in is a health beacon.** A host whose license needs
  a lease (every key made on logline.cloud) already checked in once a
  day; the check-in now also carries counts and states: the version,
  uptime, OS, the number (never the names) of inputs, dashboards,
  agents and users, the failing doctor checks' names, backup freshness,
  search latency. Nothing in it names a host, a person or an event.
  Every field and the reason for it is listed in [docs/LICENSING.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/LICENSING.md),
  "The beacon", and `logline license beacon --show` prints the next
  one. An offline license sends nothing.
- **One more built-in alert**, a collection agent gone silent, and an
  upgraded engine gets it once. After `upgrade --rollback` to 1.2.0 it
  reports an error on each run, since 1.2.0 has no such check; disable
  it there.
- **Collection agents of 1.2 keep collecting.** The fleet's new actions
  (restart, configurations tried before they are kept, rollbacks) need
  1.3 agents; older agents are marked as not supporting them. Upgrade
  them from the Agents page, a group at a time. What operators set on an
  agent is now in the configuration history, so a configured mirror
  receives it (no secrets).
- **Clusters** upgrade from 1.2 one node at a time in the order of
  [docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/CLUSTER.md), "Upgrading a cluster", and `logline upgrade` now
  checks it: the witness first (with `logline upgrade`, no longer by
  hand), the data nodes one at a time with the leader last, then the
  ingest nodes. It refuses a node out of order or while the cluster is
  not whole; a shard with one replica needs `--force`, and its searches
  pause while its node restarts.
- **A restore writes this version's configuration** for the host, so a
  backup from an older release no longer leaves that release's search
  limits behind, and `logline tune` after it is not needed.

## Added

**Free and closed**

- License keys made by any signed-in account at
  [logline.cloud/account/licenses](https://logline.cloud/account/licenses), and a **License** page under
  Settings: the mode, the license, the lease and the last check-in,
  the host's fingerprint, a license or lease pasted or uploaded and
  picked up without a restart, and "Check in now"
  ([docs/LICENSING.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/LICENSING.md), "From the UI").
- **Support from the host:** Settings, About sends a diagnostic bundle
  (its files listed and readable before sending, each part optional), a
  bug report from the panic banner or a failing Health check, or a
  message to the maintainers; each opens a case attributed to the
  license's account and the replies show on the page (a license issued
  by hand before self-service keys sends a claim code with the case
  until its account claims it).
  `logline support-bundle --send`
  ([docs/SELF-LOGGING.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/SELF-LOGGING.md), "Sending a bundle").
- `logline license beacon --show` and `logline license agreement
  [--accept]`.

**Operations from the UI**

- Settings, **Backups** (a backup now, the archives here and at the
  target, a restore after its dry run, the target and passphrase),
  **Retention** (the rules as a table with a preview) and **Tune**; on
  the Cluster page the upgrade order with each node's versions,
  `upgrade --check`, a join bundle and a rebalance after its dry run.
  Each runs the CLI's own command through the root helper and is
  audited ([docs/SETTINGS.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/SETTINGS.md)).
- `logline tune --dry-run`, `logline retention preview`, `logline backup
  keep`.

**Search**

- The search editor: commands, options, functions, strings and terms
  coloured as you type, the first stage that does not parse underlined
  with the parser's message, and completion of commands, options,
  functions and fields, in every query box
  ([docs/SEARCH.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/SEARCH.md), "The editor").
- `tail`, `regex`, `reverse`, `makeresults`, `addtotals`,
  `addcoltotals`, `convert`, `makemv`, `nomv`, `strcat`, `eventcount`,
  `addinfo`, `rangemap`, `delta`, `accum`, `foreach` and `timewrap`;
  `dedup`'s `keepevents`, `keepempty` and `consecutive`, `chart`'s
  `bins`, `streamstats`' `allnum`, and spath's `{}` names after the JSON
  joins the search-time fields
  ([docs/COMPATIBILITY.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/COMPATIBILITY.md)).
- A wildcard in `table` or `fields +` that matches no known column
  expands over the search-time field paths the events hold (`table
  structured_data.*`).
- An expanded event's field list has alternating row colours.

**Collection agents**

- The Agents page is a fleet page: server-side paging, filters and
  saved filters for hundreds of agents, an agent's own page, and
  restarts, stopping and starting collection, upgrades and pins,
  rollbacks, certificate rotation, moves, tags, revocation and
  decommissioning as jobs.
- Versioned configurations written in a builder and rolled out to
  groups in stages, with canaries, an allowance and a halt that sends
  every agent back; a 1.3 agent tries each new configuration for 30
  seconds and goes back from a failing one itself.
- Client certificates from an agents CA of the engine's own (required
  per group, off behind a TLS-ending proxy), group upgrades in batches
  with a health check and a rollback, a live tail of what an agent
  sends, and a one-line install for Linux and macOS
  ([docs/AGENT.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/AGENT.md)). These have been run on Linux; on Windows and macOS
  they have not been run yet.

**Apps**

- The Apps page and `logline apps list|show` say whether staff reviewed
  an app in the library, and say plainly when a file from elsewhere was
  never reviewed ([docs/APPS.md](https://github.com/Wimanaconda/logline/blob/v1.3.0/docs/APPS.md)).
- Four more connector apps, built in: Google Workspace, Cloudflare,
  Microsoft 365 audit and Duo, each with its sourcetype, a dashboard and
  saved searches, verified against the vendors' documentation.

**Clusters**

- Each node's versions in the cluster's store, shown by `cluster
  status`, the Cluster page and doctor's `cluster versions`; the
  upgrade's checks and refusals, one pre-upgrade backup per shard, and
  `logline upgrade` on a witness.

## Changed

- `logline install`, `upgrade` and `cluster join` ask for the license
  agreement, and `--yes` alone does not accept it.
- On a cluster node `logline upgrade` refuses an upgrade out of order,
  a third version or a skipped minor release, or while the cluster is
  not whole.
- Settings, Agents opens the Agents page, which is a page of its own.
- `logline apps list` prints a REVIEW column; `logline license show`
  prints the beacon and the agreement; doctor's `events schema` names
  what each pending mutation of the events table is.
- `logline license sign`, the issuer's command, no longer takes
  `--evaluation`: agreement 2.0 has no evaluation licenses. A license
  file marked as one is still read.

## Fixed

- **An empty `timechart` bucket reads 0 for `count` and `dc` and null
  for every other function** (#252), with or without `by`. Before, `by`
  and the in-process form filled 0 for an average or a sum too. A
  dashboard that showed those zeros shows gaps; `| fillnull value=0`
  puts them back.
- An ingest node that restarted while receiving dropped the batches in
  flight (#270).
- A witness's `cluster.json` and `keeper.xml` did not follow nodes that
  joined later (#271).
- Restoring an older release's backup left that release's search
  limits until `logline tune` ran (#267).
- The top bar scrolled the page sideways at phone and tablet width
  (#251).
- The Agents page lost every agent's last check-in when the engine
  restarted, an agent taken back after a refused configuration did not
  restart its inputs, and a file input that could open none of its
  files did not report itself failed.

## Deprecated

Nothing.

---
