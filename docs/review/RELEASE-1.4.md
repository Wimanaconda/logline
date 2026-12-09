# Release 1.4.0: the promise check

The release checklist ([TODO.md](../../TODO.md), "Release 1.2.0") run
for 1.4.0: `v1.3.0..main` (at `7d85718`, 2026-11-18: 132 commits, pull
requests #322 to #374, then #377 and #378 and the release pull
request's) read against [VERSIONING.md](../VERSIONING.md), "What the
promise covers", and the packages built as the release builds them.
There was no rehearsal this time: the owner chose to ship 1.4.0 without
one (2026-11-18). Each change was run on the lab cluster as it was
built, and the gate below ran on the merge. The draft of the release
notes is at the end.

## The result

Nothing the promise covers was removed or renamed. No existing corpus
case's result changed. Two changes narrow what a 1.3 client may do, both
on purpose (B1, B2), and one adds outbound traffic that is on by default
(B3). All three are first under *Upgrading* in the notes. Nothing is
deprecated.

| | What | Decided |
|---|---|---|
| **B1** | the built-in `readonly` role holds `tokens.write` (#364), so an account that grants `readonly` must hold `tokens.write` itself (the no-escalation rule): a 1.3 helpdesk role of `search`, `dashboards.read` and `users.write` can no longer assign it | allowed: D364-1. The granting consequence is still open for the owner |
| **B2** | `POST /api/tokens` refuses a negative `ttl_hours` or one over 87600, and a search or saved-search token whose capabilities leave out `search` (400) | allowed: D364-4. A 1.3 script that made such a token made one that could not work |
| **B3** | the engine (the leader, on a cluster) asks logline.cloud for the newest release when it starts and every 12 hours | allowed: D357-2. Off with `LOGLINE_UPDATE_CHECK=off` or the Upgrade page's switch, and off by default with an offline license |

## How it was checked

Both tags were compared mechanically, then the removed lines outside the
tests were read. The counts are by this round's own patterns, so they
differ a little from 1.3's (the routes count HEC's and the test identity
provider's handlers too); what was removed does not depend on them.

| Covered by the promise | Compared | 1.3.0 | main | Removed |
|---|---|---|---|---|
| The events table | `internal/schema`: the DDL, partition and ordering key | 8 columns | identical (`internal/schema` has no diff) | none |
| `_audit`, `_metrics` and other dotted names | string literals of the form `a.b` in the Go source | 262 | 359 | none; the inbox's, cases', intel's, detections', extractions', summaries', baselines', destinations', GeoIP's, vulnerabilities', `job.share` and `upgrade.check` added |
| HTTP API: paths and methods | routes registered | 215 | 346 | none; no route's capability changed |
| HTTP API: shapes | JSON field names in the Go source | 911 | 1305 | none (33 tag lines were realigned by gofmt, every one re-added with the same name and type) |
| Capabilities and roles | `internal/auth/rbac.go` | | | none; `inbox.read`, `inbox.triage`, `inbox.admin`, `fields.write`, `summaries.write` and `summaries.admin` added; `readonly` gains `tokens.write` (B1); `power` gains `fields.write`, `summaries.write`, `inbox.read` and `inbox.triage` |
| Command line | flag definitions and subcommands under `cmd/` | 313 flags | 466 flags | none; `baselines`, `destinations`, `extractions`, `geoip`, `inbox`, `intel`, `summaries`, `vulns`, `sbom`, `upgrade fetch`, `stage` and `staged`, `cluster drain`, `undrain`, `remove`, `set-address`, `remove-shard` and `witness-upgrade` added |
| `engine.env` variables | `LOGLINE_*` names in the Go source | 54 | 56 | none; `LOGLINE_UPDATE_CHECK` and `LOGLINE_RELEASE_SERVER` added |
| Files | the state store's documents ([STORE.md](../STORE.md)), `internal/install/layout.go` | | | none; the inbox's, intel's, detections', destinations', extractions', GeoIP's, summaries', baselines', the update check's and the vulnerabilities' documents added (STORE.md lists them since the release pull request), and `/var/lib/logline/upgrade-history.jsonl`; the layout, units and pinned ClickHouse 26.8.34.13 and Vector 0.61.0 untouched |
| Backup archive | `FormatVersion` | 1 | 1 | none |
| The generated Vector configuration | `testdata/vector` | | | unchanged |
| The sourcetype library | `internal/ingest/library` | | | unchanged |
| The SPL dialect | the corpus cases of 1.3.0, and COMPATIBILITY.md's removed lines | 219 | 246 | none; no expected result changed. Six `spath` cases' plans changed, since the SQL now checks whether `_raw` is XML (#346) |

No file was deleted or renamed. COMPATIBILITY.md's removed lines are all
rewritten with more: `spath` reads XML (its "JSON only" difference, a
fix by VERSIONING.md), the pushed commands include `fieldsummary`, the
`{N}` and `{}` rows say how XML counts, and the line saying
`iplocation` and `fieldsummary` were not built is gone (#319, #276).
The new commands (`from`, `iplocation`, `ioc`, `baseline`,
`fieldsummary`) come only after a `|`; a first stage without one is
still `search`, so no 1.3 search changes meaning.

## Changed behaviours, for the notes

Beyond B1 to B3:

- Every firing of a saved alert also becomes an alert inbox item (#339);
  the alert's own actions are unchanged, and the scheduler files the
  item before they run, so a webhook's body carries the item.
- `cidrmatch` in SQL is false for a value that is not an address; 1.3
  failed the whole search (#323, a fix).
- `spath` gives values over XML-shaped `_raw` where 1.3 gave none, and
  `mvcount`, `mvindex` and `mvjoin` read a search-time field holding a
  JSON array as a multivalue (#346).
- A shared job's results are read by every signed-in account that may
  search, whatever its index access; Run again uses the reader's own
  (#362, D358-3 as the owner changed it).
- `engine.env` rewrites keep the operator's own lines under a header at
  the end, where 1.3 dropped them, and doctor has an `engine.env` check
  (#366).
- The engine runs two ALTERs on the state database when it starts: the
  documents table's deduplication window (state writes are a
  compare-and-swap, #338) and the jobs table's TTL (a week after the
  finish or the share's expiry, #358). Neither touches the events table.
- The search account gets `dictGet` on the events database in
  `users.xml`, written by `upgrade` and `tune` (#319), and backups leave
  out GeoIP uploads.
- As root, the installer no longer follows a symbolic link inside the
  engine's data directory when it sets ownership or modes (#373).
- Releases are built with Go 1.27.4 (`go.mod`'s `toolchain` line).

## The build

On main at the merge to be tagged, as "The build" in TODO.md says, with
the SBOM steps of #347 after it:

```bash
go run ./cmd/mkagents --version 1.4.0
go run ./cmd/mkreach --version 1.4.0
for a in amd64 arm64; do
  GOOS=linux GOARCH=$a CGO_ENABLED=0 go build -tags agents,reach -trimpath -ldflags "-s -w -X main.version=1.4.0" -o dist/release/logline-linux-$a ./cmd/logline
  go run ./cmd/mkdeb --binary dist/release/logline-linux-$a --arch $a --version 1.4.0 --out dist/release/
done
dist/release/logline-linux-amd64 sbom -o dist/release/logline-sbom.cdx.json
dist/release/logline-linux-amd64 sbom --format spdx -o dist/release/logline-sbom.spdx.json
(cd dist/release && sha256sum logline_1.4.0_*.deb logline-linux-* logline-sbom.* > SHA256SUMS)
```

The SBOM is the release's, not a host's: the binary, its agents, the
UI's libraries and the pinned ClickHouse and Vector, the same for both
architectures. `SHA256SUMS` lists it, so the signed manifest does, and
the Vulnerabilities page of a 1.4.0 host reads it when a later release
comes out. The website serves both files from the release's directory
(its pull request #93).

## The gate

- Every pull request in the range passed CI. The account's GitHub
  Actions budget ran out on 2026-11-18, so the CI steps of #377 and #378
  were first run by hand on the merge of both: gofmt, `go vet ./...`
  and with `-tags integration`, the Windows and macOS builds and `go
  test -count=1 ./...` in the `golang:1.27` image, and the
  integration tests of `internal/install` and `internal/server`
  against ClickHouse 26.8.34.13. All passed, as did the website's tests
  (277), typecheck and lint. Once the budget was raised (2026-11-19),
  CI ran on #377, #378, this pull request and the website's #93 and
  passed; #378's integration job failed once in `TestDestinations`,
  a cleanup race in a test this round did not touch (#380), and passed
  on the re-run.
- The lab cluster ran the merge of #377 and #378: no "null" text on nine
  pages, and the Health page with no failure (shard 2 read on node-c).

## Not verified here

- No rehearsal: no upgrade of a 1.3.0 package host with data and back,
  no fresh install from the 1.4.0 package, no node-by-node upgrade of
  the lab cluster with the release build. The lab cluster runs main.
- How a 1.3.0 engine runs after `upgrade --rollback` with the two state
  database ALTERs left in place (expected harmless: 1.3 writes without
  the deduplication token and reads the jobs table as before).
- The Patch action on a single host past the fetch panel, and a 1.4.0
  host's download of a release SBOM, which needs a release after 1.4.0.

## The release notes (draft)

In the sections and the voice of the 1.3.0 notes. The text between the
two rules is the draft; links point at the `v1.4.0` tag, which does not
exist yet.

---

Logline 1.4.0 is free to use and closed source. This release is about
what happens after an alert fires: an inbox to triage it, cases to
investigate it, Sigma rules, threat intelligence and unusual-activity
baselines to raise it, and Slack, Teams and PagerDuty to tell people.
Searches over long ranges can read summaries instead of the events,
fields are extracted by pointing at them, and a host upgrades itself
from the UI. Nothing a 1.3.0 host does was removed.

## Upgrading

`sudo logline upgrade` with the new binary moves a 1.x host to this
release, with a backup first and `upgrade --rollback` as the way back
([docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.4.0/docs/INSTALL.md), "Upgrading"). The pinned ClickHouse and Vector
and the events table are the same as in 1.3.0, so only the engine moves
and no index is built. This is the last upgrade that has to start from
the command line: from 1.4.0 a host takes the next release from
Settings, Upgrade, and a cluster's nodes from the Cluster page. What is
different this time:

- **The engine looks for new releases.** The engine (the leader, on a
  cluster) asks logline.cloud for the newest release when it starts and
  every 12 hours, and tells administrators when there is one. The
  request names the engine's version and nothing else. Turn
  it off on the Upgrade page or with `LOGLINE_UPDATE_CHECK=off` in
  `/etc/logline/engine.env`; a host with an offline license has it off
  from the start.
- **Every account may make API tokens.** The built-in `readonly` role
  holds `tokens.write`, and a readonly account's token can do only what
  the account can. Because nobody may grant more than they hold, an
  account that gives others the `readonly` role must now hold
  `tokens.write` itself: a custom role that could assign `readonly` in
  1.3 may need it added.
- **`POST /api/tokens` checks what it makes:** a negative `ttl_hours` or
  one over 87600, or a search token without the `search` capability,
  is refused with 400 rather than made unusable.
- **Every alert firing is also an inbox item.** Saved alerts keep their
  actions as they are; each firing is filed in the new alert inbox
  first, and a webhook's body carries the item.
- **Shared search results** are opened by every signed-in account that
  may search, whatever its index access, and Run again uses the
  reader's own access.
- **Settings of your own in `engine.env`** now survive `install`,
  `upgrade` and `tune`, kept under a header at the end of the file. If
  you put any back by hand after an upgrade, they stay this time.
- **Clusters** upgrade one node at a time in the order of
  [docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.4.0/docs/CLUSTER.md), "Upgrading a cluster", as for 1.3.0: the witness
  first, the data nodes with the leader last, then the ingest nodes.

## Added

**Triage: what fires lands somewhere**

- An **alert inbox** (Inbox in the top bar): every firing of a saved
  alert, a detection or a threat-intel match becomes an item to assign,
  comment, snooze and close, grouped by rule and entity; items gather
  into **cases** with a timeline and a Markdown or PDF export; metrics
  for time to acknowledge and resolve and the noisiest rules; a
  notifications bell; `logline inbox`
  ([docs/INBOX.md](https://github.com/Wimanaconda/logline/blob/v1.4.0/docs/INBOX.md)).
- Alert actions for **Slack, Microsoft Teams, PagerDuty and chat
  webhooks** (Mattermost, Rocket.Chat, Google Chat), sent to
  destinations set once under Settings, Chat and paging, each message
  linking to its inbox items; a PagerDuty incident resolves when its
  item closes.
- A finished search job **shared by link**: the link opens the result
  without running the search again, for any signed-in account that may
  search, and the job is kept a week from the share; Run again uses the
  reader's own access
  ([docs/JOBS.md](https://github.com/Wimanaconda/logline/blob/v1.4.0/docs/JOBS.md), "Sharing a result").

**Detection**

- A **Detections** page that runs Sigma rules: import by drag and drop,
  a folder, pasted YAML or a URL to a rule or a zip, one review screen
  that says what each rule becomes and what cannot run, bulk on, off,
  test and delete, and a logsource table to edit. Every firing carries
  the rule and its ATT&CK tags; apps can ship rules.
- **Threat intelligence**: feeds (presets, any URL, TAXII 2.1, uploads
  and pastes) matched against events by the new `ioc` command, by the
  enrichment of every events search and by the built-in "Threat intel
  match" detection, with a Threat Intel page and `logline intel`.
- **Unusual activity alerts**: a count, distinct count, sum or average
  per user, host or address compared with its own baseline by hour of
  the week or day, a value never seen before, or a rare value; a guided
  builder with a band chart and a backtest, the `baseline` command and
  `logline baselines`.

**Search**

- **Summaries**: a saved `stats` or `timechart` kept per time bucket,
  which matching searches and dashboard panels over long ranges read
  instead of the events; Speed this up on a panel, a From summary badge
  with a bypass, `| from summary=<name>` and `logline summaries`.
- **Point-and-click field extraction**: a Field extractions page and an
  extractor (highlighted values, delimited columns, key=value, JSON or
  XML paths, or a regex) with a live preview, the regex explained in
  words, a cost estimate and a test against the last hour.
- `iplocation`, against a GeoIP database (DB-IP Lite or MaxMind
  GeoLite2 City) loaded under Settings, Lookups, GeoIP or with
  `logline geoip`.
- `fieldsummary`, and `spath` over XML as well as JSON, with
  `{@attribute}` paths.

**Operations**

- **Upgrades from the UI**: Settings, Upgrade fetches or takes an
  uploaded release, verifies and stages it, runs the check, the upgrade
  and a one-click rollback as jobs, and keeps the history; on a cluster
  each node, the witness included, has Upgrade and Roll back on the
  Cluster page in the right order. The engine looks for a new release
  twice a day and tells administrators; while an upgrade runs every
  signed-in user sees a banner. On the command line: `logline upgrade
  fetch`, `stage`, `staged` and `--staged`.
- **Cluster changes from the page**: Remove, Drain and Change address
  on each node, a whole shard removed after its events move to the
  others, and a join bundle cancelled, each with a preview first and
  run as a job; `logline cluster remove`, `drain`, `undrain`,
  `set-address`, `remove-shard` and `bundle --cancel`.
- A **Vulnerabilities** page (Settings, Vulnerabilities): Logline's own
  components (the binary, its agents, the UI's libraries, ClickHouse,
  Vector and the host's packages) checked against OSV.dev or an
  uploaded advisory file, with whether the vulnerable code is actually
  called, EPSS scores and the CISA KEV list, and patch, accept-risk and
  mitigate decisions; `logline sbom` and `logline vulns`. Each release
  from this one publishes its SBOM (`logline-sbom.cdx.json`,
  `logline-sbom.spdx.json`) with its packages.
- **API tokens for every account**, made with a builder on the Account
  page: presets, scope, expiry, indexes, capabilities, a saved search,
  and whether the token reads results others share.

## Fixed

- Changes to one inbox item or case from several engines of a cluster
  at the same instant all land: every versioned write of the shared
  state is a compare-and-swap (#338).
- `cidrmatch` of a value that is not an IP address is false instead of
  failing the search.
- An ingest node's `cluster.xml` and `users.xml` follow the membership;
  they stayed as they were the day it joined.
- A node rolled back after a cluster upgrade no longer leaves the round
  open, so the next upgrade is not refused (#368).
- Settings of your own in `/etc/logline/engine.env` survive `install`,
  `upgrade` and `tune`; before, every rewrite dropped them (#366).
- The Health page failed on a cluster of shards with "open
  /etc/logline/install.json: permission denied" for every shard not on
  the node asked (#356).
- A stray "null" in the inbox's filters, the saved searches' chips and
  a few other pages (#355).
- As root, `install`, `upgrade` and `tune` no longer follow a symbolic
  link inside the engine's data directory when they set ownership.
- Built with Go 1.27.4, which fixes GO-2026-6859 in the standard
  library; `golang.org/x/crypto`, `golang.org/x/net` and `go-jose` move
  to versions without known advisories.

## Changed

- The Saved searches list, a search's page and the alert editor are
  redrawn, with chips that count and filter by kind and state, and
  severity in a column of its own.
- The alert editor and a detection's panel choose how firings group in
  the inbox. The `power` role gains `inbox.read`, `inbox.triage`,
  `fields.write` and `summaries.write`.
- `mvcount`, `mvindex` and `mvjoin` read a search-time field holding a
  JSON array as a multivalue.
- `logline upgrade --check` reports the license agreement a release
  brings, and `upgrade` and `upgrade --rollback` append to
  `/var/lib/logline/upgrade-history.jsonl`.
- The Cluster page shows each node's health and the add-a-node commands
  with Copy buttons; the configuration history carries the cluster's
  nodes and waiting join bundles as `cluster.json`, and the node that
  made a join bundle deletes it once it is used, cancelled or expired.
- `doctor` and the Health page warn about open critical and high
  findings of the Vulnerabilities page and every accepted risk.
- The search account may read ClickHouse dictionaries of the events
  database (`dictGet`, for `iplocation` and `ioc`), written by `upgrade`
  and `tune`; backups leave out the GeoIP database: after a restore,
  load its file again.

## Deprecated

Nothing.

---
