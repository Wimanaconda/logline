# Release 1.7.0: the promise check

The release checklist ([TODO.md](../../TODO.md), "Release 1.2.0") run
for 1.7.0: `v1.6.0..main` (at `38ac3e7`, 2026-11-25: pull requests
#446, #447, #449 to #452) read against [VERSIONING.md](../VERSIONING.md),
"What the promise covers", with this review's own changes on top. That
is resource protection (#448: #449, with the follow-ups #450 and #452),
`release sign` taking `-trimpath` builds (#446), and the State records
(#447, #451). The pinned ClickHouse 26.8.34.13 and Vector 0.61.0, the
events table, the backup format (`FormatVersion` 1), the toolchain (Go
1.27.4) and every dependency are unchanged.

There was no rehearsal, as for 1.4.0 to 1.6.0: the owner ships releases
without one (2026-11-18). The draft of the release notes is at the end.

## The result

Nothing the promise covers was removed or renamed: no route, JSON field,
command, flag, `LOGLINE_*` variable, capability, store document, corpus
case or file. Everything new is an addition. Nothing breaks the promise
with no migration.

One thing changes what a working 1.6 host does, and could have done so
on the day of the upgrade: **resource protection is on by default and
halts ingestion when a disk reaches 90% or the memory 95%** (C1). A host
that ran on 1.6.0 at 92% disk would have stopped taking events the
moment it upgraded, and its UDP senders (and TCP senders without a
queue) would have lost what they sent. Under the owner's rule (choose
what most supports reliability without breaking existing users or
harming their machines, and never make an upgrade drop events because
of a new check), this review built both a warning before the upgrade
and a **watch-only grace** on the guard's first start for each resource
already past critical (D448-21). So C1 is *changed, with what worked
kept*, as B1 was in 1.6.

The review also found and fixed, before the tag: a roll-off stopped
while copying left a side table nothing cleared (D448-23); HEC's health
endpoint, which asks for no token, told anyone the host's filesystems
and how full they were while halted; `release sign` signed a manifest
without notes, which can never be added after (D448-24); and `main`
still built as `1.6.0-dev`. One limit is documented rather than fixed:
two engines sharing one ClickHouse outside a cluster must not choose
roll-off (D448-22). Fourteen items follow, each with who notices and
what to do.

### C1: on by default, with what ran before kept

**C1. Resource protection halts ingestion at critical, by default; an
upgrade onto a resource already past critical watches it only** (#449,
D448-1 to D448-3, D448-8; this review: D448-21).
- *Changed*: every engine measures its node's filesystems (ClickHouse's
  disks, Vector's buffer, the engine's data, the logs, the backups) and
  the memory (`MemAvailable`, or what is left under the tightest cgroup
  limit above the engine; and ClickHouse's own memory against its
  limit) every five seconds. At critical (disk 90%, memory 95%) new
  events are held back until the resource is back at its resume point
  (85%, 90%): HEC answers 503 (C3), agents pause (C4), Vector's file
  and journald inputs stop and its TCP and HTTP listeners close, UDP
  inputs drop and count (C5), connectors are not polled. Nothing is
  deleted unless an administrator chooses roll-off.
- *Who would have noticed, and what this review built*: a host already
  at or past critical when it upgrades. The defaults hold on an upgrade
  (D448-2), so without more it would halt at the first sample. Now:
  - **Before the upgrade**, `logline upgrade --check` (and so the
    Upgrade page, which shows the staged binary's report, and the
    upgrade itself) on a host older than 1.7.0 measures the host as the
    guard will and adds a `resource protection` line: a warning naming
    each resource at or past critical and what the first start will do,
    else the thresholds and where the host is. It never refuses
    (`TestGuardUpgradeVerdict`).
  - **The guard's first start on a node** (`guard.FirstStart`: it never
    wrote a status there, or wrote its last before the host's last
    upgrade from a release without the guard, read from `upgrade.json`,
    as after a rollback and the upgrade back) takes each resource at or
    past critical when first measured, within five minutes, into a
    grace: shown critical and "watched only" on the page, the banner
    (every signed-in account), `logline storage guard status` and
    doctor; the `resource guard` check still fails, so the
    `resource-guard` alert reaches the administrators; nothing is held
    back, rolled off or shed for it. It ends at the resume point, when
    a disk would be full within the forecast's minutes (a full disk
    loses more than a halt), or when an administrator saves the
    settings. It survives a restart (`grace` in the node's status) and
    is audited (`guard.grace`) and in the history (`grace`,
    `grace-end`). A first start does not take up a halt written before
    a rollback (`TestGraceOnFirstStart`, `TestGraceEndsWhenSettingsSaved`,
    `TestGraceEndsWhenAboutToFill`, `TestGraceOnlyAtTheStart`,
    `TestGraceStartTakesUpNoOldHalt`, `TestFirstStart`,
    `TestGuardGraceNotice`, `TestGuardCheckGrace`).
  - Why not a warning alone: the upgrade would still halt when run past
    it (`--yes`, a cluster's rounds), and a resource can cross critical
    between the check and the start. Why not a note alone: the note is
    read after the events are gone.
- *Who still notices*: a host that reaches critical after the upgrade,
  which 1.6 would have let fill. That is the feature. HEC and agent
  senders keep their events; UDP senders and TCP senders without a
  queue lose what they send while halted, counted on the banner.
- *To do*: read the `resource protection` line of `upgrade --check`
  first; free space or shorten retention to start guarded. After the
  upgrade, add an email, webhook, chat or paging action to the
  `resource-guard` alert; choose roll-off, other thresholds or `off` in
  Settings, Resource protection if halting does not suit the host.

### Additions and narrowings

**C2. New routes** (#449, D448-15). `GET /api/guard/notice` (any
signed-in session, also during a pending password change), `GET
/api/guard`, `PUT /api/guard/settings`, `POST /api/guard/preview`,
`/rolloff`, `/resume` (`settings.write`). All six are in AUTH.md's
endpoint matrix with their audit lines and in the route table's test
(`routes_test.go`). No existing route changed its guard. The notice
gains `grace` with this review; the page's `status` and each resource
gain `grace`.

**C3. HEC answers 503 while halted** (#449, D448-3). Events, raw and the
collector path answer `503 {"text":"Server is busy: ingestion is halted
(...)","code":9}` with `Retry-After: 30` after the token check and
before the body is read; acknowledgements are never halted and no ack
id is handed out for a halted request. It is the shape 1.6.0's memory
budget already used (B14 of 1.6, `Retry-After: 2` there), so a sender
that handles one handles the other. `/services/collector/health`
answers 503 while halted, as it did in 1.6 with Vector down, so a load
balancer takes a halted node out of rotation (intended). *Fixed in this
review*: the health answer carried the halt's reason, which names the
host's filesystems and how full they are, to anyone who reaches the
port, since health asks for no token; it now says only that ingestion
is halted (`TestHalted`). *Who notices*: a sender that does not retry a
503 drops events, as with 1.6's memory budget.

**C4. Agents pause at their check-in** (#449, D448-3). The check-in
answer gains an optional `pause` (`reason`, `retry_s`); an event post
while halted answers `503` `busy` with `Retry-After: 30`, to every
agent version.
- A **1.6 agent** decodes the check-in without strictness and ignores
  `pause`; it classes the 503 as `busy`, keeps the batch, waits at
  least the Retry-After and retries (backing off to a minute); its file
  positions move only with an accepted batch. Nothing is lost. A 503
  also moves a 1.6 agent to the next engine in its list, so on a
  cluster it reaches a node with room.
- A **1.7 agent against a 1.6 engine** sends nothing new and never gets
  `pause`; a pause from a halted 1.7 node lifts at the next check-in
  without it.
- A **1.7 agent** paused by a halted node gets a 200 check-in and stays
  with that node rather than moving on; events wait in its queue, then
  its inputs stop. Sources that rotate away during a very long halt
  (a file rotated more than 8 times or gone a day, a wrapped Windows
  event log, journald's own retention) lose their unread part, as in
  any engine outage. Noted for the owner, not changed: whether a paused
  agent with other engines should try them.

**C5. Vector's configuration while halted** (#449, D448-3, D448-14). The
engine renders Vector without the file and journald inputs, without the
TCP and HTTP listeners, and with the UDP inputs feeding a counting
sink, under a `# halted:` header; `logline vector apply` from a shell
writes the halted configuration while the engine reports a halt. A
configuration rendered with no halt is unchanged: `testdata/vector` has
no diff. *Who notices*: TCP senders without a queue lose what was in the
connection when it closes (6 of 524 lines in #449's test), UDP senders
what they send while halted.

**C6. A new built-in alert, `resource-guard`** (#449, D448-12).
`seedVersion` 4 to 5: an upgraded host gets it once (5 > 4); one an
administrator deletes is not seeded again ("Restore the built-in
alerts" puts it back); a fresh install seeds it with the rest. It
fires on the `resource guard` check's failures, every minute, critical,
an hour's throttle, with the `index` action only, so a halt is an inbox
item within a minute and nothing is sent until an administrator adds
an action. ALERTS.md counts fourteen built-ins and lists it; this
review corrected "after 1.6" to "with 1.7".

**C7. A new Health and doctor line, `resource guard`** (#449). A failure
while this node or another node of the cluster halts ingestion, sheds
load or has a resource at critical (with this review: also one watched
only); a warning at a warning level, with the guard off, and in doctor
when the engine has not reported for two minutes. *Who notices*: a host
near full that was quiet before now warns from 80% disk or 85% memory,
and doctor run while the engine is stopped warns.

**C8. New store documents** (#449, D448-1). `resource-guard.json` (the
tenant's settings), `guard/status/<node>.json`,
`guard/history/<node>.json`, `guard/requests/<node>.json` and
`guard/journal/<node>.json` (`local` on one host). STORE.md did not
list them; this review added the row. The configuration history
exports `resource-guard.json` (without `updated_at` and `updated_by`)
and commits on `guard.update`; a history restore does not write it
back, as for the other records. They go into the backup archive with
the engine's data and are harmless there: a restored journal only makes
the next start drop a side table, and a restored request older than ten
minutes is dropped, never run late.

**C9. The side table `events_rolloff`** (#449, D448-4, D448-19). Made
only while a roll-off step keeps some indexes of a day, in the events
database, on the plain engine, locally (never `ON CLUSTER`), and dropped
after the step.
- *Backups* name the events table (`BACKUP TABLE ... events`), never the
  database, so it is never in an archive, and a restore only touches
  `events`. *Retention* reads and alters `events` by name. Every query of
  `system.tables` or `system.parts` on the events database filters by
  name, so neither doctor, `logline storage`, the schema reconcile nor
  the cluster checks see an extra table; the support bundle's
  `clickhouse/parts.jsonl` lists it, which helps. A node's join copies
  only the replicated tables, and rebalancing and shard changes move
  rows through `events_all`: nothing copies or replays it. A roll-off
  waits while ClickHouse writes a backup.
- *Fixed in this review* (D448-23): the journal was written only once the
  kept events were copied aside, so an engine stopped during the copy
  left a full copy of the day's kept events that no start cleared, on
  the disk that was full. The journal now comes first, and every failed
  step clears both (`TestRollOffRecoverWhileCopying`).
- *Not fixed, documented* (D448-22): two engines sharing one ClickHouse
  outside a cluster (STORE.md, "More than one engine") are both node
  `local`, share one status, journal and side table, and both measure
  the same ClickHouse disks; two roll-offs at once can replace a day from
  the other's copy and lose its kept events. Halting is unaffected.
  RESOURCE-PROTECTION.md's "Not yet" says not to choose roll-off there.

**C10. The command line** (#449, #450, D448-16). `logline storage guard
status|set|preview|rolloff|resume|history`, with the flags `--disk`,
`--memory`, `--disk-action`, `--memory-action`, `--early`,
`--min-days`, `--index-min-days`, `--protected`, `--off`/`--on`,
`--fs`, `--target`, `--node`, `--yes`, `--json`; `logline storage`
without a subcommand names `guard` among them. A bare `set` prints the
settings and changes nothing (#450). No existing command or flag
changed.

**C11. Directories the files store makes take their parent's owner**
(#450). A document root wrote in a new directory left that directory
root's, so the engine could not write or list it (on the lab, `sudo
logline storage guard set` made `guard/history` so, and baselines and
threat intelligence then failed to list the store). Each directory the
store makes now takes its parent's owner and group when root makes it.
A directory a 1.6 command left as root's is given back to the engine by
the upgrade's install step (`ChownTree` of the engine's data, as every
install does). *Who notices*: nobody, but a host where that failed.

**C12. Shedding and roll-off, when chosen** (#449, D448-4 to D448-7,
D448-10, D448-18). Opt-in, so nothing changes until used: `rolloff`
deletes whole days, oldest first, keeping today, every index's minimum
days, protected indexes (`_audit` by default) and exported ones, and
moving days to a cold tier first; `shed` cancels the heaviest running
search every five seconds (its owner reads `cancelled` with the reason)
and holds the scheduled searches (but the health alerts) and the
summaries' backfills.

**C13. Signing the first release after the transition** (#446; this
review: D448-24).
- 1.7.0 is the first release whose `manifest.json` `release sign`
  writes: `logline-release-v2`, `min_version` 1.6.0, `not_after` a year
  after signing, the notes' SHA-256, every file. A 1.6.0 host carries
  the release key (`release.pub` at `v1.6.0` lists one key), verifies
  that manifest and passes `CheckFrom("1.6.0")` against `min_version`
  1.6.0 (`internal/release` and `upgrade_cmd.go` have no diff since
  1.6.0; `TestCheckFrom` covers 1.6.0 to 1.7.0 and 1.5.1 refused). A
  host on 1.4 or 1.5 goes through 1.6.0: logline.cloud sends such hosts
  to 1.6.0 for `latest`; one that asks for 1.7.0 by name cannot verify
  the v2 manifest and is told the signature does not verify, which is
  true but not helpful (a website change, not the engine's).
- `release sign` takes a `-trimpath` build, whose information records no
  `-ldflags`, when it was built from the commit the tag names (#446,
  `TestCheckBuildsTrimpath`). For such a build the command no longer
  proves the version; `release-check.sh`'s rebuild with `-X
  main.version=1.7.0` does, so it must run (VERSIONING.md now says so).
- *Fixed in this review*: the notes are signed into the manifest and
  logline.cloud serves it as signed, so notes added after signing never
  reach the Upgrade page; the recipe never put `NOTES.md` in place and
  the command only warned. It now refuses a release after the transition
  without `NOTES.md`, and the recipe copies the notes in before signing.
- Nothing else still assumes the transition: `release sign`'s two
  transition checks, the upload script (which for 1.7.0 requires
  `manifest.json` and `SHA256SUMS.sig` and checks the manifest's files
  against the directory) and the site's handling are correct for 1.7.0.
  `release verify` passes when `manifest.json` is missing, whatever the
  version: the check after the upload must see that the downloaded
  directory has it.

**C14. The development version** (this review). `cmd/logline` and
`cmd/logline-agent` still said `1.6.0-dev`, which sorts before 1.6.0,
so a lab host on a build of `main` without `-X main.version` was refused
1.7.0's minimum version. Both say `1.7.0-dev` now; the release build
sets the version as before.

## How it was checked

Both revisions were compared mechanically (`git grep` of the Go source
outside the tests at `v1.6.0` and at `38ac3e7`, and `git diff -U0` of
every removed line), then every removed line was read, in the code and
in the docs.

| Covered by the promise | Compared | 1.6.0 | main | Removed |
|---|---|---|---|---|
| The events table | `internal/schema` | | no diff | none |
| `_audit`, `_metrics` and other dotted names | audit events added | | | none. Added: `guard.halt`, `guard.resume`, `guard.rolloff`, `guard.shed`, `guard.update`, `guard.rolloff.start`, `guard.resume.now`, and with this review `guard.grace` |
| HTTP API: paths and methods | route registrations (`HandleFunc`, `s.public`) | 364 | 370 | none; the six `/api/guard*` routes added (C2); no registration line changed |
| HTTP API: shapes | JSON names in the Go source | 1425 | 1471 | none: no `json:` tag line was removed. Added among others: `pause`, `retry_s`, `grace`, `halted`, `held`, `udp_dropped`, `rolloff`, `no_rolloff`, `disk_action`, `memory_action`, `early_minutes`, `min_days`, `index_min_days`, `protected`. New answers on existing routes: HEC 503 code 9 while halted (C3), an agent's event post `503 busy` (C4) |
| Capabilities and roles | `internal/auth/rbac.go` | | no diff | none |
| Command line | flag names under `cmd/` | 252 | 263 | none. Added: `logline storage guard` and its flags (C10). Behaviour: `release sign` (C13) |
| `engine.env` variables | `LOGLINE_*` names | 62 | 62 | none, none added |
| Files | [STORE.md](../STORE.md), `internal/install/layout.go` | | | none. Added: the five guard documents (C8). `layout.go` has no diff; the files store's new directories take their parent's owner (C11) |
| The units | `internal/install/units.go` | | no diff | none |
| Backup archive | `FormatVersion` | 1 | 1 | none; the side table is never in it (C9) |
| The generated Vector configuration | `testdata/vector` | | no diff | none; a halted render is new and only while halted (C5) |
| The sourcetype library | `internal/ingest/library` | | no diff | none |
| The SPL dialect | the corpus, COMPATIBILITY.md | 272 cases | 272 | none; COMPATIBILITY.md has no diff and needs none (resource protection is not a search behaviour) |
| Dependencies | `go.mod`, `go.sum`, `.github` | | no diff | none |

The docs: every `-` line of `git diff v1.6.0..main -- docs` was read.
AUTH.md's endpoint matrix lists the six routes; ALERTS.md counts
fourteen built-ins and its table has fourteen rows; HEALTH.md,
INGESTION.md, AGENT.md, RETENTION.md, SETTINGS.md and
CONFIG-HISTORY.md describe the guard. Fixed here: STORE.md had no row
for the guard's documents, ALERTS.md said `resource-guard` came "after
1.6", VERSIONING.md's recipe had no `NOTES.md` step, and
RESOURCE-PROTECTION.md gains the first start's watch, the `grace` fields
and the two-engine limit in its "Not yet". No "Not yet" list elsewhere
named disk-full protection as missing; DESIGN.md's "Never block on full
disk silently" is what #448 built.

## A rollback to 1.6, read from the code

Not run. `sudo logline upgrade --rollback` puts the 1.6.0 binary back and
runs its installer, so:

- **Ingestion resumes**, halted or not: a 1.6 engine has no guard; its
  HEC front never answers the halt; it never sends `pause`, and a 1.7
  agent lifts a pause at the next check-in without one. The 1.6
  installer's "Ingestion configuration" step renders Vector's
  configuration from the stored inputs, without the halt (a host rolled
  back while halted does not keep the halted configuration).
- **The guard's documents stay** and do no harm: 1.6.0 reads none of
  them, and copies, syncs or counts them byte for byte where it lists
  the whole store (`store migrate`, doctor's count). Its configuration
  history no longer exports `resource-guard.json`, so its next commit
  shows the file as removed (cosmetic).
- **A leftover side table** (a step stopped part way, before the
  rollback) stays: 1.6.0 neither sees nor drops it, and the events table
  was never without the day's kept events. It takes space until 1.7's
  next start drops it (the journal names it), or by hand: `DROP TABLE IF
  EXISTS logline.events_rolloff` once `logline storage guard status` or
  `system.tables` shows it and no roll-off runs.
- **The `resource-guard` alert stays** (the seed marker stays at 5, so
  1.6 neither seeds nor removes anything, and the upgrade back does not
  seed it again). 1.6.0 knows no `resource guard` check: the alert's run
  fails every minute with `no health check named "resource guard"`, logs
  a warning and turns the `scheduled searches` check to a warning; it
  never fires and sends nothing. *To do*: disable it while on 1.6.
- **Back on 1.7**, the first start takes up no status written before the
  rollback (D448-21): a resource past critical when the engine starts
  again is watched only, as on the first upgrade.
- A cluster rolls back node by node as in 1.6; a 1.6 node writes no guard
  status, so the other nodes' banners and checks do not show it.

## Changed behaviours, for the notes

Beyond C1 to C14:

- **Roll-off** keeps every index's kept events in the events table at
  every moment (`REPLACE PARTITION`), so two replicas of a shard rolling
  off the same day both keep them (D448-19, proved against Keeper in
  #449), and copies a day again while late events arrive (D448-20).
- **The preview** lists a day once (#452).
- **`logline vector apply`** from a shell follows a halt the engine
  reported in the last two minutes and says so.
- **The Settings, Resource protection page and the banner** are new UI;
  the banner polls every ten seconds for every signed-in session.

## The build

Built on 2026-11-25 on the Windows build machine from a clean worktree
of the tag `v1.7.0` (c178374, `SOURCE_DATE_EPOCH` 1795642980, Go
1.27.4, `CGO_ENABLED=0`, `GOAMD64=v1`, `GOARM64=v8.0`) with the
recipe of VERSIONING.md, "Building and signing a release": `mkagents`
with the release key (five agent builds, each signed), `mkreach`, the
two engines with `-tags agents,reach -trimpath -buildvcs=true`, the
packages, the SBOMs and `SHA256SUMS` in a `golang:1.27` container,
and `NOTES.md` (the notes below, from *Upgrading* down, with the last
sentence of *Fixed* corrected: the upgrade does not give back
directories an earlier command left root's, it only stops new ones).
`release sign --min-version 1.6.0` wrote `SHA256SUMS.sig` and the first
`manifest.json` signed by the release key (`4574e0ad2e7c51ad`): release
1.7.0 for hosts on 1.6.0 or later, signed until 2027-11-25. `release
verify` passed on all three. The key was restored into a file for the
two signing commands only and deleted after.

| File | SHA-256 |
|---|---|
| `logline_1.7.0_amd64.deb` | `0be520c6986eedc61259de8d7157cda78b9e3ce0f629b3f63dbb1a6e2a8f6f81` |
| `logline_1.7.0_arm64.deb` | `fe8ee09b738b62f509258bbc74319aab82a57be43f5e87e94f9d55a2a00ad3af` |
| `logline-linux-amd64` | `878d3764fe49a0755eb9aded22dc1e3db28a4fa57ef3488e46679d946d009428` |
| `logline-linux-arm64` | `4d0c26ccbe94f73ec998bee5b40a17e5c2d6ff610d3810f13c9cf4b11650f39e` |

**Reproduced:** `scripts/release-check.sh 1.7.0 --against dist/release
--sigs dist/agent-sigs` in a clean `golang:1.27` Linux container, from
a read-only copy of the repository, rebuilt c178374 and matched file for
file (both packages, both engines; the SBOMs are not compared by
design).

**Uploaded and checked as served:** `scripts/upload-release.mjs` put the
ten files in the releases bucket after checking `manifest.json` against
the six files it lists. A lab host on 1.6.0 (`logline-ubuntu`, its
1.6.0 binary put back for this) ran `upgrade fetch --version 1.7.0`:
the manifest from logline.cloud verified with the release key 1.6.0
carries and the binary arrived with the signed SHA-256; `upgrade
--staged 1.7.0 --check` passed six checks, the new resource protection
line among them; `upgrade --staged 1.7.0 --yes` upgraded it, doctor
showed `resource guard` ok, and the `resource-guard` search's failure
from the minutes on 1.6.0 cleared at its first run on 1.7.0.

**The lab cluster** (every node's 1.6.0 binary put back first) upgraded
through `upgrade stage --version 1.7.0 --from` with that binary, since
the lab license is not known to logline.cloud; `stage` checked it
against the signed manifest each time. Order: the witness, both
replicas of shard 1, node-c (the leader, `--force` for shard 2's single
replica), node-i. Replication stayed 0 s behind with an empty insert
queue, strict cluster TLS stayed on, and every engine node's guard
reported ok. Found on the way: `upgrade stage --from` without
`--version` takes logline.cloud's latest, which was 1.6.0 until the site
moved; it refused the 1.7.0 binary and changed nothing.

## The gate

CI (`check`, `integration`, `gosec`, `govulncheck`, `gitleaks`) passed on
every pull request of the release (#446, #449 to #453) and on `main`
at c178374. semgrep ran with CI's configuration on #449's code (0
findings); fuzz was not run for this release, which changes no parser.
Before the release, #449's code ran on a throwaway container with a
2.4 GiB capped disk (10 halts, 8 days rolled off, no HEC, file or agent
event lost) and on the lab cluster (a halt on every node, roll-offs
racing on both replicas of shard 1 with every other index's count
unchanged).

Run here on this branch (Windows 11, Go 1.27.4), on 2026-11-25:

- `gofmt -l .` empty; `go vet ./...`, `GOOS=linux go vet ./...` and `go
  vet -tags integration ./...` clean.
- `go test -count=1 ./...` passed, every package.
- `go test -count=1 -tags integration` of `internal/guard`,
  `internal/hec`, `internal/install`, `internal/server` and
  `cmd/logline` with `LOGLINE_CH_DSN` at `logline-ch268` (ClickHouse
  26.8.34.13) passed, `TestRollOffOnClickHouse`, `TestRollOffRecover`
  and the new `TestRollOffRecoverWhileCopying` among them, no golden
  file rewritten. The corpus was not run: nothing here touches the
  search language. `TestRollOffReplicas` needs a ClickHouse with Keeper
  (`LOGLINE_CH_KEEPER_DSN`) and skipped; this review's change to a
  roll-off step only moves the journal, which that test's planners do
  not use (no store).

## Not verified here

- **No rehearsal** (the owner's standing choice): no upgrade of a 1.6.0
  package host with data, at 92% disk or otherwise, no fresh install
  from the 1.7.0 package, no node-by-node upgrade of the lab cluster.
  The grace (D448-21) ran in unit and API tests with a stand-in prober,
  and the upgrade check's verdict with judged samples; the check's
  measurement as root from a shell (`HostProber` from the CLI, whose
  cgroup is the shell's, not the engine's) was not run on a host.
- **The pages in a browser**: the banner's watch-only line, the gauge's
  "watched only" badge and the history words, checked with `node
  --check` only. The Upgrade page's new `resource protection` row is the
  staged binary's report, which the page already lists.
- **Clusters**: the grace on a cluster's nodes as each upgrades, and a
  1.6 and a 1.7 node side by side; #449 ran the halt on the lab cluster
  (#452's record), not the upgrade.
- **The replica test** after this review's journal change (no Keeper
  ClickHouse at hand; the change does not reach it, above).
- **Agents**: a 1.6 agent against a halted 1.7 engine was read from the
  code (`client.go`, `pipeline.go` at `v1.6.0`), not run; whether a 1.7
  agent paused by one node should try its other engines is left to the
  owner (C4).
- **The first signed manifest**: a 1.6.0 host taking 1.7.0 from the
  Upgrade page through logline.cloud happens with the release (the
  coordinator's check after the upload).
- **Two engines on one ClickHouse** with roll-off (D448-22): documented,
  not fixed.

## The release notes (draft)

In the sections of VERSIONING.md, after *Upgrading*. The text between
the two rules is the draft; links point at the `v1.7.0` tag, which does
not exist yet. The same text, from *Upgrading* down, is `NOTES.md` for
`release sign` and the upload.

---

Logline 1.7.0 is free to use and closed source. This release adds
resource protection: every node watches its disks and its memory, and
before they fill it holds new events back without losing them where the
sender can wait, or, if you choose, rolls off the oldest days of events
to make room. Everyone signed in is told, the administrators by a new
built-in alert, and ingestion resumes by itself once there is room.

## Upgrading

`sudo logline upgrade` with the new binary moves a 1.x host to this
release, with a backup first and `upgrade --rollback` as the way back
([docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.7.0/docs/INSTALL.md), "Upgrading"); a host on 1.6.0 can also take it from
Settings, Upgrade, and a cluster's nodes from the Cluster page. A host on
1.5 or older upgrades to 1.6.0 first: this is the first release signed
only with the release key that 1.6.0 carries. The pinned ClickHouse and
Vector and the events table are the same as in 1.6, so only the engine
moves.

**Resource protection is on from the first start.** When a disk reaches
90% or the memory 95%, new events are held back until it is back at 85%
or 90%: HEC senders are answered 503 "Server is busy" with
`Retry-After` and keep their events, agents pause and keep their
positions, file inputs resume from their checkpoints, TCP listeners
close (senders with a queue keep their events), and UDP inputs drop what
arrives, counted. Nothing is deleted unless you choose to roll off old
logs.

- **Before you upgrade**, read the `resource protection` line of `sudo
  logline upgrade --check` (or the Upgrade page's check). It names any
  disk or the memory already past critical.
- **A disk or the memory already past critical when 1.7.0 first starts
  is watched only**: ingestion goes on as before the upgrade, the
  banner on every page and the Health page say so, and the
  `resource-guard` alert fires. It is guarded from the moment it is back
  under its resume point, a disk is about to fill completely, or an
  administrator saves the settings under Settings, Resource protection.
  Free space, or choose there what suits the host: roll off old logs,
  other thresholds, or watch only.
- **Add an action to the new `resource-guard` alert** (an email, a
  webhook, a chat or paging destination) on the Saved searches page, so
  a halt reaches you and not only the alert inbox.
- **The Health page and doctor have a `resource guard` line**, which
  warns from 80% disk or 85% memory.
- **Load balancers** that probe HEC's health endpoint take a halted node
  out of rotation: it answers 503 while halted.
- **Two engines sharing one ClickHouse without a cluster**: do not
  choose roll-off there; halting is fine.
- **Before rolling back to 1.6**, disable the `resource-guard` alert:
  1.6 does not know its check, so it fails every minute (it sends
  nothing). Back on 1.7, a resource already past critical is watched
  only again.
- **Clusters** upgrade one node at a time in the order of
  [docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.7.0/docs/CLUSTER.md), "Upgrading a cluster". Each node guards
  itself; the banner and the Health page show every 1.7 node's halt.

## Added

**Resource protection** ([docs/RESOURCE-PROTECTION.md](https://github.com/Wimanaconda/logline/blob/v1.7.0/docs/RESOURCE-PROTECTION.md))

- Every node watches each filesystem Logline writes to (ClickHouse's
  disks, Vector's buffer, the engine's data, the logs, the backups) and
  the memory, every five seconds, with warning, critical and resume
  thresholds, a forecast that acts early when a disk would fill within
  minutes, and a warning when there is no room for ClickHouse to merge
  the largest day.
- At critical, as you choose: **halt new logs** (the default) in the way
  that loses the least for each kind of sender; **roll off old logs**,
  deleting the oldest whole days first, moving them to a cold tier
  first when there is one, never today, never protected indexes
  (`_audit` by default), never under each index's minimum days; for the
  memory, **shed load** by stopping the heaviest search and holding the
  scheduled searches.
- **Settings, Resource protection**: gauges for every resource, the hold
  and what is held where, a preview of what a roll-off would take,
  Roll off now, Resume now, the settings and the history.
- **A banner** on every page for everyone while a node halts or sheds,
  with the way out for administrators.
- **The `resource-guard` built-in alert** and the `resource guard` Health
  and doctor check.
- **`logline storage guard`** `status`, `set`, `preview`, `rolloff`,
  `resume` and `history`.
- The API: `/api/guard`, `/api/guard/notice`, `/api/guard/settings`,
  `/api/guard/preview`, `/api/guard/rolloff`, `/api/guard/resume`.
- Agents pause when the engine asks and send what they kept when it
  resumes.

## Changed

- `sudo logline upgrade --check` and the Upgrade page measure the disks
  and the memory before an upgrade from a release without resource
  protection.
- HEC answers 503 with `Retry-After: 30` while ingestion is halted, on
  events, raw and health.
- An agent's event post answers 503 with `Retry-After` while the engine
  halts ingestion.

## Fixed

- A document written by a command run as root in a new directory of the
  state store left the directory root's, so the engine could not list
  it; baselines and threat intelligence then failed to read the store.
  New directories take their parent's owner.

---
