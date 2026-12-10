# TODO

Where the work stands and how to pick it up. The long-form plan is
[DESIGN.md](DESIGN.md) (section 14 has the phases); each `docs/*.md` page
ends with a "Not yet" list for its area. Open work is tracked as GitHub
issues labelled `phase-1`, `phase-1b`, `phase-2`; this file is the map.

## Release 1.2.0 (plan, 2026-11-11)

#234. A minor release ([docs/VERSIONING.md](docs/VERSIONING.md)): everything
merged since `v1.1.0`, pull requests #156 to #233 (209 commits). This is
the checklist. The owner runs it; the pieces handed to the maintainer
are marked *(maintainer)*.

*Where it stands (2026-11-15):* the maintainer's pieces are merged,
pull requests #237 to #255, with the owner's answers to the eleven
questions the maintainer raised
recorded on the pull requests concerned: the promise check and the two
fixes it asked for (#242 CSV paging, #243 a retention over the maximum),
`restore` running the schema step (#247), `OR` binding before the
implied `AND` (#253), numeric `min` and `max` on text values (#254),
chart tooltips drawn on the canvas (#255), `fields.input_id` (#244),
syslog `structured_data` and `msgid` (#245), the cluster upgrade
procedure and the two-versions rule (#240), the docs (#238) and the
notes draft (#237). Two bugs found on the lab the same day: the nightly
backup's state mirror took Vector's group off its configuration
directory (#262, fixed in #263), and a timing flake in a retention test
(#264). Waiting for 1.2.1: the top bar at phone width (#251), `timechart
... by` filling empty buckets for `avg` and `max` (#252), the cluster
upgrade refusals (D234-5, 6 and 8) and `upgrade` learning the witness
(D234-7). Left before the tag: steps 2 and 4, the lab run of step 3,
then the build and the publishing.

**What is in it**, issue by issue, which is also the outline of the notes:

- *Scale:* a cold tier (#124), the state store and a stateless engine
  (#125), skip indexes and a pruning ordering key for long ranges (#126),
  the measured ceiling of one host and the sizing table (#127), cluster
  replicas and failover (#128), shards, ingest nodes and rebalance
  (#129), encrypted backup archives and parts (#140).
- *Search:* the rest of `join`, `append` and subsearches (#119), lookups
  round two (#120), macros (#131), stable `sort` (#170).
- *Ingestion:* collection agents for every OS, downloaded from the UI
  (#118), connectors and apps (#117), HEC batches read event by event
  (#196).
- *Alerts, auth, dashboards, retention, jobs, operations:* #130, #131,
  #132, #133, the kept and streamed jobs of #134 (a Splunk-shaped
  endpoint is not planned), #135.
- *Fixed:* #155 (a retention past 2106), #168 (Windows state rename),
  #170, #184 (a lookup on one cluster node), #196, #198.
- The pinned ClickHouse and Vector are unchanged since 1.1.0
  (`internal/install/layout.go`); nothing is deprecated that the docs
  say so (to confirm in step 1).

**Before the tag**

1. **The promise check** *(maintainer)*. Read `git diff v1.1.0..main` against
   VERSIONING.md, "What the promise covers": the events table's columns
   and types, the `/api` and `/api/v1` shapes the docs describe, CLI
   flags and `--json` output, `engine.env` / `engine.local.env`
   variables, the store documents, the backup format (a 1.1.0 archive
   must restore on 1.2.0, encrypted archives are new). Anything removed
   or renamed is either put back or is a 2.0 change; anything that
   behaves differently goes under *Changed* in the notes. Write the
   findings in `docs/review/RELEASE-1.2.md`.
   *Done 2026-11-12: nothing was removed or renamed; two fixes are
   proposed before the tag (CSV job results stopped paging; a retention
   over the new maximum stored by 1.1.0), one choice is the owner's
   (what a restored 1.1.0 archive leaves behind), and seventeen changed
   behaviours are listed for the notes.*
2. **The upgrade rehearsal** (owner, on the lab). A fresh systemd
   container installed from the 1.1.0 package in `dist/release`,
   licensed, with inputs, dashboards, saved searches, alerts, lookups and
   a few million events; then the 1.2.0 binary's `upgrade --check`,
   `upgrade --yes`, `doctor` all ok, the schema reconcile's skip indexes
   materialized, the kept-jobs table, retention and the store as before;
   then `upgrade --rollback` and forward again. Last, the test host
   `logline-ubuntu` (1.1.0, licensed; its lease runs to 2026-11-23).
3. **Cluster upgrades** *(maintainer designs, owner tests)*. CLUSTER.md does not
   say how to upgrade a cluster (node order, the witness, ingest nodes,
   mixed versions while it runs). No 1.1.0 host is a cluster, so 1.2.0
   ships without it only if the notes say so; the procedure has to exist
   before 1.2.1. Preferred: a short "Upgrading a cluster" section, tried
   on the lab cluster (ubuntu2 to ubuntu6).
   *Designed 2026-11-12, not run: the section is in CLUSTER.md, the
   reasons and what `upgrade` should refuse in
   [docs/decisions/CLUSTER-UPGRADE.md](docs/decisions/CLUSTER-UPGRADE.md)
   (D234-1 to 10; none of the refusals is built, and a witness has no
   upgrade command), the lab steps in docs/review/TESTS.md. The section
   and VERSIONING.md's two-versions rule are merged (#240,
   2026-11-15). Run on the lab 2026-11-15 (CLUSTER.md, "Tried on the
   test containers: an upgrade"): the section held as written, so it
   ships without the "not yet run" mark; what the run added to it is
   there too.*
4. **The full gate**: `gofmt -l .` empty, `go vet ./...` and
   `go vet -tags integration ./...`, `go test -count=1 ./...`, the
   integration tests and the corpus against ClickHouse 26.8.34.13, the
   nightly bench green on main.
5. **Docs** *(maintainer)*: README's "Releases are tags ... with the packages
   attached" (wrong since 1.1.0: packages come from logline.cloud), its
   build lines' `1.0.0`, INSTALL.md's `logline_1.1.0_amd64.deb`, this
   file's State section, DESIGN.md's status lines.
   *Done 2026-11-15 (#238); README's Status section describes 1.2.0.*
6. **The notes** *(maintainer drafts)*: *Upgrading* first (what `upgrade` does
   to the table this time: the skip-index build is a background mutation
   that costs disk and CPU for a while), then *Added*, *Changed*,
   *Fixed*, *Deprecated*, in the voice of the 1.1.0 release.
   *Drafted 2026-11-12 at the end of docs/review/RELEASE-1.2.md, with
   the lines that wait on a decision listed above the draft; the
   decisions are in it since 2026-11-15 (#237).*

**The build** (owner, on main at the merge to be tagged)

```bash
go run ./cmd/mkagents --version 1.2.0
go run ./cmd/mkreach --version 1.2.0   # since 1.4.0 (#349)
for a in amd64 arm64; do
  GOOS=linux GOARCH=$a CGO_ENABLED=0 go build -tags agents,reach -trimpath -ldflags "-s -w -X main.version=1.2.0" -o dist/release/logline-linux-$a ./cmd/logline
  go run ./cmd/mkdeb --binary dist/release/logline-linux-$a --arch $a --version 1.2.0 --out dist/release/
done
(cd dist/release && sha256sum logline_1.2.0_*.deb logline-linux-* > SHA256SUMS)
```

Then `logline version` says 1.2.0, the package installs on a fresh
container, and the Agents page offers the downloads (the `agents` tag).

**Publishing**

1. Tag `v1.2.0` (annotated) on that merge and push the tag.
2. A GitHub release with the notes only. **No assets**: packages go to
   the site, never to GitHub (1.1.0's rule).
3. In the website repository: `node scripts/upload-release.mjs 1.2.0
   ../logline/dist/release` (*since 1.4.0 a `NOTES.md` in that directory,
   the release's notes in Markdown, goes up with the files: the Upgrade
   page shows it from the signed manifest, D305-11*), then one pull request: `site.version` and
   `site.released` in `src/lib/site.ts`, the changelog entry, the docs
   mirror at the tag, the install page's file names, and the site
   description that still says "single-host" (clusters are in 1.2.0).
   Four CI checks, then merge.
4. An announcement on Discord, if the owner wants one (outward-facing:
   the owner's call and the owner's words).

**After**

- Bump `version` in `cmd/logline/main.go` and `cmd/logline-agent/main.go`
  to `1.3.0-dev`. Both said `1.1.0-dev` through all of 1.2's work, where
  VERSIONING.md wants the next version; agents built from main in that
  time report 1.1.0-dev and take 1.2.0 as newer, which is right.
- Upgrade the lab hosts, and the cluster lab once step 3 is settled.
- This file's State section gets a 1.2.0 paragraph.

## State (2026-12-09, open source)

**Logline is open source under the Apache License 2.0 from 1.9.0**
(`LICENSE`, `NOTICE`, `TRADEMARKS.md`, [docs/LICENSING.md](docs/LICENSING.md)).
**1.9.0 was released on 2026-12-09** (tag `v1.9.0` on d639fa62, the
first release from this public repository; issue #4,
[docs/review/RELEASE-1.9.md](docs/review/RELEASE-1.9.md)). The license
key, the agreement, the check-in, the beacon and limited mode are gone;
their commands, flags and endpoints stay as shims that do nothing until
2.0 ([docs/VERSIONING.md](docs/VERSIONING.md), "Deprecated in 1.9.0").
The engine reaches logline.cloud only for the update check, support
cases (proven by claim codes) and the app library. The history before
1.9.0 is in the private archive `Wimanaconda/logline-archive`; issue
and pull request numbers in these docs from before 1.9.0 refer to it.
Reproduced from a clean clone of this repository file for file; a 1.7.0
lab host fetched it from logline.cloud and upgraded. Main builds as
1.10.0-dev. Open: #1, #2.

## State (2026-12-03)

**1.8.0 was released on 2026-12-03** (tag `v1.8.0` on 9e5fef6a, pull
request #472 with [docs/review/RELEASE-1.8.md](docs/review/RELEASE-1.8.md),
issue #471): Report a problem and support conversations answered in the
inbox and the bell (#470), the license agreement 3.0 (#469), the guided
settings pages (#457 to #463), the new logo (#465), quieter health on a
quiet host (#458, #459) and the installer's umask fix (#455). The review
added a refusal of a rollback to 1.7 while the firewall's Everything
scope has always-allowed entries (D4). Reproduced in a clean Linux
container file for file; a 1.7.0 lab host fetched and verified it from
logline.cloud and its upgrade check passed. Nothing breaks the promise.
Main builds as 1.9.0-dev. Open: #315, #351, #134.

## State (2026-11-25, 1.7.0)

**1.7.0 was released on 2026-11-25** (tag `v1.7.0` on c178374, pull
request #453 with [docs/review/RELEASE-1.7.md](docs/review/RELEASE-1.7.md)):
resource protection (#448), with a watch-only start for anything
already past critical at the upgrade (D448-21) and the check before it,
and the first `manifest.json` signed by the release key (for hosts on
1.6.0 or later; 1.5 and older go through 1.6.0). Reproduced in a clean
Linux container file for file; a 1.6.0 lab host fetched and verified it
from logline.cloud and upgraded; the whole lab, the cluster included,
runs 1.7.0 with strict cluster TLS. Nothing breaks the promise. Open:
#315, #351, #134; a paused agent stays on its halted engine rather than
trying its next one (a follow-up).

**Resource protection, as it went in** (#448; pull
requests #449 and #450, docs/RESOURCE-PROTECTION.md, decisions D448-1 to
D448-20). Each engine measures every filesystem Logline writes to and the
memory every 5 s; at critical a disk halts new logs by default (HEC 503
with Retry-After, agents paused at their file positions, inputs resumed
from checkpoints, UDP drops counted) or, when an administrator picks it,
rolls off the oldest whole days (never today, per-index minimums,
`_audit` protected, platform indexes last, a day swapped for its kept
events in one `REPLACE PARTITION` so replicas cannot lose them); memory
halts or sheds load. Every signed-in user sees a banner, administrators
get the fix in it, the `resource-guard` built-in files a critical Inbox
item, and Health and doctor fail. Tested on a throwaway container with a
2.4 GiB capped disk (10 halts, 8 days rolled off, no HEC, file or agent
event lost) and two replicas in four race orders; on the lab single host
(1.7.0-dev.450) a halt forced by low thresholds showed the banner,
preview, page, history and the Inbox item 39 s later, and resumed by
itself. #450 fixed what the lab found: a state directory made by root
stayed root's, which blocked the history, the Inbox and the baseline and
intel readers. On the lab cluster (every node on
1.7.0-dev.451): a threshold-forced halt stopped all four engine nodes
within 3 s, showed a banner per node on every node's pages, answered HEC
503 with Retry-After 30, and resumed all four; a roll-off run on both
replicas of shard 1 at the same moment (they replaced the same days within
a third of a second) and on shard 2 deleted exactly the 12,000 test events
it was allowed to and left every other index's count unchanged on both
replicas, the real `os` events on those days included. Not yet verified:
a cold tier's move, memory at the default thresholds, old agents and
queuing TCP senders. Polish left: on a cluster the banner stacks one block
per halted node (four fill the screen), and two replicas that replace the
same day both count its deleted events in their history.

## State (2026-11-22, 1.6.0)

**1.6.0 was released on 2026-11-22** (tag `v1.6.0` on 67881a1, pull
request #440 with [docs/review/RELEASE-1.6.md](docs/review/RELEASE-1.6.md)),
the first release signed with the owner's release key (`4574e0ad...`):
everything since `v1.5.0`: the firewall and proxy round, the security
pass and its follow-ups, the backups round, Keeper and interserver TLS on
clusters (#444: `logline cluster tls`, four reversible steps the
administrator starts, never on an upgrade), and the upgrade
compatibility fixes (#441: loopback destinations that worked are kept for
review, only `_alerts`, `_audit`, `_internal` and `_metrics` are
reserved, `services.control` on input read as before and deprecated).
Three deliberate changes stay without a migration and are first under
*Upgrading*: `logline service` without sudo refused for group members,
restores refusing unsealed copies and executable configuration without
root's flags, and `foreach` taking field names as names. Before the tag:
the lab scan and manual checks (#442), the root boundary (#443: a restore
from the page keeps /etc/logline and prints root's command; doctor and
Vector's configuration without following links; several keys in
release.pub), and a rollback refusal on a TLS cluster (#445). The build:
signed agent builds and `SHA256SUMS.sig`, `release verify` clean,
`scripts/release-check.sh` in a clean Linux container matching the
Windows build file for file, the upload verified by a lab host fetching
1.6.0 from logline.cloud; signing found that `release sign` could not
pass a `-trimpath` build (Go records no `-ldflags` for it), fixed in
#446 after the tag (1.6.0 was signed with that fix). semgrep and fuzz ran
by hand on GitHub once, both clean. The library had nothing to publish.
The whole lab runs 1.6.0; its cluster runs strict TLS (writes paused at
most 5.5 s during the rollout). Issues #409, #414, #415 and #417 are
closed; open: #315 (real Windows and macOS agent runs, with the signed
build checks), #351 (summaries round two) and #134 (deferred). The
website runs 1.6.0 with its accuracy pass; its #99 stays open until the
CSP is enforced after a week of clean reports. Next release: the first
`manifest.json` signed by the release key (VERSIONING.md).

**1.5.1 was released on 2026-11-20** (tag `v1.5.1` on 6f01671, branch
`release-1.5`, pull request #424): a security and fix release on
`v1.5.0`, the four urgent findings of the security pass (#410, pull
request #423 on main: `round()`'s places reaching the SQL, a HEC body
unpacked before its token was checked, a summary filled through a later
macro, the support bundle following links) and the state store's
double-kept write (#420, pull request #421), picked unchanged.
[docs/review/RELEASE-1.5.1.md](docs/review/RELEASE-1.5.1.md) has the
check and the notes. The website fixed the fifth finding, approved
library files rewritten after review (website #97, pull request #100:
the migration applied, 63 hashes recorded, none written after review).
The site says 1.5.1 (website #101). The lab ran the tagged build until
the security pass merged; it now runs main (below).

**The firewall and proxy round was built on 2026-11-20** (umbrella
#400): rules per listener in the engine's own listeners (#401, pull
request #418), in Vector's inputs (#402, #425) and on a Settings,
Firewall page with a preview and a trial (#403, #422); one outbound
proxy setting with a trusted CA for every call the engine makes (#404,
#419), an outbound allow-list by host and ClickHouse's cold tier through
the proxy (#405, #426), and agents through a proxy (#406, #408). Logline
never changes the host's own firewall, and threat intelligence is not
turned into deny lists (both decided for safety). Decisions D401 to
D406 in docs/review/DECISIONS.md. Not run on the lab: a Squid or
TLS-inspecting proxy, enforce mode on the cluster, agents behind a real
proxy.

**The security pass was built on 2026-11-20** (umbrella #409, website
#96), from a threat model and a survey of both repositories
(docs/SECURITY.md): the search language held inside quoted SQL with
limits on nesting, length and timechart buckets, fuzz targets and a
narrower search account (#411, pull request #434); a route table every
route must enter with a capability or a reviewed public reason, run-as
rules for objects that act as their owner, and `services.control`
split into `operations.run` and `upgrades.run` (#412, #429); sign-in
off the store's lock, capped SSO flows, a HEC memory budget, per-account
budgets for expensive endpoints, HSTS and the security headers (#413,
#428); the root helper answering root and the engine alone, safe
restores and tighter unit sandboxes, which also fixed nightly backups to
a path target failing on a read-only file system (#414, #433); a release
key kept offline, signed agent builds, downgrades refused from the UI
and every CI action pinned (#415, #430); one outbound address policy
and reserved platform indexes for senders (#416, #432); semgrep rules,
a weekly fuzz run, a DAST recipe and SECURITY.md (#417, #431). The
website's #98 (pull request #102: releases served as signed offline,
narrower keys, the bot without Administrator) and #99 (#103: throttles,
the per-license host cap, a report-only CSP, security.txt) are merged
and live with their migrations applied. Every branch was tested stacked
on the ones before it, and the lab cluster and logline-ubuntu run main.
Decisions D411 to D417 in docs/review/DECISIONS.md, the website's 52 to
55 in its DECISIONS.md. Still open: Keeper and interserver TLS (#414,
D414-12: a staged client-certificate rollout with its own cluster test),
the first signed release (#415: 1.6.0 is built with
`LOGLINE_RELEASE_KEY` set, docs/VERSIONING.md), the DAST scan on the lab
and the manual checks (#417), the macOS agent user on a real Mac, the
website CSP enforced after a week of reports and HSTS (#99). Waiting on
the owner: the website steps in its LAUNCH.md sections 9 and 10.

**Later on 2026-11-20, the owner's answers.** The release key was made
(`logline release keygen`) and its public half committed in
`internal/releasekey/release.pub` (pull request #435), so main and 1.6.0
carry it; the private half is with the owner, kept off every
repository (for now in a local secrets file, until it is moved somewhere
safe).
Builds from main now verify agent builds: a test or lab agent built
without the key needs `trust_unsigned_builds` in its agent.json (the
installers' `--trust-unsigned-builds`). Security reports go to a private
"Report an issue" ticket in the Discord server, titled "Security", joined
from https://logline.cloud/security, with the signed-in contact page as
the way in without Discord (pull request #436, D417-13; website #104,
its DECISIONS.md 56). **1.5.2 was released** (tag `v1.5.2` on 5b83cd8,
branch `release-1.5`, pull request #437, website #105): the nightly
backup to a `path` target failed on every 1.5 host with "read-only file
system" because of the backup unit's sandbox; a drop-in now names the
target, paths with spaces work. On main the **backups round** (pull
request #438, DBK-1 to DBK-15) made the fix robust and built the
Settings, Backups page: what needs attention with a fix for each, the
last backup and failure, the next run, the target and the space, a
target form that tests before saving (and again inside the nightly
backup's sandbox, which doctor, Health and a built-in alert repeat), Back
up now with progress, Seal, Verify for local and remote backups, the
schedule and how many to keep, the passphrase, and the restore commands;
`backup schedule`, `backup verify` and `backup target test` are new
commands. The whole lab (cluster and logline-ubuntu) runs main at
be55abe; a path target with a space was saved, tested and reached by the
nightly unit on logline-ubuntu, then cleared.

**1.5.0 was released on 2026-11-20** (tag `v1.5.0` on 7c94c05, issue
#398, pull request #399): everything merged since `v1.4.0`, pull
requests #381 to #399, the round and the cleanup below.
[docs/review/RELEASE-1.5.md](docs/review/RELEASE-1.5.md) has the promise
check (nothing removed or renamed; six changes under *Upgrading*: the
missing-field comparisons, `where` and `eval` reading a missing field
as null, multivalues after `spath`, `$word$` in actions, the send
limits for older alerts, and `readonly` granted without
`tokens.write`) and the notes. There was no rehearsal (the owner's
standing choice). The owner left every open decision to the most
reliable choice that does not hurt users or their machines
(2026-11-20): D364-1 changed and D380-5 fixed (pull request #397), the
179 decisions marked proposed agreed as built, the rest kept with their
reasons in docs/review/DECISIONS.md. The notes are on the GitHub
release, the seven files and `NOTES.md` on logline.cloud. The library
was checked at the tag: its 63 entries already matched, so nothing was
published. The lab
cluster and logline-ubuntu run the tagged build (doctor: no failures).
`main` is 1.6.0-dev from here. Next: the firewall and proxy round,
umbrella #400 (#401 to #406), then a comprehensive security pass.

**The 1.5.0 feature round was built on 2026-11-19**, on `main` for the
next release: search-time multivalue fields read by `table`, `fields`,
`where`, `search` and `stats` BY and listed in the events' field list
(#345, pull request #384, D345-1 to D345-5); the summaries' late events,
a subset of the BY fields and `top`, `rare` and `chart` from summaries
(part of #351, pull request #385, D351-1 to D351-5); Sigma correlation
rules (`event_count`, `value_count`, `temporal`) and the count of what a
suppression window holds (#382, pull request #387, D382-1 to D382-10);
and a one-line install for Windows agents with the Windows run of the
fleet features (#383 and part of #315, pull request #388, D383-1, D383-2,
D315-1). Each was checked on one host and in the cluster form by golden
plans and on ClickHouse 26.8, and later on the lab cluster (below).
D383-1 is for the owner: the Windows agent stays under `%ProgramData%\Logline Agent`
rather than Program Files, as the issue asked.

**After the round, on 2026-11-19**, the four features ran on the lab
cluster, two shards and an ingest node, and worked. A saved search's
actions can use values from its results: `$result.<field>$` and the
short `$<field>$`, the alert's own `$alert.<name>$`, a fallback after a
bar and `$$` for a dollar sign, sent once per firing or for each result
row, with a limit of 25 sends a run by default (1,000 at most), optional
hourly and daily caps, allowed mail domains and a preview that sends
nothing (#390, pull request #391, D390-1 to D390-12). The data sources,
`/api/fields` and the input and HEC counts read every shard on a cluster
(#392, pull request #393). The lab cluster and logline-ubuntu run
e774e39 as 1.5.0-dev. Then a cleanup round: a comparison on a field an
event does not have no longer matches the event, and `field=*` means the
field is present, in the search command, `where` and `eval`, and the
summaries' BY-subset rule counts those terms as proof of the field
(#386, pull request #394, D386-1 to D386-6); and the five tests that
failed now and then each had their race fixed, three of them in the
product: the server waits for its background work when it closes, an
extraction's cost is its fastest pass, and an ops job removes its
secrets before it is marked ended (#380, pull request #395, D380-1 to
D380-5). The lab does not run #394 and #395 yet. Open: the rest of #351
(panels on a base search, the t-digest percentile, the
Operations page backfill, configuration history and backups), the
elevated and macOS parts of #315, #134 deferred, and the owner's
decisions D383-1, D390-1, D390-7, D390-8, D386-2, D380-5, D364-1,
D364-3, D364-6, D364-8 and D358-3, and whether an offline license's
update check stays off. All of these decisions were settled on
2026-11-20 (above).

**1.4.0 was released on 2026-11-19** (tag `v1.4.0` on 9ef43d7, pull
request #379): everything merged since `v1.3.0`, pull requests #322 to
#379. That is the round of #305 and #313 to #319 (the Sigma rule runner,
`iplocation`, removing a cluster node, upgrading a host from the UI, the
Vulnerabilities page), the 1.4.0 feature round (the alert inbox and
cases, Slack, Teams and PagerDuty destinations, threat intelligence,
baselines, point-and-click field extraction, summaries), shared search
results (#358, #362), API tokens for every account (#364), the upgrade
notices (#357, #361), `engine.env` lines of the operator's own kept
(#366), the UI's "null" text (#355), the Health page's shard checks on a
cluster (#356) and a software bill of materials with every release
(#347). [docs/review/RELEASE-1.4.md](docs/review/RELEASE-1.4.md) has the
check against the versioning promise (nothing removed or renamed; three
changes said under *Upgrading*: the `readonly` role's `tokens.write`,
the stricter `POST /api/tokens` and the update check) and the notes
draft. There was no rehearsal: the owner chose to ship without one
(2026-11-18), and the review says what that left unverified. The notes
are on the GitHub release, the seven files (two packages, two binaries,
`SHA256SUMS` and the two SBOMs) and `NOTES.md` on logline.cloud, and the
site says 1.4.0 with its docs mirror at the tag, now with the eight
documents 1.4.0 added. The library was checked at the tag (the
website's LAUNCH.md, section 8): its 63 apps, sourcetypes and dashboards
already matched, so nothing was published. The lab cluster and the single
host logline-ubuntu run the tagged build. `main` is 1.5.0-dev from here.

**1.3.0 was released on 2026-11-17** (tag `v1.3.0` on 1faf972, issue
#314): everything merged
since `v1.2.0`, pull requests #273 to #320 and the release pull request
that closes #314. That is the free-and-closed round (agreement 2.0, the
health beacon, the License page, support cases from the UI, the recorded
acceptance of #313), the 1.3.0 round (the search editor, command set round
three, operations from the UI, collection agents round two and the fleet
of #310, the Apps page's review state, four connector apps), the 1.2.1
fixes #251, #252 and #267 to #271, the cluster upgrade refusals and the
witness's upgrade (#295), and the striped field list (#309).
[docs/review/RELEASE-1.3.md](docs/review/RELEASE-1.3.md) has the check
against the versioning promise (one removed flag, the issuer's `license
sign --evaluation`, and the agreement question that `--yes` alone no
longer answers, both allowed and said there), the rehearsal and the
notes draft. The rehearsal ran the release build: a 1.2.0 host from its
package upgraded, rolled back and upgraded again with data, alerts, a
dashboard, a lookup and an agent intact; a fresh install from the
package with `--accept-license`; and the lab cluster (ubuntu2 to 6)
upgraded node by node in the order `upgrade` prints, with ingest and
search running throughout. It found one bug, fixed in the release pull
request: on a cluster still on 1.2 the witness's version record was never
written to Keeper, so every data node refused "the witness goes first".
The notes are on the GitHub release, the packages on logline.cloud, and
the site says 1.3.0 with its docs mirror at the tag. The library holds
the official apps, sourcetypes and dashboards, seeded at the tag with
`pnpm seed-library --engine-version 1.3.0` (the website's LAUNCH.md,
section 8). The lab cluster runs the tagged build. `main` is 1.4.0-dev
from here. The next round is issues #305 and #313 to #319: the Sigma rule
runner (#317), `iplocation` (#319), removing a cluster node (#318, *built
2026-11-17*) and
upgrading a host from the UI (#305, *built 2026-11-17*) come first; the vulnerability page
(#316) and the Windows agent run (#315) wait. The 1.4.0 feature round follows with the
alert inbox and cases (#332, *built 2026-11-17*), on which the chat and paging actions
(#333, *built 2026-11-17*), threat intelligence (#334, *built 2026-11-17*) and baseline alerts (#336, *built 2026-11-17*) build; point-and-click field extraction (#335, *built 2026-11-17*) and summaries (#337, *built 2026-11-17*) stand beside them.
Sharing a done search job by link, its results opened without running it and kept a week from the share (#358, *built 2026-11-18*: `POST`/`DELETE /api/v1/jobs/{id}/share`, `job_rows_shared`, JOBS.md "Sharing a result", decisions D358). A shared result opens for every signed-in account that may search, whatever its index access, and Run again uses the reader's own access (#362, the owner's change to D358-3, *built 2026-11-18*).
API tokens for every account (#364, *built 2026-11-18*): the built-in `readonly` role holds `tokens.write`, the Account page makes a token with a builder (presets, scope, expiry, indexes, capabilities, saved search, a live summary and an example request), and `shared_results` says whether a token reads results others share, off by default for a token with an index list (AUTH.md "API tokens", decisions D364).
The upgrade notices of 2026-11-18 (#357, *built 2026-11-18*,
[docs/decisions/UPGRADE-NOTICES.md](docs/decisions/UPGRADE-NOTICES.md)) add the update check
and its banner for administrators, the confirm's measured downtime warning, the banner every
signed-in user sees while an upgrade runs, and a failure path that says what each failure left;
run on the lab cluster on 2026-11-18, whose six rough edges are fixed by #361 (*built 2026-11-18*:
refused checks drawn as a table, the banner by role, the witness's rollback text, the version of
before from the kept binary, a rolled-back node's record left to its engine, the release server
and proxies passed to the release jobs; UPGRADE-NOTICES.md, "After the lab run"). D358-3 stays
open for the owner.

**1.2.0 was released on 2026-11-15** (tag `v1.2.0` on 291c1f6, issue
#234): the whole of the two "Roadmap (owner, 2026-11-09)" sections
below, pull requests #156 to #272: the cold tier, the state store and
the stateless engine, skip indexes for long ranges, the measured ceiling
of one host, the cluster (replicas and failover, shards, ingest nodes,
rebalance; [docs/CLUSTER.md](docs/CLUSTER.md)), encrypted copies at the
backup target, the rest of `join`, `append` and subsearches, lookups
round two, macros, collection agents, connectors and apps, and round two
of alerts, auth, dashboards, retention, jobs and operations. "Release
1.2.0" above was the checklist (the check against the versioning promise
is #237, the upgrade rehearsal and the cluster run are in
docs/review/RELEASE-1.2.md and CLUSTER.md); the notes are on the GitHub
release, the packages on logline.cloud, and the lab hosts run the tagged
build. `main` is 1.3.0-dev from here; what the release left for 1.2.1,
issues #267 to #271, is built and ships in 1.3.0. The top priority was "Roadmap (owner, 2026-11-16,
free and closed)" below: Logline becomes free, closed-source software
with self-service licenses, a daily beacon and attributed support,
built on 2026-11-16; the 1.3.0 round follows it and is half built.

**1.1.0 (2026-11-09, issues #148 and #149)** made Logline licensed
software of Carbon Hammer LLC: the agreement in `LICENSE`, `NOTICE`, the
headers, and the license mechanism in [docs/LICENSING.md](docs/LICENSING.md)
(a signed license file, daily leases from logline.cloud, limited mode
without one, `logline license`, the installer's `--license`, the doctor
check, the UI banner). The packages are downloaded from logline.cloud, not
from GitHub; the site's lease endpoint and licenses portal live in the
website repository.

**1.0.0 was released on 2026-11-09** (tag `v1.0.0`, issue #146):
[docs/VERSIONING.md](docs/VERSIONING.md) says what the version number
promises from here (semantic versioning; the events table, the SPL
dialect, the HTTP API, the CLI, the files and upgrades are covered), and
the roadmap sections below say what comes next. The history of how the
pieces landed follows.

Phase 0 is done. Phase 1 pieces landed in this order and are committed on
`main`. Items 1 to 6 were verified end to end as they landed; backups (7)
and search limits (8) were verified on 2026-11-07 on the systemd container
recipe below (a backup, the oneshot unit under its sandbox, a restore after
deleting the engine directory and the events table, doctor; the ClickHouse
search account and its constraints, KILL QUERY, the engine's 429, cancel and
client-disconnect paths, the corpus under the search profile). Not yet on a
bare Ubuntu host.

1. Vector-managed inputs and sourcetypes, CLI ([docs/INGESTION.md](docs/INGESTION.md))
2. Search API and web UI ([README.md](README.md), [docs/SEARCH.md](docs/SEARCH.md), `internal/server`)
3. Local auth ([docs/AUTH.md](docs/AUTH.md))
4. Installer: `install`, `doctor`, `service`, `uninstall` ([docs/INSTALL.md](docs/INSTALL.md))
5. Health page and the root helper ([docs/HEALTH.md](docs/HEALTH.md))
6. Self-logging: `index=_internal`, `index=_audit` ([docs/SELF-LOGGING.md](docs/SELF-LOGGING.md))
7. Backups: `logline backup | restore`, a nightly timer with retention,
   a freshness check, a tested restore ([docs/BACKUP.md](docs/BACKUP.md), #1)
8. Search limits: a ClickHouse search account whose profile bounds every
   search, `KILL QUERY` on timeout, cancel and disconnect, concurrency caps
   with 429, result caps, all derived from host RAM
   ([docs/SEARCH-LIMITS.md](docs/SEARCH-LIMITS.md), #12)
9. Dashboards, pulled forward from phase 1b: base searches, a grid of
   resizable panels (pie, bar, line, area, table, gauge, single value), a
   panel editor with live preview, saved on the server and audited; then
   inputs and tokens (text boxes and dropdowns, fixed or search-fed,
   `$id$` in the searches, drilldown into an input), JSON export and
   import, duplicate, CSV per panel, present mode and add-to-dashboard
   from the search page ([docs/DASHBOARDS.md](docs/DASHBOARDS.md));
   verified on the systemd container with the shipper's data
10. Search jobs API: `/api/v1/jobs`, asynchronous searches that queue
    under the concurrency caps in submission order, keep their result
    for a TTL, page it as JSON or CSV, cancel through the job or the
    running-searches endpoint, audited; the engine serves its OpenAPI
    3.1 description at `/api/v1/openapi.json`
    ([docs/JOBS.md](docs/JOBS.md), #20);
    verified on the systemd container

Everything in "Roadmap (owner, 2026-11-07)" below except the config-in-git
implementation and the host bench is built and merged (2026-11-08). The
"Roadmap (owner, 2026-11-08)" round (#48 to #52) is built and merged
too (2026-11-09), with the leftovers each bullet names, and verified on
the systemd container.

Remaining in phase 1: **the rest of the command set** (DESIGN.md section
5.3's status line names the commands). Phase 1b is built (the
vulnerability page last, #316, 2026-11-17), and phase 3 but for incremental backups and the
procedure for upgrading a cluster (DESIGN.md section 14).

## Next up (phase 1)

- **Command set** (#2;
  [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) lists
  what is pushed): stats or eval functions beyond the DESIGN.md 5.3 lists.
  `chart`, `eventstats`, `streamstats`, `fillnull`, `mvexpand` and `spath`
  are done (#2), with
  `chart`'s `span` and `where`, `streamstats`' `reset_*` and `time_window`,
  `spath`'s array indexes and `timechart`'s `usenull` and `cont`; the
  leftovers are in COMPATIBILITY.md: `chart`'s `bins`, `streamstats`'
  `allnum`, `spath`'s XML and `{}` names when it merges into the
  search-time fields. Each new command gets a corpus directory under
  `testdata/corpus/` (query, golden `plan.txt`, `expected.json` from a
  real ClickHouse run, reviewed against the public documentation and our
  own reasoning, never against Splunk; see DESIGN.md 5.5). The gaps #3
  listed in the existing commands are closed; what remains of them is in
  the known deviations there, chiefly time buckets in UTC whatever the
  search's time zone, and dedup's keepempty, keepevents and consecutive.
- **In-process executor** (`internal/exec`): it runs every built command
  after the point a pipeline leaves SQL (COMPATIBILITY.md "In-process
  execution"), with an expression evaluator (`eval.go`, `strftime.go`) and
  aggregation (`agg.go`) that mirror the SQL forms, and it serves the
  dashboards' shared base results (`POST /api/v1/jobs/{id}/search`).
  Leftover: it only sees the rows the query returned, so a transforming
  command after `fillnull` or `spath` on events works over at most the
  event cap.
- **Search limits leftovers** ([docs/SEARCH-LIMITS.md](docs/SEARCH-LIMITS.md)
  "Not yet"): `logline tune`, quotas over time, fair sharing while jobs
  wait. Per-role limits (concurrent searches, jobs held, raw events) are
  in (#95, 2026-11-08). Jobs leftovers ([docs/JOBS.md](docs/JOBS.md) "Not yet"): jobs
  that outlive the engine, streaming results. The search page runs on
  jobs with progress and paged results, and the Jobs page lists them
  (#89, 2026-11-08).

## Phase 1b and later

- Lookups, `join`, `append` and subsearches are in (#87, 2026-11-08; [docs/LOOKUPS.md](docs/LOOKUPS.md)): CSV lookups uploaded under Settings, Lookups or written by `outputlookup`, mirrored into ClickHouse tables so `lookup` and `inputlookup` push down as SQL; `join`, `append`, `return` and `format` in-process; a `[subsearch]` in search terms run by the planner and turned into search terms. Left: lookup definitions (case-insensitive and wildcard matching, defaults, `max_matches`), automatic lookups per sourcetype, `join` with `max>1` (since built, with `transaction`, under #119).
- Saved searches and alerts are in (#85, 2026-11-08; [docs/ALERTS.md](docs/ALERTS.md)): one record with a schedule and an alert, run as search jobs of the owner, the nine built-in alerts over the Health checks and the audit log, `index=_alerts`, webhooks, email through Settings, Email. Round two (#130) added missed-schedule catch-up, per-field throttling, reports and two more built-ins. *Built 2026-11-17: the list, a search's overview and the editor redrawn (#325): kind chips and a filter bar, severity in a column of its own, a summary strip with the runs drawn as squares, the editor in six sections with presets, action cards, inline checks and a save bar; docs/ALERTS.md "The pages".*
- Dashboard leftovers ([docs/DASHBOARDS.md](docs/DASHBOARDS.md) "Not yet"): more visualizations, inputs scoped to one panel, drilldown to another dashboard. *Private dashboards: done (#103); time and multi-select inputs: done (#104); a base result kept between runs: done (#105).*
- SSO is in (#7, 2026-11-08): OIDC with Okta, Entra and generic presets, LDAP and Active Directory with nested groups, just-in-time accounts holding the roles the group mapping gives, a test and a try per provider, the Authentication page ([docs/AUTH.md](docs/AUTH.md) "SSO sign-in"); SAML 2.0 followed (#101, 2026-11-09): SP-initiated sign-in with the signature verified in-house, metadata in and out, Okta and Entra presets. Left: linking an identity to a local account, Entra's groups overage, encrypted assertions and single logout for SAML. RBAC with per-index access is in (#35).
- Inputs editable from the UI is built (the Inputs page, #34); a page per input type and HEC tokens are the next round (#51, #52); sourcetypes editable from the UI (the workbench, #49) and the engine fronting HEC (docs/INGESTION.md, "The HEC front") closed #6.
- `index=_metrics` is in with the Health trends (#33; the roadmap below), and the per-input and per-sourcetype ingest rates on the Health page with the `inputs` check for an input gone silent followed (2026-11-08, #5; [docs/HEALTH.md](docs/HEALTH.md)).
- Self-logging round two is in (2026-11-08, #4): per-stage timing in every search response and audit line with the Inspect panel on the search page, `logline support-bundle`, and the panic banner with its bug report ([docs/SELF-LOGGING.md](docs/SELF-LOGGING.md)).
- Backup leftovers, all built since: incremental ClickHouse backups and a Backups panel (#123), encrypted copies at the target (#140). Copies to an S3-compatible bucket are in (#99, 2026-11-08): `logline backup target set`, every backup copied and checked back, `backup list --remote`, `restore --from-remote` ([docs/BACKUP.md](docs/BACKUP.md) "Copies off the host").
- Installer leftovers (#8, closed 2026-11-08; `storage add-disk` moved to #28). The `.deb` is in: `go run ./cmd/mkdeb` packages the binary and the docs, `postinst` points at `logline install` or `logline upgrade` ([docs/INSTALL.md](docs/INSTALL.md) "From a Debian package"). ACME is in (2026-11-08): `install --acme-email` with `--name`, the engine answering TLS-ALPN-01 and HTTP-01 itself, the local CA's certificate as the fallback, the issued one exported for the HEC front and Vector ([docs/INSTALL.md](docs/INSTALL.md) "A public certificate with ACME"). `logline upgrade` is in (2026-11-08): a compatibility check, a pre-upgrade backup, the install steps, and `--rollback` ([docs/INSTALL.md](docs/INSTALL.md) "Upgrading"). The master key and `LoadCredential` are in (2026-11-08): the ClickHouse passwords, HEC tokens and SSO secrets are encrypted at rest ([docs/INSTALL.md](docs/INSTALL.md) "The master key"). TLS on listeners is in (2026-11-08): `--tls` on syslog over tcp, tcp, HEC and HTTP inputs, with the host's certificate copied for Vector on apply ([docs/INGESTION.md](docs/INGESTION.md) "Inputs").
- The alert inbox and cases (#332).
  *Built 2026-11-17 (D332-1 to D332-9, [docs/INBOX.md](docs/INBOX.md)): every firing of a saved
  alert or a Sigma rule, held ones included, is an item grouped by rule and entity (the CIM
  fields by default, chosen per rule in the alert editor and the detection panel), kept as
  state-store documents with a retention for closed ones; the Inbox page with views, facets,
  saved views, bulk changes previewed and made in batches, keyboard shortcuts with a `?` sheet;
  an item's page with its events (kept, and searched again as the reader), entity summary,
  rule card (tune or turn off), timeline and @mentions; cases with comments, notes, linked
  searches and events and a Markdown or PDF export; metrics (open by severity, time to
  acknowledge and resolve, top and noisy rules); the bell and the Inbox count in the top bar,
  email when mail is set up; `inbox.read`, `inbox.triage`, `inbox.admin`; `logline inbox`.
  The website's `docs.lock.json` needs `INBOX.md` added to the mirror.*
  *Built 2026-11-17: changes to one item or case from several engines at once no longer lose
  one (#338, D338-1 to D338-4,
  [docs/decisions/STATE-CAS.md](docs/decisions/STATE-CAS.md)). Every versioned write of the
  ClickHouse state store is now a compare-and-swap: the insert's deduplication token names the
  row it replaces, so one write on top of a version lands, decided in Keeper on a cluster and in
  the table's window on one server; the loser waits for the winner on its replica and is made
  again. One more primary-key read per write. It fixes the leader lease, the membership and the
  accounts the same way. Tested on one server and on three replicas with a three-node Keeper:
  before, 6 of 12 simultaneous tag changes and 5 of 12 notes kept; after, all.*
- Alert actions for Slack, Microsoft Teams and PagerDuty (#333).
  *Built 2026-11-17 (D333-1 to D333-10, [docs/NOTIFICATIONS.md](docs/NOTIFICATIONS.md)): destinations
  defined once under Settings, Chat and paging (Slack by incoming webhook or bot token, a Teams
  workflow, PagerDuty's Events API v2, and a chat webhook in Slack-compatible or text form for
  Mattermost, Rocket.Chat and Google Chat), each with a guided form, its secret sealed and never
  shown, severity routing, a rate limit, retries, Send test and a delivery log; the `slack`,
  `teams`, `pagerduty` and `chat` actions in the alert editor and a detection's panel with a
  mention, top field values, the first rows, severity routing and a preview drawn the way the
  product shows the message; every message links to the inbox items the firing went to, which the
  inbox now files before the actions run; PagerDuty incidents are one per item, acknowledged when
  the item is taken and resolved when it closes (a leader loop catches what closed unheard), and a
  Slack bot replies in the item's thread; the inbox's notices can go to a chat destination;
  `logline destinations`. The website's `docs.lock.json` needs `NOTIFICATIONS.md` added to the mirror.*
- Threat intelligence feeds matched against events (#334).
  *Built 2026-11-17 (D334-1 to D334-13, [docs/INTEL.md](docs/INTEL.md)): the Threat Intel page with an
  overview (matches over time by type, top indicators and entities, feed health), feeds as cards with
  a sparkline each and a side panel (settings, refreshes, source and terms, a list's own indicators,
  removal previewed, confirmed and followed), a four-step wizard (presets with their terms and the
  administrator's key, any URL with the format told and the columns mapped on a sample, TAXII 2.1
  discovery and incremental reads, upload, paste), the indicator browser with facets and each
  indicator's detail and where it matched, the allowlist with a preview of what it suppresses, the
  matching settings, and a check box for any values; indicators matched at search time through
  per-build ClickHouse dictionaries replicated to every data node: the `ioc` command, the enrichment
  of every events search after its cap, and the built-in detection "Threat intel match" (a new
  detection kind, managed on the Detections page) whose firings are inbox items of the source `intel`
  grouped by indicator and entity and whose matches the page counts; presets only for feeds whose
  terms allow an organization's own monitoring, the terms recorded; `logline intel`. The website's
  `docs.lock.json` needs `INTEL.md` added to the mirror.*
- Point-and-click field extraction (#335).
  *Built 2026-11-17 (D335-1 to D335-9, [docs/EXTRACTIONS.md](docs/EXTRACTIONS.md)): Settings, Field extractions
  lists every search-time extraction by sourcetype (figures, chips, filters, an on/off switch, a test against
  the last hour run as a job with per-field coverage, the configuration history with diffs, delete previewed with
  the searches, detections and dashboards that name the fields and confirmed); the extractor opens from a search's
  event or the page and goes in four steps: samples from a search or pasted, a method among highlight values,
  delimited columns, key=value, JSON and XML paths or a regex (the samples' structure detected), the fields with a
  colored regex explained in words, a measured cost with warnings, each field's match rate and values and a preview
  marking matched, missed and wrong values inline, then a save with roles and CIM names. Highlighting generates
  ranked regexes from examples and learns from values marked wrong and events that must not match. Extractions are
  a layer beside the sourcetypes (`field-extractions.json`, history `field-extractions/<id>.json`) merged into
  every search's search-time halves as the same SQL a hand-written `extract` makes; `fields.write`;
  `/api/extractions`; `logline extractions`. The website's `docs.lock.json` needs `EXTRACTIONS.md` added to the
  mirror.*
- Unusual-activity alerts: baselines instead of fixed thresholds (#336).
  *Built 2026-11-17 (D336-1 to D336-9, [docs/BASELINES.md](docs/BASELINES.md)): alerts that compare each entity
  with its own past: a spike or a drop of a count, distinct count, sum or average per entity and bucket against
  the median and MAD of its earlier buckets of the same hour of the week (or day while history is thin), a value
  an entity has not had in a look-back, or a value fewer than N entities have; sensitivity presets for the
  threshold, least volume, warm-up and cap; baselines built in ClickHouse by the leader into two tables, a
  partition per build, replicated on a cluster; each alert runs as the saved alert `baseline-<id>` comparing
  with the kept build, its firings inbox items of the source `baseline`; the `baseline` command for ad hoc use;
  the Unusual activity page (templates, a guided builder with the metric against its band and a backtest that
  follow the sensitivity slider, an alert's page with entities suppressed, let fire again or reset, builds and
  settings); `/api/baselines`; `logline baselines`; `logline dev load --activity` for a test dataset with
  anomalies. The website's `docs.lock.json` needs `BASELINES.md` added to the mirror.*
- The platform vulnerability page (#316).
  *Built 2026-11-17 (D316-1 to D316-11, [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md)): the bill of
  materials read at run time from the engine's and the agents' build information, the vendored UI table, every
  data node's ClickHouse, Vector's versions.json and dpkg (systemd, git, openssh-client), exported as CycloneDX 1.6
  and SPDX 2.3 written in-house (`logline sbom`, which a release ships as `logline-sbom.cdx.json`); a check against
  OSV.dev's `querybatch` with the advisories cached by their modified time, daily on the leader once an
  administrator has asked once, sending only ecosystems, names and versions; offline hosts take an OSV export, a
  result file from `logline vulns fetch` or CISA's catalog and say "not checked" until they do; CISA KEV and FIRST
  EPSS each off until turned on; severity from the CVSS 3 base score computed here, the database's rating or
  Ubuntu's priority, aliases folded into one finding; whether the vulnerable code is in the binary from the engine's
  and agents' function tables; per finding Patch (the newest release's SBOM read to say whether it carries the
  fix, then the Upgrade page; the apt command for host packages), Accept risk (a reason, an owner, an expiry, back
  when it expires) and Mitigate (what was done, an owner, a re-check date), previewed, audited and in the
  configuration history; new critical and high or KEV findings filed as inbox items of the source `platform` and
  posted to a chat destination; accepted risks as warnings in `doctor` and on the Health page; the page (Settings,
  Vulnerabilities) with an overview and risk summary, findings with filters and a side panel, components, the
  register of decisions, history with a chart, settings, CSV and PDF exports; `/api/vulns`; `logline vulns`. The
  website's `docs.lock.json` needs `VULNERABILITIES.md` added to the mirror.*
  *Built 2026-11-17 (#348): the modules OSV listed advisories for moved to fixed versions: `golang.org/x/crypto` v0.58.0 to v0.59.0 (GO-2026-5932), `golang.org/x/net` v0.60.0 to v0.63.0 (GO-2026-6860, GO-2026-6866), `github.com/go-jose/go-jose/v4` v4.1.4 to v4.1.9 (GHSA-4w3g-jfj2-cw2q, GHSA-mgcc-cww5-fp2q, GHSA-vvm8-gf78-28g4), with `golang.org/x/sys` and `golang.org/x/text` brought along; an OSV querybatch for the new versions answered none. The 1.4.0 release notes name these advisories as fixed.*
- Sigma rules, cold tiering (phase 2).
- Summaries: fast dashboards and searches over long time ranges (#337).
  *Built 2026-11-17 (D337-1 to D337-10, [docs/SUMMARIES.md](docs/SUMMARIES.md)): a summary is a saved `stats` or
  `timechart` search at a span whose aggregate states are kept per bucket in an `AggregatingMergeTree`, filled by a
  materialized view when its search reads the events alone and by a roll-up of each closed bucket when it uses
  search-time fields, a lookup or a dictionary, and backfilled newest day first; the planner reads it for the whole
  buckets a matching search covers (the same compiled filters and fields, the same `BY` fields, its aggregates, a span
  that is a whole number of buckets) and the events for the rest, in one query, with golden plans on one host and on
  shards; `| from summary=<name> [span=]`; owned and shared like a saved search, read only by accounts that may read
  its indexes (`summaries.write`, `summaries.admin`); on a cluster one replicated table per shard behind a
  Distributed table. Settings, Summaries lists them (status, coverage drawn, lag, size, rows, use, readers) with
  filters and figures; a summary's page draws its coverage and backfill with cancel, its search, its readers; New
  summary checks the search as it is typed and estimates the speedup; Summarize on the search page and Speed this up
  on a dashboard panel; backfill, pause, resume, rebuild and delete (the last two previewed and confirmed); the From
  summary badge with its bypass on the search page and the panels; `/api/summaries`, `logline summaries`. A
  90-day dashboard over 22.75 million events went from 1.8 s to 0.33 s (BENCH.md, "Summaries"). The website's
  `docs.lock.json` needs `SUMMARIES.md` added to the mirror.*
- Vulnerability page, Sigma rules, cold tiering (phase 2).
  *Built 2026-11-17: Sigma rules (#317, D317-1 to D317-9,
  [docs/DETECTIONS.md](docs/DETECTIONS.md)): the Detections page imports rules by drop, picker,
  paste or URL (a raw rule or a zip) through one review screen with each rule's search and its
  problems in words; `internal/sigma` converts them in-house (a YAML reader of its own, the
  common modifiers, `1 of`/`all of`/`them`; aggregations, correlation rules and unknown modifiers
  refused per rule) through an editable logsource table; each enabled rule runs as the saved
  alert `sigma-<id>` with its ATT&CK tags on every firing; bulk on, off, test and delete; a side
  panel for schedule, severity, throttle, index scope, field renames and notes; apps can ship
  rules. `cidrmatch` of a non-address is false in SQL now. The website's `docs.lock.json` needs
  `DETECTIONS.md` added to the mirror.*

## Roadmap (owner, 2026-11-16, free and closed: the top priority)

*Superseded in 1.9.0: Logline is open source, and the licenses, the beacon and the agreement this round built are gone ("State (2026-12-09, open source)" above); the support cases stay, proven by claim codes.*

The sixth round, asked the same day as the fifth and placed ahead of it
and of the 1.2.1 fixes. The owner's words: "I want emphasis on that
Logline is closed source, but free. I want users who register on the
website to be able to generate their own license, no access approval
needed. Their licensed instances should do health beacons to the
website with basic telemetry data (nothing sensitive), and once a
deployment is licensed, any bug reports, support requests and general
messages sent to maintainers should be attributed to their account.
There should also be a UI option to collect basic diagnostic output and
upload it to the website so maintainers can easily read error logs. The
website and all copyright stuff should reflect that, worded so that
other people are not legally allowed to sell this as a product in any
way, but anyone is allowed to use it for free as long as it's not a
source of profit. All operations like downloads, license generations,
bug reports, support requests, messages and contact-us should forward
right to Discord."

**The model in one paragraph.** Logline is free, closed-source software
of Carbon Hammer LLC. Anyone with an account on logline.cloud makes
their own license in a minute and installs it; nobody approves anything.
A licensed host sends one beacon a day, whose every field is listed in
the documentation and printable from the host, and nothing in it names
a person, a host or an event. Because the license belongs to an account,
everything a deployment sends the maintainers, a diagnostic bundle, a
bug report or a message, arrives attributed, and the maintainers answer
on the site and in Discord. What nobody may do is make money from
providing Logline: sell it, host it for others, bundle it, charge for
access. Using it inside one's own operations, at home or in a business,
is free. The source stays private. The gate on a license is a sign-in
and a verified email, nothing more, and the repositories' access
requests go back to meaning a look at the source.

**The order.** The agreement first, since the words decide the rest;
the beacon and self-service licenses next, together,
since the self-service license sets `lease_days` to 1 and the lease is
the beacon; then the site's copy; then support cases and the UI that
sends to them; the Discord relay last, since it posts what the others
record. The License page in the UI (#274) moves into this round and
links to the account's licenses.

**Where it stands (2026-11-16, the same day).** The whole round is built
and merged: the engine's #282 (PR #286), #283 (#287), #274 (#288) and
#284 (#289); the website's #66 (PR #71), #67 (#72), #68 (#73, and #74
for the direct upload: the hosting platform refuses request bodies over
4.5 MB, so a bundle goes to storage through a signed URL and the engine
then confirms), #69 (#75) and #70 (#76). Verified end to end against the
live site from the lab host: a check-in stores the beacon and its daily
row; `logline support-bundle --send` opened a case, uploaded the redacted
bundle and completed it, and the bot posted the card in #support-cases
within a minute. Left over: the edits to LICENSE 2.0, applied in
#313;
licenses issued by hand before this round have no owning account, so a
case from such a host arrives unattributed with a claim code until the
account claims it or the license is given an owner on the admin page;
the site has no outbound email yet, so a staff reply is seen on the
site and in Discord, not in a mailbox.

- **License agreement 2.0** (#282). The grant becomes free use for
  one's own purposes on the licensed hosts; evaluation keys go; the
  restrictions say plainly that nobody but Carbon Hammer may sell, rent,
  sublicense, bundle or host the software for others or charge for
  access to it; the beacon is described in 3.2; the source stays a
  trade secret. NOTICE, the docs, the installer, the banner and
  `logline license show` all say "free, closed-source software of Carbon
  Hammer LLC". The grey areas (a paid consultant on the client's hosts,
  fine; a managed service on the provider's hosts, not) are written up in
  the pull request's description, and the owner reads the text before
  it ships.
  *Built 2026-11-16 (#286): LICENSE 2.0 dated 16 November 2026 (free grant
  in 2.1, "own purposes" in 2.2, the beacon in 3.2, the no-selling restrictions in 4(a)-(c)); the
  evaluation key is gone from the CLI, the docs and the UI (the file field stays readable); NOTICE,
  README, LICENSING.md, INSTALL.md, the installer, the gate's fixes, the banner and `logline license
  show` say "free, closed-source software of Carbon Hammer LLC" and point at logline.cloud/account/licenses.
  The three grey areas are written up in the pull request.*
  *Built 2026-11-16 (#313): LICENSE stays version 2.0 of 16 November 2026 with
  five edits (a person accepting for an organization states they may bind it; 4(h) without "or knowledge
  gained from it"; 3.2 points to the privacy notice; 12.8 consumer rights the law does not let be waived;
  section 8 says how a new version applies). `logline install`, `upgrade` and `cluster join` say where to
  read it and ask, `--accept-license` for unattended runs (`--yes` alone refuses), once per agreement
  version; the UI's first-run page asks an administrator of a host without a record; the record is
  `license-acceptance.json` in the engine's data directory, `doctor` has a `license agreement` check,
  `logline license agreement [--accept]` prints or records it, and the binary embeds LICENSE. LICENSING.md
  "Accepting the agreement". On the site, making a license key needs the same tick (logline-website).*
- **The health beacon** (#283). The daily check-in carries the
  version, mode, uptime, OS and architecture, cluster role and size,
  volumes and table size, counts (never names) of inputs, sourcetypes,
  indexes, dashboards, searches, alerts, lookups, agents and users, the
  doctor summary with the failing checks' names, backup freshness and
  search latency. `logline license beacon --show` prints the next one,
  the License page shows it, LICENSING.md tables it with a reason per
  field. No opt-out switch: limited mode is the way to send nothing.
  *Built 2026-11-16: `license.Request` gained `beacon` (internal/license/beacon.go, a doc comment
  per field) and `Response` gained `cases`, kept in the state store and shown on
  `GET /api/settings` as `engine.license.cases`; `internal/beacon` assembles the beacon from the
  engine's stores, ClickHouse, cluster.json, the backup index and the Health page's last doctor
  run, zero or null where a figure is missing, never failing the check-in; the server wires it
  (`Server.LicenseClient`), `logline license beacon --show` prints the exact body (limited mode
  too) and `logline license show` has a beacon line; LICENSING.md's "The beacon" tables every
  field with its reason.*
- **Self-service free licenses** (logline-website#66). `/account/licenses` makes a
  signed license at once (a name, up to ten hosts, a year renewed by the
  lease, `lease_days` 1), lists the hosts that beacon under it, revokes;
  ten per account, more by request; a verified email first. Downloads
  open to every signed-in account. `/request-access` becomes source
  access; the home page's first button becomes "Get Logline".
- **Beacon intake and the fleet** (logline-website#67). The lease endpoint stores
  the last beacon and 90 days of daily rows per host; the account's
  license page shows each host's card; `/admin/fleet` shows staff every
  host, counts by version and mode, the failing checks across the fleet.
- **Closed source and free, across the site** (logline-website#70). Home, footer,
  `/license`, the legal pages, the privacy sections for beacons and
  bundles, `/legal/telemetry` with the beacon table, the install page's
  three steps (sign in, make a license, download), the docs mirror
  following the agreement.
- **Support cases** (logline-website#68) and **sending from the UI** (#284).
  Settings, About gains Send diagnostics (the support bundle, redacted
  as the CLI redacts, its files listed and readable before sending,
  parts optional, a description), Report a bug from the panic banner and
  the Health page, and Write to the maintainers; each posts to the site
  under the license and comes back with a case link. The site stores
  bundles in a private bucket for 90 days, shows an account its cases
  and the replies, gives staff `/admin/support` with the bundle readable
  in the browser, reply, assign and File on GitHub; `/contact` is the
  same table for messages. The lease answer carries the host's open
  cases so the About page shows replies.
  *Built 2026-11-16 (engine side, #284): `internal/support` (the bundle code moved from
  `internal/install`, with four optional parts and a manifest; `Send` opens the case with the
  contract's JSON, `PUT`s the archive to the signed address and confirms it, `User-Agent:
  logline/<version>`, the license text and the fingerprint when licensed, the 64 MiB cap checked
  first); the root helper's `support-bundle` action builds under `/var/lib/logline/engine/support-bundles/`
  for the engine; `POST /api/support/prepare`, `GET /api/support/bundle/{token}/file`,
  `POST /api/support/send`, `GET /api/support/cases` (`services.control`, audited as
  `support.prepare` and `support.send`, never the text); Settings, About gains Send diagnostics
  (the manifest listed, any file readable, a progress bar, the case link), Write to the maintainers
  and Cases this host sent (the check-in's states, a line per state that moved, the claim code in
  limited mode); the panic banner and a failing check on the Health page send a bug report with an
  optional bundle; `logline support-bundle --send [--subject] [--message] [--since] [--parts]`;
  `LOGLINE_SUPPORT_SERVER`; SELF-LOGGING.md "Sending a bundle", docs/decisions/SUPPORT.md.*
- **Relay to Discord** (logline-website#69). A `staff_events` outbox the site
  writes for every download, license, host-count request, first beacon,
  beacon gone bad, support case, contact message and library
  submission; the bot posts the quiet kinds as lines in #site-feed and
  the ones that need a person as cards with threads in #support-cases,
  with Claim, Reply (written back to the case, so the account sees it on
  the site and by email), File on GitHub and Close; a daily summary.
  Never a bundle or an address in a card.

## Roadmap (owner, 2026-11-16, the 1.3.0 round)

The fifth round, asked the day after 1.2.0 shipped, after a status
conversation. The owner's words: "I'd like UI options for most of the
platform functionality, especially license management; it should be very
easy to attach or upload a license. In the search UI I'd like certain
commands to turn a different color when completed so people know it's a
valid command. I only want signed-in users to be able to submit apps,
where staff can review and approve them for public publishing. Perhaps
we start publishing some apps and connectors so the store doesn't look
empty." And on search, after a look at the command table: build out the
command set, but no summary-index or data-model layer. Same shape as the
earlier rounds: an issue each, a first cut at what each means, built
as its own pull request or a few.

**The principle for this round.** 1.2.0 made the platform wide; 1.3.0
makes it reachable. Everything an operator does weekly should be a page,
not a shell, with the CLI kept as the scriptable form of the same
operation and both going through the root helper and the audit log. The
search page should tell a person what it understands as they type. The
library should say what was looked at, not only who published it.

- **License management from the UI** (#274; moved into the free
  and closed round above, where the page also links to the account's
  licenses and shows the beacon). A License page under Settings: the mode, the license, the lease and the last check-in, the
  host's fingerprint for the issuer; a license as pasted text or an
  uploaded file, verified with the CLI's code and written through the
  root helper, picked up without a restart; a lease file the same way;
  a check-in button; a link to the licenses portal, and the limited-mode
  banner pointing at the page. New API: `PUT /api/license`,
  `PUT /api/license/lease`, `POST /api/license/check-in`.
  *Built 2026-11-16: Settings, License (`services.control`, between Service and About) shows the
  mode with its reason and fix, the license, the lease and the last check-in, the fingerprint with
  a copy button, "Get a free license" first in limited and grace mode, a license or a lease as
  pasted text or an uploaded file, "Check in now", and the next beacon under "What this host
  sends"; `GET /api/license/beacon`, `PUT /api/license` (verified with the CLI's code, written by
  the helper's new `license-install` action as root:logline 0640, the gate re-read without a
  restart), `PUT /api/license/lease`, `POST /api/license/check-in`, all audited; the banner links
  an administrator to the page and About links to it; LICENSING.md "From the UI", SETTINGS.md,
  AUTH.md and HEALTH.md updated.*
- **The search editor** (#275). A highlight layer behind the query
  box that colours the commands the parser knows, their options, strings,
  terms and pipes, so a valid command visibly turns on as it is
  completed; the live parse underlining the first stage that does not
  parse; completion of commands, options and the fields the last run
  saw. No editor library: plain HTML, CSS and JS over the textarea, in
  the search page, the panel editor and the saved search form alike.
  *Built 2026-11-16: `editor.js` over every query textarea (the search page, the panel editor, base
  searches, dropdown inputs, the saved search form): a layer that colours commands, options,
  keywords, functions, terms, strings and pipes from `GET /api/spl/vocabulary` (the parser's
  commands and options, the compiler's functions, held to the switches by tests); the live parse
  underlining the stage `POST /api/parse` refuses, its message under the box and on hover;
  completion of commands, options, fields (the rail's, a preview's columns, or the scope's from
  `/api/fields`) and functions with Tab, Enter, Escape and Ctrl+Space; SEARCH.md "The editor".*
- **Command set round three** (#276). The small commands people
  type daily, `tail` and `regex` first since DESIGN.md 5.3 promised them:
  `reverse`, `makeresults`, `addtotals`, `addcoltotals`, `convert`,
  `makemv`, `nomv`, `strcat`, `eventcount`, `addinfo`, `rangemap`,
  `fieldsummary`, `delta`, `accum`, `foreach`; then `timewrap` and
  `iplocation` over an operator-supplied database; then the deviations
  left in `dedup`, `chart`, `streamstats` and `spath`. Each with corpus
  cases and a COMPATIBILITY.md row. Not in this round, by the owner's
  decision: a summary-index or data-model layer, and the analytics
  commands.
  *Built 2026-11-16: `tail`, `regex`, `reverse`, `makeresults`,
  `addtotals`, `addcoltotals`, `convert`, `makemv`, `nomv`, `strcat`,
  `eventcount`, `addinfo`, `rangemap`, `delta`, `accum`, `foreach` and
  `timewrap`; `dedup`'s `keepevents`, `keepempty` and `consecutive`,
  `chart`'s `bins`, `streamstats`' `allnum`, and spath's `{}` names
  (`tags{}`, `items{}.id`) resolving in SQL after the JSON merges into
  the search-time fields. Most compile to SQL, several as the `eval` or
  `where` they stand for; `addtotals`, `addcoltotals` and `timewrap` run
  in the engine. Left out on purpose: `fieldsummary` (a statistics
  command, kept out of this round with the data-model and analytics
  kinds). Left out because they cannot be planned soundly yet:
  `iplocation` (no GeoIP in ClickHouse; in the engine every later
  command would run on the capped events, so `iplocation | stats count
  by Country` would undercount; the sound form loads the operator's
  database into a table as lookups are) and spath's XML input
  (ClickHouse has no XML reader, and the input's kind is only known per
  event); the events' field list still shows a JSON array under its own
  key. COMPATIBILITY.md has the rows and the deviations.*
  *Built 2026-11-17: `iplocation` (#319, D319-1 to D319-9,
  [docs/LOOKUPS.md](docs/LOOKUPS.md) "GeoIP"): the GeoIP section of Settings, Lookups takes DB-IP's
  IP to City Lite CSV or MaxMind's GeoLite2 City CSV zip by drop or picker, with upload progress,
  a review of the whole file (source, date, IPv4 and IPv6 rows, license, attribution) before a
  load, the load's progress, then the loaded database with its attribution, Replace and Remove;
  `/api/geoip` and `logline geoip` for scripts; `lookups.write` changes it. The rows go into one
  ClickHouse table with an `ip_trie` and a places dictionary per load, `geoip.json` the atomic
  switch; on a cluster the table is replicated under the first shard's path and every data node
  keeps its own dictionaries. `iplocation [prefix=] [allfields=] <field>` compiles to two
  `dictGet` calls per row, so `| stats count by Country` counts every event; private, reserved
  and unparseable addresses give empty strings; no database loaded is an error that says where to
  load one. The search account gets `dictGet` in `users.xml` (written by `upgrade` or `tune`).
  Logline ships and downloads no GeoIP data. Tried on logline-ubuntu and on the lab cluster: one
  load through node A reached the three data nodes, and `iplocation` then `stats count by Country`
  counted all 1,035,909 events through both shards from A and from the engine-only node. spath's
  XML input is what #276 still leaves.*
  *Built 2026-11-17: the rest, `fieldsummary` and spath's XML input (D276-1 to D276-7). `fieldsummary
  [maxvals=N] [field...]` compiles to two groupings over every event (the fields' values by
  ARRAY JOIN, counted per field and value, each shard counting its own on a cluster; then per
  field the count, distinct count, numeric statistics and the most common values as JSON
  text), so it is exact whatever the event cap; the search-time fields come from the probe
  `table *` uses. `spath` reads each event's input as XML when its text is an element and as
  JSON otherwise, in SQL with regular expressions and in the engine with the same ones:
  paths from the root, `{}` for every element, `{N}` from 1, `{@name}` for an attribute;
  without a path every element's text and attribute joins the search-time fields
  (`catalog.book.title`, `catalog.book{@id}`), repeated ones as multivalue, which `mvcount`,
  `mvindex` and `mvjoin` now read for JSON arrays too. `table`, `where` and `stats` still read
  such a field as one text value: #345. Corpus cases with plans for
  one host and the cluster; COMPATIBILITY.md has the rows and the deviations.*
- **Operations from the UI** (#277). Backups now, restore with a dry
  run, the backup target and passphrase, retention rules as a table with
  the CLI's preview, the support bundle, `tune`, the cluster's join,
  add-shard, rebalance and upgrade order, and a one-host upgrade with
  rollback; each through the root helper as a job the page polls, each
  audited, each with the CLI's refusals and words.
  *Built 2026-11-16 (#277, D277-1 to D277-5): Settings, **Backups** (a
  backup now, the archives here and at the target, a restore after its
  dry run with the name typed, the nightly count, the target and the
  passphrase, secrets never shown back), **Retention** (the rules as a
  table, the default, the hot window, a preview of the policy as edited,
  new `logline retention preview`) and **Tune** (new `logline tune
  --dry-run`, then the tune); on the Cluster page the upgrade order with
  each node's version, `upgrade --check`, a join bundle with the command
  the new host runs, and a rebalance after its dry run. Each step is the
  CLI's command from the helper's allowlist (`internal/ops`), run as a
  job in a `logline-op-<id>` unit the page polls, audited as `ops.start`
  and `ops.<step>` (docs/SETTINGS.md, "Steps through the helper"). The
  support bundle was already built (About, Send diagnostics); the
  one-host upgrade from the page is
  #305.*
  *Built 2026-11-17: the upgrade from the UI (#305, D305-1 to D305-11,
  [docs/decisions/UPGRADE-UI.md](docs/decisions/UPGRADE-UI.md), [docs/INSTALL.md](docs/INSTALL.md) "Upgrading"):
  Settings, **Upgrade** shows the running version and the newest release with its notes,
  fetches it from logline.cloud with the host's license or takes an upload (a binary or a
  tarball, with the manifest for an offline host), and the helper stages it in
  `/var/lib/logline/upgrades/<version>`, root's alone, only when its SHA-256 is the one the
  release's manifest gives and the manifest verifies with the key that signs licenses; then the
  check as a report, the version typed (and the agreement ticked when the release brings one),
  and the upgrade as a job whose steps are marked as they pass, followed through the engine's
  restart and a reload until the engine answers with the new version; the rollback the same way;
  the history of every upgrade and rollback since 1.4.0. New CLI: `logline upgrade fetch`,
  `stage`, `staged`, `--staged V`, `--check --json`, `--rollback --check`, `--expect`. On the
  Cluster page each node in the upgrade order has Upgrade and Roll back: the request goes to the
  node through the state store and the node's own engine runs the jobs through its helper; a
  node out of turn is refused unless forced, one node at a time. The witness stays a shell step
  (#330; *built 2026-11-17, D330-1 to D330-5: the page's node relays
  the witness's check, upgrade and rollback through Keeper and hands it the release from its own ClickHouse
  with a one-time account; the witness verifies it as every node does; a witness before 1.4.0 keeps the
  shell steps*). logline.cloud serves the signed
  manifest and the licensed download (logline-website#81, its DECISIONS.md 48); a release's
  `NOTES.md` goes up with its files. Run on containers of its own (one host, upgraded and
  rolled back from the page; two replicas and a witness, upgraded in order from the Cluster page
  and one node rolled back) and as the pre-flight check only on the lab hosts.*
- **Collection agents round two** (#278). Mutual TLS with a client
  certificate per agent from the engine's CA (secret-only mode kept for
  a TLS-ending proxy), group-wide rolling upgrades, a live tail of what
  an agent last sent, enrollment keys as their own section on the Agents
  page, and an `agent-silent` built-in alert.
  *Built 2026-11-16: an agents CA of the engine's own in the state store
  issues each agent a 90-day client certificate for its own key at
  enrollment and renews it at a check-in that presents it; a group can
  require one (any matching group's requirement holds), Settings,
  Agents turns certificates off behind a TLS-ending proxy, and an
  agent's certificate can be revoked and a new one allowed. Group
  upgrades go in name order, a batch at a time, each agent held to a
  health check, and a failure stops the upgrade and rolls that agent
  back to the build it kept. The live tail shows an agent's events as
  the engine took them and its own log, in memory while watched. A key
  made on the page comes with a one-line install for Linux and macOS
  (curl pinned to the engine's key). docs/AGENT.md, "Encryption", answers
  whether the agents encrypt; D278-1 to D278-6. Found on the way: the
  page lost every agent's last check-in when the engine restarted (the
  search's time was read only as text), and an agent taken back after a
  refusal never restarted its inputs.*
- **Agents: a fleet view and full lifecycle management** (#310).
  A page built for hundreds of agents, with server-side paging and
  filters, saved filters, counts and selection across pages; an agent's
  own page; restarts, stopping and starting collection, upgrades and
  pins, rollbacks, certificate rotation, moves, tags, revocation,
  decommissioning and forgetting as jobs; a configuration builder with
  versioned configurations and staged rollouts to groups.
  *Built 2026-11-16 (D310-1 to D310-8, docs/AGENT.md "The fleet",
  "Managing agents", "Configurations"): the Agents page is a page of its
  own with tabs (Settings, Agents opens it); the engine pages, searches
  (key:value terms) and counts the fleet, 1 to 2 ms a page for 1,500
  agents, and reads the registry through a version-keyed cache. Actions
  ride the check-ins as jobs with results the agent keeps until taken;
  agents report capabilities, and an agent before 1.3 is marked
  unsupported for what it cannot do, never sent it. Configurations are
  versioned objects groups run at a deployed version, written by a
  builder (directories and globs, include and exclude, recursion,
  multiline presets, a new encoding option, start, sourcetype and index,
  the journal, Windows event logs) with the configuration as an agent
  gets it, problems beside their fields and a diff against a group;
  a rollout goes to canaries, then the rest, halts past its allowance
  and sends every agent back, and an agent of 1.3 tries each new
  configuration for 30 seconds and goes back from a failing one itself.
  Every action is audited, in the agent's history and, through
  `agents/<id>.json`, in the configuration history. Found on the way:
  a file input that could open none of its files said nothing but a
  note; it now reports itself failed.*
- **App submissions and staff review** (logline-website#64, with the engine's side
  in #279). A state per app version (submitted, approved, declined,
  withdrawn); a staff role in `profiles` set by the owner, as
  `official_publishers` is; a review page with the document, what it
  collects, the hosts it reaches and the diff against the last approved
  version; approve or decline with a note the publisher sees; the public
  listing, the download route and the API serving approved versions
  only; `reviewed` and `reviewer` in the signed envelope. The engine's
  Apps page shows the review state and says plainly when a file from
  elsewhere was never reviewed.
- **Seeding the library** (logline-website#65; the connectors in #280). A
  `pnpm seed-library` script that publishes the engine's built-in apps,
  library sourcetypes and shipped dashboards as official items from a
  checkout, idempotent across releases, run by the owner with `--yes`
  since publishing is outward-facing. Four more connector apps first:
  Google Workspace, Cloudflare, Microsoft 365 audit and Duo, each with a
  sourcetype, samples, a dashboard and saved searches, credentials never
  in the document.
  *Built 2026-11-16 (the engine's side, #280): the four apps are built
  in, `google-workspace` (Reports API, one application per input),
  `cloudflare` (account audit logs API v2), `microsoft-365` (Management
  Activity API, one content type per input, commercial cloud) and `duo`
  (authentication and activity logs), with the sourcetypes
  `google:workspace`, `cloudflare:audit`, `m365:audit` and `duo:admin`
  in the library, a dashboard and three or four saved searches each
  with schedules off; the connector model gained `auth.subject`, the
  `duo` signature, `header` pagination, `records.follow` and the
  `datetime` filter. All are "verified against documentation only".
  Decisions D280-1 to D280-6. The seeding script stays the website's.*

**Where it stands (2026-11-16, the same day).** Built and merged: the
search editor (#275), the Apps page's review state (#279), the four
connector apps (#280) and, on the site, app submissions with staff
review (logline-website#64) and the seeding script
(logline-website#65, whose publishing step the owner runs). The command set (#276) is built but for
`iplocation` (now #319, *built 2026-11-17*) and spath's XML input (*built 2026-11-17*, with `fieldsummary`). Operations
from the UI (#277), collection agents round two (#278) and the fleet
(#310) are built too; the one-host upgrade from the page is #305, and
the agents' round two and fleet features wait to be run on Windows and
macOS (#315).
The fixes below are all built too, and because `main` already carries
the free-and-closed round's new pages and endpoints, they ship in 1.3.0
rather than a 1.2.1 (docs/VERSIONING.md: a patch is fixes only). LICENSE
2.0 had its edits in #313, and the owner approved the release once the rehearsal passed.
*Built 2026-11-16 (#314): the release checklist run for 1.3.0,
[docs/review/RELEASE-1.3.md](docs/review/RELEASE-1.3.md); see the State section above.*

Before 1.2.1, and apart from this round, the cluster upgrade decisions
agreed on 2026-11-15 (docs/review/DECISIONS.md D234-5 to D234-8) and
issues #267 to #271, #251 and #252.
*Built 2026-11-16: #268, doctor's `events schema` line names what each
pending mutation is from its `system.mutations` command (a skip index
being built, the retention TTL being re-applied, a column being changed,
events being deleted, ...) instead of calling every one a skip-index
build; the status does not change. #267, `logline restore` writes this
version's configuration for this host after the file swap (users.xml's
search profile and limits, engine.env, install.json, as `logline tune`
derives them, keeping the restored passwords and engine.local.env), so an
older release's archive leaves no older limits behind; D267-1 to D267-4.*
*Built 2026-11-16: #269, a wildcard in `table` or `fields +` that matches no column the planner knows
expands over the search-time field paths the search's events hold
(`table structured_data.*`), read once by a probe query at plan time
(DECISIONS.md D269-1 to D269-4; SEARCH.md, "Search-time fields").*
*Built 2026-11-16: #252, an empty `timechart` bucket reads 0 for `count`
and `dc` and null for every other function, with or without `by`, in SQL
and in the engine (DECISIONS.md D252-1 to D252-3).*
*Built 2026-11-16: #251, below 900 px the top bar wraps, the navigation
under the brand and the account controls, and the Settings menu opens
across the navigation's width; below 760 px the search page stacks the
rail above the query box; no page scrolls sideways at phone or tablet
width.*

*Built 2026-11-16 (#270): the
installer, `vector apply` and the engine render one sink on a cluster
node (`install.EventsTable`), so an ingest node's restart under load
loses nothing; the engine's Vector follower also puts its own render
back when the files were rewritten under it (docs/CLUSTER.md, "Ingest
nodes" and "Tried on the test containers: an ingest node's restart").
Built 2026-11-16 (#271): the witness's `cluster.json` and `keeper.xml`
follow later joins through a copy of the membership the data nodes'
reconcilers keep in Keeper, read by `cluster witness-sync` and its
timer; `cluster status` on a witness shows the copy and says when the
file lags (docs/CLUSTER.md, "The witness"). Built 2026-11-16 (#295,
D234-5 to D234-8): every engine records its node's versions in the
state store and `upgrade` on a cluster node refuses what the procedure
forbids (an unfit node or a missing Keeper vote, a shard without another
fit replica, a third version, a skipped minor, the order, a reserved
join or a rebalance), records the round in `cluster/upgrade.json`,
backs up the events table once per shard, and upgrades a witness (the
Keeper's binary and unit, after checking the other votes); `cluster
status`, the Cluster page and doctor's `cluster versions` show the
versions (docs/CLUSTER.md, "Upgrading a cluster").*

## Roadmap (owner, 2026-11-09, scaling and the leftovers)

The fourth round, asked the same day as the third, after a conversation
about reliability and scale. The owner's words: "get all of that
committed to the roadmap, especially the stateless engine and the
scalability solves; the user experience should still default to single
host and be simple, but allow for scalable clusters." Three groups: the
scaling track, the leftovers of every doc's "Not yet" list as one round
each, and what the owner settles before a release.

**The principle for the scaling track.** One host stays the default and
the only thing a new operator meets: `logline install` on one Ubuntu
host, nothing to choose. Every step below is one a host can take later,
with the same binary, without reinstalling, and without a new kind of
thing to operate until the step that needs it (Keeper arrives with the
first replica, not before). Each step is reversible, or at least leaves
the host working as before when it fails. The order is the order of
value for one host first: backups off the host and a cold tier cut the
disk a host needs; the stateless engine and the search indexes are the
groundwork; the measured ceiling says when a cluster is worth it; the
cluster comes in two steps, replicas then shards. DESIGN.md 3.3 has the
shape.

- **Backups off the host by default, incremental, more targets**
  (#123). The installer asks for a target and `doctor` warns
  without one; one local copy once a target is set; a weekly full and
  nightly incremental ClickHouse backups (`base_backup`); target kinds
  `s3`, `path` (a mount or a second disk) and `sftp` (another host, the
  warm standby's feed), Azure later behind the same interface; encrypted
  archives; a backups panel and a failed-backup alert. The website's
  sizing page follows (logline-website#22).
  *Step one built 2026-11-09: the three target kinds behind one store
  interface, the SFTP client in-house (`internal/sftp`), the host key
  pinned by fingerprint, a `path` target refused inside the install and
  guarded against a mount gone ([docs/decisions/BACKUPS-OFFHOST.md](docs/decisions/BACKUPS-OFFHOST.md)).
  Step two built 2026-11-09: a complete copy of the events table weekly
  and an increment nightly (`base_backup`), the chain in the manifest,
  retention keeping what a kept backup rests on, `--from-remote`
  fetching the chain, `logline backup --full`. Step three built
  2026-11-09: `doctor` warns (`backup target`) and the install summary
  points at a target until one is set or `backup target none` records
  the choice; with a target the host keeps the current chain and the
  target keeps the count. Step four built 2026-11-09: the Backups panel
  on the Storage page (`backup-index.json`, `GET /api/backups`). The
  built-in `backup-stale` alert already covers a failed or late backup;
  encrypted archives moved to their own issue,
  #140. Issue closed.
  #140 built 2026-11-10: a backup passphrase root keeps apart from the
  master key (`logline backup passphrase generate|set`), every object
  copied to the target sealed with XChaCha20-Poly1305 under an Argon2id
  key, `restore --from-remote --passphrase-file` or a prompt, doctor's
  `backup encryption` check and the Backups panel saying which copies
  are encrypted ([docs/BACKUP.md](docs/BACKUP.md), "Encryption").*
- **A cold tier** (#124). `storage add-tier s3|path`, a
  per-index hot window beside retention, parts older than it moved with
  `TTL ... TO VOLUME`, the fill forecast and `doctor` aware of the tiers.
  *Built 2026-11-10: `storage add-tier s3|path` and `remove-tier`
  (retire, drain, the next name), the hot window as `hot_days` and `hot`
  in `retention.json` applied by the reconciler as a `TO VOLUME` clause
  of the same TTL, `retention set --hot` and the Indexes page, the
  `cold tier` check and the hot-window forecast in `doctor`, the Health
  page and `storage list`; verified on ClickHouse 26.8 with a local
  bucket: moves by day, searches unchanged, backups complete, a start
  with the bucket down. Decisions in
  [docs/decisions/COLD-TIER.md](docs/decisions/COLD-TIER.md), the
  operator's view in [docs/INSTALL.md](docs/INSTALL.md) "A cold tier".
  Issue closed.*
- **A stateless engine** (#125). One `store` interface for
  every piece of tenant state (inputs, sourcetypes, users, roles,
  sessions, tokens, dashboards, saved searches, lookups, history, job
  results) with two backends: `files`, today's directory, the default on
  one host; `clickhouse`, a `logline_meta` database, for more than one
  engine. `logline store migrate` between them. The prerequisite for
  every cluster step. *Built 2026-11-09 in four steps: `internal/state`
  with the two backends; the auth store on it with one document per
  session; every other store and the configuration history's export and
  restore; the `LOGLINE_STORE` switch in `engine.env`, `logline store
  show|migrate`, the doctor check, and backups that carry the documents
  whatever the backend. Decisions in
  [docs/decisions/STATELESS-ENGINE.md](docs/decisions/STATELESS-ENGINE.md),
  the operator's view in [docs/STORE.md](docs/STORE.md).*
- **Searches over long ranges** (#126). A `tokenbf_v1` skip
  index on `_raw` (and `ngrambf_v1` for substrings), the ordering key
  measured for pruning on `index`, `sourcetype` and `host`, codecs,
  `bench search` rows before and after, summary indexing documented.
  *Built (10 November 2026): both indexes over `lower(_raw)`, the
  planner's terms compiled to predicates they serve, the schema
  reconciled on install and upgrade, `Delta`+`ZSTD` on the times,
  `logline bench search` with its rows in BENCH.md (a rare word over 298 million events in 228 ms instead of 3.4 s); the
  key kept and `host` left without an index on the measurement; summary
  indexing stays a non-goal, said so in SEARCH.md. Decisions in
  [docs/decisions/LONG-RANGE-SEARCH.md](docs/decisions/LONG-RANGE-SEARCH.md).*
- **The ceiling of one host, measured** (#127). Sustained runs
  of 24 hours at one, four and ten times the bench rate on a bare host;
  where each resource gives; the sizing table and the website's
  constants refitted; the one-host ceiling stated as a number.
  *Built 2026-11-10: `scripts/bench-ceiling.sh` (the steps, a backup
  halfway through each, every step in its own directory), `logline
  bench report` (the sizing rows, the details and the verdict written
  from the data), `bench measure` on a fixed cadence with the host's
  cores in each report. Measured on the test container with
  twenty-minute steps up to forty times the rate: the host held 28,000 events a second (100.8 million an hour) with lag p95 under a second and gave at 56,000, where lag p95 reached 6.34 s and a search took 6.92 s; asked for 112,000 it indexed 69,000 to 86,000 a second of the 105,000 the generator managed to send; the
  rows are in INSTALL.md and the run in BENCH.md. Left to the owner: the
  24-hour steps on a bare host (a day per step); the website's sizing
  page is refit from these figures in logline-website #22. Decisions in
  [docs/decisions/CEILING-RUN.md](docs/decisions/CEILING-RUN.md).*
- **Cluster, step one: replicas and failover** (#128).
  *Done 2026-11-10 (docs/CLUSTER.md, docs/decisions/CLUSTER-STEP-ONE.md):
  `cluster init`, `bundle`, `join` (a full node or a witness) and
  `status`; the membership document and the reconciler; Keeper and
  `ReplicatedMergeTree` converted in place; each node taking events
  into its own replica with the inputs applied on any engine; searches
  bound to the fittest replica; two
  engines on the `clickhouse` store with a leader lease for retention,
  the schedule, mirror pushes and the nightly backup; restores on a
  replica and of a cluster's backup onto one host; the Cluster page
  and `GET /api/cluster`. Not in step one: removing a node, changing
  an address, a shared client address, `insert_quorum`.*
  *Built 2026-11-17: removing a node, draining it, changing its address
  (#318, D318-1 to D318-6,
  [docs/CLUSTER.md](docs/CLUSTER.md) "Removing a node, draining it, changing its address"):
  each node's row on the Cluster page has Remove, Drain or Return to service, and Change
  address, each showing its preview first (the steps, the refusals with what to do first,
  the warnings) and running after the node's name is typed as a job with a step bar that a
  reload finds again; `logline cluster remove`, `drain`, `undrain` and `set-address` with
  `--dry-run`, `--json`, `--yes` and `--force`. A drain takes a replica out of `cluster.xml`,
  the pickers and the election and syncs and counts its twins; a removal detaches the node's
  tables, drops its replicas from Keeper and takes its Keeper out through `reconfig`; an
  address moves beside the old one, is checked over TLS, then replaces it, with the Keeper
  moved under the same id and the node's ClickHouse restarted once. Refused: a shard's last
  replica, a quorum that would not hold, the node the command runs on, a witness's address.
  Audited, and `cluster.json` in the configuration history. Also on the Cluster page: a
  health column per node, the leader marked, the add-a-node commands with Copy buttons and
  the binary's copy. An ingest node's `cluster.xml` and `users.xml` now follow the
  membership. Run on four containers of its own (every action, the page included) and as
  previews on the lab cluster; the upgrade pair's stray ingest node `i271` (#271) was removed
  with it and its container deleted. Removing a whole shard is
  #327, cancelling a join bundle
  #328.*
  *Built 2026-11-17 (#327, #328, D327-1 to D328-3, [docs/decisions/CLUSTER-LEFTOVERS.md](docs/decisions/CLUSTER-LEFTOVERS.md)):
  **Remove shard** on the Cluster page's shard rows and `logline cluster remove-shard N`: a preview of every
  host with its events and the shard the hash puts it on, what each shard takes against the free space on
  its nodes (meters on the page), and the time; then the shard out of the routing (`<weight>0</weight>`),
  its events moved host by host with the rebalance's journal, counted empty, out of `cluster.xml`, and its
  nodes removed; a removal that stopped goes on from where it stopped. Shard numbers stay identities and
  a removed one leaves a gap (`_shard_num` mapped to the number). Refused: the only shard, a bundle on it,
  the node the command runs on being on it, the Keepers' quorum, the room. **Join bundles waiting** on the
  page, each with Cancel, and `cluster bundle --cancel ADDRESS`: the reservation out, the address no
  longer admitted, and the bundle's file deleted on the node that made it, which since 1.4.0 also deletes
  its bundles once used or expired; the bundles waiting are in the configuration history. Run on
  containers of their own, from the CLI and from the page (CLUSTER.md, "Tried on the test containers: a
  shard removed, a bundle cancelled, the witness from the page").*
- **Cluster, step two: shards** (#129). `cluster add-shard`, a
  `Distributed` table with a sharding key by host, stateless ingest
  nodes, the SQL generator's distributed forms, the corpus against two
  shards, retention and tiering and backups per shard, a rebalance, the
  Cluster page and the doctor per shard. The decisions are in
  [docs/decisions/CLUSTER-STEP-TWO.md](docs/decisions/CLUSTER-STEP-TWO.md).
  *Built 2026-11-10: the generator's distributed forms (`chsql/shards.go`):
  the shard-side query read through `cluster(view())`, aggregation in
  two stages with the `-State` and `-Merge` forms, order and limit on
  each shard and on the union, a golden `plan.cluster.txt` per corpus
  case, the corpus run on two shards with `LOGLINE_CH_CLUSTER` (no
  `GLOBAL` forms are needed: subsearches are literals and `join` runs
  in the engine); the shard in the membership, `cluster bundle
  --new-shard|--shard`, `cluster add-shard`, `cluster.xml` per shard,
  the state table at the first shard's path, `logline.events_all` with
  Vector writing through it, and the engine searching every shard once
  there are two (docs/CLUSTER.md, "Shards"); the retention policy on
  one replica of every shard from the leader, and the Cluster page,
  `cluster status` and `doctor` per shard; the nightly backup per shard
  (the leader names each shard's node, every shard's last backup in the
  store, a restore on the shard's own nodes); ingest nodes (`cluster
  bundle --ingest`: a ClickHouse whose events table is Distributed over
  the shards, no Keeper, never the leader); `cluster rebalance` (hosts
  moved one at a time to the shard the hash picks, with a journal).
  The bench on the test containers (two shards, 30,000 events a
  second, every event on its shard; docs/BENCH.md, "Two shards"); the
  four-times run across bare hosts is with the 24-hour runs.*
- **Alerts round two** (#130): missed schedules, throttling per
  field, digests, a latency alert, failed-backup and host-threshold
  alerts, knowledge objects in the config history.
  *Built 2026-11-10 ([docs/ALERTS.md](docs/ALERTS.md), decisions D130-1 to
  D130-6 in [docs/decisions/ALERTS-TWO.md](docs/decisions/ALERTS-TWO.md)):*
  - *A schedule missed while no engine ran it runs once for its newest missed minute, over the range it would have covered.*
  - *`throttle_fields`: one firing per value (per host, say), each throttled on its own.*
  - *Reports: the condition `always`, with every row attached to the email as CSV.*
  - *Built-ins `disk-forecast` and `search-latency`, seeded once into upgraded engines; the failed-backup, disk, ingest and certificate alerts were in since #85.*
  - *Lookups (and a small file lookup's rows) and the installed apps in the configuration history.*
- **Auth round two** (#131): linking identities, the SAML
  extras, Entra group overage, macros, finer token scopes, the CLI under
  index access, the Settings pages writing OIDC and LDAP.
  *Built 2026-11-11 ([docs/AUTH.md](docs/AUTH.md), [docs/SEARCH.md](docs/SEARCH.md) "Macros"; decisions D131-1
  to D131-15 in [docs/decisions/AUTH-TWO.md](docs/decisions/AUTH-TWO.md)):*
  - *A local account links an SSO identity from its own Account page, proving both; a linked sign-in keeps the account's role.*
  - *API tokens narrowed to some capabilities, or to one saved search's results.*
  - *`logline spl run --token` searches through the API under the token; `--as` plans with an account's indexes.*
  - *Search macros, expanded before parsing everywhere a search starts; `macros.write` is no longer reserved.*
  - *Entra's groups overage read from Microsoft Graph with the sign-in's token.*
  - *SAML: a key of the engine's per provider, signed requests, ECDSA signatures, encrypted assertions, sign-ins started at the provider behind a switch, single logout, the artifact binding. Checked against Keycloak 26 in the lab.*
  - *The Settings item was stale: the providers have been written from the Authentication page since #7.*
- **Dashboards round three** (#132): per-panel inputs, bases
  across dashboards, a dashboard's time zone, sharing a private
  dashboard with chosen people, folders, reports, more panel types.
  *Built 2026-11-11 ([docs/DASHBOARDS.md](docs/DASHBOARDS.md); decisions D132-1 to D132-13 in
  [docs/decisions/DASHBOARDS-THREE.md](docs/decisions/DASHBOARDS-THREE.md)):*
  - *Inputs of one panel; drilldown into another dashboard; a dashboard's time zone, with `timechart` and `bin` spans of a day or longer now starting at the search's midnight.*
  - *Private dashboards shared with chosen accounts and roles; a home dashboard per account; folders; sparklines on the cards.*
  - *Base results reused across refreshes and dashboards (`reuse_s`, also on the jobs API).*
  - *Scatter, heatmap, map (Natural Earth 110 m) and event list panels; Engine health charts `index=_metrics`.*
  - *Dashboards drawn by the engine as PDF or SVG (`internal/render`): downloads, scheduled reports by email, and secret embed links to one panel.*
- **Retention round two** (#133): by sourcetype or host within
  an index, exporting expiring events as Parquet, drop-only TTL.
  *Built 2026-11-11 ([docs/RETENTION.md](docs/RETENTION.md); decisions D133-1 to D133-5 in
  [docs/decisions/RETENTION-TWO.md](docs/decisions/RETENTION-TWO.md)):*
  - *Rules within an index by sourcetype and/or host, read in order, the first match deciding.*
  - *`ttl_only_drop_parts` when one retention covers everything; measured (the part-expired day was rewritten 24 times without it).*
  - *Exported indexes: each expiring day written as Parquet to the backup target by the nightly backup, sealed as backups are, three days of margin in the TTL; `retention exports` and `export-get`; read with `clickhouse local`.*
- **Jobs round two** (#134): results that outlive the engine
  (with #125), streaming large results, a Splunk-shaped jobs endpoint.
  *Built 2026-11-11, but for the last ([docs/JOBS.md](docs/JOBS.md), "Kept in ClickHouse"; decisions D134-1 to D134-4 in
  [docs/decisions/JOBS-TWO.md](docs/decisions/JOBS-TWO.md)):*
  - *Jobs that end are kept in ClickHouse (records a week, rows until the job's TTL), read by every engine and after a restart.*
  - *A large result leaves memory once kept; pages read from ClickHouse, `format=csv` and `format=ndjson` stream every row.*
  - *The Splunk-shaped endpoint is not planned.*
- **Operations leftovers** (#135): `logline tune`, per-account
  limits and fair sharing, the Settings pages that write, the `_metrics`
  index.
  *Built 2026-11-11 ([docs/SEARCH-LIMITS.md](docs/SEARCH-LIMITS.md); decisions D135-1 to D135-9 in
  [docs/decisions/OPERATIONS-TWO.md](docs/decisions/OPERATIONS-TWO.md)):*
  - *`logline tune` resizes the limits from the RAM, a remembered `--profile` and the overrides, then restarts; doctor's `tune` check warns when the RAM moved; the Search limits page writes the overrides through the root helper, which runs the tune.*
  - *`max_memory_usage_for_user` bounds every search together; Vector's addresses stay fixed on loopback by decision.*
  - *An account's own search limits; hourly quotas on searches and rows read, counted from `system.query_log` by `log_comment`; a job queue that gives a freed slot to the account running the fewest.*
  - *`logline spl run` holds one of `PER_ADMIN` host-wide slots (lock files); `_metrics` carries the search latency percentiles.*

**Before a release (the owner, not code).** The license decision was made
on 2026-11-09: Logline became licensed software under its own agreement
(DESIGN.md 16), with a license-key mechanism in 1.1.0 (#149).
*Superseded in 1.9.0: Logline is open source under the Apache License
2.0, and contributions come under its section 5 with no separate
contributor agreement (CONTRIBUTING.md).* Logline Cloud and paid support are the business shapes the
site already points at.

## Roadmap (owner, 2026-11-09)

The third round, asked once the maturity round was merged. Same shape:
the owner's words, a first cut at what each means, an issue each. The
two commands items are rounds two of work that is in; the connectors
and the agent are new ground, and the connectors' marketplace is the
website's (logline-website#15).

- **Connector inputs and a marketplace of apps** (#117).
  "Inputs: common API connectors like AWS, GCP, Okta, etc.; an online
  marketplace hosted on the website where they can be built out and
  downloaded as apps." A connector input type that polls an API with
  stored credentials and a checkpoint, tagged like any input; connectors
  built and shipped as apps (a manifest, the connector's settings, its
  sourcetypes, dashboards and saved searches, versioned), published in
  the website's library beside sourcetypes and dashboards, installed
  from the Inputs page or `logline apps install`; the engine's own first
  apps (AWS CloudTrail, Okta, GitHub audit) prove the shape.
  *Built 2026-11-10 ([docs/APPS.md](docs/APPS.md), #200 to #203):*
  - *A connector input type: a declarative spec (request, auth, pagination, records, a time window) run by one poller in the engine, no code in an app.*
  - *Each connector names the hosts it may reach; a guard holds it to them, over HTTPS only.*
  - *A checkpoint per input, committed page by page once the events are acknowledged, with an overlap and the ids seen in it skipped.*
  - *Credentials sealed in the store under the master key, never in vector.yaml or the configuration history.*
  - *Apps: one JSON document with connectors, sourcetypes, dashboards and saved searches, versioned, installed, upgraded and removed as a unit from the Inputs page's Apps view, the API or `logline apps`.*
  - *Downloads from the website's library come signed under the license key and say who published them; an unsigned file needs a confirmation.*
  - *The engine's own apps: Okta, GitHub audit log, AWS CloudTrail and Google Cloud audit logs.*

  *The library's side is the website's (logline-website#15): apps as a
  third kind, checked on publish, the API the engine searches and
  downloads from. Decisions D117-1 to D117-9 in
  [docs/decisions/APPS.md](docs/decisions/APPS.md).*
- **A collection agent for every OS, downloaded from the UI** (#118).
  "A deployable agent for all OSs for data collection; downloadable
  right from the UI and pre-configured to securely ship data to the
  main host." `logline-agent`: one Go binary for Linux, macOS and
  Windows that tails files, reads the journal and the Windows Event Log,
  buffers to disk and ships over TLS with a per-agent token and
  acknowledgements; an Agents page with a pre-configured download per
  OS (the host's address, CA and a token in the archive), the agents
  that checked in, and their inputs managed from the host.
  *Built 2026-11-10 ([docs/AGENT.md](docs/AGENT.md), #190 to #194):*
  - *`logline-agent` for Linux (amd64, arm64), Windows and macOS: files, the journal, the Windows event logs.*
  - *Budgets it holds to (5% of a core, 64 MiB, 2,000 events/s) under the service manager's own ceilings.*
  - *Least privilege per platform.*
  - *Groups on the engine that work as a deployment server's classes.*
  - *Enrollment keys traded for a secret per agent.*
  - *Downloads from the Agents page with the address, CA and a key in the package; the builds are embedded in release builds.*
  - *Upgrades from the engine that are checked and switch back on failure.*

  *One change from the first cut: no disk buffer. An agent reads from the
  last acknowledged position, so the host's own files are the buffer (D118-3).
  Decisions D118-1 to D118-11 in [docs/decisions/AGENT.md](docs/decisions/AGENT.md).*
- **`join`, `append` and the commands around them** (#119).
  "join, append and other related commands need built." The first cut
  is in since #87 ([docs/LOOKUPS.md](docs/LOOKUPS.md)).
  *Built 2026-11-10, all of it: `join` with `max`, `usetime`, `earlier`; `append` with
  `maxtime`, `maxout`; `format`'s options; the subsearch limits per host
  and role; `appendcols`, `appendpipe`, `union`, `multisearch`,
  `selfjoin`, `transaction` ([docs/TRANSACTION.md](docs/TRANSACTION.md)),
  subsearches in `eval` and `where`. Decisions D119-1 to D119-6 in
  [docs/decisions/TRANSACTION.md](docs/decisions/TRANSACTION.md).*
- **Lookups round two** (#120).
  "Lookup functionality: all types of upload, import, export, remote
  URL, KV store." CSV lookups are in since #87; next: lookup
  definitions (case-insensitive and wildcard matching, `max_matches`,
  defaults, time-based), automatic lookups per sourcetype, KV store
  lookups with row-level writes, lookups fetched from a URL on a
  schedule, import and export as CSV and JSON with validation, editing
  cells in the UI, and the `inputlookup`/`outputlookup` options.
  *Built 2026-11-10: lookup definitions (case-insensitive, `WILDCARD`
  and `CIDR` fields, `max_matches`, `min_matches` with a default,
  time-based), `inputlookup` `where`/`start`/`max`/`append`,
  `outputlookup` `append`/`max`/`create_empty`/`override_if_empty`;
  automatic lookups in a sourcetype's search-time half; search terms on
  multivalue fields; JSON upload and download, a check before a
  replace, paged rows and row edits; KV store lookups with a row API and
  `outputlookup key_field=`; lookups fetched from a URL on demand or on a
  schedule. All of #120. Decisions D120-1 to D120-13 in
  [docs/decisions/LOOKUPS-TWO.md](docs/decisions/LOOKUPS-TWO.md).*

## Roadmap (owner, 2026-11-08)

The second round, asked for the day the first was merged. Same shape:
the owner's words, a first cut at what each means, an issue each. Order
is a suggestion; the Settings menu and the input pages share the
navigation, so whoever takes one reads the other's issue first.

- **Robust logging and error handling everywhere** (#48). "Robust
  internal system logging, installation logging, and error handling
  everywhere if that's not already done." Much is: the engine logs JSON
  lines with a request id that the audit record shares, handler panics
  become a 500 with a stack in the log, the audit file is written before
  ClickHouse, the installer writes `install.log`, and the journals and
  ClickHouse logs are searchable in `index=_internal`
  ([docs/SELF-LOGGING.md](docs/SELF-LOGGING.md)). What is not done is
  checking every corner: a pass for swallowed errors in every package,
  one error shape (`error`, `kind`, `request_id`) from every handler,
  CLI commands that always fail loudly and log what they changed, phases
  with timing in `install.log` and an install or upgrade summary event in
  `_internal`, Vector start failures surfaced on the Inputs page within
  seconds and Vector's metrics in `_metrics`, ClickHouse insert and merge
  errors as events with a doctor check, and the #4 leftovers
  (per-stage timing, inspect job, `support-bundle`, the panic banner).
  A test that greps for the forbidden forms keeps it that way. *Built
  (host side): the swallowed-error pass over every package but the
  server and the ingest store, each dropped error now returned, logged
  with context or kept with a same-line comment saying why, and
  `internal/lint` failing the build on a new one (go/types over `go
  list -export`, about a second); `install.log` with `== phase:` lines
  and timing for install, backup, restore and the storage commands, and
  `== done in` / `== failed in <phase> after`; an install summary
  marker the engine turns into one `msg=install` event in `_internal`
  on its next start; `system.errors` sampled into `index=_metrics` as
  `source=clickhouse_errors` events for counters that grew, and a
  `clickhouse errors` doctor check on insert, merge and write failures
  of the last hour; one `error:` line and exit 1 (2 for a usage mistake)
  from every CLI command, a caught panic included, and `logline
  --verbose` for the steps; the "How errors are reported" section in
  SELF-LOGGING.md. Server side: every API error in the one shape,
  `{"error","kind","request_id"}`, filled in one place whichever handler
  wrote it, a JSON 404 for an API path nothing answers, and the lint
  with no exemptions left; after a write, the page and `logline vector
  apply` watch Vector's reload counters and say whether it reloaded or
  refused the configuration (with its journal's ERROR lines), the
  refusal staying in the Inputs page's banner; Vector's own metrics
  sampled into `index=_metrics` as `source=vector` and
  `source=vector_component`. The #4 leftovers followed on 2026-11-08:
  per-stage timing in the search record and the Inspect panel,
  `support-bundle`, the panic banner.*
- **Sourcetype library, round two** (#49). "More full-feature known
  sourcetypes/parsing." Fifteen entries exist with a Vector test each
  (#31). Next: more sources (auditd, sshd, cron, Postfix, bind, dhcpd,
  Suricata, Zeek, pfSense, UniFi, Cisco, Palo Alto, Fortinet, IIS, Caddy,
  Traefik, Envoy, Java stack traces, application logs, Redis, MongoDB,
  Elasticsearch, RabbitMQ, Kafka, Proxmox, ESXi, Okta, GitHub audit,
  Vault, Cloudflare, Azure), and deeper parsing in every entry:
  timestamps with time zones, line breaking and multiline, enumerations
  as words, the CIM fields filled consistently, a built-in dashboard where
  a source warrants one. Around them: guess the sourcetype from pasted
  lines, the workbench as a page (DESIGN.md 6.2), the per-sourcetype
  settings in the UI. Written from public format documentation and our
  own samples only (CONTRIBUTING.md). *Built (2026-11-09): forty-nine
  entries, each from public documentation with samples and a Vector
  test, the thirty-four new ones being auditd, sshd, cron, Postfix,
  BIND, dhcpd, Suricata, Zeek, pfSense, UniFi, Cisco IOS, Palo Alto,
  FortiGate, IIS, Caddy, Traefik, Envoy, Tomcat, Log4j, Python logging,
  Node JSON, Redis, MongoDB, Elasticsearch, RabbitMQ, Kafka, Proxmox,
  ESXi, Okta, GitHub audit, Vault audit, Cloudflare, Azure activity and
  Dovecot; `multiline` on the sourcetype (a file input without its own
  takes it) so stack traces stay with their line, and the library's
  samples split the same way; severity as the syslog words in every
  entry; CIM mapping checked entry by entry, and built-in Web access,
  Authentication and Network traffic dashboards over every sourcetype
  of those models; `sourcetypes guess` and `POST /api/sourcetypes/guess`
  ranking the host's sourcetypes and the library entries against pasted
  lines by decoder fit, extraction hits and known fields; the workbench
  as a Settings page (try a definition through Vector unsaved, save,
  delete, open any sourcetype or entry in it) with the guess box on the
  Sourcetypes page. The search-time half followed (2026-11-08):
  `search_time` on a sourcetype (regex extractions over `_raw`, aliases,
  calculated fields), applied by the planner as SQL over that
  sourcetype's events, only when a search shows events or names one of
  the fields, with a term on such a field in the leading search lifted
  after the layers; the workbench edits it and `try` shows the fields it
  adds next to the index-time ones, and splits a multiline sourcetype's
  pasted text into events. Left for DESIGN.md 6.2: automatic key=value,
  automatic lookups per sourcetype, tags and event types. Found on the way: `field=*` matches
  events that lack the field, where Splunk reads it as "the field
  exists"; the built-in dashboards use `where isnotnull(field)` until
  the command-set round changes it.*
- **Settings menu** (#50). "A Settings dropdown tab in the nav bar
  where the SSO/Auth stuff can be configured ... a ton of stuff that
  shows based on the role someone is." A dropdown gathering everything
  that is configuration: Account and tokens; Users and Roles with the SSO
  group mapping (they leave the top-level nav); Authentication (local
  policy, and the OIDC and LDAP providers as #7 lands; the mapping is
  stored and shown today, sign-in through it is #7); Sourcetypes and the
  library; Indexes and retention; Storage and backups; Search limits;
  Configuration history (#29); Service (versions, restart Vector, doctor,
  `support-bundle`); About. Each entry shows only to a role holding its
  capability, which the API already enforces (#35); a readonly account
  sees Account alone. *Built: the menu and the page with Account,
  Users, Roles and SSO, Authentication, Sourcetypes (with the library,
  moved here from Inputs), Indexes, Storage and backups, Search limits,
  Service and About, each shown by capability, read from
  `GET /api/settings` and the health report; nothing is changed from the
  pages yet (the policy, limits and paths come from engine.env and the
  installer); see docs/SETTINGS.md.*
- **A page per input type** (#51). "Each Input should have its own
  page where new inputs of that type can be created - for instance raw
  TCP input you should be able to specify what port to listen on, what
  sourcetype to use for log parsing, what index it should go to." Inputs
  becomes a section: Syslog, TCP, UDP, HTTP Event Collector, HTTP, Files,
  Journal, each with its inputs and a create form built for the type
  (port, bind, protocol, decoding, sourcetype from the tenant's or the
  library with Try, index, host naming, source; files preview the glob,
  the journal picks units from the host), live listener-clash checks, the
  shared pending-apply banner and Review and apply, a "how to send"
  snippet per type, deep links. RBAC as today. *Built: the section with a page
  per type, the overview, the type-built form with the glob preview and
  the unit list, the live clash warning, the snippet and the deep links;
  see docs/INGESTION.md, "The Inputs page".*
- **HEC tokens** (#52). "Hec as an input should also have its own
  page where new tokens can be created ... depending on the token it
  routes it to a particular index with its own sourcetype." A HEC input
  has one token today. Wanted: many named tokens per input, each with a
  default index, sourcetype, source and host, the indexes it may write
  to, expiry, enable and disable, counters and last seen; created on the
  page or from the CLI, shown once, in `secrets.json`, audited. Vector's
  HEC source takes a list of tokens and can stamp each event with the one
  it arrived under, so the tagging stage routes per token in VRL and the
  engine need not front HEC for this (acknowledgements, `/raw` metadata
  and TLS were #6's, now the HEC front). *Built: named tokens on the input with defaults,
  allowed indexes, expiry and enable; the token manager on the HEC
  page, `logline inputs tokens`, the API, per-token counts from the
  `hec_token` field; Vector's configuration carries SHA-256 hashes, never
  secrets; see docs/INGESTION.md, "HEC tokens".*

## Roadmap (owner, 2026-11-07)

The features the owner wants next, in their words with a first cut at
what each means, each with its issue; the bullets in "Phase 1b and
later" that overlap point here.

- **Growing disk space without losing the datastore** (#28). Today a full disk
  means a bigger host and a restore. Wanted: `logline storage add-disk`
  as DESIGN.md 8.1 describes it (the volume joins the storage policy as
  a JBOD disk, new parts land there, old parts are rebalanced in the
  background with `MOVE PART`, nothing is reinstalled), `storage
  remove-disk` that drains first, a documented way to move the whole data
  directory to a bigger volume with the services stopped, and a Health
  check that forecasts when the disk fills from the ingest rate ("full in
  9 days at this rate"). #8
  carries `storage add-disk`. Retention per index (DESIGN.md
  section 4) is the other half of not running out. *Built:
  `logline storage add-disk`, `rebalance`, `remove-disk` (drains and
  retires: ClickHouse never lets a disk leave a policy), the
  move-the-data-root procedure, and the disk-full forecast in doctor and
  on the Health page; see docs/INSTALL.md, "Growing the disk".*
- **Retention per index** (#82). The other half of not
  running out of disk: how long each index keeps its events, as the
  events table's TTL. *Built (2026-11-08): `retention.json` in the data
  directory (a default and days per index, 0 forever; `_metrics` seeded
  at 30 days), one `ALTER TABLE events MODIFY TTL` with a `DELETE WHERE`
  clause per distinct number of days, reconciled by the engine at start,
  on every change and every fifteen minutes with a state file so an
  unchanged policy costs nothing; `logline retention list|set|unset|apply`,
  `GET`/`PUT /api/retention` under `settings.write` audited as
  `retention.update`, the Indexes page as the editor, a `retention`
  check in doctor and on the Health page, `retention.json` in the
  configuration history and restores, in the support bundle; see
  docs/RETENTION.md. Not yet: a cold tier (TTL MOVE to a second disk or
  S3), per-sourcetype retention, exporting expiring events.*
- **Saved searches, schedules and alerts** (#85). Keep a search, run
  it on a schedule, act when a condition holds; the built-in alerts of
  DESIGN.md section 7. *Built (2026-11-08): `searches.json` in the data
  directory holds saved searches with an optional cron schedule and an
  optional alert (results, no results, a count, or a Health check at
  warning or failure; a throttle; actions: an event in `index=_alerts`, a
  webhook with its URL sealed, an email through the SMTP settings on the
  new Email settings page). The engine's scheduler runs them as search
  jobs of the owner, four at a time, and keeps the last twenty runs;
  nine built-ins (disk, silent inputs, ClickHouse down or erroring, the
  certificate, backups, retention, the configuration history, failed
  sign-ins) are seeded and restorable; the Saved searches page, "Save
  search" under results, `/api/saved`, the `searches.save|share|schedule`
  and `alerts.write` capabilities made real, a `scheduled searches`
  check, `searches/<id>.json` and `mail.json` in the configuration
  history; see docs/ALERTS.md. Not yet: catch-up of a missed window,
  per-field throttling, digest emails, the search latency alert.*
- **Tenant configuration in git** (#29). Every knowledge object and setting
  that is not data lives in a git repository: inputs, sourcetypes
  (custom, imported and the library ones a tenant changed), dashboards,
  saved searches, alerts, lookups, macros, users and roles (never
  secrets: tokens, passwords, keys and `secrets.json` stay out, with a
  check that refuses a commit holding one). Default is a local bare
  repository under the data directory (`config.git`), written by the
  engine on every change from the UI, CLI or API with the actor as the
  commit author and the audit line's request id in the message, so the
  audit log and the history agree; optionally mirrored to an external
  remote over SSH with a deploy key (`logline config remote set`).
  `logline config log | diff | restore <ref>` and a Configuration page
  that shows the history and a diff; a restore is itself a commit.
  Backups keep working as they are; this is the version history, not
  the backup. *Built (2026-11-08): the local repository, the commits
  from the server and the CLI, `logline config log | diff | restore`
  (whole or by path, accounts only with `--users`, secrets never, inputs
  ending with Apply), the secret check, the first import of an existing
  installation, the doctor and preflight checks, the push-only mirror
  (`logline config remote`, a generated deploy key and a pinned host
  key, never a force push), the API for all of it, and the Configuration
  page under Settings with the history, the diffs, a restore after a
  preview, and the mirror ([docs/CONFIG-HISTORY.md](docs/CONFIG-HISTORY.md)).
  Saved searches and alerts joined the repository when they were built;
  lookups stay out of it as data rather than configuration
  (docs/decisions/LOOKUPS.md); macros join when built. The design and
  the owner's answers are in docs/decisions/CONFIG-GIT.md.*
- **Scalability: 10 million events per hour** (#30). About 2,800 events per
  second sustained, bursts above it. A load generator (`logline bench`,
  or the shipper container made parametric) feeding syslog, HEC and
  JSON over TCP; measured: ingest lag (`_indextime` minus `_time`),
  Vector buffer depth and drops, ClickHouse inserts per second, parts
  and merges, CPU, RAM and disk per service, search latency for the
  corpus under load, and 24 hours without a restart. Then tune what the
  numbers say (Vector batch size and buffers, ClickHouse async inserts
  and merge settings, the search profile) and write the sizing table
  into INSTALL.md. Container first, a real host after; a nightly run of
  the short version would catch regressions. *Built (2026-11-08):
  `logline bench load`, `bench measure` and `bench check` (the
  checklist as a verdict), Vector's metrics on by default on loopback,
  `scripts/bench-ci.sh` and the `nightly-bench` GitHub Actions workflow
  (a throwaway systemd container, three minutes at the rate, judged by
  `bench check`), and a 30-minute run on the test host at 11.2 million
  an hour with lag p95 under a second, no rejected inserts, no discards
  and no restarts, written into INSTALL.md's sizing table; see
  docs/BENCH.md. The numbers called for no tuning: ClickHouse and Vector
  together used under one core. Skipped by the owner's choice: the
  24-hour run on a bare host, which would add the second sizing row.*
- **A library of common sourcetypes** (#31). A shipped, versioned set under
  `internal/ingest/library/`: nginx and Apache access and error logs,
  syslog (RFC 3164 and 5424), journald, Linux auth, Docker and
  Kubernetes JSON, HAProxy, PostgreSQL, MySQL, Windows event forwarding
  as JSON, cloud audit logs (AWS CloudTrail, GCP), each with sample
  events, the fields it extracts, its CIM mapping and a test that the
  samples parse. Importable from the UI and CLI into a tenant's
  sourcetypes as a copy ("imported from the library, version 3") that
  can be changed, with an upgrade path when the library moves. The
  sourcetype workbench (DESIGN.md 6.2) is where a library entry is
  tried against a tenant's own events. *Built: fifteen entries with a
  Vector test of every sample, import and upgrade from the CLI, the API
  and the Inputs page, and trying an entry on pasted lines; see
  docs/INGESTION.md, "The sourcetype library".*
- **Dashboards page overhaul** (#32). The list must say at a glance which
  dashboards ship with Logline for self-monitoring (ingest, search
  activity, health, audit) and which a tenant made. Built-ins ship as
  read-only with "Clone to edit", get their own section with a Logline
  mark, and update with the engine; tenant dashboards show owner, last
  change, a thumbnail or a sparkline of their first panel, tags or
  folders, favorites, and a search box; the list filters by all of it.
  *Built: four built-ins (ingest, search activity, engine health,
  audit) with Clone to edit, layout thumbnails, tags, favorites per
  account and the filters; see docs/DASHBOARDS.md, "The list".*
- **Health page trends** (#33). Memory, disk and network throughput over time
  (an hour, a day, a week), per service where it applies, as animated
  time-series charts next to the figures the page shows now; the disk
  chart carries the fill forecast above. This needs the `_metrics`
  index (#5): a
  collector in the engine sampling `/proc` and ClickHouse's system
  tables every few seconds and writing them as events, so every chart
  on the page is also a search anyone can run and put on a dashboard.
  *Built: the collector in the engine samples `/proc`, statfs and
  ClickHouse's system tables every ten seconds into `index=_metrics`
  (host, service, disk, network, ClickHouse, engine), and the Health
  page draws the hour, day and week from it with the fill forecast;
  see docs/HEALTH.md and docs/SELF-LOGGING.md.*
- **Inputs page** (#34). Inputs grouped by type (syslog, HEC, file, journald,
  TCP and UDP, the engine's own), a filter box, and a card per input
  with its state: enabled, listening where, events in the last hour,
  the newest event, and errors from Vector's log. Create, edit, enable,
  disable and delete from the page with a form per type that validates
  as the CLI does, a "send a sample" test that shows the parsed event
  before saving, and **Apply** that renders and validates the Vector
  configuration and shows the diff before it restarts Vector. A new
  input picks its sourcetype from the tenant's own or from the library.
  #6 is the issue;
  it also covers the engine fronting HEC. *Built: the page with cards,
  counts and Vector's errors per input, the forms, Try a sample through
  Vector, and Review and apply with the diff; Vector reloads on its own
  (see docs/INGESTION.md, "The Inputs page"). The engine fronts HEC:
  it listens on the input's port, TLS included, and forwards to Vector's
  source on loopback, rebuilding `/raw` so its query parameters count,
  lending a channel to clients without one, with end-to-end
  acknowledgements through the sink ("The HEC front"). #6 is closed.*
- **RBAC** (#35). Roles with named capabilities, local or from SSO, enforced
  in the API and the planner and only reflected in the UI. A first set:
  `readonly` (search, view dashboards), `user` (plus own dashboards,
  own saved searches, own tokens), `power` (plus shared dashboards and
  saved searches, alerts, lookups, macros, scheduled searches, the
  sourcetype workbench), `admin` (everything: users, roles, inputs,
  sourcetypes, service control, settings, the configuration history).
  Per-index access on top: a role or a user lists the indexes it may
  search, enforced where the planner resolves `index=` so the API cannot
  bypass it, with `_internal` and `_audit` admin-only by default.
  Capabilities are a flat list (`search`, `dashboards.write`,
  `alerts.write`, `inputs.write`, `users.write`, ...) so a custom role is
  a name plus a set; SSO maps groups to roles
  (#7) with a default
  role and a deny-unmapped option; every role change is audited; tokens
  carry their owner's role at use time, never more. A Roles page for
  admins, and the capability matrix in docs/AUTH.md. *Built: the
  capabilities and the four roles with custom ones, index lists per role
  or per account in the base WHERE of every query (and in the data
  sources and fields of the search page), no granting beyond one's own
  access, the Roles page, the SSO mapping stored for #7 to apply, all
  audited; [docs/AUTH.md](docs/AUTH.md) has the matrix and its "Not yet".
  A token may be narrowed to some of its owner's indexes
  (#97, 2026-11-08).*

## Working on it

Read first: [CONTRIBUTING.md](CONTRIBUTING.md), then `DESIGN.md`, then the
doc page for the area. CONTRIBUTING.md sets the rules for SPL compatibility
work: no Splunk software or accounts, no copied Splunk documentation, no
Splunk marks or logos, and no reverse engineering. Conventions that are not
obvious from the code:

- Go 1.26, no third-party dependencies beyond `golang.org/x/crypto`,
  `golang.org/x/sys`, `golang.org/x/oauth2`, `github.com/coreos/go-oidc`
  and `github.com/go-ldap/ldap` (SSO); keep it that way unless a
  dependency buys a lot. Every Go file carries the copyright and
  `SPDX-License-Identifier: Apache-2.0` header, and a dropped error says why in a `// best effort:` or
  `// cannot fail:` comment (the lint test checks both). The
  UI vendors two browser libraries for the dashboards (ECharts and
  GridStack, released files checked in with versions, licenses and
  checksums in `internal/server/ui/vendor/README.md`); anything else in
  the UI is plain HTML, CSS and JS.
- `go test ./...` must pass; `go vet ./...` and `gofmt -l` clean. With a
  ClickHouse at hand, `LOGLINE_CH_DSN=http://default:logline@127.0.0.1:8123 go test -tags integration ./...`
  runs the SPL corpus. Golden files (`testdata/corpus/*/plan.txt`,
  `testdata/vector/vector.yaml`) are regenerated with `-update`.
  The `ci` workflow (`.github/workflows/ci.yml`) runs the same gate on
  every pull request and on `main`: gofmt, both vets, builds for
  Windows and macOS, the unit tests, then the integration tests against
  the ClickHouse `internal/install/layout.go` pins. The tests that
  restart ClickHouse (`LOGLINE_CH_CONTAINER`) run after the rest, on
  their own: run beside other packages they fail whatever is talking to
  the server.
- Sourcetype VRL is checked through real Vector:
  `bin/logline sourcetypes test <name> --file sample.log` (local binary or
  the pinned Docker image).
- Installer changes are verified on a real systemd host. A Docker
  container works: `docker run -d --name logline-ubuntu --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw -p 127.0.0.1:8443:443 jrei/systemd-ubuntu:24.04`,
  then `apt-get install curl ca-certificates`, copy in a
  `GOOS=linux GOARCH=amd64 CGO_ENABLED=0` build and run `logline install --yes`.
  Put the two release tarballs (`logline install --artifacts` lists them)
  in `/var/cache/logline` first to skip the downloads. Rehearsal mode,
  `logline install --root /tmp/r --yes`, writes every file on any OS and
  is what the unit tests use.
- Commit messages describe what and why in full sentences; one piece of
  work per commit; docs and the DESIGN.md status notes move with the code.
- Releases are tags on `main` with notes on GitHub; the packages are
  downloaded from logline.cloud, never attached to a GitHub release
  ("Release 1.2.0" above has the recipe; from 1.6.0 docs/VERSIONING.md,
  "Building and signing a release", adds the offline signing). Versions of ClickHouse and
  Vector are pinned with checksums in `internal/install/layout.go`; bump
  them together.

## Repository rules

- `main` is meant to be protected: no direct pushes, no force pushes, no
  deletion, and every pull request needs an approving review from the
  owner (`.github/CODEOWNERS`), with review threads resolved. The ruleset is
  `.github/rulesets/main.json`; the owner can merge their own pull requests
  without a second reviewer but cannot push to `main` directly.
- GitHub enforces rulesets on a public repository, which the repository
  is from 1.9.0 (the private one before it never enforced the file). To
  enable it, import it under Settings, Rules, Rulesets, "Import a
  ruleset", or `POST /repos/Wimanaconda/logline/rulesets` with the file
  as the body.
- Work on a branch and open a pull request; the owner's review is requested
  automatically through CODEOWNERS either way.
