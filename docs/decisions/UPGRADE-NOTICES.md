# Upgrade notices: decisions for review (#357)

Written with the pull request that builds
#357. The owner's
requirement (2026-11-18): when a new release is out, the admin side of
the UI says so; starting an upgrade warns that it causes brief downtime
and links to an upgrade page on logline.cloud; the whole upgrade handles
errors gracefully and tells every signed-in user what is happening. It
builds on the Upgrade page of #305 ([UPGRADE-UI.md](UPGRADE-UI.md)); the
procedure for the operator is in [INSTALL.md](../INSTALL.md),
"Upgrading". Rows D357-n are indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | The engine asks for the newest release itself, the leader alone, and keeps the signed answer | on start and every 12 hours, `GET https://logline.cloud/api/releases/latest` through the #305 client; the verified manifest in the state store (`upgrade/latest.json`), verified again whenever it is read; a failure keeps the last good answer, backs off from an hour to 12, and logs one line | built |
| 2 | An off switch, and a host that must not call out is never asked to | the Upgrade page's switch (`PUT /api/upgrade/check`, `upgrade/check.json`); `LOGLINE_UPDATE_CHECK=off` in `engine.env` wins over it; a host with an offline license is off by default; turned off, the Upgrade page asks only when told to | built; the offline-license default is for review |
| 3 | Administrators who may upgrade see a newer release in a banner, dismissed per version and account | `services.control`; the banner under the top bar with the version, the day, the Upgrade page and the notes; Dismiss records that account and that version (`upgrade/dismissed.json`); a newer one shows again | built |
| 4 | The confirm says what restarts, for how long, and what happens to events per input kind, from a measurement | the figures from a probe every 100 ms against a test host (below); a table per input kind; a link to https://logline.cloud/upgrade | built |
| 5 | Every failure says what happened, what it left and what to do | `release.Explain` for logline.cloud unreachable, a bad signature, a refused license, a cut-off download, a wrong checksum and a full disk, with a room check before anything is written; the page's failure panel (did the host change, the rollback, the pre-upgrade backup), a lost job, a bounded wait for the engine and for the new version | built |
| 6 | Every session on every engine is told, through the state store | `upgrade/notice.json` written when an upgrade or a rollback starts from the Upgrade page or the Cluster page; followed to its end by the engine that runs the job (or relays it to the witness); expires when nobody hears from it; `GET /api/upgrade/notice` polled every 5 seconds | built |
| 7 | The page waits calmly and offers the new version's page | while the engine does not answer, "restarting for the upgrade, reconnecting"; after ten minutes, what to look at on the host; an engine answering as another version than the page came from offers a reload | built |

## 1. The update check

The Upgrade page already asked logline.cloud for the newest release when
it was opened (#305, D305-1). The check makes the same request on its
own: when the engine starts (30 seconds in, so the start is not slowed)
and every 12 hours after the last answer. On a cluster only the leader
asks, as the leader alone runs the other once-per-cluster work; the
answer goes to the state store every engine reads, so every engine's
administrators see it. A restart sooner than 15 minutes after an answer
does not ask again, so a host in a restart loop does not hammer the site.

The answer is only ever the manifest the #305 client verifies: the
signature over `logline-release-v1` text with the keys the engine trusts
for licenses. The document in the store is verified again each time it
is read, so a store edited by hand, or written by an engine that trusts
a build key this one does not, never shows a release. A failure (the site
down, an answer that does not verify) keeps the last good answer beside
the error; the next ask is an hour later, then two, four, eight, then the
usual 12. The engine logs one line at the first failure in a row and
nothing after, and shows nothing but on the Upgrade page: an offline host
stays quiet.

The page's own asks (opening it, Ask again) keep their answer in the same
document, so the banner follows what the page saw.

Also possible: the browser asking logline.cloud (every administrator's
browser would call out, and the site would need CORS); the daily license
check-in carrying the newest version (a host without a license would
never hear, and the check-in's answer is not the signed manifest).

## 2. The switch

Three ways it is off, each said on the Upgrade page with why:

- **The switch on the Upgrade page**, kept in the state store (one switch
  for a whole cluster), audited as `upgrade.check`. "Back to the default"
  removes the choice.
- **`LOGLINE_UPDATE_CHECK=off` in `/etc/logline/engine.env`**, for a host
  that must not call out from its first start, before anyone signs in.
  Every install, upgrade and tune keeps the line
  ([ENGINE-ENV.md](ENGINE-ENV.md), #366).
  The page cannot turn it back on.
- **An offline license** (one with no lease, which runs to its end
  without reaching logline.cloud) makes the default off: such a host was
  licensed precisely because it does not reach the site. Turning the
  switch on asks anyway. *For review:* the alternative is on everywhere
  and quiet failures alone; the lab's offline license means the lab does
  not show the notice until the switch is turned on there.
  *Since 1.9.0 the default reads the license file a host kept from 1.8
  or older, its claims only, unverified; a host without one has the
  check on.*

When the check is off by the switch or the environment, opening the
Upgrade page does not ask either; Ask again does, since someone chose to.

## 3. The notice for administrators

An account with `services.control` (the capability the Upgrade page
needs) sees, under the top bar, "Logline 1.4.1 is available, released
2026-11-20; this host runs 1.4.0", with links to the Upgrade page and to
the notes when the site gives them, and Dismiss. Dismiss records the
version for that account (`upgrade/dismissed.json`); another
administrator still sees it, and 1.4.2 shows again. Each engine compares
the release with its own version, so during a cluster's upgrade round a
node already on 1.4.1 says nothing. The banner sits with the license
banner rather than in the top bar itself: the top bar is full on a
narrow screen, and a banner can carry the date and the links.

## 4. The downtime warning

**What restarts.** `upgrade` runs the install's steps (UPGRADE-UI.md,
section 4). Its step "ClickHouse: start and create the schema" restarts
ClickHouse on every upgrade and rollback, whether its version moved or
not, and waits up to 90 seconds for it; the step "Ingestion and engine:
start" then restarts the helper, Vector and the engine in that order and
waits up to 30 seconds for them. The pre-upgrade backup runs before all
of it, while everything is up.

**Measured.** A container from the same image as the earlier rehearsals,
1.4.0 of this branch installed from the download cache, then upgraded to
a 1.4.1 build of it, rolled back, and upgraded again, with a probe every
100 ms of each of: the engine's `/healthz` (the engine and its
ClickHouse), ClickHouse's `/ping`, Vector's health, a HEC event on port
8088, a UDP syslog datagram and a TCP syslog line on 514, each carrying a
number; afterwards the numbers stored in the events table were counted.

| run | whole run | ClickHouse down | Vector down | engine refused | HEC refused or 503 | UDP lost | TCP refused | accepted but not stored |
|---|---|---|---|---|---|---|---|---|
| upgrade 1.4.0 to 1.4.1 | 16.9 s | 10.8 s | 1.7 s | 0.8 s | 1.5 s | 17 of 745 | 1.7 s | none (730 HEC, 729 TCP) |
| rollback to 1.4.0 | 3.9 s | 0.6 s | 0.6 s | 0.2 s | 0.5 s | 6 of 750 | 0.6 s | none (745 HEC, 744 TCP) |
| upgrade again | 14.7 s | 10.1 s | 1.1 s | 0.1 s | 1.0 s | 11 of 750 | 1.1 s | none (740 HEC, 739 TCP) |

ClickHouse's stop takes most of an upgrade's outage (about nine seconds
of the `systemctl restart`, against under one in the rollback, which
takes no backup first). While it is down the engine answers (its pages
load) but every search fails; Vector keeps taking events in, into its
disk buffer, and every event sent then was stored. UDP datagrams are lost
only while Vector itself restarts. The confirm states these figures,
says that a host with many events takes longer (the backup copies them,
and ClickHouse takes longer to stop and to open its tables), and names
the 90 and 30 second limits. Per input kind it says what the code does:
HEC through the engine's front (503 "Server is busy" while Vector is
away, refused while the engine is), the agents reading from their last
acknowledged place (AGENT.md), files and the journal from Vector's
checkpoints, connectors from theirs, scheduled searches caught up once
(ALERTS.md, "Missed schedules") but a run that falls in ClickHouse's
restart failing. HTTP inputs were not probed; they are Vector's own
listeners, as the TCP one is.

On a cluster node the warning says the same of that node and adds that
the other nodes stay up, with the 1.3.0 rehearsal's figure for a shard
with one replica (5 of 212 searches failed). A witness restarts its
Keeper and nothing that serves searches or takes in events.

The link is https://logline.cloud/upgrade, the page logline-website#86
writes.

## 5. Failures

Each says what happened, what it left, and what to do, in the command's
own words, which the page shows:

| failure | where | what it says |
|---|---|---|
| logline.cloud unreachable (DNS, refused, TLS, a timeout) | the check, the page, `upgrade fetch`, `upgrade stage` | did not answer; nothing staged or changed; port 443, `HTTPS_PROXY`; or upload the release with its manifest |
| a manifest whose signature does not verify | the same | never used, nothing staged; ask again later; if it persists something rewrites the answer (a proxy, `LOGLINE_RELEASE_SERVER`): do not upgrade from it and tell Carbon Hammer LLC |
| the site refuses the license (401, 403), or has no such release, or is busy | `upgrade fetch` | Settings, License; the version; wait; or upload (*superseded in 1.9.0: a 401 or 403 says to try again later or download in a browser and upload*) |
| the download cut off | `upgrade fetch` | how many bytes of how many; the partial file removed; fetch again or upload |
| a checksum that does not match | `upgrade fetch`, `upgrade stage` | not staged, the copy removed; fetch again; an upload must be the release's own file |
| no disk space | `upgrade fetch`, `upgrade stage` | checked before anything is written: twice the release and 64 MiB free under `/var/lib/logline/upgrades`; a disk that fills anyway says the same; free space (doctor's disk check, old releases, old backups) |
| a refused check | the Upgrade page | the #305 refusal table, each with what to do first (unchanged) |
| the upgrade failing partway | the Upgrade page, the banner | before the binary was kept: nothing changed, deal with the error and run again; after: the host may be partly upgraded, the version the engine answers as, the rollback offered when there is one, the pre-upgrade backup named with `logline restore`, the install log |
| the job lost | the Upgrade page, the banner | the helper no longer lists it, or its unit ended without a result: how it ended is in the last upgrade and the history; doctor and the install log on the host |
| the engine away too long | the Upgrade page, the banner | after ten minutes: `systemctl status logline logline-helper`, doctor, the job's output under `/var/lib/logline/ops/<id>/`, `upgrade --rollback` |
| the new version not answering | the Upgrade page | after three minutes: the version it answers as (the last steps did not take; doctor, the rollback), or that it does not answer (`systemctl status`, `journalctl -u logline`, doctor, the rollback) |

The tests: `TestUpgradeFetchFailures` runs `upgrade fetch` against a fake
site for each of the fetch failures and checks that nothing is left in
the staging directory; `TestExplain` and `TestCheckRoom` the words and
the room; `TestUpgradeNotice` and `TestNoticeView` a failed, a lost and an
expired job; the page's panels were drawn in a browser against a local
engine with the job's answers stubbed.

## 6. Telling every session

When an upgrade or a rollback starts (`POST /api/ops` with `upgrade` or
`upgrade-rollback`, or the Cluster page's request for a node's `upgrade`
or `rollback`), the engine that starts it writes `upgrade/notice.json` in
the state store: the kind, the version, from which, the node, the job or
the request, who. Checks write nothing. Every session polls
`GET /api/upgrade/notice` every 5 seconds (3 while something happens, 30
in a hidden tab), which answers from a copy at most 2 seconds old.

The engine that follows the job writes how it ends: on one host the
engine itself, asking its helper for the job every 3 seconds (it restarts
under the upgrade; the new engine goes on); for a cluster node that
node's engine, from the status it already keeps for the Cluster page; for
the witness the node that relays to it. While the job runs the notice's
`updated` moves every 15 seconds. It ends `done`, `failed` with the job's
error, or `lost` when the helper no longer knows the job or the node
never took the request. A notice nobody has moved for 5 minutes, or one
started more than an hour ago, reads as lost, so a job that vanished with
its engine expires by itself; an ended notice is shown for 2 minutes. A
lost one is shown to administrators alone.

Also possible: a server-sent event stream (the engine restarts, so every
client reconnects anyway, and the poll is one small read), the engines
calling each other (they do not, UPGRADE-UI.md section 9).

**Not covered:** an upgrade run from a shell writes no notice. The
sessions still say the engine is not answering while it restarts, and
offer the reload when it answers as the new version.

## 7. While the engine is away

The page counts the polls the engine did not answer (a network error, or
502, 503, 504 from a proxy in front). When an upgrade of this engine's
node runs, or this page just started one, the first miss shows
"Logline is restarting for the upgrade to 1.4.1 ... the page reconnects
by itself", with the seconds so far; the dot in the top bar says
"restarting" rather than "ClickHouse unreachable". Without a known
upgrade, two misses show "the engine is not answering", which is also
what an upgrade from a shell looks like. After ten minutes the banner
says what to look at on the host, and the poll goes on every 10
seconds. An engine that answers as another version than the page was
loaded from offers a reload; an engine without `/api/upgrade/notice` (a
rollback to a release before 1.4.0) is asked `/api/health` for its
version instead. Sessions live in the state store and survive the
restart, so no one is signed out.

## After the lab run (#361)

The lead ran #357 and #358 on the lab cluster on 18 November 2026 (an
upgrade of five nodes to a test release and back) and found six rough
edges, fixed by
#361:

1. **A refused check is drawn as a passed one is.** The check exits
   non-zero when it refuses, so a node's request ended `failed` and the
   Cluster page showed its raw output. The report is on the job's
   standard output either way; the page now draws it for a refused check
   too (the Upgrade page, and the Cluster page for a node, the witness
   and a rollback): a headline that it is refused and how many checks
   failed, each with what to do, then the table with the refused and
   warned rows first; the command's output is behind a disclosure.
2. **The banner names a node by its role once.** The notice carries the
   node's role (`witness`, `data`, `ingest`); a witness named `witness`
   reads "The witness is being upgraded", another "The witness (w1)". An
   ingest node's banner says searches are not affected, since it holds
   no events, and that events sent to it are refused for a second or two
   while its Vector and engine restart. The confirm's outage text for an
   ingest node says the same and drops the shard paragraph.
3. **The witness's rollback confirm** says what a witness does (its
   binary back, its Keeper restarting and rejoining) and nothing of an
   events table, a pre-upgrade backup or Vector; the rollback's check on
   a witness has a `data` row in place of `events table`, and the
   versions line leaves out a component the record does not name. The
   outage text agrees with its subject ("node-i's pages stay up",
   "reconnect by themselves").
4. **Where an upgrade comes from is the kept binary's word.**
   `upgrade` asked `install.json`, which a binary replaced by hand does
   not update, so `upgrade.json` said `from_engine: 1.3.0` for a
   1.4.0-dev binary and the rollback offered "back to 1.3.0". The check
   now asks the installed binary (`<binary> version`, ten seconds at
   most; not in a rehearsal) and records that, with `install.json`'s
   version kept as `from_engine_recorded` and a warning row when they
   differ. The rollback's check asks the kept binary the same way and
   goes back to what it reports, so an `upgrade.json` written before the
   fix is read correctly (a `previous version` warning says so), and
   `--expect` is held to it. The Upgrade page's "Roll back to" label
   asks the kept binary too (once per file), and says what the record
   named.
5. **A rolled-back node no longer reads as a third version.** The
   source: `upgrade --rollback` wrote the node's version record at its
   very end, after the previous version's install had restarted the
   engine, which records itself at its start. The rollback's label
   (item 4's 1.3.0) went over the engine's own 1.4.0-dev, and the next
   node's check counted three versions until the engine's next minute
   wrote its record again. Now the rollback leaves the record alone when
   the engine has recorded itself since the install began, and otherwise
   writes the version the kept binary reports; the upgrade's own end
   does the same when the engine has said the target already. A count
   of three versions that rests on a record an upgrade or a rollback
   wrote in the last two minutes for a node with an engine, or on one
   older than fifteen minutes, says the count may be stale and to ask
   again in a minute. *For review:* that is still a refusal, worded as
   one to ask again, not a warning that lets the rollback go ahead: the
   check cannot tell a stale record from a true one, and a third version
   is what D234-4 forbids.
6. **Release steps get the release server and the proxies.** A job runs
   in its own `logline-op-<id>` unit, which inherits neither the
   engine's environment nor the helper's, so `LOGLINE_RELEASE_SERVER` set
   for the services did not reach `upgrade fetch`. The steps that reach
   a release server (`ops.Op.Release`: fetch, stage, the check, the
   upgrade and the rollback, which may download ClickHouse and Vector,
   and the witness's relay) are now given `LOGLINE_RELEASE_SERVER`,
   `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (and the lower-case forms):
   the helper's own value when it has one, else the engine's, which the
   engine sends with the request. They go to a file in the job's
   directory, root's, read by the runner and removed with the secrets
   when the job ends; nothing else is passed, and no other step gets
   them. The engine choosing them for root's job gains it nothing: a
   manifest is trusted for its signature, a file for its sum, and a
   proxy cannot see inside TLS. INSTALL.md, "A release server or a proxy
   for the jobs".

The tests: `TestUpgradeComesFromTheKeptBinary`, `TestRollbackOfAnOldRecord`,
`TestRolledBackRecord` and `TestStaleVersionCount` in `internal/install`,
the witness's rollback check in `TestWitnessUpgradeRehearsal`,
`TestReleaseEnv` in `internal/ops`, `TestNodeRole` and the roles in
`TestClusterUpgradeNotice`, and the kept binary's label in
`TestUpgradeAPI`. The pages were drawn in a browser against a local
engine of the branch with the jobs' answers stubbed: a refused check on
the Upgrade page and for a node on the Cluster page, the witness's
rollback confirm named `witness` and `w1`, an ingest node's rollback
confirm, and the banner for each role, running and ended. Not run: the
lab cluster; the lead runs it after merge.

## Tried

- **The measurement** above, in a throwaway container removed afterwards.
- **The banner in a browser**, against an engine of this branch on
  Windows with no ClickHouse and a release key of its own: the available
  notice and Dismiss; a running upgrade; the engine stopped (restarting,
  reconnecting); the engine started again as 1.4.1 (the reload offer and
  "finished", the session still signed in); a failed upgrade. The confirm
  with its table and the failure panel with the job's answers stubbed in
  the browser.
- **Not run:** an upgrade from the page on a real host or a cluster with
  the banner open on another engine; the lead runs it on the lab after
  merge.
