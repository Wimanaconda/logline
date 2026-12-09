# Upgrading a host from the UI: decisions for review (#305)

Written with the pull request that builds
#305, the last step
of #277 that was left a shell step. The owner's requirement (2026-11-16):
upgrading a host from the UI must be easy; the page shows the available
release with its notes and runs the pre-flight check, the upgrade runs as
a job with progress, rollback is one click, and it works for a single
host and for each node of a cluster in the order the cluster upgrade
flow (#295) prints, with the pattern of the Cluster page's node actions
(#318). The procedure for the operator is in [INSTALL.md](../INSTALL.md),
"Upgrading", and [CLUSTER.md](../CLUSTER.md), "Upgrading a cluster".
Rows D305-n are indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md).

Why it was left: `logline upgrade` replaces the binary the helper, the job
runner and the engine run, and restarts all of them. The binary has to be
verified before it runs and staged somewhere root-only, the job has to
outlive the swap, and the page has to cope with an engine of another
version answering afterwards. Each is a decision below.

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | A release is found through a manifest logline.cloud serves and signs | `GET https://logline.cloud/api/releases/latest` or `/<version>`: the version, the day, the notes, each file's SHA-256 from the release's own `SHA256SUMS`; the binary from `POST /api/releases/<version>/<file>` with the host's license, by the root helper; or an upload | built |
| 2 | Verified by the signature and the checksum, twice | the manifest signed with the key that signs licenses (Ed25519, `logline-release-v1`), the binary's SHA-256 against it when staged and again right before it runs; nothing else is trusted, the transport included | built |
| 3 | Staged under the data directory, root's alone | `/var/lib/logline/upgrades/<version>/logline` (0700 root, in a root-owned 0755 directory) with `release.json` (0644); an upload waits in the engine's own directory and is read as a file someone else placed | built |
| 4 | The installed binary runs the staged one, in the job's own unit | the job is `logline upgrade --staged V --yes` in `logline-op-<id>`; it verifies and execs the staged binary's `upgrade`, which copies itself in by an atomic rename and restarts the services; the unit outlives them | built |
| 5 | The page follows the job across the restart, then waits for the version | `/api/ops/<id>` (the same since 1.3.0) is polled through the gap; then `/api/health` until it says the new version; then a reload for the new page | built |
| 6 | Rollback is the CLI's, after its own check, held to the version shown | `upgrade --rollback --check --json --expect V`, then `upgrade --rollback --yes --expect V` by the installed binary; the events table stays, the pre-upgrade backup is named | built |
| 7 | Nothing runs without a check that passed and the version typed | the helper refuses `upgrade` and `upgrade-rollback` unless a check of the same version (and force) passed on the host within the hour; the confirm must be the version; the agreement is a box when the release comes with one the host has not accepted | built |
| 8 | Every upgrade and rollback since 1.4.0 is in a history on the host | `/var/lib/logline/upgrade-history.jsonl`, one line each with the record, the kind, the end, who and through what | built |
| 9 | A cluster node is upgraded by its own engine, asked through the state store | the page writes `cluster/upgrades/requests/<node>.json`, the node's engine runs the same jobs through its own helper and writes `cluster/upgrades/status/<node>.json`; the page refuses a node out of the #295 order unless forced; one node at a time; a request older than 15 minutes is not run | built |
| 10 | The witness stays a shell step | it runs no engine and no client of the store; its row shows the two commands | built; superseded by #330 (decisions/CLUSTER-LEFTOVERS.md, D330-1 to D330-5): the page's node relays it through Keeper, and a witness before 1.4.0 keeps the shell steps |
| 11 | The site's part is the smallest that keeps the gate | two routes on logline.cloud and `NOTES.md` beside a release's files (logline-website DECISIONS.md 48) | built |

## 1. How a release is found and fetched

The site already gates downloads behind a sign-in (its DECISIONS.md 33
and 40) and already knows an engine by its license (the daily check-in,
its decision 34). So an engine finds a release the way it gets a lease:

- `GET /api/releases/latest` (or `/api/releases/1.4.1`) answers the
  release's **manifest**: the version, the day it was released, its notes
  (the release's `NOTES.md`, uploaded beside the files), and the SHA-256
  of each file as the release's own `SHA256SUMS` lists it. It is public:
  it names files and sums, nothing about anyone. The engine asks for it
  itself (as the engine user, like the check-in) to show the newest
  release on the page, at most every 15 minutes or when asked.
- `POST /api/releases/<version>/logline-linux-<arch>` with the host's
  license file answers a redirect to a link good for a minute. The site
  checks the license as the lease endpoint does (its signature, that the
  site knows it, not revoked, the account not suspended) and records the
  download against the license's account, as a person's download is.

*Superseded in 1.9.0: logline.cloud gives release files to anyone; the download's `POST` carries an empty JSON object, no license and no host.*

The fetch is the helper's step `upgrade-fetch`, `logline upgrade fetch
[--version V]`, run as root: the manifest is fetched and verified, the
binary for this host downloaded into the staging directory with its
progress in tenths, its sum checked, the release staged. It reads the
license from `/etc/logline/logline.license`, which the engine cannot
hand it altered.

The **upload** is the other way, for a host that does not reach
logline.cloud or an operator who downloaded the release in a browser:
the page sends the file (`logline-linux-<arch>`, or a `.tar.gz` that
holds it and optionally the manifest) to the engine, which keeps it in
`/var/lib/logline/engine/upgrade-uploads/<id>/` and says what it is and
its sum; an offline host sends the manifest too, the file
`/api/releases/<version>` serves, downloaded beside the binary. Then the
helper's step `upgrade-stage` (`logline upgrade stage --upload ID`)
stages it, fetching the manifest when none came with it.

Also possible: the engine fetching the binary itself and handing it to
the helper (the engine would then need the license's text and the
staging step would trust a file the engine wrote; the root side fetching
it costs nothing more), or the page downloading from the site in the
browser and uploading (two transfers of 150 MB for every upgrade, and a
sign-in on the site for the operator of an engine that has a license).

## 2. How it is verified before it runs

A release is staged only when its binary's SHA-256 is the one a manifest
the binary that stages it can verify gives; the manifest's signature is
Ed25519 over a text of its own (`logline-release-v1`, the version, the
day, the time of signing, the notes' SHA-256, then each file as
`SHA256SUMS` writes it, one a line), with the keys the engine trusts for
licenses and leases (`internal/license/keys.go`; in `internal/signing` since 1.9.0, when licenses and leases went). The prefix keeps a
release signature from ever reading as a license, a lease or an app,
which the same key signs. The check runs when the release is staged and
again right before it runs (`upgrade --staged` reads the staged binary
through and compares), so a binary changed in the staging directory is
refused. Nothing depends on the transport: TLS to logline.cloud, a
Storage link or a browser upload are all the same to the check.

**Whether a signature is possible with what the release process already
has: yes.** The key that signs licenses is the one the site holds
(Vercel's environment, its decision 35) and the owner holds
(`~/.logline-signing`); the release build already writes `SHA256SUMS`
and uploads it to the site. So the site signs the manifest when asked,
from the `SHA256SUMS` in the bucket, and the release procedure gains no
step but the optional `NOTES.md`. A signature made at build time on the
owner's machine instead (a `release.json` beside `SHA256SUMS`, signed
offline) would be a little stronger against a mistaken upload, and the
engine would take it unchanged; it is not built because the site holds
the same key, so a compromised site could sign either way, and it would
be one more step in every release.

A build of one's own (a test, a rehearsal on the lab with builds the
site never signed) trusts one more key only if it was built with one:
`-ldflags "-X github.com/Wimanaconda/logline/internal/release.BuildKey=<hex>"`.
The releases Carbon Hammer publishes have none, and nothing at run time
adds a key.

## 3. Where it is staged

`/var/lib/logline/upgrades/<version>/`: the directory and its parent
root's, mode 0755, so the engine can list what is staged and read
`release.json` (the manifest, the sum, the size, when, from where, who);
the binary `logline` root's, mode 0700, so only root reads or runs it. A
release is written to a hidden directory beside its final place,
verified, and only then renamed in; a refused one leaves nothing. Two
releases are kept besides the one just staged.

The upload directory is the engine's (it is not root): the staging step
opens the file with `release.OpenRegular`, which refuses a link at any
point of the path and a file changed between the look and the open,
copies it into the staging directory, and checks the copy. The upload is
removed once staged, and the engine drops uploads older than a day or
past the two newest.

The page stages releases of 1.4.0 and later only: the check's JSON the
page reads is new in 1.4.0. An older release, a downgrade on purpose,
runs from a shell as before.

## 4. How the job survives the binary swap and the restarts

The job is the helper's step `upgrade`, `logline upgrade --staged V
--yes`, in a transient unit of its own, `logline-op-<id>`, as every step
of #277 is. The installed binary (the old one) verifies the staged
release again and runs the staged binary's own `upgrade --yes`, so the
upgrade is the new version's, exactly as `sudo ./logline upgrade` with
the new binary is from a shell. The new binary copies itself to
`/usr/local/bin/logline` by writing beside it and renaming
(`fsutil.WriteAtomic`), so the old binary the job's processes run from is
never written over; those processes keep running from the file they
opened. The installer restarts ClickHouse when its version moved, Vector,
the helper and the engine; none of them is the job's unit, so the job
goes on. `logline ops-run`, which started the job, writes `result.json`
and the audit line when the command ends, after the restarts.

The job's files (`job.json`, `output.log`, `stdout`, `result.json`) have
the same shape since 1.3.0, so the new helper reads the job the old one
started.

## 5. How the page copes with another engine answering afterwards

The page polls the job through the engine (`GET /api/ops/<id>`); while
the engine and the helper restart the polls fail and the page says it is
waiting, as it does for a restore. When the job has ended, the page asks
`GET /api/health` (every version has it) until it says the version the
upgrade went to, then says so and offers a reload: the page that ran the
upgrade is still the old version's code, and the reload loads the new
one. After a rollback the same, to the version of before; a release
before 1.4.0 has no Upgrade page, which the confirm says.

A reload while the upgrade runs finds it again: the page looks for an
`upgrade` or `upgrade-rollback` job that is running and follows it.

The steps are shown one by one from the lines the command prints
(`==> Verifying the staged release`, `Compatibility`, `Pre-upgrade
backup`, `Keeping the engine binary`, the install's steps, `Doctor`), and
the last step is the page's own: the new engine answering with the
version.

## 6. How rollback works

`upgrade` keeps the binary it replaces (`/opt/logline/bin/logline.previous`)
and records the versions of before and after in `upgrade.json`; the
rollback, `logline upgrade --rollback`, puts that binary back, the
previous ClickHouse and Vector when they moved, and runs the previous
binary's `install --yes`. It is run by the installed binary, the new one.
From the page it is two steps like the upgrade: its check
(`upgrade --rollback --check --json`, new in 1.4.0: no upgrade recorded,
one rolled back already, the previous binary gone, not root, a third
version on a cluster are refusals) and the rollback after the version it
goes back to is typed. The version it goes back to is the one the kept
binary reports, not only the record's label (#361,
[UPGRADE-NOTICES.md](UPGRADE-NOTICES.md), "After the lab run"). Both carry `--expect V`, so a rollback confirmed
for 1.4.0 cannot roll back another upgrade that ran since the page was
drawn. The events table stays as the upgrade left it; the page names the
pre-upgrade backup for the data of before (`logline restore`).

## 7. The confirm

Nothing runs from the page without a check that passed and a confirm
that names the version, as #318 asks for the node's name: the helper
refuses `upgrade` unless `upgrade-staged-check` of the same version, with
the same force, passed on the host within the hour, and the confirm is
the version; the same for the rollback and its check. When the release
comes with a license agreement the host has not accepted, the check says
so (a new line, `license agreement`) and the confirm has a box with the
agreement's link; ticked, the upgrade runs with `--accept-license`, which
records the acceptance as the CLI does. Without it the upgrade refuses,
as `--yes` alone does.

*Superseded in 1.9.0: there is no agreement; the check has no `license agreement` line and the confirm no box.*

## 8. The history

`upgrade.json` holds the last upgrade only. From 1.4.0 `upgrade` and
`upgrade --rollback` append a line to `/var/lib/logline/upgrade-history.jsonl`
when they end (ok or failed): the record, the kind, the time, the
account (the job's `LOGLINE_ACTOR`) and `ui` or `cli`. The page lists the
newest fifty. Upgrades before 1.4.0 are not in it.

## 9. A cluster

The page is served by one engine and an upgrade runs on one node, through
that node's helper, which only that node's engine reaches. Engines do not
call each other (the Cluster page asks nothing of the other engines), and
the firewall the cluster documents opens no engine port between nodes,
but every engine reads and writes the cluster's state store. So the
request travels through it:

- The page's engine writes `cluster/upgrades/requests/<node>.json`: the
  step (`check`, `upgrade`, `rollback-check`, `rollback`), the version,
  force and the agreement, who asked and from which node, when.
- Every engine looks every two seconds for a request addressed to its
  node. A new one starts the jobs a single host's page would: the check
  fetches the release first unless it is staged on the node (each node
  presents its own license, *superseded in 1.9.0: no license is sent*; an offline cluster stages the release on each
  node from that node's Settings, Upgrade), then runs its check; the
  upgrade runs `upgrade`; the rollback runs its check, then itself. The
  engine writes what the jobs print, their states and the check's JSON to
  `cluster/upgrades/status/<node>.json`, which the page reads back.
- The node's engine restarts during its upgrade; the new one finds the
  status, sees the job running and follows it to its end. Then the page
  waits for the node's version record to say the new version.
- The page refuses a node that is not the next in the order #295 prints
  (the first node, in that order, whose record is not on the version),
  with the node that comes first; **force** passes that refusal and is
  passed to the node as `--force`, which passes the node's own passable
  refusals (the order, a shard with one replica, a downgrade). It is for
  a node that is gone for good, as the CLI's `--force` is. The node's
  `upgrade` makes every cluster refusal of #295 itself either way.
- One node at a time: a request is refused while another node's request
  runs or waits to be taken. A request a node sees more than 15 minutes
  after it was written (the node was down) is marked expired, not run.
- The job on the node names the account and the node it came from
  (`admin (from node-a)`, via `cluster`) in its audit line.

The rollback of a node goes the same way, the reverse order being the
operator's (the node's own check refuses a third version).

Also possible: the browser calling each node's engine (its session is
valid on every engine of a cluster), which needs each node's address
reachable from the browser and its certificate trusted there; or an
engine calling another engine's API (no port for it is documented
between nodes, and it would need a credential between engines).

## 10. The witness

A witness runs a Keeper and no engine, no helper and no client of the
state store, so no request reaches it. It is first in the order, and its
row on the Cluster page shows the two commands to run there with the new
binary (`sudo ./logline upgrade --check`, `sudo ./logline upgrade`); its
upgrade records its version through its Keeper, which the data nodes copy
in within a minute, and the next node may go. Running it from the page
would take a request through its Keeper and its minute timer
(`logline-witness-sync`), a binary it can fetch without a license, and
its output back the same way: issue
#330, built since
([decisions/CLUSTER-LEFTOVERS.md](CLUSTER-LEFTOVERS.md), D330-1 to
D330-5): the binary comes from the page's node, through its own
ClickHouse, rather than through Keeper or a fetch on the witness.

## 11. The site

Two routes and a file, nothing else (logline-website DECISIONS.md 48):
the manifest route, the licensed download, and `NOTES.md`, which
`scripts/upload-release.mjs` uploads when the release's directory has it.
Until the site has deployed them, the page says logline.cloud did not
answer, and a release is staged only from a shell with a manifest at
hand; once they are deployed, a release without `NOTES.md` has no notes
on the page.

## Tried

- **One host** (a container of its own, 2026-11-17): 1.4.0 installed;
  1.4.1, built with a throwaway release key, uploaded on Settings,
  Upgrade with its manifest and staged; the check's report; the version
  typed; the upgrade's steps marked one by one in seven seconds; the job
  ended after the helper and the engine restarted under it; the page
  saw the engine answer 1.4.1. Then the rollback: its check, the version
  typed, the page reloaded a second in, which found the rollback running
  and followed it; the engine answered 1.4.0; the history shows both,
  `admin (ui)`. The page at 390 px and in both themes has no sideways
  scroll. The newest release from logline.cloud (1.3.0, once the site
  had deployed) verified with the compiled-in key.
- **A cluster**: [CLUSTER.md](../CLUSTER.md), "Tried on the test
  containers: the upgrade from the Cluster page".
- **The lab**: on `logline-ubuntu` and the lab cluster only the
  pre-flight check, through the API and the Cluster page.
- **An integration test** (`internal/ops`, `TestUpgradeBetweenBuilds`)
  builds logline twice and runs the upload, the stage, the check, the
  upgrade, the rollback's check and the rollback as the helper's jobs on
  a rehearsal host.
- Not run: a licensed download from logline.cloud end to end (the
  route's refusals were checked on the deployed site; a real download
  would record one against an account), and the agreement box on a host
  whose release brings a new agreement (the check's line was seen on
  `logline-ubuntu`, which has not accepted 2.0).
