# Release 1.9.0: Logline is open source

The release that makes Logline open source under the Apache License 2.0
(DECISIONS.md 66 on the website; LICENSE, NOTICE, TRADEMARKS.md here).
It removes the license system (keys, the daily check-in and lease, the
health beacon, grace and limited mode, the click-through agreement) and
keeps every command, flag, endpoint and file of it that a 1.x script or
host could depend on as an inert, deprecated stand-in until 2.0. It is
the first release built from the public repository.

## The result

Nothing a 1.x host does today stops working on 1.9.0, with one
documented narrowing: the license status object (`license` in
`/api/health`, `engine.license` in `/api/settings`) keeps `mode`
("licensed") and gains `required` (false), `license` ("Apache-2.0") and
`summary`, but loses the fields that described a license (reason, fix,
until, expires, id, licensee, lease, cases, last_checkin, fingerprint,
now, file), since there is none to describe. VERSIONING.md records it.
`/api/license/agreement`'s `accepted` changes from an object to `true`.

- **Commands and flags:** `logline license …` (every subcommand) prints
  that no license is needed and exits 0; `license agreement` prints the
  Apache License text; `license show --json` prints the status object.
  `--accept-license`, `install --license`, `serve --license` and
  `--license-server` are accepted and ignored. `upgrade --yes` alone now
  upgrades.
- **Endpoints:** every `/api/license*` path answers 200 with
  `Deprecation: true`, changes nothing and writes no audit line. No route
  answers 403 `unlicensed` any more.
- **Files:** `/etc/logline/logline.license`, `license-acceptance.json` and
  the `license/*` state documents are left on disk, never written or
  deleted (a 1.8 node of a mixed cluster still reads them, and a
  rollback to 1.8 needs them). `LOGLINE_LICENSE` in engine.env is kept
  under a comment and not reported as drift.
- **Support:** cases are proven by claim codes only; no license and no
  host fingerprint are sent. `support-bundle --send` now records its case
  so the engine follows it. Cases sent with a license before 1.9.0 have
  no claim code on the host and are followed on logline.cloud.
- **Outbound:** the update check (unchanged; off by default on a host
  that ran under an offline license), support cases when sent, the app
  library when opened. The SBOM download no longer sends the host name.

## How it was checked

On the lab, with a 1.9.0 build of this tree (`-X main.version=1.9.0`):

- **1.7.0 to 1.9.0** on `logline-ubuntu` (licensed, its lease extended to
  2036 by logline.cloud's transition lease): `upgrade --yes` with no other
  flag upgraded it with a pre-upgrade backup; doctor 32 ok, 2 warnings
  (backup target, and a scheduled search that already failed hourly on
  1.7.0), 0 failures; a search ran; the `license` shims answered as
  above; `version` printed the bare version on stdout. The rollback check
  had no license line (the license file is there); `upgrade --rollback
  --yes` went back to 1.7.0, which came up licensed to 2036 and searched.
  The host was left on 1.7.0 for the served check.
- **1.8.0 without a license to 1.9.0** on a fresh container: 1.8.0 (the
  signed binary from logline.cloud, its SHA-256 matching the 1.8.0
  record) installed with `--accept-license` and ran in limited mode;
  `upgrade --yes` moved it to 1.9.0; doctor 29 ok, 3 warnings, 0
  failures; engine.env kept `LOGLINE_LICENSE` under the 1.9 comment; the
  rollback check warned that 1.8.0 needs a license this host does not
  have, with the fix.
- **A fresh 1.9.0 install** (`install --yes`, stdin closed): no prompt,
  no license file, no `LOGLINE_LICENSE`, no acceptance record; doctor 30
  ok, 2 warnings, 0 failures.
- **The web UI** on a dev server: no License page, banner or agreement
  page; `#settings/license` opens About; About's License tile; Upgrade's
  Fetch always offered; Outbound without the License destination; the
  support forms' claim-code wording.
- **logline.cloud:** a 1.7.0 host checked in and received a lease valid
  until 2036-12-31; a release file downloaded with an empty body.

The cluster run is in "The cluster" below.

## The cluster

The lab cluster (five nodes on 1.7.0: two data nodes of shard 1 with
the leader, one data node holding shard 2 alone, an ingest node and a
witness) was started for this release.

- **The witness** upgraded from 1.7.0 to 1.9.0 with `upgrade --yes`
  alone, then rolled back to 1.7.0 with `upgrade --rollback --yes`;
  both ran cleanly, and the other nodes saw its versions in `cluster
  status`.
- **The data nodes were not upgraded.** The first data node's check
  refused, as it should, for two reasons: a cluster goes through each
  minor release (1.7 to 1.8 to 1.9; the cluster runs 1.7.0), and shard
  2's only replica reported a replication delay of eleven days, lab
  state left from when the containers were stopped. `--force` passes
  neither, by design. Going through 1.8.0 would mean accepting its
  agreement 3.0 on the owner's lab hosts, which is the owner's to do.
  So 1.8 and 1.9 nodes side by side were not run on the lab; the
  reasoning is in "The result" (1.9 never writes or deletes the license
  files and state documents a 1.8 node reads), and the cluster tests of
  `go test ./...` and CI's integration job pass.
- The cluster was stopped again afterwards, as it was before.

## The build

Built on 2026-12-09 on the Windows build machine from a clean worktree
of the tag `v1.9.0` (d639fa62 of the public repository,
`SOURCE_DATE_EPOCH` 1796860451, Go 1.27.4, `CGO_ENABLED=0`,
`GOAMD64=v1`, `GOARM64=v8.0`) with the recipe of VERSIONING.md,
"Building and signing a release": `mkagents` with the release key (five
agent builds, each signed), `mkreach`, the two engines with `-tags
agents,reach -trimpath -buildvcs=true`, the packages, the SBOMs and
`SHA256SUMS` in a `golang:1.27` container, and `NOTES.md` (the notes
below, from *Upgrading* down). `release sign --min-version 1.6.0` wrote
`SHA256SUMS.sig` and `manifest.json` signed by the release key
(`4574e0ad2e7c51ad`): release 1.9.0 for hosts on 1.6.0 or later.
`release verify` passed. The key was restored into a file for the two
signing commands only and deleted after each.

| File | SHA-256 |
|---|---|
| `logline_1.9.0_amd64.deb` | `5abb392a8050f9ac2b547f18a9ce847e60cb7529147b819ba03dc4418e3e806e` |
| `logline_1.9.0_arm64.deb` | `990d486d179faab9a0e1da2325f51426403f1df0c29aeb1db0c729e7e73ed30e` |
| `logline-linux-amd64` | `d1f67c9e2e7c13917ad989a357ec2fb8a7831761e5f595ce8a6007ff8c69adc3` |
| `logline-linux-arm64` | `e91c05df22fee7d8c44c8ff08749dac02f9501f4a911421d27b612b1398475dd` |

**Reproduced:** in a clean `golang:1.27` Linux container, a fresh clone
of `https://github.com/Wimanaconda/logline` at `v1.9.0` ran
`scripts/release-check.sh 1.9.0 --against dist/release --sigs
dist/agent-sigs`, rebuilt d639fa62 and matched file for file (both
packages, both engines; the SBOMs are not compared by design). Anyone
can repeat it from the public repository.

**Uploaded and checked as served:** `scripts/upload-release.mjs` put the
ten files in the releases bucket after checking `manifest.json` against
the six files it lists. The 1.7.0 lab host `logline-ubuntu` ran
`upgrade fetch --version 1.9.0` (the manifest from logline.cloud
verified with the release key, the binary arrived with the signed
SHA-256), `upgrade --staged 1.9.0 --check` (4 ok, 0 warnings: no
agreement to accept) and `upgrade --staged 1.9.0 --yes`; it runs 1.9.0,
doctor 31 ok, 3 warnings, 0 failures, and searches. The GitHub release
carries the notes only.

## The gate

`go build ./...`, `go vet ./...` (Windows and `GOOS=linux`), `go vet
-tags integration ./...` and `go test ./...` pass on the tree; CI's
check and integration jobs run on the pull request.

## The release notes (draft)

The text between the two rules is the draft; from *Upgrading* down it is
`NOTES.md` for `release sign` and the upload.

---

Logline 1.9.0 is open source under the Apache License 2.0. There is no
license, license key, check-in or agreement any more: install it and use
it for anything. The source is at
https://github.com/Wimanaconda/logline.

## Upgrading

`sudo logline upgrade` with the new binary moves a 1.x host to this
release, with a backup first and `upgrade --rollback` as the way back
([docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.9.0/docs/INSTALL.md), "Upgrading"); a host on 1.6.0 or later can also
take it from Settings, Upgrade, and a cluster's nodes from the Cluster
page. A host on 1.5 or older upgrades to 1.6.0 first. The pinned
ClickHouse and Vector and the events table are the same as in 1.8, so
only the engine moves.

**Logline is open source under the Apache License 2.0**
([LICENSE](https://github.com/Wimanaconda/logline/blob/v1.9.0/LICENSE)).
Use it, change it, share it, sell it or host it. The name and logo are
trademarks: a changed version takes another name
([TRADEMARKS.md](https://github.com/Wimanaconda/logline/blob/v1.9.0/TRADEMARKS.md)).

- **Nothing to accept.** The upgrade asks no question about a license;
  `sudo logline upgrade --yes` works on its own, and `--accept-license`
  is still accepted and ignored, so existing scripts keep working.
- **Search, alerts and dashboards always work.** There is no grace or
  limited mode, and the license banner and the License page are gone.
- **Nothing is sent home.** No check-in and no health beacon. What still
  reaches logline.cloud: the update check (which you can turn off), a
  support case when someone sends one, and the app library when someone
  opens it ([docs/LICENSING.md](https://github.com/Wimanaconda/logline/blob/v1.9.0/docs/LICENSING.md)).
- **A host on 1.8 with no license file** cannot fetch this release from
  Settings, Upgrade (1.8 asks for a license to download). Download the
  binary from https://logline.cloud/download and upgrade with it: `sudo
  ./logline-linux-amd64 upgrade --yes`.
- **Hosts that stay on 1.8 or older keep working.** logline.cloud now
  answers every 1.x license with a lease that runs to 31 December 2036
  and keeps nothing a check-in sends.
- **Rolling back** to 1.8 or older brings back their license check. The
  license file is left in place, so a licensed host rolls back as before;
  on a host without one the rollback check warns that the old version
  would start in limited mode.
- **Clusters** upgrade one node at a time in the order of
  [docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.9.0/docs/CLUSTER.md), "Upgrading a cluster"; 1.8 and 1.9 nodes run side by
  side while it rolls.

## Changed

- **Support cases are followed by their claim codes.** No license and no
  host fingerprint are sent with a case. `logline support-bundle --send`
  now records the case on the host, so Settings, About lists it and the
  engine checks it for replies. A case sent with a license before 1.9.0
  is followed on logline.cloud.
- **The SBOM** declares Logline's own components as `Apache-2.0`, and
  downloading it no longer sends the host name.
- **Saving the outbound settings** tests the release server instead of
  the license server; doctor's outbound check does the same.

## Deprecated

To be removed in 2.0: the `logline license` commands; `--accept-license`;
`install --license`; `serve --license` and `--license-server`; the
`/api/license*` endpoints; the `license` objects in `/api/health` and
`/api/settings`; `LOGLINE_LICENSE` in engine.env; and
`license-acceptance.json`. Each does nothing since 1.9.0
([docs/VERSIONING.md](https://github.com/Wimanaconda/logline/blob/v1.9.0/docs/VERSIONING.md)).

## Removed

- License keys, leases, the daily check-in and the health beacon.
- Grace and limited mode, the license banner, Settings, License, and the
  first-run agreement page.
- doctor's `license` and `license agreement` checks.
- The License destination on the Outbound page.

---
