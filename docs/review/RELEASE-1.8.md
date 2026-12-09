# Release 1.8.0: the promise check

The release checklist ([TODO.md](../../TODO.md), "Release 1.2.0") run
for 1.8.0: `v1.7.0..main` (at `b89107e`, 2026-12-03: pull requests
#454, #455, #457 to #459, #461, #463, #465, #469 and #470) read against
[VERSIONING.md](../VERSIONING.md), "What the promise covers", with this
review's own changes on top. That is the installer's umask (#455), the
owner's hands-on rounds on a real host (#457 to #459, issue #456), the
settings kit and the rebuilt pages (#461, #463), the logo and the
product name (#465), license agreement 3.0 (#469) and support
conversations (#470). The pinned ClickHouse 26.8.34.13 and Vector
0.61.0, the events table, the backup format (`FormatVersion` 1), the
toolchain (Go 1.27.4, `go.mod` and `go.sum` have no diff), the roles and
capabilities, the units (but their `Documentation=` line) and the SPL
dialect are unchanged.

There was no rehearsal, as for 1.4.0 to 1.7.0: the owner ships releases
without one (2026-11-18). The draft of the release notes is at the end.

## The result

Nothing the promise covers was removed or renamed: no route, JSON field,
command, flag, `LOGLINE_*` variable, capability, store document, corpus
case or file. Everything new is an addition. Nothing breaks the promise
with no migration.

One thing asks something of every host on the day of the upgrade:
**this release comes with version 3.0 of the license agreement**, which
no 1.7 host has accepted (D1). Every path where a person runs the
upgrade asks once (the shell's prompt, the Upgrade page's and the
Cluster page's tick box); an unattended `logline upgrade --yes` without
`--accept-license` is refused **before anything changes**, so the host
keeps running 1.7.0 and keeps its events. Nothing running is stopped,
held or put in limited mode by the agreement. That is the behaviour
since 1.3.0, met for the first time on an upgrade between two releases
of the 2.x agreement era; it was checked here, not changed.

One thing could not be rolled back safely: the firewall's Everything
scope takes an allow list in 1.8 (D4), which 1.7 refuses to read, and a
1.7 engine that starts with nothing else to go on lets every address
in. *Fixed in this review*: `upgrade --rollback` (and its `--check`,
which the Upgrade page shows) refuses while that list has entries and
names the command that takes each one out
(`TestRollbackFirewallRefusal`).

The review also made `main` build as `1.8.0-dev` (it said `1.7.0-dev`,
which sorts before the release it follows) and added the support and
Indexes page documents to [STORE.md](../STORE.md). Fourteen items
follow, each with who notices and what to do.

### D1: the license agreement, version 3.0

**D1. This release comes with the Logline Software License Agreement,
version 3.0 (3 December 2026), and asks for it once at the upgrade**
(#469; the mechanism since 1.3.0, `internal/install/agreement.go`).
- *Changed*: the text (any use is free; selling, a paid hosted service
  and including it in a product that is sold are reserved; the key,
  the check-in and the notices are kept). `license-acceptance.json`
  in the engine's data directory says 2.0 on every 1.7 host, so
  `AgreementPending` is true for 1.8.
- *Every way an upgrade is run, read from the code*:
  - `sudo logline upgrade` at a terminal: after the compatibility
    check, prints where to read it and asks once (`decideAgreement`);
    a no changes nothing.
  - `logline upgrade --yes` (scripts, configuration management, the
    `.deb`'s hint): refused before the backup and before any step with
    `upgrade needs the Logline Software License Agreement, version 3.0
    accepted: ... run again with --accept-license; --yes alone does not
    accept it`. Nothing was changed; the host runs 1.7.0 as before.
    `--yes --accept-license` accepts it and goes on.
  - `logline upgrade --check` (and `--json`, which the pages read)
    reports a `license agreement` warning line and `agreement.pending`;
    it never refuses for it.
  - Settings, Upgrade, and a vulnerability's Patch (which runs the same
    flow): the confirm step shows "I have read and accept ..." with a
    link while the check says pending, and the Upgrade button stays off
    until it is ticked; the job gets `--yes --accept-license`
    (`internal/ops/ops.go`, `upgradeArgs`).
  - The Cluster page's per-node Upgrade: the same tick box per node,
    carried as `accept_license` to the node's request
    (`internal/server/upgrade_cluster.go`), and to the witness's
    request, which adds `--accept-license` (`witness_upgrade.go`).
    Each node writes its own record.
  - `upgrade stage` and `upgrade fetch` only stage: no agreement.
  - The one-line installer (logline.cloud's `install.sh`) installs fresh
    hosts only; `logline install` asks, or takes `--yes
    --accept-license`, as before. `cluster join` likewise.
- *A host that runs 1.8 without a record of 3.0* (a binary put in place
  by hand): ingestion, searches, alerts, the API, tokens and the license
  are unaffected (no code reads the record outside the installer, doctor
  and the first-run page). Doctor's `license agreement` line warns, and
  an administrator holding `services.control` who signs in is taken to
  Settings, Account to accept it before the other pages (`app.js`,
  `agreementPending`); other accounts see nothing.
- *Who notices*: an unattended upgrade without `--accept-license`; an
  administrator at the prompt or on the page.
- *To do*: read the agreement; run unattended upgrades with
  `--accept-license`; or accept it first with `sudo logline license
  agreement --accept`.
- Tests: `TestUpgradeAsksOnce`, `TestInstallAsksForTheAgreement`,
  `TestAgreementAPI`, `TestAcceptanceRecord`,
  `TestAgreementVersionFromLicense` (each now on 3.0).

### Additions and narrowings

**D2. Support conversations: a new outbound request while a case is
open** (#470; [SELF-LOGGING.md](../SELF-LOGGING.md), "The
conversation").
- *Changed*: while a case this host sent is not closed (or the daily
  check-in lists one of the license's cases as open), the leader asks
  logline.cloud for its thread at the interval the service names (ten
  minutes; never under a minute), right after a send, and when someone
  presses Check for replies. A host that never sent a case, and has no
  open one on its license, asks nothing; a host with no license and no
  claim code asks nothing. The request goes through the `support`
  purpose of the outbound settings (proxy, CA bundle and allow list:
  [OUTBOUND.md](../OUTBOUND.md) lists it), as sends always did.
- New: routes `POST /api/support/cases/{id}/reply` (audited
  `support.reply`) and `POST /api/support/sync` (`support.sync`, 429
  within a minute, 409 with nothing to ask with), both
  `services.control`, in AUTH.md's matrix and the route table
  (`TestEndpointMatrix`); `GET /api/support/cases` gains `replies`,
  `updated_at` and `conversation`; the state document
  `support/threads.json` (100 cases); inbox source `support` with rule
  `support-reply`, one item per case; bell notice kind `support`, which
  the inbox settings' chat destination kinds accept; a staff reply is
  mailed to the accounts that may answer when the inbox's email setting
  is on, as other notices are.
- *Who notices*: an operator who reads outbound traffic: a request to
  logline.cloud every ten minutes while a case is open, on the leader
  only; an allow list without logline.cloud turns it into one warning
  in the engine's log per change of error.
- Tests: `TestSupportSyncLoop`, `TestSupportSyncThrottle`,
  `TestSupportSyncCluster`, `TestSupportConversationAPI`,
  `TestSupportSyncNothingToAsk`, `TestSupportThreadsKept`, `TestSync`,
  `TestReply`, `TestSyncThrottled`.

**D3. New routes and new fields on existing answers** (#461, #463).
Seven routes, all in AUTH.md's matrix: D2's two, `GET /api/storage`,
`GET`, `PUT` and `DELETE /api/indexes/{name}` (`settings.write`;
audited `index.create`, `index.update`, `index.delete`; DELETE forgets
an index made on the page and leaves its events), `GET
/api/lookups/{name}/try` (`search`). Added fields, none removed (no
`json:` tag line was removed between the two revisions): `GET
/api/lookups` `used_by`; `PUT /api/lookups/{name}` takes `hash` (replace
only while unchanged, 409 `changed`); `GET /api/tokens` `tls`; the
inputs' `events_24h` and `hourly`; the Health report's `guard` and
`system.cpu_pct`; the guesser's `preview`; a trial's `parse_error`.
*Who notices*: nobody; a client that rejects unknown fields would.
Tests: `TestIndexes`, `TestIndexesBudget`, `TestIndexesShards`,
`TestStorageView`, `TestLookupReplaceIf`, `TestLookupTry`,
`TestLookupUsedBy`, `TestTokensSayHowToTrustTheEngine`,
`TestHealthReportGuard`, `TestGuessPreview`.

**D4. The firewall's Everything scope takes an allow list** (#463,
`internal/firewall`; [FIREWALL.md](../FIREWALL.md), "Scopes").
- *Changed*: `all` held deny entries only and refused an allow list; it
  now takes one, "always allowed", which every listener's allow list
  takes too while `all` is on (an input's Vector allow list is widened
  by it, never started by it). A deny entry still refuses them. Taking
  one away, or turning `all` off, while ui's own allow list is enforced
  runs as a trial, as any tightening does. A 1.7 document is read
  unchanged.
- *Who notices*: nobody until an administrator adds one. Then: **a 1.7
  engine refuses the whole document** ("scope all: it holds deny
  entries only"). On a cluster with a 1.7 node still running, that node
  keeps the last rules it read; if it restarts, its cached copy is the
  1.7 one it wrote last. After a rollback to 1.7, the cache was written
  by 1.8, so it is refused too, and the engine starts with no rules:
  every address gets in until the document is fixed (below).
- *To do*: add always-allowed entries only once every node runs 1.8.
  A rollback to an earlier engine is refused while they are there
  (*fixed in this review*, `rollbackFirewallCheck`): the refusal lists
  `sudo logline firewall remove all <entry>` for each.
- Tests: `TestEvaluateOrder`, `TestTightensAndTrial`,
  `TestVectorScopes`, `TestFirewallAlwaysAllowed`.

**D5. Two decoders and two built-in sourcetypes: `csv` and `xml`**
(#463; [INGESTION.md](../INGESTION.md), "Sourcetypes").
- *Changed*: a sourcetype may use `decoder: csv` (with optional
  `columns`) or `xml`; built-in sourcetypes `csv` and `xml` exist. A
  custom sourcetype of the same name still overrides the built-in, so a
  1.7 host's own `csv` keeps its meaning. When a decoder cannot read a
  line the parsing stage now marks it `logline_parse_error`, which the
  finalize stage never writes: the stored event is what 1.7 stored (the
  line as `_raw`, no decoded fields). The workbench and `logline
  sourcetypes test` say why.
- *Who notices*: nobody; the generated Vector configuration
  (`testdata/vector/vector.yaml`) changes in each decoder's error branch.
- Tests: `TestTrialParseErrors`, `TestTrialCSVAndXML`,
  `TestSourcetypeColumns`, `TestValidation`, `TestRenderGolden`.

**D6. The built-in `linux_secure` reads `su`** (#459).
- *Changed*: `su` lines in the three wordings in use now carry `user`
  (the account switched to), `src_user` (who ran su), `action`
  (`success` or `failure`), `dest`, `app=su` and `tty`, as the
  Authentication model has it.
- *Who notices*: a search or alert over `sourcetype=linux_secure` that
  counts `action=failure` or groups by `user` now sees su events too.
  Built-ins are outside the promise; events already stored are
  unchanged.
- Tests: the library entry's `expect.json`, `TestSamplesThroughVector`.

**D7. The sourcetype library and the guesser** (#459, #463). LEEF and
Winlogbeat entries added, `pfsense-filterlog` corrected; the guesser
ranks generic logfmt and JSON first, reads CSV and XML, scores syslog on
its header, halves a guess whose known fields do not appear, and shows a
preview. *Who notices*: someone comparing a guess with 1.7's ranking.
Tests: `TestGuess`, `TestGuessSyslog`, `TestGuessGenericShapes`,
`TestGuessFormats`, `TestGuessOwnSamples`.

**D8. Install, upgrade and restore set umask 022; `/etc/logline/tls` is
0751** (#455, #459).
- *Changed*: a strict umask inherited from the shell (077 from the first
  one-line install script, 027 on a hardened host) made folders the
  service users enter root-only and ClickHouse could not start; the
  three commands set 022, which only ever removes bits, so every
  explicit mode (secrets 0600, 0640) is unchanged. The TLS folder is
  0751 so any local user may open `ca.crt` (0644) for the token page's
  try-it command, but not list it; the keys stay 0600 and 0640.
- *Who notices*: a hardening scan that expected 0750 on the TLS folder.
- Tests: `TestSystemUmaskUndoesAStrictOne`, the installer's mode tests.

**D9. Quieter health on a quiet host** (#458, #459).
- *Changed*: an input is called silent only after six hours of samples
  with events in most hours; a files-only backup by hand on a new host
  is not stale before the first nightly run; a built-in health alert
  whose check this host does not report (the backup target's access
  with no target) passes with nothing to tell instead of failing every
  run. A search someone wrote on a missing check still errors.
- *Who notices*: fewer `inputs` warnings and `scheduled searches`
  warnings on new and bursty hosts.
- Tests: `TestInputRatesAndCheck`, `TestDoctorInputs`,
  `TestBackupCheck`, the scheduler's built-in health test.

**D10. Ubuntu packages' advisories are rated by Ubuntu's priority**
(#459, `internal/vuln/osv.go`).
- *Changed*: for an Ubuntu package the severity is Ubuntu's priority
  ("negligible" reads low), the CVSS score still shown beside it; other
  advisories keep the CVSS rating.
- *Who notices*: the Vulnerabilities page and its alert: fewer critical
  and high findings on a fresh 24.04 host. An accept-risk decision keeps
  its advisory.
- Tests: `TestUbuntuPriorityRatesUbuntuPackages`.

**D11. The product's name where it is not the legal party** (#465).
The `.deb`'s `Maintainer` is `Logline <noreply@logline.cloud>`; the
built-in apps' publisher is `Logline` (an installed app keeps the copy
it was installed with); the help, `license show`, doctor's offline-lease
hint and the installer's no-license line say "free to use and closed
source" and point at logline.cloud's contact page; the copyright lines
and the agreement still name the company. *Who notices*: `dpkg -s
logline`.

**D12. The units' `Documentation=` points at logline.cloud/docs** (#459).
The engine, helper, backup and witness-sync units are rewritten at the
upgrade with the new link only. Tests: the units' golden files.

**D13. "Collectors" in the UI and messages; nothing else renamed**
(#461, #463). Pages, the Settings menu, some error text and the
built-in `agent-silent` alert's title say collectors. The API paths,
JSON fields, CLI commands, capability names, units, files, audit
events, the alert's id and the `agent` program keep "agent" (checked:
no route, flag or `json:` tag changed). AGENT.md's headings were
renamed, so a link to an old heading's anchor lands at the top of the
page. *Who notices*: someone grepping the UI for "agent".

**D14. Main builds as 1.8.0-dev** (this review). `cmd/logline` and
`cmd/logline-agent` said `1.7.0-dev`, which sorts before 1.7.0: a lab
host on such a build would be refused a release whose minimum is
1.7.0. Release builds set the version with `-X` as always.

## How it was checked

Both revisions were compared mechanically (`git grep` of the Go source
outside the tests at `v1.7.0` and at `b89107e`, and `git diff -U0` of
every removed line), then each pull request's diff outside the UI was
read, and the UI's for routes, fields and wording.

| Covered by the promise | Compared | 1.7.0 | main | Removed |
|---|---|---|---|---|
| The events table | `internal/schema` | | no diff | none |
| `_audit` and other dotted names | audit events added | | | none. Added: `support.reply`, `support.sync`, `index.create`, `index.update`, `index.delete` |
| HTTP API: paths and methods | route registrations | 351 | 358 | none; seven added (D2, D3) |
| HTTP API: shapes | distinct `json:` names | 1472 | 1493 | none removed (D3) |
| Capabilities and roles | `internal/auth` | | no diff | none |
| Command line | flag names under `cmd/` | 263 | 263 | none, none added |
| `engine.env` variables | `LOGLINE_*` names | 63 | 63 | none, none added |
| Files | [STORE.md](../STORE.md), `internal/install/layout.go` | | | none. Added: `support/threads.json`, `indexes.json` (listed by this review, with `support/sent.json`, which was missing). `layout.go` has no diff; `/etc/logline/tls` 0751 (D8) |
| The units | `internal/install/units.go` | | `Documentation=` only | none (D12) |
| Backup archive | `FormatVersion` | 1 | 1 | none |
| The generated Vector configuration | `testdata/vector` | | decoders' error branches, `su`, `csv`, `xml` | none (D5, D6) |
| The sourcetype library | `internal/ingest/library` | | two entries added, one corrected | none (D7) |
| The SPL dialect | the corpus | 272 cases | 272 | none; no diff in `internal/spl`, `internal/chsql`, `internal/exec` |
| Dependencies | `go.mod`, `go.sum`, `.github` | | no diff | none |

The license agreement's paths (D1) were read end to end in
`internal/install/agreement.go`, `upgrade.go`, `cluster_join.go`,
`witness_upgrade.go`, `internal/ops/ops.go`,
`internal/server/upgrade_cluster.go`, `agreement.go` and the pages'
`upgrade.js` and `app.js`, and logline.cloud's `install.sh` (read only).
The support sync (D2) was read for when it asks, on which node, and
through which outbound purpose.

## A rollback to 1.7, read from the code

Not run. `sudo logline upgrade --rollback` puts the 1.7.0 binary back and
runs its installer, so:

- **The agreement record stays at 3.0** and 1.7 reads it as current
  (`Current` takes a newer version), so nothing asks for 2.0 again.
- **The support documents stay**: 1.7 reads `support/sent.json` as
  before and never reads `support/threads.json`; it asks for no replies
  (cases' states come from the daily check-in again). The `support`
  inbox items and bell notices stay readable as items of an unknown
  source and kind. If `support` was ticked among the inbox settings' chat
  kinds, saving those settings on 1.7 is refused (`notice kind
  "support"`) until it is unticked; reading them is not.
- **`indexes.json` stays** unread: the indexes made on the page keep
  their events; their descriptions come back with 1.8.
- **A sourcetype using the `csv` or `xml` decoder**, or an input on the
  built-in `csv` or `xml`, decodes nothing on 1.7 (no decoder of that
  name: events are stored as `_raw` without decoded fields), and 1.7
  refuses to save such a sourcetype. Nothing is lost.
- **The firewall's always-allowed entries (D4) were the one hazard**:
  1.7 refuses the whole document and its cached copy (written by 1.8),
  and starts with no rules, letting every address in. The rollback now
  refuses while the Everything scope's allow list has entries, and says
  how to take them out (Settings, Firewall, or `logline firewall remove
  all <entry>`). A cluster node's 1.7 neighbours are not covered by
  that check: add the entries only once every node runs 1.8 (D4).
- The `linux_secure` `su` fields, the guesser, the health checks and the
  Ubuntu ratings go back to 1.7's; events already stored keep what they
  were given. The TLS folder stays 0751 (1.7's installer sets 0750 on
  its next run).

## Changed behaviours, for the notes

Beyond D1 to D14:

- **Report a problem** sits in the top bar for accounts with
  `services.control`: a subject and what happened, with the last 24
  hours of logs and diagnostics attached (redacted) unless unticked.
  Nothing is sent until the person sends it.
- The rebuilt pages (Inputs with Add data, Lookups with a table editor
  and a Try box, Indexes with a card per index and Create index, Health
  answering first, Firewall with both directions up front, and every
  settings page on one kit) are UI; their API additions are D3.
- **The search page** opens on a welcome, shows the fields of the search
  that ran (and none when it matched nothing), and keeps the events
  view's page size.
- **Dashboards, Saved searches and Detections** are under one Content
  menu.

## The build

Built on 2026-12-03 on the Windows build machine from a clean worktree
of the tag `v1.8.0` (9e5fef6a, `SOURCE_DATE_EPOCH` 1796318617, Go
1.27.4, `CGO_ENABLED=0`, `GOAMD64=v1`, `GOARM64=v8.0`) with the recipe
of VERSIONING.md, "Building and signing a release": `mkagents` with the
release key (five agent builds, each signed), `mkreach`, the two engines
with `-tags agents,reach -trimpath -buildvcs=true`, the packages, the
SBOMs and `SHA256SUMS` in a `golang:1.27` container, and `NOTES.md` (the
notes below, from *Upgrading* down). `release sign --min-version 1.6.0`
wrote `SHA256SUMS.sig` and `manifest.json` signed by the release key
(`4574e0ad2e7c51ad`): release 1.8.0 for hosts on 1.6.0 or later, signed
until 2027-12-03. `release verify` passed on all three. The key was
restored into a file for the two signing commands only and deleted
after each.

| File | SHA-256 |
|---|---|
| `logline_1.8.0_amd64.deb` | `082f3d6be0a888b7b2590c50de29dfcb054d0b3c4c405ede8769e0817036ec35` |
| `logline_1.8.0_arm64.deb` | `cfccb91f35f889718961674a5e5b1dfc65f756c3fa276b3d95787ab3910ba1f5` |
| `logline-linux-amd64` | `75637d6385dbb1f34de70063625895c4e2a97a24dc65ff6c7fd2f8260a60a547` |
| `logline-linux-arm64` | `9d2d9ddfd45e04415370d4fc36f50c0ec814efed838de2940a331a65efe825f4` |

**Reproduced:** `scripts/release-check.sh 1.8.0 --against dist/release
--sigs dist/agent-sigs` in a clean `golang:1.27` Linux container, from a
clone of the repository at the tag, rebuilt 9e5fef6a and matched file
for file (both packages, both engines; the SBOMs are not compared by
design).

**Uploaded and checked as served:** `scripts/upload-release.mjs` put the
ten files in the releases bucket after checking `manifest.json` against
the six files it lists. A lab host on 1.7.0 (`logline-ubuntu`) ran
`upgrade fetch --version 1.8.0`: the manifest from logline.cloud
verified with the release key and the binary arrived with the signed
SHA-256; `upgrade --staged 1.8.0 --check` gave four ok lines and one
warning, the license agreement 3.0 not yet accepted (D1), which is
expected. The lab host was **not** upgraded: that needs the agreement
accepted, which is the owner's to do. The lab cluster was not started
for this release.

## The gate

CI (`check`, `integration`, `gosec`, `govulncheck`, `gitleaks`) passed on
every pull request of the release (#454, #455, #457 to #459, #461,
#463, #465, #469, #470) and is run again on this one.

Run on `main` at b89107e (Windows 11, Go 1.27.4), on 2026-12-03:

- `gofmt -l .` empty; `go vet ./...`, `GOOS=linux go vet ./...` and `go
  vet -tags integration ./...` clean.
- `go test -count=1 ./...` passed, every package.
- `go test -count=1 -tags integration` of the nineteen packages whose Go
  files changed since `v1.7.0` (`cmd/logline`, `cmd/mkdeb`,
  `internal/agent`, `internal/agentd`, `internal/deploy`,
  `internal/e2e`, `internal/firewall`, `internal/inbox`,
  `internal/ingest`, `internal/ingest/library`, `internal/install`,
  `internal/license`, `internal/lookup`, `internal/release`,
  `internal/saved`, `internal/selfmetrics`, `internal/server`,
  `internal/support`, `internal/vuln`) with `LOGLINE_CH_DSN` at
  `logline-ch268` (ClickHouse 26.8.34.13) passed, no golden file
  rewritten.
- On this branch, after its fix: `go vet ./internal/install` and `go
  test ./internal/install` (with `TestRollbackFirewallRefusal`).

## Not verified here

- **No rehearsal** (the owner's standing choice): no upgrade of a 1.7.0
  host to 1.8 at a prompt, with `--yes`, from the page or node by node
  on the lab cluster; D1 is read from the code and the unit tests.
- **The pages in a browser**: the agreement tick box on the Upgrade and
  Cluster pages, Report a problem, the conversation on About and in the
  inbox.
- **The support sync against logline.cloud from an engine**: the site's
  half ran live on 2026-12-03 (case SC-R6NB: open, upload, complete, a
  reply each way and a sync by claim), with a test client standing in
  for the engine.
- **A rollback to 1.7**: read from the code only; the firewall hazard
  (D4) was found by reading 1.7.0's `firewall.Parse` and guard.
- **Mixed versions on a cluster** beyond D4: a 1.7 leader runs no timed
  sync until it is upgraded (it is upgraded last).
- **The `.deb`** with the new `Maintainer`: not installed.

## For the owner

- Unattended upgrades (D1) are refused without `--accept-license`, by
  design since 1.3.0; the notes say so first.

## The release notes (draft)

In the sections of VERSIONING.md, after *Upgrading*. The text between
the two rules is the draft; links point at the `v1.8.0` tag, which does
not exist yet. The same text, from *Upgrading* down, is `NOTES.md` for
`release sign` and the upload.

---

Logline 1.8.0 is free to use and closed source. This release makes it
easy to ask for help and hear back: Report a problem sends a case with
your logs attached, and the Logline team's replies arrive in your inbox
and the bell, where you answer them. It comes with version 3.0 of the
license agreement, rebuilds the settings pages around guided steps, and
quiets the warnings a new or quiet host used to raise.

## Upgrading

`sudo logline upgrade` with the new binary moves a 1.x host to this
release, with a backup first and `upgrade --rollback` as the way back
([docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.8.0/docs/INSTALL.md), "Upgrading"); a host on 1.6.0 or later can also
take it from Settings, Upgrade, and a cluster's nodes from the Cluster
page. A host on 1.5 or older upgrades to 1.6.0 first. The pinned
ClickHouse and Vector and the events table are the same as in 1.7, so
only the engine moves.

**This release comes with the Logline Software License Agreement,
version 3.0.** Use Logline for anything, free; selling it, offering it
as a paid hosted service and including it in a product that is sold are
reserved
([the agreement](https://logline.cloud/legal/license),
[in plain words](https://logline.cloud/license)).

- **The upgrade asks once** at the terminal, and the Upgrade and Cluster
  pages ask with a tick box before the Upgrade button.
- **Unattended upgrades need `--accept-license`**: `sudo logline upgrade
  --yes` alone is refused before anything changes, and the host keeps
  running 1.7. Add `--accept-license`, or accept first with `sudo
  logline license agreement --accept`.
- Nothing running is stopped by the agreement: ingestion, searches and
  alerts carry on whether or not it is accepted.

Also:

- **The firewall's Everything scope can now hold addresses that are
  always allowed.** On a cluster, add them only once every node runs
  1.8.0. A rollback to 1.7 is refused while that list has entries
  (1.7 cannot read a firewall with them and would start with no rules);
  the refusal names the command that takes each one out.
- **While a support case is open**, the engine asks logline.cloud for
  replies every ten minutes, from the cluster's leader, through your
  outbound proxy settings. A host that never sent a case asks nothing.
- **Clusters** upgrade one node at a time in the order of
  [docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.8.0/docs/CLUSTER.md), "Upgrading a cluster"; each node is asked for the
  agreement.

## Added

**Support you can talk to** ([docs/SELF-LOGGING.md](https://github.com/Wimanaconda/logline/blob/v1.8.0/docs/SELF-LOGGING.md), "The conversation")

- **Report a problem** in the top bar for administrators: describe it,
  and the last day of logs and diagnostics goes with it, redacted, unless
  you untick it. To choose the parts and read every file first, use
  Settings, About.
- **Replies in the inbox and the bell**: each reply from the Logline
  team files an inbox item for its case and a notice to the accounts
  that may answer; answer from the inbox or Settings, About, and the
  conversation stays together.
- The API: `POST /api/support/cases/{id}/reply`, `POST
  /api/support/sync`.

**Settings pages rebuilt around guided steps**

- **Inputs** with Add data, each input's day of events by the hour.
- **Indexes** with each index's events, size, first and last event and
  who may search it, and Create index (`/api/indexes`).
- **Lookups** with a table editor, a Try box and where each lookup is
  used.
- **Health** that answers first, with the host's CPU now and resource
  protection's marks.
- **Firewall** with both directions up front, and always-allowed
  addresses in the Everything scope.
- Every other settings page on one consistent design; the agents are
  called collectors on the pages (the API and commands are unchanged).
- **Dashboards, Saved searches and Detections** under one Content menu;
  the search page opens on a welcome and shows the fields of the search
  that ran.

**Ingestion**

- `csv` and `xml` decoders, with built-in `csv` and `xml` sourcetypes.
- LEEF and Winlogbeat entries in the sourcetype library; the guesser
  reads CSV and XML and previews the fields it would extract.
- `linux_secure` reads `su`: who switched to whom, and whether it
  failed.
- The workbench and `logline sourcetypes test` say when a line could
  not be parsed, and why.

**The new Logline logo** in the tab, the top bar and the sign-in card.

## Changed

- Ubuntu packages' advisories are rated by Ubuntu's priority, with the
  CVSS score still shown.
- An input is called silent only once it has six hours of history with
  events in most hours; a built-in health alert on a check this host
  does not report passes quietly.
- The token page's try-it command works with the installer's local CA;
  `/etc/logline/tls` is 0751 so any local user may read `ca.crt`.
- The units' documentation links and the package's maintainer name
  point at logline.cloud.

## Fixed

- `logline install`, `upgrade` and `restore` set umask 022, so a strict
  umask in the shell can no longer make Logline's folders root-only and
  stop ClickHouse from starting.
- A new host's first backup taken by hand, before the nightly one, is no
  longer reported stale.

---
