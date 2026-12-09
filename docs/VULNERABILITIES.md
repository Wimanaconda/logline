# Platform vulnerabilities

Logline's own software is checked against public advisories: the Go
modules built into the engine and the collection agents, the libraries
the web interface carries, ClickHouse, Vector, and the distribution
packages Logline depends on. Each finding says what is affected, how
badly, whether the vulnerable code is in the binary, and what to do:
patch it, accept the risk until a date, or record a mitigation. This
is about Logline itself; the hosts whose logs Logline reads are a
different matter (DESIGN.md section 12.2). Built under
#316 and
#349; the
decisions are D316-1 to D316-10 and D349-1 to D349-5 in
[review/DECISIONS.md](review/DECISIONS.md).

## The bill of materials

Every build knows what it is made of. The engine reads it at run time:

- **Engine**: the Go modules and the Go standard library from the
  binary's own build information (`debug.ReadBuildInfo`, what
  `go version -m` prints), replacements resolved.
- **Collectors**: the same for each collector build the engine carries
  (`-tags agents`), read with `debug/buildinfo` from the embedded
  program.
- **Web interface**: the vendored libraries (ECharts, GridStack, the
  world map's world-atlas) from the table in
  `internal/server/ui/vendor/README.md`, with each file's SHA-256; a
  test checks the table's sums against the files.
- **ClickHouse**: the version every data node answers to
  `SELECT version()`; on a cluster, one component per version with the
  nodes that run it. The pinned version when none answers.
- **Vector**: the version in `/opt/logline/bin/versions.json`, else the
  pinned one.
- **Host packages**: `systemd` (the package's dependency), `git` and
  `openssh-client` (the configuration history), read from
  `/var/lib/dpkg/status`, named as their source package, in the
  distribution `/etc/os-release` names.

`logline sbom` prints it, CycloneDX 1.6 JSON by default, `--format spdx`
for SPDX 2.3 JSON, `--format text` for a table. Without `--host` it is
the release's: the binary, its agents, the UI's libraries and the
pinned ClickHouse and Vector, which is what a release ships as
`logline-sbom.cdx.json` and `logline-sbom.spdx.json` (listed in its
`SHA256SUMS` and the signed manifest). `--host` lists what the host
runs instead. The page's Components tab and `GET /api/vulns/sbom`
export the host's. No library writes the formats; the engine writes
the JSON itself.

## What is sent, and where

A check asks [OSV.dev](https://osv.dev)'s `querybatch` API which
advisories cover each component, then fetches each advisory not already
kept at its current version (`/v1/vulns/<id>`). **What leaves the
host:** each component's ecosystem (`Go`, `npm`, `Ubuntu:24.04:LTS`,
`GIT`), name and version, and the advisory ids it asks for. Never the
host's name, address, configuration or data; the User-Agent
is `logline/<version>`. ClickHouse and Vector are asked as their GitHub
repositories in OSV's `GIT` ecosystem by release tag; OSV holds few
records there, so for those two a clean answer means little (D316-6).

**Nothing leaves the host until an administrator asks once** (D316-3):
Check now, an upload, or saving the settings. From then on the check
runs on its schedule (daily by default) on the cluster's leader.
**Offline** in the settings makes no outbound call at all.

OSV.dev is run by Google's open source security team; it needs no
account and states no rate limit. Its data comes from many databases,
each under its own license (the Go vulnerability database and the
GitHub Advisory Database CC-BY 4.0, Ubuntu's CC-BY-SA 4.0; see
[OSV's data sources](https://google.github.io/osv.dev/data/)); the page
links every advisory to OSV.dev, which links its source. Logline ships
no advisory data.

Two more sources, each off until an administrator turns it on:

- **CISA's Known Exploited Vulnerabilities catalog**
  (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`),
  distributed under CC0 1.0: read whole once per check, so nothing but
  the request is sent. A finding whose CVE is on it is flagged **KEV**,
  ranks first and always alerts.
- **FIRST's EPSS scores** (`https://api.first.org/data/v1/epss`): the
  findings' CVE ids are sent, nothing else. Free with no registration;
  FIRST asks for attribution, which the page gives beside each score.
  A host that does not ask (offline, or EPSS off) takes the scores of
  the last EPSS file uploaded, if any (below).

## Hosts that cannot reach OSV.dev

A host that is offline, or whose checks fail, says **Not checked**,
never "no vulnerabilities". An administrator uploads one of:

- **An OSV export**: a per-ecosystem `all.zip` from OSV's bucket
  (`https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip`,
  `npm/all.zip`, `Ubuntu/all.zip`) or a JSON list of records. The engine
  reads it, keeps only the records that name a component here, and
  matches them itself: SEMVER and ECOSYSTEM ranges with semantic
  versions, and dpkg's order for Ubuntu and Debian; a version listed
  outright matches too. Such findings say "matched here".
- **A result file**: on a machine that reaches OSV.dev, `logline vulns
  fetch --sbom sbom.cdx.json -o result.json` asks about the components
  of an SBOM (the air-gapped host's, from its Components tab or
  `logline sbom --host`) and writes the advisories found. No engine is
  needed there.
- **CISA's catalog**, to refresh the KEV flags.
- **FIRST's EPSS scores**, *since 1.4.0*: the daily
  `epss_scores-YYYY-MM-DD.csv.gz` FIRST publishes, gzipped or not
  (`#model_version:...,score_date:...`, then `cve,epss,percentile`).
  The engine keeps the scores of the CVEs of the advisories it holds,
  so upload it after the advisories, and again after new ones; each
  score then says the day it is of ("scores of 2026-11-18, uploaded").
  It needs a check or an upload before it: the scores refresh the
  findings there are.

Up to 512 MiB, on the page (**Upload advisories**), with
`POST /api/vulns/upload?name=<file>` (the body is the file), or
`logline vulns import <file>`. The page then says the advisories are as
of the file's date, and **out of date** once that is older than the
settings' days (7 by default).

## Findings

Each finding is one advisory on one component. When the Go database and
GitHub list the same flaw, it is one finding (the Go database's, which
names the vulnerable functions), with the best rating of the two.

- **Severity**: for an Ubuntu package, Ubuntu's priority: the
  distribution's judgment of the issue in the build it ships, which an
  upstream CVSS score often overstates (a fresh 24.04 has git and
  systemd issues scored 7.5 to 8.8 that Ubuntu rates low or medium);
  the CVSS score is still shown. Otherwise from the CVSS 3 vector when
  the advisory gives one (the base score computed here), else the
  database's own rating (GitHub's); an advisory of the Go database
  rates nothing itself, so its GitHub alias's rating is taken.
  **Unrated** when none rates it. The inbox gets new findings at or
  above the settings' level (high by default) and every one on CISA's
  catalog.
- **Fixed in**: the first fixed version past the installed one.
- **Code**: for Go advisories, which name the vulnerable functions.
  *Since 1.4.0* a release records, when it is built, which functions
  outside Logline's own code the engine and each agent build can call:
  a call graph of the source from `main` and the package initializers
  (rapid type analysis, `golang.org/x/tools`), as `govulncheck` does in
  source mode with a finer analysis (D349-1). **Called**: Logline's code
  reaches a vulnerable function (or, when the advisory names none, a
  function of the package), so treat it as exploitable. **Not called**:
  every binary that runs the component was read and none reaches the
  vulnerable functions; the module still ships until it is upgraded.
  A function reached only by reflection is not in such a graph, which
  makes "not called" a strong hint, not a proof. A binary built without
  the record (a development build, or a release before 1.4.0) is read
  by its function table instead: **In the binary**: a vulnerable
  function is there. **Package linked**: the package is there but not
  the functions by name; the compiler may have inlined them into every
  caller, so count it as reachable. **Not linked**: no binary that runs
  the component holds anything of the package, so Logline most likely
  never runs that code. **Not known**: the advisory names no functions,
  or a binary's table could not be read (a stripped Windows agent). The
  Components tab says which way this build answers; the overview's
  "Code that can run" counts called, in the binary and package linked.
- **What this means**: a paragraph in plain words built from all of
  the above and the patch.

## Patch, accept the risk, mitigate

- **Patch**. An engine, agent or UI component is fixed by a Logline
  release. When a newer release exists and publishes its SBOM, the
  engine downloads that SBOM once (after a check, its sum checked
  against the signed manifest) and says
  whether the release carries the fixed version. **Upgrade to x.y.z**,
  *since 1.4.0*, runs the upgrade in the finding's panel, as the Upgrade
  page runs it (D349-3): the release fetched from logline.cloud and
  staged when it is not yet, then the check, which changes nothing, the
  confirm with the downtime it causes, and the progress through the
  restart. On a cluster it points at the Upgrade page instead, which
  upgrades the nodes one at a time in their order. **The Upgrade page**
  opens Settings, Upgrade. Without the release's
  SBOM it says a newer release exists and its notes tell. ClickHouse and
  Vector are pinned by the release, so their fix is a release too. A
  host package's fix is the distribution's: the page gives
  `sudo apt-get update && sudo apt-get install --only-upgrade <package>`
  with a copy button.
- **Accept the risk**: a justification (a sentence or more), an owner
  (an account here) and an expiry, at most a year away. The finding
  leaves the open count and the alerts until the expiry, then comes back
  by itself ("Back: acceptance expired"). `doctor` and the Health page
  warn about every accepted risk while it lasts.
- **Mitigate**: what was done, an owner and an optional re-check date;
  on that date the finding counts as needing attention again ("Re-check
  due").

Both are previewed (what will happen, the dates in days) and then
recorded; both, and withdrawing either, are audited (`vuln.accept`,
`vuln.mitigate`, `vuln.reopen`) and committed to the configuration
history as `vuln-decisions/<finding>.json`. The expiry and the re-check
date are audited once each when they pass (`vuln.accept.expired`,
`vuln.mitigate.recheck`, by `system`).

## Who hears about new findings

A new finding at or above the settings' severity (high by default),
and every new one on CISA's catalog, becomes an alert inbox item
([INBOX.md](INBOX.md)) under the source `platform` and the rule
`platform-vulnerabilities`, one item per advisory and component, and
the finding links to it. With a chat or paging destination set
([NOTIFICATIONS.md](NOTIFICATIONS.md)), each check posts one message
with its new findings. **Send to the inbox** files any finding by hand.

## The page

**Settings, Vulnerabilities** (`settings.write`), a page of its own at
`#vulns`:

- **Overview**: the state of the checking (when, against what, the next
  check, or "Not checked" with what to do), the risk summary (needing
  attention with a severity mix, critical with the KEV count, high,
  code in the binary, patchable now, decisions with the next expiry),
  the counts by severity and by status, the findings to work first, the
  parts of the platform they are in, the oldest unaddressed finding and
  the accepted risks by expiry.
- **Findings**: filters by words, status, part, code and KEV, chips by
  severity; a row per finding; a side panel per finding with its facts,
  the paragraph, the patch, the decision forms, the advisory's links
  and text, and its timeline. Export CSV or PDF of what the filters
  show.
- **Components**: the bill of materials by part, what each is checked
  as and where it was read, its findings; CycloneDX and SPDX downloads.
- **Decisions**: the register of accepted risks (by expiry, with days
  left) and of mitigations.
- **History**: open findings by severity over the checks, every check
  and upload with what it found and fixed, and the timeline of changes.
- **Settings**: the schedule, offline, the OSV API (a mirror that
  answers as OSV does), KEV, EPSS, the inbox, the severity and the
  destination, and when the page calls the advisories out of date.

## API and command line

| Endpoint | Does |
|---|---|
| `GET /api/vulns` | the check's state, settings, summary, findings with status, decision, patch and paragraph, progress, the newest release |
| `GET /api/vulns/components` | what the platform runs now |
| `GET /api/vulns/sbom?format=cyclonedx\|spdx` | the host's SBOM |
| `POST /api/vulns/check` | start a check (202); `GET /api/vulns/progress` follows it |
| `POST /api/vulns/upload?name=<file>` | check against an uploaded file |
| `GET /api/vulns/finding?key=<key>` | one finding and its timeline |
| `POST /api/vulns/decision` | `{key, kind: accept\|mitigate, reason, owner, expires\|recheck: YYYY-MM-DD, preview}` |
| `POST /api/vulns/reopen` | `{key}`: withdraw the decision |
| `POST /api/vulns/inbox` | `{key}`: file the finding in the inbox |
| `GET /api/vulns/history` | the checks and the timeline |
| `GET /api/vulns/export?format=csv\|pdf` | with the page's filters (`q`, `severity`, `status`, `part`, `reach`, `kev`) |
| `GET`, `PUT /api/vulns/settings` | the settings |

All need `settings.write`. The command line works on the state store
directly, like `logline intel`:

    logline sbom [--format cyclonedx|spdx|text] [--host] [-o file]
    logline vulns status|list [--status s] [--severity s] [--json]
    logline vulns check
    logline vulns import <file>
    logline vulns fetch --sbom <file> -o <result file>
    logline vulns accept <finding> --reason "..." --owner <account> --expires YYYY-MM-DD
    logline vulns mitigate <finding> --reason "..." --owner <account> [--recheck YYYY-MM-DD]
    logline vulns reopen <finding>

A finding is named by its key (`GO-2026-1234|Go/stdlib`) or, when only
one current finding has it, by its advisory id.

## On a cluster

The findings, decisions, settings and history are documents in the
tenant's state store, so every engine shows the same page; the
scheduled check and the expiry sweep run on the leader. ClickHouse is
asked on every data node and listed per version, so a node left behind
by an upgrade shows as its own component. The engine binary and the
agents listed are the ones of the engine that serves the page. *Since
1.4.0* the Components tab has a **Nodes** card on a cluster: each
node's roles, engine, agents (an engine carries the agent builds of its
version), ClickHouse and Vector, as each node last recorded them, and
when the nodes run more than one engine version, which is this node's
(D349-4). An upgrade keeps the nodes at one version
([CLUSTER.md](CLUSTER.md)); in the middle of one, a node on the other
version carries that version's modules.

## Not yet

- The call graph is rapid type analysis, coarser than `govulncheck`'s
  (variable type analysis): it may call a function reachable that a
  finer analysis would not, never the other way round, reflection aside
  (D349-1).
- Findings for the modules of a node on another engine version in the
  middle of an upgrade: the page lists the node, and the check after
  the upgrade reads its binary.
- Releases before 1.4.0 have no `logline-sbom.cdx.json` (each release
  from 1.4.0 publishes it and `logline-sbom.spdx.json` with its
  packages, #347),
  so for them the Patch action says only that a newer release exists.
