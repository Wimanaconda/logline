# Security review, November 2026

The record of the checks of the security pass (#409, plan of
2026-11-20) that are not tests in the tree: the first runs of the new
scans, the dynamic scan, and the checks done by hand. The threat model
they were made against is [SECURITY.md](../SECURITY.md); how each scan
runs is [SECURITY-SCANNING.md](../SECURITY-SCANNING.md). The pieces'
own findings and fixes are in their pull requests and in
[DECISIONS.md](DECISIONS.md) under #410 to #417.

## semgrep: the first run (#417, 2026-11-20)

The nine rules of `.semgrep/` over `main` at 3403b4f. Every match was
read.

| Rule | Where | Verdict |
|---|---|---|
| `logline-sql-hand-quoted` | the replicated engine of the baseline, intel and GeoIP tables put the database and table names in a Keeper path with `'%s'` | fixed: the path is one `lit()` value (same text for every name the installer allows) |
| `logline-sql-raw-text` | `fillnull`'s numeric fill value went into the SQL as written, after an anchored regular expression | fixed: through `numberSQL`, which leaves such a value as it is |
| `logline-sql-raw-text` | `eval` operators and function names (`x.Op`, `c.Func`) and `stats` function names written into SQL | safe: each from a `switch` case of fixed values just above; annotated |
| `logline-sql-raw-text` | `spath`'s JSON path joined with `$.` before `lit()` | safe: not SQL until `lit()`; annotated |
| `logline-sql-hand-quoted` | the baseline's reset clause quotes an entity field with `'...'` (search text, not SQL); the size of a build's partition compared as `('id',n)` text | safe: the fields are held to a pattern with no quote; the partition text is inside `lit()`; annotated |
| `logline-root-follows-engine-path` | the installer lists Vector's configuration directory with `os.ReadDir`; it makes the engine's data directory with `os.MkdirAll` when missing | safe: each entry is chowned through `OwnInside`, which refuses a path that leaves the directory; the data directory's parent is root's; annotated |
| `logline-root-follows-engine-path` | `install/backup_remote.go`: a remote restore removes `<backup>.fetching` and makes the ClickHouse part's directories by path under ClickHouse's backups disk, which the `clickhouse` account writes | open then, for #414 (F-417-1 below); since fixed by #414 |
| `logline-http-outside-egress` | doctor's check of this host's engine built its own transport | fixed: a clone of `egress.Direct()` with the engine's CA |
| `logline-http-outside-egress` | `logline bench` (twice), the connectors' host guard, the CLI's client to a remote engine | safe: the bench measures the engine it is pointed at; the guard wraps egress's connectors transport; the CLI talks to an engine the operator names, with its CA, through the environment's proxy as egress's environment mode does; annotated. The agent has its own proxy setting and is outside the rule |
| `logline-no-shell` | the root helper's two `sh -c` (tune and the delayed service restart) | open then, for #414; since fixed there (no `sh -c` left) |
| `logline-unbounded-decompression` | GeoIP's gzip and zip uploads (four readers) | open then, for #414 (F-HO-6); since fixed there (capped readers) |
| `logline-unbounded-decompression` | agent builds, backup archives, an agent's batch, release tarballs, the installer's pinned tarballs, intel fetches, the support bundle's preview, the embedded call graph | safe: each bounded by a manifest size, a `LimitedReader` or `LimitReader` later on, a checked SHA-256, or is the binary's own; annotated |
| `logline-unbounded-request-body`, `logline-route-*` | none | |

## Fuzzing: the first runs (#417, 2026-11-20)

Each target of #417 ran 30 to 90 seconds on a workstation (Go 1.27.4,
16 threads), and all of them for 4 seconds each through
`scripts/fuzz-ci.sh`. Two findings, both fixed with the input kept as
a seed:

- `FuzzCarryFree`: a HEC `/event` body with `null` among its events
  was rewritten into a garbled body for Vector (D417-8).
- `FuzzSAMLXML`: `xmlns:p=""` parsed, and its canonical form left the
  prefix unbound (D417-9).

`FuzzSAMLResponse` ran about 110,000 changed copies of a real
identity provider's signed response, with wrapping shapes as seeds;
none verified saying something other than the signed response. The
search language's targets are #411's.

## Dynamic scan of a throwaway engine (#417, 2026-11-20)

`scripts/dast/run.sh` against its own container (`r17-417-dast`,
Ubuntu 24.04 with systemd, this branch's build installed with
ClickHouse 26.8.34.13 and Vector 0.61.0), not the lab. The engine had
no license, so it ran in limited mode: the job API answered searches
with 403, and the active scan did not reach the search path itself.
The run against the lab, licensed, is below (2026-11-21).

| Scan | Result |
|---|---|
| ZAP API scan (`/api/v1/openapi.json`, 67 URLs) as `dast-admin` (token), `dast-power` limited to `web` (token), `dast-readonly` (session) | no failure; two warnings: no `Strict-Transport-Security` (F-DS-4, #413) and no `Cross-Origin-Resource-Policy` |
| ZAP baseline of the UI | no failure; warnings: the CSP has no `form-action` or `base-uri` (they do not fall back to `default-src`), no `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy` or `Cross-Origin-Resource-Policy`, no HSTS; informational: the API's JSON answers carry no `Cache-Control` |
| nuclei (headers, ssl, tls, misconfig) | TLS 1.2 and 1.3 only, no weak protocol or cipher finding; the certificate is the engine's own CA's (`Logline`, for the container's name and `localhost`), as an install without a certificate of its own has; the same missing headers as ZAP, and `X-Permitted-Cross-Domain-Policies` |

The recipe ran twice: from scratch, and against the same container
through `DAST_TARGET` with `DAST_CLEAN=1`, the path a lab run takes;
both gave the same results. The UI is one page that draws itself with
JavaScript, so ZAP's spiders found two URLs on it; the API scans are
where the coverage is.

The header findings were filed for #413, which owns the engine's
response headers (F-417-2), and are fixed.

## Dynamic scan of the lab (2026-11-21)

`scripts/dast/run.sh` with `DAST_TARGET=logline-ubuntu` (the
single-host lab engine, licensed, main at be55abe), `DAST_CLEAN=1` and
`DAST_SPEC=internal/server/openapi.json`, five runs. The engine's
settings were noted first (the SHA-256 of every state file under
`/var/lib/logline/engine` and the times of `/etc/logline`), and after the
last run compared: `/etc/logline` unchanged, and of the state files only
the users file (three accounts made and removed, the administrator's
last sign-in), the configuration history's status (the accounts' commits)
and the license clock differ. No account, token or job of the scans is
left; one administrator session of the first three runs (before the
recipe signed out) is left to expire. No volume or denial-of-service
test was run.

The first run showed the API scans had not tested what they were for
(F-417-4). The engine's request log, which names the account of every
request, was the check of what the scans reached:

| Run | What changed | What the API scans reached |
|---|---|---|
| 1 | as merged in #431 | every one of the 925 job submissions per account a 400: the document gave no value for the time zone, and ZAP's own text is not one; job paths sent with the text `{id}` |
| 2 | the branch's document, with examples | about 380 searches run per account with the scan's payloads (the rest the payloads' own 400s); job paths still `{id}`; the cleanup left 499 jobs, as a job list holds 200 (F-417-5) |
| 3, 4 | the job paths given a real job of the account's; the cleanup reading the list again | the job's pages were reached, but ZAP's first pass sent the job's DELETE, so the rest found it gone; dast-admin's list holds everyone's jobs, so cleaning it first left 200 of its own |
| 5 | the job's DELETE left out of the account's copy; dast-admin cleaned last | about 1,150 searches run per account with the scan's payloads; the account's job read about 150 times, its results about 500 times and searched again about 85 times, each answering 200 with the payloads in the parameters |

Results of the fifth run, every finding read:

| Scan | Result |
|---|---|
| ZAP API scan (the job and token endpoints, 68 URLs) as `dast-admin` (full token), `dast-power` limited to `web` (full token), `dast-readonly` (session) | no failure and no warning, each of the three (120 rules passed). No answer was a 5xx and the engine logged no error. Of the jobs the scans submitted, those that failed did so in parsing or planning (a time modifier or search the payload broke), never in ClickHouse: no payload reached SQL as anything but a quoted value. A full token cannot make tokens (403), and readonly's token requests are refused (400) |
| ZAP baseline of the UI (as `dast-readonly`) | no failure; warnings: `Cross-Origin-Embedder-Policy` missing (D417-23), the UI shell's `Cache-Control: no-cache` ("re-examine", "storable but non-cacheable": the shell is revalidated on purpose), "modern web application" (informational). HSTS, the CSP with `form-action` and `base-uri`, `Permissions-Policy`, the cross-origin opener and resource policies and `no-store` on the API (F-417-2) are all there now |
| nuclei (headers, ssl, tls, misconfig) | TLS 1.2 and 1.3 only; the certificate is the engine's own CA's (`Logline`, for the container's name and `localhost`); missing `Cross-Origin-Embedder-Policy` and `X-Permitted-Cross-Domain-Policies` (D417-23) |

The API scans cover only what the OpenAPI document describes: the job
and token endpoints. The other routes are reached by the UI baseline's
passive scan alone; the route table test and the object-level tests
(#412) are what covers their authorization.

## Findings of the earlier runs, for other pieces

| Id | Finding | Where | Severity | Status |
|---|---|---|---|---|
| F-417-1 | A remote restore, as root, removed `<backup>.fetching` and made the ClickHouse part's directories by path under ClickHouse's backups disk, which the `clickhouse` account writes | `internal/install/backup_remote.go` | Low-Medium | fixed by #414 (1144939): removed, created, written and chowned inside an `os.Root` of the backups disk |
| F-417-2 | The engine's answers lacked `form-action` and `base-uri` in the CSP, `Permissions-Policy`, the cross-origin policies, and `Cache-Control: no-store` on the API's JSON; HSTS was F-DS-4 | `internal/server/server.go` | Low | fixed by #413 (ef9dc5f), seen on the lab; the two headers left are D417-23 |
| F-417-3 | SECURITY.md sent reports to https://logline.cloud/support, which the website did not have | the website | Low | fixed: website pull request #103, then the Discord ticket (D417-13) |

## The checks by hand (2026-11-21)

### SAML against Keycloak

**How.** A throwaway Keycloak 26.0 (`r17-kc-417`, `start-dev` on
127.0.0.1:8182) with a realm of its own, three users and two SAML
clients: the engine's (`logline-sp`, two valid ACS URLs) and another
service provider's (`other-sp`, the engine's ACS among its URLs). The
engine was this branch's build run on the workstation
(`logline serve` on 127.0.0.1:8766, no license, its outbound calls
pointed at nothing), its provider made from Keycloak's metadata URL, the
mapping giving `readonly`. A script drove each sign-in without a browser
(the engine's start, Keycloak's sign-in form, the response Keycloak's
page would have posted), changed the response or not, posted it to the
ACS, and read the result from the engine's audit line. Each case is a
fresh sign-in unless it says otherwise. 34 cases, every one as wanted:

| Case | Result |
|---|---|
| A genuine response, Keycloak signing the response and the assertion, the assertion only, the response only | signed in (`both`, `assertion`, `response`) |
| The same response posted again; flow A's response posted with flow B's cookie | refused: the sign-in is gone; it answers another request |
| The NameID changed under each signature; every signature removed; the response's signature removed and the NameID changed; the assertion's removed and the NameID changed; the response-only signature removed | refused: the digest does not match, or nothing is signed |
| The eight wrapping shapes (XSW1 to XSW8: an evil response or assertion around, beside, before or after the signed one, in `Extensions`, in the signature's `Object`), and the signed assertion hidden in an element of another namespace beside an evil one | refused: the response holds two assertions, one directly inside the response is expected |
| With the assertion alone signed: flow A's response with its unsigned `InResponseTo` set to flow B's; an unsigned evil assertion added before the signed one | refused: the assertion answers another request; two assertions |
| A comment inside the signed NameID (`alice<!---->.evil`, for the user `alice.evil`) | signed in as `alice.evil`, not `alice`: the text is read whole |
| Destination: Keycloak sent the response to the client's other ACS URL, posted here | refused: addressed to the other ACS |
| Recipient: the same, the response unsigned and its `Destination` removed | refused: the assertion was meant for the other ACS |
| Audience: the engine's request sent to Keycloak as `other-sp`'s, so Keycloak signed an assertion for `other-sp` answering the engine's request id at the engine's ACS | refused: the assertion is for `other-sp` |
| Signed with RSA-SHA1, the provider not allowing it | refused: SHA-1 |
| Keycloak's user `admin` (a local account's name) | refused: the name belongs to another account; link from the Account page |
| Expired: Keycloak's assertion lifespan set to one second, posted 3 minutes 10 seconds later (past the 3-minute skew); the same posted at once | refused: expired; signed in |
| A sign-in started at Keycloak (its IdP-initiated URL), the provider not allowing it; allowing it; the same response again; a response to a request posted without its cookie | refused; signed in; refused: used before; refused: answers a request this browser is not waiting for |

**Found.** The engine took an assertion that leaves out the audience
restriction or the recipient. For a response to the engine's request
that stays (the request's id binds it); for one started at the provider
nothing else says it was meant for this engine, so it must now carry
both (F-417-15, D417-20). The fake identity provider of the unit tests
gained the two omissions to test it. OIDC was not part of this run: its
flow is the library's, with PKCE, state and nonce (#7, #413's caps).

### The root helper's actions, against a compromised engine

**How.** `internal/install/helper.go` and every action it registers
(`cmd/logline/install_cmd.go`), the operations registry
(`internal/ops`), the remote fetch and restore, cluster apply, the
ClickHouse outbound action and the backup check, read for what each
accepts, how it is checked, who may call it, and whether the engine's
user could make root read, write, chown, follow a link, run a program or
reach a network address of its choosing. Two findings were confirmed
with tests in a copy of the tree.

**Solid.** The socket is root:logline 0660 in a 0750 directory, and every
connection's peer is checked with `SO_PEERCRED` (root or the engine's
uid). `status`, `start`, `stop`, `restart` and `logs` take units from a
list, log lines capped at 2,000; no shell anywhere; delayed actions go
through `systemd-run --`. `tune` takes only the search limits, as
positive whole numbers. `license-install` checks the signature again and
writes in root's `/etc/logline`. The support bundle reads every part
inside an `os.Root`. Operations steps check every value by pattern or
list, refuse a leading `-`, pass secrets as files and limit the
environment. A path target inside `/var/lib/logline` or `/etc/logline`
is refused; upgrades are checked against the signed manifest, and
downgrades from a job are refused. F-417-1 is fixed (above).

**Found.** F-417-6 (High), F-417-7 (Medium), F-417-8, F-417-10 and
F-417-11 (Low), below.

### Agent file permissions on Windows

**How.** `cmd/logline-agent/platform_windows.go` (`installCommand`,
`setACL`) and `internal/agentd` read; then a real run without elevation:
the agent built for Windows and run with an `agent.json` naming an
address that answers nothing, a made-up enrollment key and
`trust_unsigned_builds`, its state in a scratch directory. `self-test`
passed, enrollment retried, and it wrote `client.key` and its log; the
ACLs of those files (`icacls`) are only what the folder gives, as the
agent sets none of its own and relies on the installer's. The install
itself refuses without elevation and makes a service, so it was not run.

**Solid.** After the installer, the home is SYSTEM and Administrators
full control with the service's own SID read and execute, `bin` and
`state` the service SID modify, all protected from inheritance; the
service runs as a virtual account in Event Log Readers.

**Found.** F-417-12 (Medium-High): any user may make
`C:\ProgramData\Logline Agent` and its folders before the install and
own them, and the installer then set only the DACL, which an owner can
always rewrite: shown without elevation (the owner, shut out by the
installer's exact permissions, granted itself access again and replaced
the program the service runs). Fixed (D417-21). The test that the owner
is set runs only elevated and was skipped here; the refusal of a
folder another user made ran.

### The agent on macOS, by reading

**How.** `cmd/logline-agent/install_unix.go` (`installDarwin`,
`ensureDarwinUser`, uninstall), `darwin_plist.go`,
`internal/agentd/platform_darwin.go`, `sysproxy_darwin.go` and
`local.go`. Not run: no Mac was at hand.

**Solid.** `/Library/Application Support` is root's, the LaunchDaemon's
plist root 0644, `agent.json` 0600, the state folder 0700 with keys
0600. Root is the default account; with `--run-as-user`, the hidden
`_logline` user has no shell and `/var/empty` as its home. `scutil` is
called by its absolute path. No Full Disk Access profile ships:
granting it is the operator's (AGENT.md).

**Found.** F-417-13 (Medium), fixed for macOS and the same pattern on
Linux (D417-22); F-417-16 (Low), open.

### The release recipe (docs/VERSIONING.md)

**How.** The recipe read against `cmd/logline/release_cmd.go`,
`cmd/mkagents`, `internal/releasekey`, `internal/release` and
`scripts/release-check.sh`. Nothing was signed; no key was read.

**Solid.** `release sign` refuses a key other than the one the build
carries, checks every file against `SHA256SUMS` and checks its own
signatures; the second manifest form signs `min_version`, `not_after`
and the notes' hash; `release verify` checks the signature, every sum
and the expiry; `release-check.sh` rebuilds from a clean clone with the
key variable emptied; the generated agent builds and call graph are
ignored by git, so the build stays clean.

**Found.** F-417-14 (Medium), fixed (D417-19); F-417-9 (design), open.

### The Discord server's roles

Not checked here: the server and its roles are the owner's, and this
check needs the owner's account.

## Findings of the lab scan and the checks by hand

| Id | Finding | Where | Severity | Status |
|---|---|---|---|---|
| F-417-4 | The dynamic scan did not test the search path: the OpenAPI document gave no value for a job's time zone, and every job ZAP submitted was a 400; ZAP sends a path parameter it reads through a `$ref` as the text `{id}` | `internal/server/openapi.json`, `scripts/dast/run.sh` | Medium (the scan's coverage) | fixed: examples for every value a client makes up, held by a test (D417-24); the recipe gives the job paths a real job (D417-14) |
| F-417-5 | `DAST_CLEAN=1` stopped at its first account without a job (a `grep` finding nothing ends the script under `pipefail`) and left the accounts; it deleted at most the 200 jobs a list holds, and the scans make more | `scripts/dast/run.sh` | Low (the lab's tidiness) | fixed (D417-14); the jobs runs 1 to 4 left were deleted by hand as the administrator |
| F-417-6 | Every command copied each line of engine.env into its environment, the root helper, the nightly backup and operations steps included, and their children inherit it; a restore puts back the engine.env an archive carries. The engine may set the backup target (s3 or sftp at a host of its choosing), replace the passphrase and ask for a files-only restore from the remote, so an archive it made could carry `LD_PRELOAD`, or, if `install.json` in it does not read, keep its own `LOGLINE_VECTOR_BINARY`, which root runs: code as root | `cmd/logline/install_cmd.go` (`loadInstalledEnv`), `internal/install/restore.go`, `engine_env.go` | High | fixed (D417-15; D417-25, D417-30, D417-31): commands take only Logline's own and a few named variables, and a restore refuses a foreign line or another Vector; a restore through the helper now puts back the events and the engine's data alone, never `/etc/logline` or the units, and gives the command for root, and the full restore reads the archive's configuration before the swap. Was open, large: a restore through the helper still replaces `/etc/logline` (install.json, TLS keys, the master key, ClickHouse's users) from an archive whose manifest carries checksums, not a signature, from a target and with a passphrase the engine may set. The fix is a decision: config restores only from root's shell (the helper's restore taking events alone), or archives sealed with a key the engine cannot read (in root's `/etc/logline`, not the backup passphrase the engine sets) and checked before the swap; and `install.json` from the archive read before the swap, so a `configureRestored` failure stops the restore rather than warning after it |
| F-417-7 | Cluster apply rendered node and Keeper addresses from the membership into cluster.xml and the Keeper's configuration unescaped, and only adding a node checked them: an address with `</host><user_defined_executable_functions_config>...` made ClickHouse run programs on every node that applied it | `internal/cluster/cluster.go` (`Parse`), `internal/install/cluster.go`, `cluster_join.go` | Medium | fixed (D417-16) |
| F-417-8 | Root read files the engine writes by path, following links: the outbound setting (`egress-cache.json`, in the helper's ClickHouse outbound action, install and tune), and in doctor (which root runs, inside steps whose output the engine reads) `inputs.json`, the configuration history's status, the firewall cache and the license acceptance. What could leak is small (a character in a JSON error) | `internal/install/clickhouse_egress.go`; doctor's checks in other packages | Low | fixed (D417-17 for the outbound setting, D417-26 for doctor's reads: a read-only store and `fsutil.ReadInside`, regular files of bounded size inside an `os.Root`) |
| F-417-9 | One release key, compiled in, with no rotation or revocation: a lost key leaves every host to be upgraded by hand; an exposed key, with control of what hosts download, is code as root on engines and agents until a release with a new key is installed | `internal/releasekey`, the release design | Design (large) | fixed (D417-29): `release.pub` lists several keys and a build takes what any of them signed; VERSIONING.md, "Rotating the release key", has the three releases of a rotation and a spare key for a lost one. Not built: a key allowed only to vouch for a new release key, and a key id in the manifest |
| F-417-10 | A path backup target under `/var/log/logline` (whose `clickhouse` folder the ClickHouse account writes), `/run/logline`, `/opt/logline` or `/var/cache/logline` was taken | `internal/install/backup_remote.go` (`Check`) | Low | fixed (D417-18) |
| F-417-11 | During install and upgrade, root writes Vector's configuration into the engine-owned Vector directory by path (`ingest.Apply`); safe only because the directory step just before refuses a link, so a link swapped in between is followed | `internal/ingest/apply.go` | Low (a race) | fixed (D417-27) |
| F-417-12 | A user could make the Windows agent's folders under ProgramData before the install and keep owning them; the installer set only the DACL, so the owner could rewrite it and replace the program the service runs (as `NT SERVICE\LoglineAgent`, or LocalSystem with `--localsystem`) or read the enrollment key; the program and agent.json were also copied in before the permissions were set | `cmd/logline-agent/platform_windows.go` | Medium-High (local privilege escalation) | fixed (D417-21) |
| F-417-13 | macOS: after an install with `--run-as-user`, one without it left the home `_logline`'s, so a root LaunchDaemon ran a program that account could replace; root wrote the program's temporary file with `O_TRUNC`, following a link. Linux: a re-install chowned the agent-owned home and `versions` with `os.Chown`, which follows a link | `cmd/logline-agent/install_unix.go` | Medium | fixed (D417-22); the Linux tests ran in a throwaway container as root and as an ordinary user; macOS not run |
| F-417-14 | `release sign` did not check what it vouched for: a binary built as a development version, from a modified tree or from another commit than the other architecture's; if `mkagents` ran without the key it only warned, and the release would carry unsigned agent builds. The recipe exported the key's path for every step, ran the rebuild check after signing with no word on uploading first, and had no check of what the site serves | `cmd/logline/release_cmd.go`, docs/VERSIONING.md | Medium | fixed (D417-19) |
| F-417-15 | An assertion of a sign-in started at the provider was taken without an audience restriction or a recipient | `internal/sso/saml.go` | Low | fixed (D417-20) |
| F-417-16 | The modes of the macOS agent's folders that already exist are never set again (`MkdirAll` gives new ones 0755) | `cmd/logline-agent/install_unix.go` | Low | fixed (D417-28), by unit tests on Linux; not run on a Mac |

## Not done here

- The macOS agent on a real Mac (only read), and an elevated Windows
  install (the owner test that needs elevation was skipped).
- The Discord server's roles: the owner's.
- OIDC against Keycloak (SAML was the check asked for).
- The large items above (F-417-6's restore of `/etc/logline` through the
  helper, F-417-9's key rotation, F-417-8's doctor reads, F-417-11, and
  F-417-16) were built afterwards, in their own pull request (D417-25 to
  D417-31); the helper's restore was checked in a throwaway systemd
  container, F-417-16 by unit tests on Linux, not on a Mac.
