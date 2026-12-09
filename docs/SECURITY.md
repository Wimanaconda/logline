# Security: the threat model

What Logline protects, from whom, where the trust boundaries are, what
each boundary relies on in the code, and the rules every change keeps.
It was written for the security pass of November 2026 (#409); the
pass's findings and what was done about each are in
[review/SECURITY-2026-11.md](review/SECURITY-2026-11.md). How to report
a vulnerability is in [SECURITY.md](../SECURITY.md) at the root; the
scans that keep the rules below are in
[SECURITY-SCANNING.md](SECURITY-SCANNING.md).

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Events and search results | ClickHouse `logline.events`, kept job rows, summaries, lookups and KV, baselines | the product's whole value; an account's index list is the main confidentiality control |
| The audit trail | `index=_audit`, from the audit file Vector reads | evidence; forging or hiding it defeats an investigation |
| Credentials | `users.json` (Argon2id), sessions and API tokens (stored as hashes), HEC tokens, webhook URLs, SMTP and SSO secrets (sealed with `master.key`), `engine.env`, ClickHouse's passwords in `users.xml`, the backup passphrase, enrollment keys, agents' client certificates, the configuration history's deploy key | each one opens another system |
| The host's root | the root helper's socket and its actions (operations jobs, upgrade, restore, tune, cluster changes) | the engine runs unprivileged so that a bug in it is not root |
| Every agent host | agents run as root (macOS), with `CAP_DAC_READ_SEARCH` (Linux), as a service account (Windows), and take configuration and upgrades from the engine | an engine compromise must not become a fleet compromise |
| The signing keys | the issuer key on the website (library envelopes; release manifests up to 1.6.0) and the release key | whoever holds one can vouch for code every engine accepts |
| The release supply chain | the build machine, the release bucket, `SHA256SUMS`, the signed manifest, the library | |
| Availability | the engine, ClickHouse, Keeper, Vector | a log platform that falls over during an incident fails at its job |

## Actors

1. **An unauthenticated network client** of the UI and API port, a HEC
   port, a syslog, TCP, UDP or HTTP input, the agent API, the SSO
   endpoints, `/embed/*`, or on a cluster the ClickHouse and Keeper
   ports.
2. **A sender to an input.** It controls event text, field names (JSON
   keys) and, through HEC, the `index` and `sourcetype` fields, and so
   whatever later reads that data: searches, `foreach`, an alert's
   `$result.*$` tokens, the UI.
3. **A low-privilege account**: `readonly`, or a custom role with a
   narrow index list.
4. **A token holder**: a full or search-scoped API token, possibly with
   its own index list or limited to one saved search's results.
5. **A mid-privilege account**: `power` (macros, lookups, summaries,
   extractions, alerts with webhooks, intel feeds, reading agents).
6. **A delegated administrator**: a custom role with one administrative
   capability (`searches.admin`, `dashboards.admin`, `services.control`,
   `users.write`) but not all of `admin`.
7. **A compromised agent**: its key and certificate.
8. **Content an administrator imports**: an app from the library, a
   detection rule, a lookup file, a dashboard, an intel feed, a GeoIP
   database, an SBOM, a release upload.
9. **A compromised upstream**: the website or its keys, the release
   bucket, a GitHub Action or Go module, the ClickHouse and Vector
   downloads.
10. **The engine process itself, compromised**, attacking the root
    helper, the agents and ClickHouse.
11. **An insider with full `admin`**: not something Logline can stop,
    but what they do is recorded (audit completeness, the configuration
    history).

## Trust boundaries

```
 internet / LAN
   |  UI and API :443 (session cookie | bearer token)    -> engine (user logline)
   |  agent API (enrollment key, then agent secret + cert) -> engine
   |  HEC front :8088.. (token checked first)             -> engine -> Vector
   |  syslog/tcp/udp/http inputs                          -> Vector
   |  /embed/<id>.<secret> (no sign-in, runs as its owner) -> engine
   |  cluster: ClickHouse 9440/8443, Keeper 9181/9281/9234 -> ClickHouse, Keeper (TLS steps, CLUSTER.md)
 engine -- unix socket (group logline) --> root helper (root) --> systemd, files, ops jobs
 engine -- loopback HTTP (search account, readonly=2) --> ClickHouse
 engine -- push --> agents (configuration, upgrades by SHA-256, actions)
 engine -- HTTPS --> logline.cloud (update check and releases, library, support)
 engine -- outbound --> webhooks, chat and paging services, SMTP, SSO, intel, URL lookups, S3/SFTP, git
```

In order of how much depends on them:

| Boundary | What it relies on | Where |
|---|---|---|
| Search text into SQL | the parser builds an AST; every value reaches SQL through `lit()`, every name through `q()`, every number through `numberSQL()` or strconv; the events table is read in one place, which ANDs the caller's index list into the base `WHERE`; subsearches, `join`, `append` and `union` go through it; the search account is `readonly=2` with constant limits | `internal/chsql/schema.go` (`q`, `lit`), `internal/chsql/builder.go` (`baseEvents`, `IndexAccess`), `internal/chsql/eval.go` (`numberSQL`), `internal/limits` |
| Every API route | `s.require(guard, handler)`: who the caller is (session or token), the capability, a token's scope and saved-search limit, must-change, and the client header on a session's writes (CSRF); access is resolved from the current role on each request | `internal/server/auth.go` (`require`, `authenticate`), `internal/auth/rbac.go` |
| Unauthenticated listeners | the HEC front checks the token before it reads a body and caps bodies, packed and unpacked; the agent API checks the enrollment key, then the agent's secret and certificate; SAML refuses DTDs and directives and takes exactly one signed assertion; OIDC uses PKCE, a state cookie and a nonce; embeds are a secret in the URL, served under `default-src 'none'`; the firewall holds each listener's scope | `internal/hec/tokens.go` (`admit`), `internal/hec/front.go`, `internal/server/agents.go`, `internal/sso/xml.go`, `internal/sso/xmldsig.go`, `internal/sso/oidc.go`, `internal/server/embeds.go`, `internal/firewall` |
| Running as someone else | a scheduled search, an alert, a report, an embed or a summary runs as its owner with the owner's indexes; a change by another account must be covered by that account's own access (D-SEC-2, #412) | `internal/server/saved.go`, `internal/server/embeds.go`, `internal/summary`, `internal/auth/rbac.go` |
| Engine to root | the helper takes a fixed list of actions over a socket only the `logline` group opens; arguments are an allow-list of `--flag=value`; files where the engine's user writes are opened inside an `os.Root`, never by a path root follows; a restore through the helper puts back the events and the engine's data and never `/etc/logline` or the units (D417-25) | `internal/install/helper.go`, `internal/install/system_inside.go`, `internal/ops/ops.go`, `internal/support/bundle.go` |
| Engine to agents | the agent pins the engine's certificate; an agent's events have their host and agent id forced and their index held to the agent's list; upgrades are checked by SHA-256 (and by a release signature, D-SEC-5, #415) | `internal/agentd`, `internal/deploy/forward.go` (`ReadBatch`, `Rewrite`) |
| Outbound | every outbound HTTP client comes from `internal/egress` by purpose: the administrator's proxy, trusted CAs, allow-list and (with #416) the address policy apply, and internal traffic takes `egress.Direct()` | `internal/egress/egress.go` (`Client`, `Transport`, `Direct`) |
| Signed content | app envelopes are Ed25519-signed with domain separation; a release manifest is verified before anything is staged; an unsigned app needs an explicit flag | `internal/signing`, `internal/apps/envelope.go`, `internal/release/manifest.go`, `internal/release/stage.go` |
| Secrets at rest | sealed with `master.key`, which is loaded through systemd's `LoadCredential` and refused when other accounts can read it | `internal/secrets/secrets.go` |

## Rules contributors keep

Each rule has a check that fails when it is broken; the semgrep rules
are in `.semgrep/` ([SECURITY-SCANNING.md](SECURITY-SCANNING.md)). A
match that was read and is safe is annotated where it is, with the
reason, never left to pile up.

1. **The search language reaches SQL only through `q`, `lit` and
   `numberSQL`.** A value the search wrote (a literal, a number's text,
   a field or option name) never goes into SQL text any other way, and
   nothing quotes by hand (`'%s'`). The events table is read only
   through `baseEvents`. *Checks:* semgrep `logline-sql-raw-text` and
   `logline-sql-hand-quoted`; the SQL invariant test and `FuzzCompile`
   (#411).
2. **Root never follows a path the engine controls.** Code that runs as
   root (the installer, the helper's actions, the support bundle, ops
   jobs, backups, doctor) opens, reads, creates and chowns what lives where the
   engine's user, ClickHouse or Vector can write only inside an
   `os.Root` or through `system_inside.go`. *Check:* semgrep
   `logline-root-follows-engine-path`.
3. **Nothing runs as another account without the covers check.** When
   one account changes what runs as another (a saved search's query, an
   alert's actions, a dashboard's reports or embeds, a summary), the
   editor's access must cover the owner's (D-SEC-2). *Check:* the
   object-level tests (#412).
4. **Outbound only through `internal/egress`.** No `http.DefaultClient`,
   `http.Get` or client or transport of one's own. *Check:* semgrep
   `logline-http-outside-egress`.
5. **Every route through the guard, with its audit event.** A route is
   registered with `s.require(guard, handler)` (or the registration
   helper #412 adds); the few open on purpose are listed and reviewed;
   every change of state writes an audit event. *Checks:* semgrep
   `logline-route-without-guard` and
   `logline-route-open-handler-reviewed`; the route table test (#412).
6. **Everything a client sends is bounded before it is read.** Request
   bodies through `http.MaxBytesReader` or `io.LimitReader`, and
   decompression through a limit. *Checks:* semgrep
   `logline-unbounded-request-body` and `logline-unbounded-decompression`;
   the fuzz targets.
7. **No shell.** Programs run with their arguments as a list. *Check:*
   semgrep `logline-no-shell`.
8. **No secret on a command line, in a log line or in an error.**
   Secrets go to child processes as files or on stdin, and errors that
   may carry a URL go through `egress.Redact`. *Check:* gitleaks over
   the history; review.

## Not here

- Stopping a full administrator. Logline records what one does; it does
  not try to stop it.
- The host's own hardening (the firewall of the host, SSH, disk
  encryption): the operator's. INSTALL.md says what Logline needs.
- A paid scanner, a code-scanning dashboard, a bug bounty with payouts
  or a third-party penetration test ([SECURITY-SCANNING.md](SECURITY-SCANNING.md), "Not here").
