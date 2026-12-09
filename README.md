# Logline

Logline is a centralized logging platform for Ubuntu, on one host or a cluster, searched with SPL
syntax, built on [Vector](https://vector.dev) for ingestion and [ClickHouse](https://clickhouse.com)
for storage, with one Go binary providing the SPL engine, web UI, inputs management, health, auth and
the installer. It is not affiliated with, endorsed by or sponsored by Splunk; "SPL-compatible"
describes the search syntax it accepts, like "S3-compatible".

**Open source.** Logline's code is open source under the [Apache License 2.0](LICENSE) since
1.9.0: anyone may use, change, share and host it, and no license key or agreement is needed. The
name "Logline" and the Logline logo are trademarks; [TRADEMARKS.md](TRADEMARKS.md) says how they
may be used, and [docs/LICENSING.md](docs/LICENSING.md) says what changed for hosts that ran an
earlier release.

Read [DESIGN.md](DESIGN.md) for the architecture, phase plan and the decisions behind it,
and [TODO.md](TODO.md) for where the work stands, what is next and how to work on it.
Before contributing, read [CONTRIBUTING.md](CONTRIBUTING.md): no Splunk software or accounts,
no copied Splunk documentation, and no Splunk marks in names or branding.
Security: report a vulnerability as [SECURITY.md](SECURITY.md) says, privately; the threat
model and the rules every change keeps are in [docs/SECURITY.md](docs/SECURITY.md).

## Status

Logline 1.9.0, the first open-source release. It runs on one host by default and on a cluster
when one host is not enough. The source is developed in the open at
[github.com/Wimanaconda/logline](https://github.com/Wimanaconda/logline), which is also the Go
module path (`github.com/Wimanaconda/logline`). [docs/VERSIONING.md](docs/VERSIONING.md) says what
a version number promises, and [TODO.md](TODO.md) says what is being worked on and what comes next.

- **One host.** `logline install` turns an Ubuntu 22.04 or 24.04 host into a running server:
  pinned and checksum-verified ClickHouse and Vector, hardened systemd units, TLS from a local CA
  or ACME, the schema and the first admin. `logline doctor` and the Health page check it, with
  service control through a small root helper and trends from `index=_metrics`. `logline upgrade`
  moves it to a later release with a backup first and a rollback. What an operator does weekly is
  also a page under Settings: backups and restore, retention, tune.
- **Search.** The SPL dialect is compiled to ClickHouse SQL where it can be and run in the engine
  where it cannot ([docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) is the matrix): search terms, `stats`,
  `timechart`, `eval`, `rex`, `transaction`, `join`, `append` and subsearches, lookups and macros.
  Skip indexes keep long ranges fast. The query box colours what the parser knows, underlines what
  it does not and completes commands, options and fields. Searches run as jobs that queue fairly
  under per-account limits and quotas, and finished jobs are kept in ClickHouse.
- **Ingestion.** Syslog, HEC, HTTP, TCP, UDP, file and journald inputs, managed from the Inputs page
  and rendered into Vector's configuration; a sourcetype library with a workbench; collection agents
  for Linux, Windows and macOS, managed as a fleet from the Agents page (versioned configurations,
  staged rollouts, upgrades, client certificates); connectors to cloud and SaaS APIs, installed as
  apps from a library whose entries staff review.
- **Using it.** Dashboards with base searches, inputs, drilldown, sharing and PDF reports; saved
  searches, alerts and reports, with twelve built-in alerts on the host; local accounts, OIDC, LDAP
  and SAML sign-in, roles with per-index access, API tokens and an audit trail in `index=_audit`.
- **Keeping it.** Retention per index with rules by sourcetype and host, a cold tier on a bucket or
  a volume, Parquet exports of expiring days, nightly backups copied to a target (encrypted when a
  passphrase is set) and a tested restore, and the configuration in a git history.
- **A cluster.** Replicas of the events and the state, a witness, failover of searches and of the
  leader's duties, shards, ingest nodes and rebalance, upgraded one node at a time in an order
  `logline upgrade` checks ([docs/CLUSTER.md](docs/CLUSTER.md)).
- **Support.** Settings, About sends a diagnostic bundle, a bug report or a message to the
  maintainers when someone asks it to, and follows the replies by the case's claim code. Apart
  from that and the update check, the engine sends nothing to logline.cloud
  ([docs/LICENSING.md](docs/LICENSING.md), "What Logline sends").

The documentation: [docs/INSTALL.md](docs/INSTALL.md), [docs/SEARCH.md](docs/SEARCH.md),
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md), [docs/TRANSACTION.md](docs/TRANSACTION.md),
[docs/LOOKUPS.md](docs/LOOKUPS.md), [docs/JOBS.md](docs/JOBS.md), [docs/SEARCH-LIMITS.md](docs/SEARCH-LIMITS.md),
[docs/DASHBOARDS.md](docs/DASHBOARDS.md), [docs/ALERTS.md](docs/ALERTS.md), [docs/DETECTIONS.md](docs/DETECTIONS.md), [docs/INGESTION.md](docs/INGESTION.md), [docs/EXTRACTIONS.md](docs/EXTRACTIONS.md),
[docs/AGENT.md](docs/AGENT.md), [docs/APPS.md](docs/APPS.md), [docs/HEALTH.md](docs/HEALTH.md),
[docs/SELF-LOGGING.md](docs/SELF-LOGGING.md), [docs/AUTH.md](docs/AUTH.md), [docs/SETTINGS.md](docs/SETTINGS.md),
[docs/RETENTION.md](docs/RETENTION.md), [docs/BACKUP.md](docs/BACKUP.md), [docs/CONFIG-HISTORY.md](docs/CONFIG-HISTORY.md),
[docs/STORE.md](docs/STORE.md), [docs/CLUSTER.md](docs/CLUSTER.md), [docs/BENCH.md](docs/BENCH.md),
[docs/LICENSING.md](docs/LICENSING.md) and [docs/VERSIONING.md](docs/VERSIONING.md).

## Install on a host

On Ubuntu 22.04 or 24.04 with systemd, as root:

```bash
sudo ./logline install        # --yes for an unattended install
```

It checks the host, asks you to go on, installs everything under `/etc/logline`, `/var/lib/logline`
and `/opt/logline`, starts three services and prints the URL and a one-time admin password.
Re-running it is safe. Details, layout, sizing and removal are in [docs/INSTALL.md](docs/INSTALL.md).
The packages and the binaries are downloaded from [logline.cloud](https://logline.cloud/install),
without an account, or built from source (below).

## Layout

```
cmd/logline/          CLI entry point
internal/spl/         lexer, parser, AST, relative time modifiers
internal/plan/        planner: splits a pipeline into a ClickHouse pushdown and a residual
internal/chsql/       AST -> ClickHouse SQL
internal/exec/        in-process streaming commands for the residual (rex, rename, fields, head, pivot, join, append, lookup)
internal/ch/          minimal ClickHouse HTTP client, no third-party dependencies
internal/schema/      the events table DDL
internal/ingest/      inputs, sourcetypes, CIM vocabulary, VRL compiler, Vector config renderer
internal/vector/      runs Vector (local binary or the pinned Docker image) to validate and replay
internal/search/      parse, plan, query and post-process in one call; field summaries; timeline
internal/server/      HTTP API and the embedded web UI (internal/server/ui, plain HTML/CSS/JS)
internal/auth/        local accounts, sessions, API tokens, lockout, audit log
internal/dashboard/   dashboards: the model, validation and the JSON-file store
internal/saved/       saved searches, schedules and alerts: the model, the store, the cron parser, the scheduler, the built-ins
internal/notify/      what alerts send: email over SMTP, webhooks
internal/lookup/      lookup tables: the CSV store under the data directory and the ClickHouse mirror of each
internal/history/     each account's search history, one JSON file per account
internal/jobs/        search jobs: the queue under the concurrency caps, states and result retention
internal/install/     the installer: layout, preflight, downloads, units, TLS, doctor, uninstall
internal/health/      check/report types shared by preflight, doctor and the Health page
internal/logx/        the structured logger (JSON under systemd, text on a terminal)
internal/devdata/     deterministic fixture dataset
testdata/corpus/      one directory per query: query.spl, plan.sql (golden), expected.json
testdata/lookups/     the lookup tables the corpus uses
testdata/vector/      golden rendered vector.yaml
```

## Build from source

Requires Go 1.26+ (the toolchain `go.mod` names is fetched by the `go` command) and, for running
queries, a ClickHouse reachable over HTTP.

```bash
git clone https://github.com/Wimanaconda/logline.git && cd logline
go build -o bin/logline ./cmd/logline
bin/logline spl plan 'index=web status>=500 | stats count by host | sort -count | head 5'
```

A release binary for a host, with the collection agents built in ([docs/AGENT.md](docs/AGENT.md)), and the Debian package of it (the binary and
the docs; `logline install` does the rest on the host, [docs/INSTALL.md](docs/INSTALL.md)).
Releases are tags `vX.Y.Z` on `main` with their notes; the packages are not attached to them but
downloaded from [logline.cloud](https://logline.cloud/install), each release's manifest signed
with the release key ([docs/VERSIONING.md](docs/VERSIONING.md)). A build without the version flag
reports the next version with `-dev`:

```bash
go run ./cmd/mkagents --version 1.5.0
go run ./cmd/mkreach --version 1.5.0   # since 1.4.0: the call graph the vulnerability check reads
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -tags agents,reach -ldflags "-X main.version=1.5.0" -o dist/logline-linux-amd64 ./cmd/logline
go run ./cmd/mkdeb --binary dist/logline-linux-amd64 --arch amd64 --version 1.5.0 --out dist/
# since 1.4.0: the release's bill of materials, published with the packages and in SHA256SUMS
dist/logline-linux-amd64 sbom -o dist/logline-sbom.cdx.json
dist/logline-linux-amd64 sbom --format spdx -o dist/logline-sbom.spdx.json
```

Start a throwaway ClickHouse, load the fixture dataset, run a search:

```bash
docker run -d --name logline-ch -p 127.0.0.1:8123:8123 -e CLICKHOUSE_PASSWORD=logline clickhouse/clickhouse-server:latest
bin/logline dev load --dsn http://default:logline@127.0.0.1:8123
bin/logline spl run --dsn http://default:logline@127.0.0.1:8123 --earliest -30d 'index=web | timechart span=1d count by status'
```

Define inputs and sourcetypes, generate Vector's config, and run Vector against the same
ClickHouse (full walkthrough in [docs/INGESTION.md](docs/INGESTION.md)):

```bash
bin/logline inputs add --type hec --id hec --port 8088
bin/logline inputs add --type syslog --id syslog --port 5514 --index os
bin/logline sourcetypes test linux_secure --file /var/log/auth.log
bin/logline vector apply --ch-endpoint http://logline-ch:8123 --ch-password logline
```

Start the web UI and open http://127.0.0.1:8000:

```bash
bin/logline serve --dsn http://default:logline@127.0.0.1:8123
```

On the first start it creates the `admin` account and prints a one-time password; sign in
and change it. Accounts can also be managed from the terminal (`logline users list|add|passwd|role|enable|disable|rm|tokens`).
Every login, search, and account or token change is appended to `audit/audit.jsonl` in the
data directory. See [docs/AUTH.md](docs/AUTH.md).

The UI is one client of the JSON API. Sign in with `POST /api/auth/login`, or send an API
token created under Settings, Account as `Authorization: Bearer ll_...`. `POST /api/search` takes
`{"query": "...", "earliest": "-24h", "latest": "now", "limit": 1000, "timeline": true, "fields": true, "tz": "Europe/Berlin"}`
and returns the columns and rows, the generated SQL, the histogram buckets and the field
summary. `tz` (UTC when left out, `--tz` on the CLI) is the zone `earliest`, `latest` and
the time functions are read in, and where `timechart` and `bin` spans of a day or longer start. `GET /api/health` reports the ClickHouse connection; `GET /api/inputs` and
`GET /api/sourcetypes[/name]` expose the ingestion configuration read-only. Programs should use the
search jobs API instead: `POST /api/v1/jobs` submits a search that queues under the concurrency caps,
`GET /api/v1/jobs/{id}` polls or waits on it (with its progress while it runs) and `/results` pages its
rows or downloads CSV; the engine serves its OpenAPI 3.1 description at `/api/v1/openapi.json`
([docs/JOBS.md](docs/JOBS.md)). The search page runs its searches as jobs too, and the Jobs page lists them.

Run the unit tests and, with a ClickHouse available, the integration corpus:

```bash
go test ./...
LOGLINE_CH_DSN=http://default:logline@127.0.0.1:8123 go test -tags integration ./...
```

## Contributing

Contributions are welcome as pull requests on
[github.com/Wimanaconda/logline](https://github.com/Wimanaconda/logline).
[CONTRIBUTING.md](CONTRIBUTING.md) has the rules (no Splunk software or accounts, no copied
Splunk documentation), how to run the tests and what a pull request needs. A contribution is
made under the Apache License 2.0, as the license's section 5 says.

## License

Copyright (c) 2026 Carbon Hammer LLC. Logline is open source under the
[Apache License 2.0](LICENSE): the terms are in [LICENSE](LICENSE), the
third-party components it contains and their licenses in [NOTICE](NOTICE),
and the trademark policy for the Logline name and logo in
[TRADEMARKS.md](TRADEMARKS.md). [docs/LICENSING.md](docs/LICENSING.md)
says what that means for a host, and what changed for hosts that ran
1.8 or older under a license key.
