# The state store

The engine's tenant state (inputs, sourcetypes, users, roles, sessions,
API tokens, dashboards, saved searches and their run states, lookups,
search history, the retention policy, SSO and email settings) is a set
of documents in one store, `internal/state`. Every store in the engine
reads and writes documents through it, and the command line opens the
same store, so `logline users add` from a shell and a change made in
the browser land in the same place.

A document is named by the path its file has always had in the data
directory, and holds the same bytes: `users.json`, `inputs.json`,
`history/alice.json`, `lookups/hosts.csv`. Two backends hold the
documents.

## Backends

**files**, the default. The data directory as it is, one file per
document, written atomically (a temporary file in the same directory,
then a rename), so a reader never sees a partial write. The secret
documents (`users.json`, `tokens.json`, `sso.json`, `inputs.json`, every
`sessions/*.json`) are readable by the engine's user alone; the rest are
readable by its group, for the command line. A document's version is
the file's modification time and size, which is how the running engine
notices a file the command line rewrote.

**clickhouse**. A table, `logline_meta.documents`, in the ClickHouse the
engine already uses: one row per write, the newest row the document, a
deleted row its removal (`ReplacingMergeTree` by version). An engine
polls the newest versions every two seconds, keeps the documents it has
read in memory, and looks a name it has not seen up on the spot, so a
session created on one engine is honoured on another at once and a
dashboard saved on one is on the other within a poll. This is the
backend for more than one engine: two engines on it serve the same
tenant, and either can go away.

The documents are the same bytes on both; moving between them is a
copy.

## Choosing the backend

`LOGLINE_STORE` in `/etc/logline/engine.env` names it: `files`, which
every install starts on, or `clickhouse`. The installer writes the line
and keeps the choice across re-runs (`install.json` records it). Change
it with the command, not by hand, so the documents move with it:

```
sudo systemctl stop logline
sudo logline store migrate clickhouse      # or: files
sudo systemctl start logline
```

`logline store show` says which backend is in use, where it lives and
how many documents it holds. `migrate` opens both backends, copies
every document to the destination, removes there what the source no
longer has, reads both back and compares them byte for byte, and only
then rewrites the `LOGLINE_STORE` line and `install.json`; a difference
leaves the switch where it was. `--dry-run` reports the counts and
changes nothing. The engine has to be stopped: it serves from the old
backend until it restarts, and a write it made during the copy would
be lost, so a running engine is refused (`--force` overrides, for an
engine that is known idle). The command is audited as `store.migrate`
and logged in `install.log`.

Moving back to `files` is the same command the other way, and is the
way out when ClickHouse is unreachable for a while: the engine on the
`clickhouse` backend keeps serving from memory and cannot write, which
`logline doctor`'s *state store* check and the Health page say.

## Backups

A backup holds the documents whatever the backend. On `clickhouse` the
backup first writes a current copy of every document into the data
directory (stale files there are removed), then archives the directory
as it always has, so the archive is the same either way and a restore
onto a host set to `files` needs nothing more. A restore onto a host
whose restored `engine.env` says `clickhouse` loads the restored
documents into ClickHouse before the engine starts, so the engine comes
up on what was restored and not on what the table held
([BACKUP.md](BACKUP.md)).

## More than one engine

Two engines share a tenant when both point at the same ClickHouse with
`LOGLINE_STORE=clickhouse`: each has its own `engine.env` and data
directory (for what stays on the host, below), the same master key (the
sealed values in the documents are encrypted with it), and a load
balancer in front that may send a browser to either, since a session
created on one is honoured on the other. The second engine's host is
installed the same way, then migrated. The clustering steps of the
roadmap (#128 and
on) build on this: `logline cluster init` moves a host's state into
ClickHouse as part of making it a node, and the engines of a cluster
elect a leader through a lease document in the store
([CLUSTER.md](CLUSTER.md)).

## The documents

| Document | Store | Mode (files) |
|---|---|---|
| `inputs.json` | inputs, with the HEC tokens (sealed with the master key) | 0600 |
| `sourcetypes.json` | the custom sourcetypes | 0640 |
| `users.json`, `tokens.json` | accounts and API tokens | 0600 |
| `roles.json` | custom roles, changes to built-ins, the SSO group mapping | 0640 |
| `sessions/<hash>.json` | one browser session each, created at login and removed at logout or expiry | 0600 |
| `dashboards.json`, `dashboard-favorites.json` | dashboards and each account's favorites | 0640 |
| `searches.json`, `saved-state.json`, `searches-seeded.json` | saved searches and alerts, their run states, the seed marker | 0640 |
| `lookups.json`, `lookups/<name>.csv` | the lookup list and each table | 0640 |
| `history/<account>.json` | each account's search history | 0640 |
| `retention.json`, `retention-state.json` | the retention policy and what was last applied | 0640 |
| `sso.json` | identity providers (secrets sealed) | 0600 |
| `saml-assertions.json` | the assertions of SAML sign-ins started at the identity provider, each until it expires, so one is taken once ([AUTH.md](AUTH.md)) | 0640 |
| `mail.json` | the email settings (password sealed) | 0640 |
| `egress.json` | the outbound proxy and the trusted CA bundle (the proxy's password sealed), read by the engine and by every command that calls out ([OUTBOUND.md](OUTBOUND.md)) | 0640 |
| `inbox/items/<n>.json`, `inbox/cases/<n>.json`, `inbox/seq.json`, `inbox/settings.json`, `inbox/views.json`, `inbox/notices/<account>.json` | the alert inbox's items and cases, the next numbers, its settings, saved views and each account's notifications ([INBOX.md](INBOX.md)) | 0640 |
| `intel/feeds/<id>.json`, `intel/lists/<id>.json`, `intel/allowlist.json`, `intel/settings.json`, `intel/active.json` | the threat intelligence feeds (secrets sealed), list feeds' indicators, the allowlist, the matching settings and the build searches read ([INTEL.md](INTEL.md)) | 0640 |
| `detections/<id>.json`, `detections-mapping.json` | the Sigma rules of the Detections page with their settings, and the operator's rows of the logsource table ([DETECTIONS.md](DETECTIONS.md)) | 0640 |
| `destinations.json`, `destinations/log/<id>.json`, `destinations/follow.json`, `destinations/site.json` | the chat and paging destinations (secrets sealed), each one's recent deliveries, the incidents and threads that follow inbox items, and this tenant's id in their deduplication keys ([NOTIFICATIONS.md](NOTIFICATIONS.md)) | 0640 |
| `field-extractions.json` | the field extractions of the Field extractions page ([EXTRACTIONS.md](EXTRACTIONS.md)) | 0640 |
| `geoip.json` | the GeoIP database loaded for `iplocation`: its name, kind and build ([LOOKUPS.md](LOOKUPS.md)) | 0640 |
| `summaries.json` | the summaries and their state ([SUMMARIES.md](SUMMARIES.md)) | 0640 |
| `baselines/<id>.json` | each unusual activity rule with its builds ([BASELINES.md](BASELINES.md)) | 0640 |
| `upgrade/latest.json`, `upgrade/check.json`, `upgrade/dismissed.json`, `upgrade/notice.json` | the newest release the update check found (its signed manifest), whether the check is on, the banner an administrator dismissed, and the notice of an upgrade under way ([INSTALL.md](INSTALL.md), "Upgrading") | 0640 |
| `vulns/settings.json`, `vulns/report.json`, `vulns/decisions.json`, `vulns/history.json`, `vulns/log.json`, `vulns/advisories.json`, `vulns/kev.json`, `vulns/epss.json`, `vulns/release-sbom.json` | the Vulnerabilities page: its settings, the last check's findings, the patch, accept-risk and mitigate decisions, their history and log, the uploaded advisories, KEV list and EPSS scores, and the newest release's components ([VULNERABILITIES.md](VULNERABILITIES.md)) | 0640 |
| `apps.json`, `apps/<name>.json`, `connectors/<id>.json` | the installed apps with what each owns, each app as installed, each connector input's checkpoint ([APPS.md](APPS.md)) | 0640 |
| `agents.json`, `agent-keys.json`, `agent-groups.json` | the collection agents (with a hash of each one's secret and the serial of its client certificate), the enrollment keys (hashed) and the groups ([AGENT.md](AGENT.md)) | 0600, 0600, 0640 |
| `agent-ca.json`, `agent-settings.json`, `agent-rollouts.json` | the agents CA (its private key with it), whether client certificates are on, and the group upgrades ([AGENT.md](AGENT.md), "Encryption") | 0600, 0640, 0640 |
| `support/sent.json`, `support/threads.json` | the support cases this host sent (with their claim codes while unattributed), and the conversation on each, 100 cases at most, with the last reply seen ([SELF-LOGGING.md](SELF-LOGGING.md), "The conversation") | 0640 |
| `indexes.json` | the indexes made on the Indexes page, with what each is for, who made it and when ([RETENTION.md](RETENTION.md), "The Indexes page") | 0640 |
| `firewall.json`, `firewall/peers/<node>.json` | who may connect to Logline's own listeners, with a trial when one runs, and each engine's peers of the last day with its own view of the rules (`local` on one host) ([FIREWALL.md](FIREWALL.md)) | 0640 |
| `resource-guard.json`, `guard/status/<node>.json`, `guard/history/<node>.json`, `guard/requests/<node>.json`, `guard/journal/<node>.json` | resource protection's settings for the tenant; each engine's last status (its resources, the hold, a roll-off, what it watches only since its first start), its history of the last 300 halts, resumes and roll-offs, a roll-off or resume asked of it from another node or the shell, and the note a roll-off step leaves while it runs (`local` on one host) ([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)) | 0640 |

## What stays on the host

Not every file in the data directory is a document. These are a host's
own record or rendering, and stay with the host whatever the backend:

- `audit/`: the append-only audit log of this host's actions.
- `config.git/` and `config-git-status.json`: the configuration
  history's repository and its last export (the history exports the
  shared documents and commits on the host that ran the export).
- `vector/`: the collection agent's configuration, rendered from the
  shared inputs on each host.
- `acme/`: this host's certificate account.
- `firewall.cache.json`: the last firewall rules this engine read, which
  it enforces when it starts while the store cannot be read
  ([FIREWALL.md](FIREWALL.md)).
- `install-summary.json`: what the installer recorded. The search jobs
  that ended are kept in ClickHouse tables of their own, not as
  documents ([JOBS.md](JOBS.md), "Kept in ClickHouse").

## Two engines on one state

Each engine reads a whole collection (every dashboard, every input)
when a request needs it and writes it back under its own lock, as the
one-host engine always did, so two engines editing the same collection
in the same instant can lose one edit; the state changes rarely enough
that this is not worth a transaction, and the next edit is the whole
collection again. The accounts, tokens and roles are the exception: the
auth store writes them at the version it read and refuses a write that
finds the document changed meanwhile, with "changed meanwhile by
another engine or the command line; try again", because an account
change lost is a lockout. Sessions are one document each, so a login on
one engine and a logout on another never meet. The alert inbox's items
and cases, the cluster's membership and its leader lease are written at
the version read too, and retried on a conflict.

A write at a version is a compare-and-swap on the ClickHouse backend
(#338,
[decisions/STATE-CAS.md](decisions/STATE-CAS.md)): the insert carries a
deduplication token that names the row it replaces, and ClickHouse
commits one insert per token, in Keeper on a cluster (every replica
shares it) and in the table's own deduplication window on one server.
Two engines writing on top of the same version, in the same instant or
with one reading a replica that has not caught up, land one write; the
other is refused as changed meanwhile, after its engine waits up to
three seconds for its replica to show the winner, and is made again on
top of it. A write without a version (the collections above) or a
removal takes the same token and starts over when it loses, so it
cannot slip between another engine's read and its write. The bound:
Keeper remembers a token for an hour and the last 10,000 state writes,
so a replica further behind than that could still write on top of a
replaced version (`doctor` warns about a replica a minute behind).

ClickHouse answers a dropped insert as done, so a write learns whether
it landed from the table
(#420,
[decisions/STATE-CAS.md](decisions/STATE-CAS.md), section 5): every row
carries a `lineage`, a mark per write (`<row it replaced>=<random id>`)
for itself and the 31 writes before it, so the newest row names the
write that replaced each recent version even after a merge has dropped
those rows. An insert whose answer is lost is sent again unchanged,
which ClickHouse commits at most once, and the lineage tells whether it
was kept. A write whose outcome cannot be told (more than 31 writes on
top of it within milliseconds, or an older engine without the lineage
writing on top during a rolling upgrade) is an error that says so, never a
conflict, since a conflict makes the caller change the document again.
The column is added at start to a table made by an older engine.

A ClickHouse that is down takes every state write with it, as it takes
every search; reads continue from what each engine has in memory.
