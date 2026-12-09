# Settings

## The top bar

The bar across every page holds **Search**, **Inbox** (with
`inbox.read`), **Content**, **Threat intel**, **Jobs**, **Inputs**,
**Health**, **Cluster** (on a cluster node) and **Settings**, then the
bell, the engine's state, the account, the theme and **Sign out**.

**Content** is a menu of what is built from searches, each with its
icon and a line on what it is:

| Entry | What it is |
|---|---|
| Dashboards (`#dashboards`) | panels of charts you look at ([DASHBOARDS.md](DASHBOARDS.md)) |
| Saved searches (`#saved`) | a search you keep, run again or on a schedule, and send as a report ([ALERTS.md](ALERTS.md)) |
| Detections (`#detections`) | rules that watch for threats and raise alerts in the Inbox with a severity ([DETECTIONS.md](DETECTIONS.md)) |

Content is lit while one of its pages is open (and on Unusual activity,
which belongs with the saved searches), and the open page's entry is
marked "You are here". The button says whether the list is open
(`aria-expanded`); the down arrow opens it on the first entry and the up
arrow on the last, the arrows, Home and End move between the entries,
Escape closes it and puts the focus back on the button, and a click
outside it or Tab past its last entry closes it. Below 900 px the bar
wraps and the list opens across its width, as the Settings menu does.
The entries are links, so the old `#dashboards`, `#saved` and
`#detections` addresses and bookmarks work as they did. The Saved
searches and Detections pages each open with a **Which one do I want?**
card that compares the two ([ALERTS.md](ALERTS.md), "The pages").

## The Settings menu

**Settings** in the top bar opens a menu of everything that is
configuration rather than data. Each entry shows only to an account whose
role holds the entry's capability (the API enforces the capability; the
menu reflects it), so a readonly account sees Account and About, an
admin sees everything. The page has the same list down its left side;
`#settings/<entry>` links to one. The old `#account`, `#users` and
`#roles` links still land on their entries.

| Entry | Needs | What it holds |
|---|---|---|
| Account | signed in | change your password; make and revoke API tokens (`tokens.write`), each optionally narrowed to some of your indexes |
| Users | `users.write` | local accounts, their roles, index lists, passwords |
| Roles and SSO | `roles.write` | the roles with their capabilities, index lists and search limits; the SSO group mapping ([AUTH.md](AUTH.md)) |
| Authentication | `settings.write` | the local policy as it runs (password length, lockout, session lifetimes); the SSO providers: add an OIDC, SAML or LDAP provider from a preset, test it, try a sign-in, turn it on; the public URL the OIDC redirect URL and the SAML endpoints are built from ([AUTH.md](AUTH.md), "SSO sign-in"); the trusted proxies whose forwarding headers name the client ([AUTH.md](AUTH.md), "Behind a reverse proxy") |
| Firewall | `settings.write` | who may connect to Logline on this instance (every node of a cluster; the host's own firewall is not changed), and where the outbound settings stand: two directions up front, Coming in and Going out, each with its policy in a sentence and a picture. Coming in: what needs attention, your way in, how a connection is judged, Everything (always allowed and denied everywhere), a card per listener (Web UI and API, Collectors, each network input) with its mode, entries and last hour, opening to its editor and who connected; Save shows whom the changes would refuse among the last day's senders first; a check of one address; the trial banner on every page. Going out: the proxy, the allow-list, the address policy and the last day's refusals, with the way to Outbound and proxy ([FIREWALL.md](FIREWALL.md), "The Firewall page") |
| Sourcetypes | `inputs.read` | "What is this data?": paste lines, see the best matches as cards with their fit and the fields each reads, try one through Vector and use it; then the host's sourcetypes and the library as cards by family, searchable, each with a page of its own (fields, samples, the inputs that use it, try, import, upgrade) ([INGESTION.md](INGESTION.md), "The sourcetype library") |
| Workbench | `sourcetypes.workbench` | write a sourcetype in steps (start from, sample lines, the decoder and patterns, CIM, search time, VRL), run sample lines through Vector with it unsaved, and save it (`sourcetypes.write`) as one of the host's own ([INGESTION.md](INGESTION.md), "The workbench") |
| Indexes | `settings.write` | every index with events in the last day, its volume, sourcetypes and hosts; a link to search it; how long each keeps its events, and the retention policy to edit ([RETENTION.md](RETENTION.md)) |
| Storage and backups | `settings.write` | a status row of the data disk, the disks of the events table, the cold tier, the room to grow and the backups, each with its state and one step; every disk with its space, parts and events, and whether the events table is on the logline policy; the cold tier with what it holds, its hot window and that window's share of the host's disks; what each filesystem holds and how full it is (from resource protection); the events table; the storage, forecast, cold tier, disk and backup checks, worst first; the backups on the host; each change as the `logline storage` command to run on the host, with a copy button ([INSTALL.md](INSTALL.md), "Growing the disk" and "A cold tier", [BACKUP.md](BACKUP.md)) |
| Resource protection | `settings.write` | tiles for the protection's state, the fullest disk, the memory and what is done at critical; a meter for every filesystem that holds what Logline writes and for the memory, with their warning, critical and resume marks, fill rate and what each holds, and what happens at each level in plain words; the halt in force (what is held back where, the UDP events dropped) with **Resume now** when there is room; the other nodes of a cluster; **Roll off now** after its preview; what is done at critical (halt new logs, roll off old logs, shed load), the thresholds, the forecast, the minimum days per index and the protected indexes, previewed before they are saved; the history of halts and roll-offs. The banner on every page while a node halts ([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)) |
| Backups | `operations.run` | what needs attention; the last backup and the last failure, the next nightly run, the target with its encryption, its check in the nightly backup's sandbox and its space, and this host's space; a backup now with its steps as they come, a seal, a test; the backups on the host and at the target, each verified on request; the restore commands and a restore after its dry run, the backup's name typed to confirm; the schedule and how many nightly backups are kept; the backup target, tested before it is saved (credentials never shown back), and the passphrase (generated or from a file, never shown) ([BACKUP.md](BACKUP.md), "From the UI") |
| Retention | `settings.write` | each index's days as a card with its events' life drawn; what leaves when, as a bar of each rule's and index's events by age; the rules by sourcetype and host as a table, added, changed, removed and ordered; the default; the cold tier's hot window; what the policy removes now and within a day, for the policy as edited before it is saved ([RETENTION.md](RETENTION.md), "From the UI") |
| Search limits | `settings.write` | what runs now against the cap, what one search may take and return, how many run at once, and the overrides, a field per limit with its unit and the value in effect, saved with a restart ([SEARCH-LIMITS.md](SEARCH-LIMITS.md), "Changing the limits") |
| Tune | `operations.run` | what each profile means for this host's RAM, as bands with the host marked and the RAM's share drawn; what `logline tune` would change, value by value, for the host's profile or another, then the tune ([SEARCH-LIMITS.md](SEARCH-LIMITS.md), "Changing the limits") |
| Email | `settings.write` | what is set (the server, the sender, the sign-in, the last change); the mail service, whose preset fills the host, port and security and says which credential it takes; the SMTP server, the sign-in (the password write-only) and the From address; turning email off; a test message ([ALERTS.md](ALERTS.md), "Email") |
| Outbound and proxy | `settings.write` | how every outbound call goes: the environment's proxy, a manual one (http, https or socks5, Basic credentials, a no_proxy list) or none; the trusted CA bundle for a TLS-inspecting proxy; a step-by-step test that names a re-signing proxy's issuer; an allow-list of the hosts the engine may reach (off, monitor or enforce); ClickHouse's part for a cold tier in a bucket, with Apply to ClickHouse; every outbound destination the configuration names with how it goes, whether the list names it and its last outcome ([OUTBOUND.md](OUTBOUND.md)) |
| Lookups | `search` | the lookup tables searches enrich events from, as cards with where each is used; one lookup's rows to filter, sort and download, and a value to try; with `lookups.write`, a guided New lookup (a file, pasted rows, empty columns, a KV store, a URL), a table editor (cells, rows and columns, with Undo and one save) and delete ([LOOKUPS.md](LOOKUPS.md), "Settings, Lookups") |
| Field extractions | `search` | a page of its own (`#fields`): every search-time field extraction by sourcetype, and the field extractor; with `fields.write`, save, change, turn off and delete them ([EXTRACTIONS.md](EXTRACTIONS.md)) |
| Summaries | `search` | a page of its own (`#summaries`): the summaries searches read in place of the events over long ranges, with their status, coverage, lag, size, rows and use; with `summaries.write`, make, backfill, pause, rebuild and delete them ([SUMMARIES.md](SUMMARIES.md)) |
| Macros | `search` | how many macros there are, the last change and your access; each macro with how to call it, its text and its description, a filter, and **Try**, which expands a call of it; a box that expands a query; with `macros.write`, add, change and delete them ([SEARCH.md](SEARCH.md), "Macros") |
| Collectors | `agents.read` | the collectors (collection agents: the small program you install on other machines to collect their logs and send them here) with their health, the groups that say what they read, and the enrollment keys; with `agents.write`, set collectors up, edit groups, make and revoke keys, rename and remove collectors ([AGENT.md](AGENT.md)) |
| Service | `services.control` | a tile per service (the engine, ClickHouse, Vector) with what it does, its state, version, uptime, memory, unit and restarts, **Logs** and **Restart** (with what a restart interrupts), and a tile for the health checks; where the engine and Vector keep their configuration, data and addresses |
| Upgrade | `upgrades.run` | the version the host runs and the newest release with its notes; a release fetched from logline.cloud or uploaded, verified and staged; the check as a checklist, then the upgrade after the version is typed, as a job whose steps are marked as they pass and which the page follows through the restart until the engine answers with the new version; the rollback the same way; the history of upgrades on the host ([INSTALL.md](INSTALL.md), "Upgrading") |
| Configuration | `config.history` | the configuration history: what it is in three steps; tiles for the changes recorded, the latest change and the mirror; every change on a timeline by day with who, when, how and the request id, narrowed by kind or text; a change opened in place with its diff, or everything since it; a restore of one item or everything as of a change, after a preview; the push-only mirror and its deploy key ([CONFIG-HISTORY.md](CONFIG-HISTORY.md), "The Configuration page") |
| About | signed in | tiles for the engine (with its license, the Apache License 2.0), ClickHouse and who is signed in; their capabilities, the guides, the vendored libraries; for `services.control`: **Get help from the maintainers**, a diagnostics bundle (its files listed and readable before sending, a window and a checkbox per part, a description) or a message, and after sending the case id and its conversation; **Cases this host sent** with their states and replies, each opening its conversation (`#settings/about/case/<id>`: the thread, a reply box, Check for replies) ([SELF-LOGGING.md](SELF-LOGGING.md), "Sending a bundle" and "The conversation") |

The Cluster page (beside Health, on a cluster node) carries the cluster's
steps for `operations.run` and `upgrades.run`: the upgrade order with each node's
version and its Upgrade and Roll back, the upgrade check, a join bundle
and a rebalance ([CLUSTER.md](CLUSTER.md), "Watching it" and "Upgrading
a cluster").

The pages read; apart from the SSO providers, the public URL and the
trusted proxies on the Authentication page, the rules on the Firewall
page, the retention policy on the
Indexes and Retention pages, resource protection on its page, the steps on the Backups, Tune and Upgrade pages, the search limits on the
Search limits page, the SMTP
settings on the Email page, the outbound setting on the Outbound and
proxy page, the lookups on the Lookups page, the collectors,
groups and keys on the Collectors page, and the restore and the mirror on the Configuration page,
they do not write yet. The authentication policy
and Vector's paths come from the engine's defaults,
`engine.env` and the installer's profile, and each page says so. Changing
them from the page is the open part of
#50, with the
configuration history (#29)
to record it.

## Endpoint

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/settings` | `settings.write` | `engine` (version, start, root, data directory, `license`: deprecated since 1.9.0, always `{"mode": "licensed", "required": false, "license": "Apache-2.0", ...}`, [LICENSING.md](LICENSING.md)), `auth` (session and lockout policy, the providers), `limits` (the search profile, the caps, the jobs per account, the overridable `variables` and the `overrides` set), `vector` (configuration and data directories, API and metrics addresses, buffer, sink endpoint) |
| `PUT /api/settings/limits` | `settings.write` | the search limits' overrides, written by the root helper, which then runs `logline tune` ([SEARCH-LIMITS.md](SEARCH-LIMITS.md), "Changing the limits") |
| `GET /api/storage` | `settings.write` | what `logline storage list` prints: `status` (the events table's `policy`, every disk with its volume, space, parts and bytes, the moves running, the daily rate and the days left), `on_policy`, the disks `added`, the `tiers` with what each holds and `cold` (the active one), the effective `hot_days` and, with a tier, `hot_need` of `hot_local`; `error` when ClickHouse cannot be read |
| `GET`, `PUT /api/retention`, `POST /api/retention/preview` | `settings.write` | the retention policy and what the events table carries; what a policy removes ([RETENTION.md](RETENTION.md)) |
| `GET /api/indexes`, `PUT`, `DELETE /api/indexes/{name}` | `settings.write` | the Indexes page: every index with its events, raw and on-disk size, first and last event and the roles that may search it, and the table's totals (`counted` below 1 while a first look at a large table is still counting; `error` when ClickHouse cannot be read); make an index with what it is for (`{"description"}`), or forget one made there ([RETENTION.md](RETENTION.md), "The Indexes page") |
| `GET /api/guard`, `PUT /api/guard/settings`, `POST /api/guard/preview`, `POST /api/guard/rolloff`, `POST /api/guard/resume`; `GET /api/guard/notice` | `settings.write`; signed in | resource protection: the resources and the hold, the settings, a roll-off's preview, a roll-off now, a resume; the banner's notice ([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md), "API") |
| `GET /api/ops`, `POST /api/ops`, `GET /api/ops/{id}?offset=N` | `operations.run` or `upgrades.run` (starting an upgrade step, a rollback, a release fetch or stage, or the witness upgrade needs `upgrades.run`; the rest `operations.run`) | the steps through the helper (below): the steps there are, whether the helper answers, and the recent jobs; start a step, `{"op": "backup", "params": {"files_only": "true"}}`, 202 with the job, 400 with the field that is wrong, 409 with the helper's refusal, 503 without the helper; a job with its output from `offset` on (`offset` in the answer is where the next read starts), its `state` (`running`, `done`, `failed`), exit status and error line, and for a step that prints JSON its standard output as `stdout` |
| `GET`, `PUT /api/mail`, `POST /api/mail/test` | `settings.write` | the SMTP settings, the password write-only; a test message ([ALERTS.md](ALERTS.md)) |
| `POST /api/support/prepare`, `GET /api/support/bundle/{token}/file`, `POST /api/support/send`, `GET /api/support/cases`, `POST /api/support/cases/{id}/reply`, `POST /api/support/sync` | `services.control` | the About page's support cases: build and list a bundle, read one of its files, send a case, the cases sent with their replies, answer a case, check for replies ([SELF-LOGGING.md](SELF-LOGGING.md), "Sending a bundle" and "The conversation") |

The other pages use the endpoints they always did: `/api/users`,
`/api/roles`, `/api/sso/mapping`, `/api/sso/providers`, `/api/tokens`, `/api/sourcetypes`,
`/api/library`, `/api/datasources`, `/api/health/report`,
`/api/services/{name}/restart`.

## Steps through the helper

The Backups, Tune and Upgrade pages and the Cluster page run commands that need
root. Each is a `logline` command the CLI documents, and the page runs
nothing else: it names a step and its fields, the engine checks them and
asks the root helper (the `ops` action on its socket, as About's
bundle does), and the helper builds the
command's arguments from an allowlist (`internal/ops`), every value as
`--flag=value`, never through a shell, checking the fields again. A
secret (an S3 secret key, an SFTP password or key, a passphrase) goes
to a root-only file in the job's directory that the command reads
through its `*-file` flag and that is removed when it ends; it is in no
argument, record, audit line or answer.

The helper starts the command as a job: `logline ops-run` in a systemd
unit of its own, `logline-op-<id>`, so the engine, the helper or
ClickHouse may restart under it (a restore stops the engine, a tune
restarts everything) and it goes on. The job keeps the command's output
as it comes, its standard output apart when it prints JSON, and its end
under `/var/lib/logline/ops/<id>/` (root's, 0700; outside the engine's
data directory, which a restore replaces); the newest 50 are kept. The
page polls the job and shows the output word for word, refusals
included, and waits out a restart; **Recent steps** lists the page's
last jobs to follow again from another tab. A job whose unit stopped
without a result (the host rebooted) says so.

One step that changes the host runs at a time; a second is refused
naming the one running, while steps that only read run beside it. A
restore is refused unless a dry run of the same backup with the same
options passed within a day, and the backup's name typed on the page
confirms it. A change to a cluster node is refused unless its preview,
for the same node and address, passed within the hour, and the node's
name typed on the page confirms it ([CLUSTER.md](CLUSTER.md), "Removing
a node, draining it, changing its address"). An upgrade or a rollback is
refused unless its check, for the same version and with or without force,
passed on the host within the hour, and the version typed confirms it
([INSTALL.md](INSTALL.md), "Upgrading").

Those confirmations are the engine's to check, so the helper does not
rely on them alone: a restore, a passphrase replaced (`--replace`), a
node or a shard removed and an upgrade with force go first into the
helper's own log, `/var/log/logline/helper.log`, which the engine cannot
write, and doctor and the Health page show the last ten (HEALTH.md,
"The helper"). A target off the host (`s3`, `sftp`) is refused by the
helper at once while the host has no backup passphrase
([BACKUP.md](BACKUP.md), "Copies off the host"), and the restore step
never passes `--allow-unsealed` or `--allow-executable-config`, which are
root's on the host alone.

| Step | Command | Changes |
|---|---|---|
| `backup` | `logline backup [--no-clickhouse] [--full] [--local-only]` | yes |
| `backup-list-remote` | `logline backup list --remote --json` | |
| `backup-target-show`, `backup-target-test` | `logline backup target show --json`, `test` | |
| `backup-target-set` | `logline backup target set --type=... [the kind's fields] [--secret-key-file, --password-file or --key-file]` | yes |
| `backup-target-try` | the same with `--test`: every check `set` makes, in the nightly backup's sandbox too for a directory on the host, nothing stored | |
| `backup-seal` | `logline backup seal [name]` | yes |
| `backup-verify` | `logline backup verify [--remote] <name>` | |
| `backup-schedule` | `logline backup schedule HH:MM` | yes |
| `backup-target-none`, `backup-target-clear` | `logline backup target none`, `clear` | yes |
| `backup-passphrase-status` | `logline backup passphrase status` | |
| `backup-passphrase-generate`, `backup-passphrase-set` | `logline backup passphrase generate [--replace]`, `set --from=<file> [--replace]` | yes |
| `backup-keep` | `logline backup keep N` | yes |
| `restore-check`, `restore` | `logline restore --keep-system-config --dry-run [--from-remote] [--no-clickhouse] <name>`, then `--yes`: the events and the engine's data, never `/etc/logline` or the units ([BACKUP.md](BACKUP.md), "Two kinds of restore") | the restore |
| `tune-plan`, `tune` | `logline tune --dry-run --json [--profile=P]`, then `--yes` | the tune |
| `cluster-status`, `upgrade-check` | `logline cluster status`, `logline upgrade --check` | |
| `cluster-bundle` | `logline cluster bundle --for=IP --out=/root/join-<IP>.json [--shard=N, --new-shard or --ingest]` | yes |
| `rebalance-check`, `rebalance` | `logline cluster rebalance [--dry-run] [--host=H]` | the rebalance |
| `cluster-remove-check`, `cluster-remove` | `logline cluster remove NODE --dry-run --json`, then `--yes` | the removal |
| `cluster-drain-check`, `cluster-drain`, `cluster-undrain-check`, `cluster-undrain` | `logline cluster drain NODE` and `undrain NODE`, the same way | the drain |
| `cluster-set-address-check`, `cluster-set-address` | `logline cluster set-address NODE IP --dry-run --json`, then `--yes` | the change of address |
| `cluster-tls-status` | `logline cluster tls status --json` | |
| `cluster-tls-enable-check`, `cluster-tls-enable` | `logline cluster tls enable --dry-run --json`, then `--step=STEP --yes` (the preview's step, typed as the confirm) | the TLS step ([CLUSTER.md](CLUSTER.md), "Encrypting the cluster's own traffic") |
| `cluster-tls-disable-check`, `cluster-tls-disable` | `logline cluster tls disable --dry-run --json`, then `--step=STEP --yes` | the step back |
| `cluster-tls-rotate` | `logline cluster tls rotate --yes` | new certificates |
| `cluster-tls-bundle` | `logline cluster tls bundle --for=WITNESS` | a witness's certificate file |
| `upgrade-fetch` | `logline upgrade fetch [--version=V]` | stages a release |
| `upgrade-stage` | `logline upgrade stage --upload=ID [--version=V]` (an upload the engine kept, by its id) | stages a release |
| `upgrade-staged-check`, `upgrade` | `logline upgrade --staged=V --check --json [--force]`, then `--yes [--accept-license] [--force]` (`--accept-license` is ignored since 1.9.0) | the upgrade |
| `upgrade-rollback-check`, `upgrade-rollback` | `logline upgrade --rollback --check --json [--expect=V]`, then `--yes --expect=V` | the rollback |

The engine audits the start as `ops.start` (the step, its fields
without the secrets, the job and the command) and the job its end as
`ops.<step>` (the command, the exit status, the error line, the seconds,
with the request id of the start); the command's own audit events
(`backup.run`, `backup.target.set`, `backup.restore` and the rest) name
the same account, which the job hands the command as `LOGLINE_ACTOR`.
What the steps change is in the configuration history as the CLI's
changes are: the retention policy, which the Retention page saves
through the engine, is; the backup target, the passphrase, the nightly
count and the tuned files are host settings with secrets beside them
and are not, from the page or from the shell.

## How the pages look

The settings pages share one kit (`internal/server/ui/kit.js` and
`kit.css`), piloted on **Backups**: a header that says in a sentence or
two what the page is for and links its guide; a row of status tiles,
each with its state as a word and an icon (never colour alone) and the
one button that fixes what needs fixing; then a section per job, each
with a plain title, a one-line intro and a state chip. Options that are
not obvious carry an "i" tip that hover, keyboard focus and a tap open
and Escape closes; nothing needed to use a page lives only in a tip.
The controls are the browser's own (a select stays a `<select>`)
redrawn in the theme's colours, in both themes and down to a 375 px
phone, and the motion is a short fade that `prefers-reduced-motion`
turns off. The pages not on the kit yet already take its select,
focus ring and disabled look.

Pieces added to the kit for round 3 (each on `window.Logline`, beside
the ones listed at the top of `kit.js`):

- `icon(name, cls)`: line icons drawn with the text colour. Beside the
  first set there are `plug` (also `inputs`), `file`, `network`,
  `upload`, `download`, `table`, `database` (also `index`), `pulse`,
  `heart`, `shield`, `arrow-in`, `arrow-out`, `arrow-up`, `arrow-down`,
  `globe`, `route`, `search`, `play`, `pause`, `edit`, `trash`, `plus`,
  `copy`, `check`, `alert` (also `warning`), `clock`, `filter`,
  `sparkle`, `layers`, `list`, `grid`, `folder`, `tag`, `sliders`,
  `users`, `chat`, `mail`, `send` and `webhook`. An unknown name draws
  the info icon and warns once in the browser console.
- `section({...})` returns the section with `setStatus(status)`: swap
  its chip (a chip, `{state, text}` or nothing) after a save or a
  check without drawing the page again.
- `statusCard({..., action})`: the action is a button, or a plain text
  link with `action.kind: "link"` (an `href`, or an `onClick`); the same
  holds for callouts and empty states.
- Sections and status tiles rise in when a page is first shown; drawn
  again on the same page (a redraw after a save, a refresh) they keep
  still. A page is its hash without the query.
- `numberUnit({..., type: "text", placeholder})`: a text input with
  its unit, for a value that is not a plain number (`512M`, `8G`).
- `groupField(o)`: a field over a group of controls (checkboxes,
  chips); its label names the group.
- `chipField({values, placeholder, label, validate, onChange, addText,
  max})`: a list of removable chips with an add box, for allowlists,
  hosts and fields. Enter or Add takes the value; commas or new lines
  add several; `validate(value, list)` returns why one is refused.
  `.values` and `setValues(list)` read and replace the list.
- `timeline({..., byDay, row, sort})`: `byDay` puts the list under a
  heading a day (Today, Yesterday, the date) with each row's clock
  time; `row(item)` draws a page's own row; `sort: false` keeps the
  order given. Used by Configuration.
- `donut(parts, {total, label, size})`: parts of a whole as a ring with
  the total inside (parts are `{value, state, text, key}`). For a
  fleet's or a list's states; put a legend beside it.
- `bar(parts, {label})`: the same parts as one stacked bar with a
  legend, for a small space such as a status tile.
- `commandBox(text, {label})`: a command to copy and run on another
  machine, with Copy (it selects the line where the clipboard is
  refused).
- `howSteps(steps, {label})`: a numbered "how this works" strip of
  `{icon, title, text}` steps, side by side with arrows, stacked on a
  phone.
- `flow({nodes, links, label})`: a route drawn left to right, top to
  bottom on a phone: nodes `{icon, title, text, kind: accent | muted |
  ok, mono, grow}`, `links[i]` the words on the arrow after node i. Used
  by Outbound and proxy.
- `stepTimes(steps)`: a run's steps `{name, ok, ms, detail}`, each with
  its time as a bar against the slowest. Used by the outbound test.

## Not yet

- Writing the authentication policy from its page. Vector's API and
  metrics addresses stay fixed on loopback by design: the engine and
  `doctor` read them, nothing outside the host should
  ([OPERATIONS-TWO.md](decisions/OPERATIONS-TWO.md), decision 3).
