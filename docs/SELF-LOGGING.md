# Self-logging

The platform is data in itself. Its own logs are searched the same way as
anything else, in two indexes that ordinary searches leave alone:

| Index | What | Sourcetypes |
|---|---|---|
| `_internal` | the engine's and the helper's log, Vector's log, ClickHouse's server and error logs | `logline:engine`, `vector`, `clickhouse:server` |
| `_audit` | every login, search, search job, account, token and service-control action | `logline:audit` |
| `_alerts` | every alert that fired with the index action: the alert, its severity, the count, the message and the first rows ([ALERTS.md](ALERTS.md)) | `logline:alert` |

A search that names no index, or says `index=*`, skips them all (as in
Splunk). `index=_internal`, `index=_audit`, `index=_alerts` and `index=_*` reach them.

```
index=_internal sourcetype="logline:engine" status>=500 | table _time, request_id, path, duration_ms
index=_internal sourcetype="clickhouse:server" level=Error | stats count by component
index=_internal sourcetype=vector level=ERROR
index=_audit event=login action=failure | stats count by user, src
index=_audit event=search | stats avg(details.elapsed_ms) by actor
```

## The engine's log

The engine and the helper log one JSON object per line (`time`, `level`,
`msg`, then fields) to stdout, which systemd stores in the journal. On a
terminal the same logger prints `key=value` text instead; the format
follows `$JOURNAL_STREAM` and can be forced with `LOGLINE_LOG_FORMAT=json|text`.

Every HTTP request gets a 16-hex-digit **request id**, returned as the
`X-Request-Id` response header and logged on the request line:

```json
{"time":"2026-11-06T02:55:33.408Z","level":"INFO","msg":"request","request_id":"6967c97ab8cccf74",
 "method":"POST","path":"/api/search","status":200,"duration_ms":5.736,"bytes":2210,
 "ip":"127.0.0.1","user":"admin","via":"session"}
```

The audit line for the same action carries the same `request_id`, so
`index=_* request_id=6967c97ab8cccf74` shows the request and what it did.
Static assets are not logged. Responses of 500 and up log at `ERROR`.

A panic in a handler is caught: the response is a 500 with
`{"error":"internal error","kind":"panic","request_id":...}`, and the log
gets an `ERROR` line with `msg=panic`, the panic value and the stack.
The UI's banner copies a bug report or sends it to the maintainers
("Sending a bundle" below).
The HTTP server's own complaints (TLS handshake errors and the like) go
through the same logger at `WARN`.

The firewall ([FIREWALL.md](FIREWALL.md)) writes its refusals here:
`firewall: refused` at `WARN` (and `firewall: would refuse` at `INFO`
for a scope in monitor) with `scope`, `address`, `count` (the refusals
since the line before) and `node`. At most one line per scope and
address a minute and 100 lines a minute per engine; past that one line,
`firewall: refused N more addresses`, closes the minute, and the counts
in `index=_metrics` (`source=firewall`) have every refusal. A DNS name
in the rules that does not resolve, a trial nobody confirmed, a store
the rules cannot be read from and `LOGLINE_FIREWALL=off` are warnings.
A refused request also has its request line, with status 403.

The outbound allow-list ([OUTBOUND.md](OUTBOUND.md), "The allow-list")
writes its refusals here the same way: `egress: blocked` at `WARN` (and
`egress: would block` at `INFO` in monitor) with `purpose`, `host` and
`count`, at most one line per host a minute and 100 lines a minute per
engine, then `egress: blocked N more hosts` for the rest of the minute.
The feature that was refused logs its own error too, which names the
setting.

The outbound address policy ([OUTBOUND.md](OUTBOUND.md), "The address
policy") writes its own: `egress: refused by the address policy` at
`WARN` (and `egress: the address policy would refuse` at `INFO` for a
private address in the monitor mode) with `purpose`, `address` (with
the port for the own-port rule), `rule` and `count`, under the same
bounds.

A sender that names one of the platform's own indexes without being
allowed to ([INGESTION.md](INGESTION.md), "The platform's own indexes")
has the leader write, once an hour, one line per sender and index:
`ingest: a sender named a platform index it may not write; the events
went to its default index` at `WARN`, with `input`, `token` or `agent`,
`asked`, `index` and `count`.

## The audit log

`audit/audit.jsonl` under the engine's data directory is the record of
truth: the engine appends to it before anything reaches ClickHouse, so
entries survive a storage outage. A search line records the SPL, the
range, the limit, the result count, whether the cap was hit, the elapsed
time, the generated SQL, the commands that ran in the engine
(`residual`) and where the time went, stage by stage (`stages`; see
"Inspecting a search" below). See [AUTH.md](AUTH.md) for the event list.

## How it gets there

`logline install` adds four inputs (listed by `logline inputs list`,
disabled or removed like any other; a removed one is not re-added on a
re-run):

| Input | Type | Reads | Index, sourcetype |
|---|---|---|---|
| `self-engine` | journald | units `logline.service`, `logline-helper.service` | `_internal`, `logline:engine` |
| `self-vector` | journald | unit `logline-vector.service` | `_internal`, `vector` |
| `self-clickhouse` | file | `/var/log/logline/clickhouse/clickhouse-server*.log`, multiline on the timestamp | `_internal`, `clickhouse:server` |
| `self-audit` | file | `/var/lib/logline/engine/audit/audit.jsonl` | `_audit`, `logline:audit` |

For that to work the installer gives `logline-vector.service`
`SupplementaryGroups=systemd-journal` and `VECTOR_LOG_FORMAT=json`, makes
`/var/log/logline/clickhouse` and the audit directory setgid to
`logline-vector` so new files are group-readable, and keeps the rest of the
engine's state (users, sessions, tokens) out of Vector's reach.

Journald inputs keep the writer's identity as fields: `unit`, `process`,
`pid`, `priority`; `source` is the unit name. `--units a.service,b.service`
on `logline inputs add --type journald` limits any journald input to a set
of units.

The `vector` sourcetype parses Vector's JSON log lines and strips the
quotes Vector puts around field values. `clickhouse:server` extracts
`thread`, `query_id`, `level`, `component` and the first line of the
message; a stack trace stays in `_raw` because the input joins
continuation lines.

## How errors are reported

Every layer has one shape for a failure, so that whoever meets it (a
script, an operator at a terminal, a search over `_internal`) knows
where to look next and nothing is dropped on the way.

- **The API**: every handler answers a failure with the same JSON body,
  `{"error": "<what went wrong>", "kind": "<a short machine-readable
  name>", "request_id": "<the request's id>"}`, with the status code to
  match; the request line in the engine's log carries the same
  `request_id`, so `index=_internal request_id=<id>` is the server side
  of what the browser saw. A caught panic is the `kind=panic` case of
  the same shape, with the stack in the log; the web UI answers it with
  a banner under the header that names the request and its id and
  offers **Copy bug report**: the time, the request, its id, the engine
  and ClickHouse versions, the browser, and the `index=_internal` search
  and `journalctl` line that find the stack. Nothing from the page or
  the result goes into it. The kind is the handler's
  when it has a finer one (`parse`, `plan`, `query` for a search's
  stages, `busy` and `limit` for a limit, `vector` for Vector's own
  refusal, `csrf`, `login`, `must_change_password`), else the status
  code's: `invalid` (400, 422), `auth` (401), `forbidden` (403),
  `not_found` (404; an API path nothing answers gets it as JSON too),
  `conflict` (409), `limit` (413), `busy` (429), `unavailable` (503),
  `timeout` (504), `failure` (any other 5xx). A test asks for one of
  each and checks the shape.
- **The CLI**: a `logline` command that fails prints one line, `error:
  <what went wrong>`, on stderr and exits 1, or 2 for a mistake on the
  command line (an unknown command, a missing argument); nothing is
  half-printed and no stack is shown. A bug (a panic) is reported the
  same way, as `error: internal error: ...`; `logline --verbose` (or
  `-v`, anywhere on the line) adds the stack, and shows the steps of the
  commands that are quiet by default: what `doctor` and `storage` run
  and write, the `systemctl` line `service` runs, and debug-level
  logging from `serve` and `helper`. There is no log-level environment
  variable; the flag is the one switch.
- **The installer's log**: `logline install`, `backup`, `restore` and
  `storage add-disk|rebalance|remove-disk|add-tier|remove-tier` append to
  `/var/log/logline/install.log` under a header naming the run, with
  every command they ran and its exact arguments, a `== phase: <name>`
  line as each step begins (with how long the previous one took), and
  `== done in <duration>` or `== failed in <phase> after <duration>:
  <error>` last, so a failed run names the step it died in. The
  installer also leaves `install-summary.json` in the engine's data
  directory; on its next start the engine logs it as one `INFO` line,
  `msg=install`, with `command`, `version`, `outcome`, `duration_ms`,
  `phases` (and `previous_version` on an upgrade, `failed_phase` and
  `err` on a failure), and removes the marker, so
  `index=_internal sourcetype="logline:engine" msg=install` is the
  history of installs and upgrades on the host.
- **Vector**: `logline vector apply` and the Inputs page run `vector
  validate` on the rendered configuration and refuse it with Vector's
  own message before anything reaches the running Vector; what Vector
  says while running is in `index=_internal sourcetype=vector`, errors
  at `level=ERROR`. A configuration that validates can still fail to
  start: a source whose port something else listens on ends the Vector
  process about a second after the reload, and systemd restarts it into
  the same failure. So after the write both watch Vector's own
  `reloaded_total`, `reload_errors_total` and `uptime_seconds` for up
  to ten seconds: a reload it kept answering after for three seconds is
  "reloaded"; a moved error counter is "refused" (Vector rolled back
  and runs the old configuration); an exporter that stops answering
  after the write is "down". `logline vector apply` ends with "Vector
  reloaded the configuration" or fails naming the outcome and the ERROR
  lines from Vector's journal since the write, and the page says the
  same in the apply dialog and, until a later apply succeeds, in the
  banner at the top of the Inputs page.
  A refusal the page did not cause (an apply from the command line) is
  noticed the same way on the page's next load. Vector's own figures
  (events in and out of every component, drops, errors, buffers,
  reloads) are sampled into `index=_metrics source=vector` and
  `source=vector_component` ([HEALTH.md](HEALTH.md)).
- **ClickHouse**: its own server and error logs are in `index=_internal
  sourcetype="clickhouse:server"` (`level=Error`), and the counters it
  keeps in `system.errors` are sampled every ten seconds into
  `index=_metrics source=clickhouse_errors`, one event per counter that
  grew, with the name, the growth and ClickHouse's last message; the
  `clickhouse errors` check in `logline doctor` and on the Health page
  warns when an insert, merge or write failure (`TOO_MANY_PARTS`,
  `NOT_ENOUGH_SPACE`, `CANNOT_WRITE...`, `TABLE_IS_READ_ONLY`...) was
  counted in the last hour ([HEALTH.md](HEALTH.md)).
- **Summaries** ([SUMMARIES.md](SUMMARIES.md), "The search it keeps"):
  a summary made before 1.5.1 that is given its search with the macros
  expanded logs one `INFO` line, `msg="summaries: a summary made before
  its expanded search was kept now fills from its search with today's
  macros"`, with `summary`, `id`, `owner`, `expanded_query` and
  `indexes`; a fill refused because the expanded search names indexes
  outside the summary's logs a `WARN` line, `msg="summaries: a fill was
  refused and the summary paused: ..."`, with `summary`, `id`, `owner`,
  `indexes` (the summary's) and `outside` (the others), and the Health
  page's `summaries` check warns until the summary is rebuilt.
- **In the code**: an error is returned, or logged with enough context
  to find its cause, or dropped on purpose with a same-line comment
  saying why (`// best effort: ...`, `// cannot fail: ...`). A test,
  `internal/lint`, type-checks the whole module and fails on any call
  whose error goes into the blank identifier without such a comment,
  so the rule holds as code is added.

```
index=_internal sourcetype="logline:engine" msg=install | table _time, command, version, outcome, duration_ms
index=_internal sourcetype="logline:engine" level=ERROR | stats count by msg
index=_metrics source=clickhouse_errors | table _time, name, delta, last_error_message
```

## Inspecting a search

Every search response carries `stages`: where its time went, in order.
`parse` and `plan` (the engine's own work before the query), `clickhouse`
(the query, with the rows it returned before any cap), one `residual`
stage per command that ran in the engine after the query (the command
in `detail`, the rows it left), then `fields` (the field summary) and
`timeline` (the histogram's own query) when the request asked for them.
Each has `ms`; the stages with rows have `rows`. The search page shows
them under **Inspect**, below the result count, with the SQL that ran
and the in-engine commands after it, so "why was this slow" is one
click: a `clickhouse` stage of seconds is a query to narrow (a range,
an index, a term), a `residual` stage of seconds is a command to push
into SQL or a result to cut down first.

The same figures are on the search's audit line as `details.stages`, so
the slow searches of the last day are a search:

```spl
index=_audit event=search | spath output=stage path=details.stages{} | mvexpand stage | spath input=stage output=name path=name | spath input=stage output=detail path=detail | spath input=stage output=ms path=ms | where ms > 1000 | table _time, details.query, name, detail, ms
```

A slice of a job's result run in the engine (`POST
/api/v1/jobs/{id}/search`, [JOBS.md](JOBS.md)) has `residual` stages
only: it ran no query.

## The support bundle

```bash
sudo logline support-bundle                    # logline-support-<host>-<time>.tar.gz here
sudo logline support-bundle --out /tmp/b.tgz --since 6h
sudo logline support-bundle --parts logs,doctor   # leave the configuration and the stores out
sudo logline support-bundle --send --subject "Vector restarts" --message "every hour since Tuesday"   # as a support case, below
```

One `tar.gz` to attach to a bug report, mode 0600, with what a report
needs and nothing private. It has four **parts**, each one optional
(`--parts`, a comma list; the checkboxes on the About page):

| part | in the bundle | what |
|---|---|---|
| `doctor` | `doctor.json`, `facts.json`, `versions.json`, `backup-status.json`, `config-git-status.json` | doctor's report, the host facts (OS, RAM, CPUs, systemd, container), the installed versions, the last backup's and the configuration mirror's status |
| `doctor` | `clickhouse/parts.jsonl`, `errors.jsonl`, `merges.jsonl` | the tables' active parts, rows and bytes; ClickHouse's error counters; merges running now |
| `config` | `config/engine.env`, `config/install.json`, `config/engine.local.env` | the engine's environment and the installer's state, every password and token `REDACTED` (inside the ClickHouse DSN too; encrypted values are redacted like clear ones, a bundle travels) |
| `config` | `config/clickhouse/*.xml`, `config/cluster.json`, `config/units/*` | ClickHouse's configuration (the password hashes in `users.xml` and the cluster secrets redacted), the cluster membership, and the five units and the timer |
| `config` | `vector/vector.yaml` | the generated Vector configuration (it names secrets by reference, never by value) |
| `stores` | `engine/inputs.json`, `sourcetypes.json`, `roles.json`, `users.json`, `sso.json`, `dashboards.json`, `retention.json`, `searches.json`, `mail.json`, `lookups.json`, `agents.json`, `destinations.json`, ... | the engine's stores, the value under every secret key (`token`, `secret`, `password`, `password_hash`, `hash`, `client_secret`, `bind_password`, `private_key`, `key`, `url`, `routing_key`) `REDACTED` and the names kept, so a HEC input shows its tokens' names and not their secrets |
| `logs` | `journal/*.log` | the last hour (`--since`) of the engine's, the helper's, Vector's, ClickHouse's and the backup's journals |
| `logs` | `internal/events.jsonl` | the last hour of `index=_internal`, 2000 events at most, newest first |
| always | `bundle.json` | the manifest: every file with its size, the parts, the window, what was left out and could not be read, and the redaction line |

Never in a bundle, by design: the master key, Vector's `secrets.json`,
the sessions, the API tokens, the audit log and the search histories
(they hold what people searched for), and the TLS private keys.
`bundle.json` lists what is excluded and what could not be read, and
the command prints the same. Every part is read as a regular file and
never through a link that leads out of the engine's data directory (for
a part there) or out of the directory that holds it: a link, a FIFO or
a device in a part's place is listed as *not a regular file* and left
out, so whatever the engine's user can write cannot have root put
another file in a bundle. Run as root for the whole of it; as another
user it holds what it can read (doctor, the facts, the stores the user
may read) and says what it could not. `--root` makes a bundle of a
rehearsal install (no journals, no ClickHouse). A test installs into a
temporary root, makes a bundle, and fails on any file that carries the
ClickHouse password, the HEC token secret, an encrypted value or a
password hash. The code is `internal/support`; the CLI and the UI below
build through it.

## Sending a bundle

Logline's maintainers answer on logline.cloud. A bundle, a bug report or a
message goes to them as a **support case**, from the UI or the command
line, and nothing leaves the host unless a person clicks **Send** or
runs `--send`: there is no automatic report of any kind.

**From the UI.** Settings, **About** (the `services.control`
capability: administrators) has **Get help from the maintainers**, which
says in three steps how it works (write it here, send, read the reply
here: it lands in the inbox and in the case's conversation, below),
then asks what to send:

- **Diagnostics and a description**: the window for the logs (1 hour, 6 hours, 24
  hours, 7 days), a checkbox per part, a subject and a description.
  **Prepare** builds the bundle (the root helper builds it on an
  installed host, since the units and the journals are root's to read;
  the archive lands under `/var/lib/logline/engine/support-bundles/`, owned by
  the engine's user, mode 0600) and lists every file in it with its
  size; a file opens in a drawer, so you see exactly what goes out.
  Changing the window or the parts asks for another Prepare. **Send**
  uploads it from the host (the browser never holds the archive) with
  a progress bar. A prepared bundle that is not sent is removed after
  an hour.
- **A message**: a subject and a text, no bundle.

Either way, once sent the page shows the case id, a link to its
conversation and one to its page on logline.cloud, and says "We'll
answer here: you'll see replies in your inbox." It also shows the
case's **claim code** with the claim page: signing in there attaches
the case to your account on logline.cloud, to read it on the site too.
Below it:

- **Cases this host sent**: the cases with their subject, state, number
  of replies, the last word, the time and who sent them; a row opens
  the case's conversation (below), and **Check for replies** asks
  logline.cloud now. The states come from the conversation (below).

**Report a problem.** The top bar has **Report a problem** for the
accounts with `services.control` (the others do not see it, since they
may not send the host's logs). It asks for a subject and what happened,
with **Attach logs and diagnostics (recommended)** ticked: the last 24
hours and every part, redacted as above. Unticked, only the subject and
the text go, as a message. The dialog says what is sent, shows the
upload's progress and ends with the case id, "We'll answer here: you'll
see replies in your inbox." and **Open the conversation**. To choose the
parts and read every file first, use Settings, About.

**Report a bug.** The panic banner's **Copy bug report** has a
neighbour, **Send to the maintainers**: it opens a `bug` case with the
report's text and, when the checkbox is left ticked, a bundle with the
default parts and the last 24 hours. On the Health page a failing check
has **Report to the maintainers** with the check's name, message and
fix as the text.

**From the shell.** `sudo logline support-bundle --send` builds the
bundle (a temporary file, removed afterwards; `--out` keeps it) and
sends it, with `--subject`, `--message`, `--since` and `--parts`. It
prints the case id and its link (`sent case <ID>: <url>`) and the claim
code with the claim sentence, and records the case on the host, in the
same state document the UI uses: Settings, About lists it, and the
engine checks it for replies as for a case sent from the page. When it
cannot record the case it says so on stderr: the case is sent, and its
claim code is the way to follow it on logline.cloud. Without `--send`
the command writes the file and sends nothing, as it always did.

**What is sent.** A JSON request to
`https://logline.cloud/api/support/cases` with `kind` (`bundle`, `bug`
or `message`), `subject`, `text`, `version`, and for a bundle `parts` and
`bundle_bytes` (64 MiB at most; the engine refuses a larger one before
sending, so narrow the window or leave a part out). The answer is the
case id and its link and, for a bundle, a signed upload address valid
for fifteen minutes: the engine `PUT`s the archive there, then confirms
it with `POST .../cases/<id>/complete` carrying the size, the SHA-256
and the claim code, so only the opener can complete a case. Every
request carries `User-Agent: logline/<version>`. Nothing names the host:
no license and no host fingerprint are sent. The redactions are the
bundle's own, above: no secret is in it. The answer carries a **claim
code**, which proves this host opened the case and is shown with the
sentence "sign in at logline.cloud/account/support/claim to attach this
case to your account"; until someone does, the case is held
unattributed. The service keeps a bundle for
ninety days; the case and its replies stay on the account's support
page. A refusal from the service (a missing field, a bundle over the
cap, more than twenty cases from one account in a day, a storage
failure) is shown with the service's own message. When the case opened
but the upload or its confirmation failed, the page and the command say
so with the case's link: the case is open without a bundle, and a
second send attaches one.

Every action is audited: `support.prepare` (the window, the parts, the
file count and the size) and `support.send` (the case id, the kind,
the parts and the bytes), with the actor; never the subject or the
text, which live on the service. The engine keeps the sent list (ids,
links, subjects, kinds, times, claim codes) in its state store for the
About page.

`LOGLINE_SUPPORT_SERVER` (or `serve --support-server`,
`support-bundle --server`) points the engine at another endpoint; it
is for a test server,
since a case is of no use anywhere else.

| Method and path | Needs | Purpose |
|---|---|---|
| `POST /api/support/prepare` | `services.control` | `{"since": "24h", "parts": ["config", "stores", "logs", "doctor"]}`: build the bundle; `{token, manifest, expires}` |
| `GET /api/support/bundle/{token}/file?name=` | `services.control` | one text file of a prepared bundle, as it goes out |
| `POST /api/support/send` | `services.control` | `{"token": optional, "kind": "bundle"\|"bug"\|"message", "subject", "text"}`: open the case; `{id, url, claim}`; the service's refusal with its status (`400`, `413`, `429`) or `502` when it was not reached; `409` with `id` and `url` when the case opened but the bundle did not reach it |
| `GET /api/support/cases` | `services.control` | the cases this host sent with their state, `replies` and `updated_at`, and `conversation` (`checked_at`, `synced_at`, `poll_seconds`, `error`, `retry_at`) |
| `POST /api/support/cases/{id}/reply` | `services.control` | `{"text": "..."}`: a reply to the case under the account's name; `201` with `{reply, state}`; `404` for a case this host did not send; `409` for one it holds no claim code for (sent from another host, before a restore, or with a license before 1.9.0: it is answered on logline.cloud), or the service's `400`, `404` or `429` (with `Retry-After`), else `502` |
| `POST /api/support/sync` | `services.control` | Check for replies now; the cases as `GET /api/support/cases` has them; `429` with `Retry-After` within a minute of the last check, `409` when no case with a claim code was sent from this host |

## The conversation

A case is a conversation. The Logline team answers from their side; the
answer comes back to the host, and people answer it from the app.

**Where replies arrive.** Each new reply from the Logline team files an
inbox item of source `support` ([INBOX.md](INBOX.md), "Support
replies"): one item per case, each further reply a firing of it, with
the reply's first 300 characters as the message. The accounts with
`services.control` (and `inbox.read`) get a bell notice of kind
`support`, mailed and posted to a chat destination as the inbox
settings say. Replies the host itself sent file nothing.

**Reading and answering.** Settings, About, **Cases this host sent**,
opens a case at `#settings/about/case/<id>`: the thread oldest first
(the Logline team on the left, this host on the right, with names and
times), the case's state, its link on logline.cloud, a reply box and
**Check for replies**. The inbox item has **Open the conversation** and
a reply box of its own. A reply goes to the case under the signed-in
account's name; it reopens a closed case. The text is up to 20,000
characters.

**How often it checks.** While a case this host sent is not closed, the
engine asks logline.cloud for its thread every ten minutes (the
interval the service names, never under a minute), right after a case
is sent, and when someone clicks **Check for replies**, at most once a
minute. With no open case it asks nothing. On a cluster the timed check
runs on the leader; the threads are kept in one state document written
with a compare-and-set, so a reply is filed once however many engines
asked. A failed check is logged once and tried again at the next
interval; when the service answers `429`, nothing asks before its
`Retry-After`. The page shows the last check and its failure.

**What is sent.** `POST <server>/sync` carries the claim codes of the
cases this host sent, at most 50, and nothing that names the host; the
answer is the open
cases and those closed in the last 14 days, each with up to its newest
50 replies (`author` is `staff` or `account`, `name` a display name,
never an address). A reply is `POST <server>/<id>/replies` with the
text, the account's name and the claim code. Both go through the `support` purpose of
[OUTBOUND.md](OUTBOUND.md). The engine keeps the threads in the state
document `support/threads.json`, 100 cases at most; closed cases the
host did not send are dropped first.

A reply is audited as `support.reply` (the case and the reply's length,
never its text) and a check as `support.sync`.

## Checking it

`logline doctor` and the Health page have a `self-logging` check: ok when
`index=_internal` received something in the last 15 minutes (or Vector
started under five minutes ago), warn otherwise, with the journal command
to look at. Ingest volume by index on the Health page shows `_internal`
and `_audit` next to the data indexes.
