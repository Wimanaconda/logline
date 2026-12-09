# Apps and connectors

Some of what people search is behind an API they have to poll: an
identity provider's sign-in log, a cloud's audit trail, a code host's
audit log. A **connector** polls one of those APIs with an account's
credentials and sends what it reads into the pipeline as events. An
**app** carries connectors together with the sourcetypes that parse
their events and the dashboards and saved searches that use them. Built
under #117; the
decisions are in [decisions/APPS.md](decisions/APPS.md).

## Apps

**Inputs, Apps** lists the installed apps and installs more from three
places:

- **Built in.** The engine carries its own apps (below) and installs
  them offline.
- **The library** on logline.cloud, searched from the page. A library
  app arrives signed by the site, which says who published it and
  whether it is official (published by the Logline maintainers). Since 16 November 2026 the
  library's staff review every app version before it is public, and the
  library lists and serves approved versions only: a version under
  review, declined or withdrawn never reaches an engine, so there is no
  state to filter on and the engine asks for none. Each entry says when
  staff reviewed it ("Reviewed by staff on ..."), or that it was
  published before review existed. Review says staff looked at what the
  app collects and the hosts it reaches; the operator still reads the
  hosts before installing.
- **A file**: a download from the library (signed, and installed as the
  library would install it, review state included), or an app document
  from anywhere else, which nobody reviewed and which installs only when
  the operator confirms it is not signed. Such an app carries an
  **unreviewed** mark on the page, with its publisher's name, for as
  long as it is installed.

Before anything is installed the page says what the app brings, where
it came from and who reviewed it, and every host its connectors talk
to. Installing needs `apps.write` (administrators). An installed app's
card says the same: reviewed by staff on a date, published before review
existed, built into the engine, or unreviewed, from a file.

What an app installs is the operator's to change. An **upgrade**
replaces what the operator did not change since the install, keeps what
they did (and says so), and removes what the new version no longer
ships, unless it was changed. An object of the same name that is not the
app's (a dashboard someone made, a sourcetype from the library) stops
the install before anything is written, unless it is identical to the
app's, when the app adopts it. A saved search an app brings starts with
its schedule off. **Remove** takes away what the app installed and the
operator did not change, and is refused while a connector input uses
one of its connectors.

```bash
logline apps list                      # with a REVIEW column: who looked at each app
logline apps show okta                 # one app: source, review, library item, hosts, what it installed
logline apps install okta              # a built-in app
logline apps install okta-1.2.0.json   # a library download
logline apps install mine.json --unsigned   # a file from elsewhere: unreviewed
logline apps remove okta
```

`list` and `show` print the review in the page's words: `reviewed by
staff on 2026-11-16`, `published before review existed`, `built into
the engine`, or `unreviewed: from a file, published by <name>`.

## Connector inputs

A connector input is an input of type **Connector**, added under
**Inputs, Connectors** once an app with a connector is installed. Its
form is the connector's settings: an account's domain, a token, a key
file, a region. A setting the connector marks secret is sealed with the
master key on disk, never shown again (an edit that leaves it empty
keeps it), never in the configuration history or Vector's files; the
input's card says which are set.

The engine runs every enabled connector input on the cluster's leader
(on one host, on that host), so an API is polled once. The first
connector input adds a loopback HEC input, `logline-connectors`, which
the next apply starts; the engine sends the connectors' events through
it and waits until Vector has them on disk, like the collection agents
([AGENT.md](AGENT.md)). Every event carries `connector` (the input's id)
as a field, and the card counts by it.

Each poll reads a time window:

- **Start**: the end of the last window less an overlap, for records an
  API delivers late. The first poll reads back as far as the connector
  says (an hour by default).
- **End**: now less the API's own delivery delay, cut to a maximum
  window, so a long outage is caught up in pieces.

Page by page, the position is committed once the page's events are in.
An engine stopped mid-window goes on from the page it was on, and the
lead moving to another engine goes on from the same place (the
checkpoints are documents in the state store, `connectors/<id>.json`).
Records read again in the overlap are skipped by their id. A refused
credential (401, 403) is retried every five minutes; a busy API (429,
5xx) is retried with its `Retry-After`; other failures back off up to
fifteen minutes. The card shows the state (polling, waiting, failed,
standby on an engine that does not lead), the last poll and how many
records it brought, how far the input has read, and the last error.
Deleting a connector input deletes its checkpoint.

## The engine's own apps

Eight apps ship with the engine and install offline, each written from
the vendor's public API documentation (linked in the app). Each brings
its library sourcetype, a dashboard and saved searches whose schedules
start off. All of them pull from the vendor's API; none of these
services pushes to a webhook the engine could take instead. The four
of #280 say "verified against documentation only" in their description
until a customer's run confirms them.

| App | Connector | What it needs | Sourcetype |
|---|---|---|---|
| `okta` | the System Log, `GET /api/v1/logs` with `since` and `until`, a minute behind now | the Okta domain and an API token of an account that may read the System Log | `okta:system` |
| `github` | an organization's or enterprise's audit log (GitHub Enterprise Cloud), a `created` range, `include=all` | the organization or enterprise, a token with `read:audit_log`; `api.<subdomain>.ghe.com` with data residency | `github:audit` |
| `aws-cloudtrail` | one region's management events through `LookupEvents`, fifteen minutes behind now; one input per region | the region and access keys allowed `cloudtrail:LookupEvents` (a session token for temporary ones) | `aws:cloudtrail` |
| `gcp-audit` | Cloud Audit Logs through Cloud Logging's `entries.list` for a project, folder or organization | the resource and a service account's JSON key with Logs Viewer (Private Logs Viewer for data access logs) | `gcp:audit` |
| `google-workspace` | the Reports API's `activities.list` for one application (login, admin, drive, token, ...), a `startTime`..`endTime` window with a long overlap for Google's late activities; one input per application | the administrator the service account acts as (domain-wide delegation, scope `admin.reports.audit.readonly`) and its JSON key | `google:workspace` |
| `cloudflare` | the account audit logs API (v2), `GET /accounts/{id}/logs/audit` with `since` and `before`, oldest first, by cursor | the account id and an API token with Account Settings: Read | `cloudflare:audit` |
| `microsoft-365` | the Management Activity API: the content listing for one content type in a window of at most a day, `NextPageUri` pages, each listed blob fetched for its records; one input per content type, the subscription started once by the operator | the tenant id, an app registration's client id and secret with `ActivityFeed.Read`; commercial cloud only | `m365:audit` |
| `duo` | the Admin API's authentication logs and activity logs (two connectors), `mintime`..`maxtime` in milliseconds, oldest first, by `next_offset`, three minutes behind now | the API hostname, integration key and secret key of an Admin API application with Grant read log | `duo:admin` |

An app that changes sourcetypes says so: apply the inputs afterwards so
Vector parses with them.

## Writing an app

An app is one JSON document of up to 1 MiB, read strictly (an unknown
key is an error, so a document for a newer engine says so):

```json
{
  "format": 1,
  "name": "acme",
  "version": "1.0.0",
  "title": "Acme",
  "description": "Acme's audit log: who signed in, who changed what.",
  "publisher": "Acme Inc.",
  "connects": ["acme"],
  "requires": "1.2.0",
  "docs": ["https://acme.example/docs/audit-api"],
  "connectors": [ ... ],
  "sourcetypes": [ ... ],
  "dashboards": [ ... ],
  "searches": [ ... ],
  "detections": [ "title: ...\nlogsource: ...\ndetection: ...\n" ]
}
```

- `sourcetypes` are entries in the sourcetype library's format
  (INGESTION.md, "The sourcetype library"), samples included, or the
  name of an entry the engine's library already has (`"aws:cloudtrail"`).
- `dashboards` are dashboards as the Dashboards page exports them,
  outside the built-ins' namespace.
- `searches` are saved searches as the API returns them, without
  webhooks.
- `detections` are Sigma rules, each the text of one rule (up to 500),
  for the Detections page ([DETECTIONS.md](DETECTIONS.md), "Rules in
  apps"); they arrive off, an upgrade keeps their settings, and each is
  owned under the id its title makes. An engine before 1.4 refuses the
  key, so such an app says `"requires": "1.4.0"`.

### A connector

```json
{
  "name": "audit",
  "title": "Audit log",
  "hosts": ["*.acme.example"],
  "settings": [
    {"name": "domain", "title": "Domain", "type": "host", "required": true, "example": "yourco.acme.example"},
    {"name": "token", "title": "API token", "type": "secret", "required": true}
  ],
  "auth": {"type": "header", "name": "Authorization", "value": "Bearer {{token}}"},
  "request": {
    "url": "https://{{domain}}/api/v1/audit",
    "query": {"since": "{{window.start}}", "until": "{{window.end}}", "limit": "1000"}
  },
  "pagination": {"type": "link"},
  "records": {"time": "published", "id": "uuid"},
  "window": {"start": "1h", "overlap": "1m", "delay": "0s", "max": "24h"},
  "interval": "60s",
  "requests_per_minute": 60,
  "event": {"sourcetype": "acme:audit", "source": "acme:{{domain}}", "host": "{{domain}}"}
}
```

- **hosts**: the only hosts the connector talks to: exact names, or
  `*.` and a domain; a `*` stands for one label. Every request, redirect,
  page link and token exchange is checked against them, and only HTTPS
  is spoken. A `host` setting must match them too. *Since 1.6.0*
  (#416) the
  outbound address policy also judges the address each host resolves
  to ([OUTBOUND.md](OUTBOUND.md), "The address policy"): never the cloud
  metadata address, link-local, loopback or this deployment's own
  ports, and a private address counted or refused as its mode says. A
  host that is an address (`10.20.0.5`, `192.168.*.10`) rather than a
  name installs only when the operator acknowledges the app's
  **internal endpoints** (`internal_endpoints` on the install; the page
  asks a second time, naming them); the installed app keeps the
  acknowledgement, and its connectors' calls are then exempt from the
  policy's loopback and private rules. An app installed before 1.6.0
  with such a host keeps loading.
- **settings**: `string`, `host`, `secret`, `integer`, `choice` (with
  `choices`), `duration` (`90s`, `15m`, `7d`), `json` (a key file;
  secret). A secret setting may be used in `auth` only.
- **Templates**: `{{name}}` is a setting; `{{window.start}}` and
  `{{window.end}}` are the window, RFC 3339 by default, or with a filter:
  `|unix` (epoch seconds, a number in a JSON body), `|unix_ms`, `|date`,
  `|datetime` (`2026-11-10T11:00:00`, UTC with no zone, for Microsoft
  365); `{{cursor}}` is the next page's cursor. A query value, header or body
  string that is one placeholder and comes out empty is left out.
- **auth** `type`:
  - `none`.
  - `header` or `query`: `name` and `value`.
  - `basic`: `username` and `password`.
  - `oauth2_client`: the client credentials grant, with `token_url`, `client_id`, `client_secret` and `scopes`.
  - `google_service_account`: `key`, the setting holding the key file, and `scopes`; `subject`, the user the account acts as under domain-wide delegation (a Workspace administrator for the Reports API).
  - `aws_sigv4`: Signature Version 4, with `region`, `service`, `access_key`, `secret_key` and an optional `session_token`.
  - `duo`: Duo's Admin API signature (version 5, HMAC-SHA512 over the date, method, host, path, parameters and body, sent as HTTP basic with the integration key), with `integration_key` and `secret_key`.
- **request**: `method` GET or POST, `url`, `query`, `headers`
  (not `Authorization`, `Host` or `Cookie`), and `body`, a JSON object
  for POST.
- **pagination** `type`: `none`; `link` (an RFC 8288 `Link` header with
  `rel="next"`); `header`, a response header holding the next page's
  URL (`header`, Microsoft 365's `NextPageUri`); `cursor`, where `next`
  is the path of the next page's token in the answer and `param` where
  it goes back, `in` the query or the body (a token that is an array of
  strings is sent joined with commas, as Duo's offsets are). A page URL
  must be on the connector's hosts. `max_pages` caps the pages of one
  window (1000).
- **records**: `path`, the dot path of the array of records ("" when
  the answer is the array); `time` and `time_format` (`rfc3339`, which
  also reads a time without a zone as UTC, `unix`, `unix_ms`); `id`;
  `raw`, a field holding the event as a string when it is not the record
  itself. `follow`, when set, says the answer lists documents rather
  than records: each entry of the array at `follow_path` ("" for the
  answer itself) holds at `follow` the URL of a document, fetched from
  the connector's hosts with the same credentials, whose records are
  read with `path`, `time` and `id` (Microsoft 365's content blobs).
  Every record of such a window is kept for the overlap's skip, since
  the documents are listed by their own time, not their records'.
- **window**: `start` (at most 30 days), `overlap`, `delay` (at most a
  day each), `max`.
- **interval**: 30 s to a day. **requests_per_minute**: 1 to 600.
- **event**: `sourcetype` (required), `source` and `host` templates.

### The library's envelope

A version downloaded from the library is a JSON envelope:

- `app`: the app's bytes as published;
- `meta`: `sha256`, `publisher`, `official`, `item`, `version` and
  `signed`, and on a version the library's staff approved, `reviewed`
  (RFC 3339, seconds, UTC) and `reviewer` (the word `staff`: a role,
  never a person);
- `signature`: Ed25519, in base64, over the text `logline-app-v1` and the
  meta's fields one a line, made with logline.cloud's issuer key and
  verified with the issuer keys the engine carries (`internal/signing`). The text has
  seven lines for a version published before review existed and nine for
  a reviewed one, `reviewed` and `reviewer` after `signed`; the engine
  verifies both, so an older download keeps installing, and a review can
  be neither added to an envelope nor taken from one. A `reviewer`
  without a `reviewed` time is refused, since nothing would sign it.

The library signs only what it serves, and it serves approved versions
only, so a valid signature is itself the proof that the version was
approved (or published before review existed, when the review fields are
absent); the engine records the review with the app's source and shows
it wherever the app is listed.

## API

| Endpoint | Capability | What |
|---|---|---|
| `GET /api/apps` | `inputs.read` | the installed apps (source with its review: `reviewed` and `reviewer` from the library's envelope; hosts, what they own, the inputs that use them) and the built-in ones |
| `GET /api/apps/library?q=&connects=` | `inputs.read` | the library's apps (logline.cloud, or `LOGLINE_APP_LIBRARY` / `serve --app-library` for a lab), through the engine, as the site answers: apps with an approved version only, each with `latest_version` (the latest approved), `state` (`approved`) and `reviewed` (RFC 3339, or null for one published before review existed) |
| `POST /api/apps/install` | `apps.write` | `{"builtin": name}`, `{"library": item, "version": n}` (an approved version; the library answers 404 for any other, as for one that does not exist) or `{"document": ..., "unsigned": bool}`, with `internal_endpoints` to acknowledge connector hosts that are addresses (else 400, kind `internal_endpoints`, with `address_hosts`); `dry_run` says what would be installed, its source and review, the hosts and the `address_hosts` |
| `DELETE /api/apps/{name}` | `apps.write` | remove an app |
| `GET /api/connectors/status` | `inputs.read` | each connector input's state, last poll, events and error |

Connector inputs are added, changed and deleted through the inputs
endpoints ([INGESTION.md](INGESTION.md)) with `type` `connector`,
`connector` (`app/name`), `settings` and `secrets`. Installs, upgrades
and removals are audited (`app.install`, `app.upgrade`, `app.remove`)
and committed to the configuration history with what they changed.
`apps.json` and `apps/<name>.json` in the state store hold the installed
apps ([STORE.md](STORE.md)).
