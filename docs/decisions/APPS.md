# Connectors and apps: decisions for review (#117)

Issue #117 asks for
inputs that poll cloud and SaaS APIs (AWS, GCP, Okta, GitHub and the
like), shipped as apps: a package with the connector, its sourcetypes,
dashboards and saved searches, browsed in the website's library
(logline-website#15),
installed from the Inputs page or `logline apps install`. This record
says how, and why. The operator's documentation is
[APPS.md](../APPS.md) and the Connectors section of
[INGESTION.md](../INGESTION.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Connectors are data, run by one engine | a connector is a declarative spec (requests, auth, pagination, records, checkpoint); one poller in the engine runs every connector; an app carries no code | proposed |
| 2 | Credentials go only to the hosts a connector names | each spec lists its hosts; every request, redirect and token exchange is checked against them, over HTTPS | proposed |
| 3 | A time window, committed on acknowledgement | each poll reads a window from the last committed time (less an overlap, up to a delay before now), page by page; a page's position and the window's end are committed only once the engine's pipeline has the events; record ids in the overlap are skipped | proposed |
| 4 | Connectors run on the leader, through the pipeline | one runner per connector input on the cluster's leader; events go through a loopback HEC input like the agents', with acknowledgements; the checkpoints are documents, so another engine takes over where the leader stopped | proposed |
| 5 | Secrets sealed, settings checked | a setting a spec marks secret is sealed with the master key, never in the configuration history or Vector's files; settings are checked against the spec's types | proposed |
| 6 | An app is one JSON document | a manifest plus the connectors, sourcetypes (the library's entry format, samples included), dashboards and saved searches it ships, up to 1 MiB, validated the same way on the engine and the website | proposed |
| 7 | Three sources, with trust stated | apps built into the engine; apps from the library on logline.cloud, signed by the site at download (publisher, whether official, and since #279 when its staff reviewed the version); a file from elsewhere, installed only when the operator says so, and marked unreviewed | proposed |
| 8 | Installed apps own what they bring | `apps.json` records each app and version and the objects it installed; an upgrade replaces what the operator did not change and reports what it kept; removal takes the app's objects away and refuses while its connector inputs exist | proposed |
| 9 | The engine's own apps first | Okta System Log, GitHub audit log, AWS CloudTrail and Google Cloud audit logs, written from public API documentation and tested against servers that answer as those APIs document | proposed |

## 1. Connectors are data, run by one engine

The choice was between connectors as code (a Go package per API, or a
plugin) and connectors as data (a spec the engine interprets). Code can
do anything, which is the problem: an app downloaded from a library
anyone can publish to would run inside the engine with its access to
every secret and every event. Plugins in Go are platform-bound and
fragile; scripting runtimes are a dependency the engine does not carry.

As data, a connector says what to ask and how to read the answer:

- **requests**: method, URL, query, headers and a JSON body, with
  placeholders for the input's settings and the time window;
- **auth**: a header or query parameter from a setting, HTTP basic,
  OAuth 2.0 client credentials, a Google service account (acting as a
  named user under domain-wide delegation when the API wants one), AWS
  Signature Version 4, or Duo's Admin API signature;
- **pagination**: none, a `Link: <...>; rel="next"` header, a named
  header holding the next page's URL, or a cursor read from the body
  and sent back in the query or the body;
- **records**: where the array of records is, each record's time and
  id, and which field is the raw event when it is not the record itself;
  or, when the answer lists documents, where each one's URL is, the
  records then read from the documents;
- **checkpoint**: the time window of decision 3.

That covers the APIs the issue names and most REST audit and log APIs.
An API that needs more gets a new spec feature in the engine, not code
in an app. The engine reads the spec strictly: unknown keys are refused,
so a spec written for a newer engine says so instead of half-working.

## 2. Credentials go only to the hosts a connector names

A declarative connector still holds the operator's credentials, and a
malicious one could send them elsewhere: a URL template that points at
another host, a redirect, a token URL. Each spec lists the hosts it
talks to (`*.okta.com`, `api.github.com`,
`cloudtrail.*.amazonaws.com`); every request the engine makes for it,
every redirect it follows, every pagination link and token endpoint, is
checked against that list before anything is sent, and only HTTPS is
spoken. The Inputs page shows the hosts before an app is installed and
before credentials are typed. A host setting the operator types (the
Okta domain) must match the list too.

## 3. A time window, committed on acknowledgement

Every audit API in scope can be asked for records between two times.
A poll reads the window from the last committed time, less an overlap
(records that arrive late), to now less a delay (the API's own delivery
lag: about fifteen minutes for CloudTrail's lookups), cut to a maximum
window so a long outage is caught up in pieces. Pages are read in turn;
after each page's events are acknowledged by the pipeline, the next
page's position is committed, so an engine stopped mid-window goes on
from the page it was on. When the last page is in, the window's end is
committed and the ids of the records inside the overlap are kept, so the
next window, which reads the overlap again, skips them. The result is
at least once with duplicates removed in normal running; a page
position the API no longer honours (an expired cursor) starts the
window again and the log says so.

The alternative, an API's own resume cursor, exists for some APIs and
not others; a window works for all of them and makes the overlap and
the delay, which are what lose events, explicit.

## 4. Connectors run on the leader, through the pipeline

On a cluster one engine leads (CLUSTER.md); the connectors run there,
as the URL lookups' fetches do, so an API is never polled twice. The
checkpoints are documents in the state store, which on a cluster is
ClickHouse, so when the lead moves the new leader goes on from the last
commit.

Events take the agents' path (D118-3): a loopback HEC input,
`logline-connectors`, made the first time a connector input is added,
and the engine's forwarder, which answers only once Vector has the
events on disk. Parsing stays in the pipeline: the connector names the
sourcetype, the app ships it. The events carry `connector` (the input's
id) as a field, which is how the Inputs page counts them.

## 5. Secrets sealed, settings checked

A spec declares its settings: name, title, type (`string`, `host`,
`secret`, `integer`, `choice`, `duration`, `json` for a service
account's key file), whether required, a default, an example. The engine
checks an input's settings against them. Secrets are sealed with the
master key (purpose `connector.secret`), as HEC tokens and SSO secrets
are; the configuration history and the support bundle leave them out,
and the API never answers them.

## 6. An app is one JSON document

The library on logline.cloud stores items as JSON of up to 1 MiB, and
both its validators and the engine's are JSON validators; an archive
format would need a second set of checks for paths, sizes and
compression on both sides for no gain. An app is therefore one JSON
document:

- a manifest: name, version, title, description, publisher, the
  services it connects to, the engine version it needs, docs;
- `connectors`: the specs of decision 1;
- `sourcetypes`: entries in the sourcetype library's format, with their
  samples and expected results, so `logline sourcetypes try` and the
  library's tests run them through Vector as any library entry;
- `dashboards` and `searches`: the dashboard and saved-search JSON the
  engine exports.

## 7. Three sources, with trust stated

- **Built in.** The engine's own apps (decision 9) are embedded in the
  binary, as the sourcetype library is, and install offline.
- **The library.** logline.cloud serves an app version as an envelope:
  the app, the publisher's name, whether the publisher is Carbon Hammer
  (official), the item's address, and an Ed25519 signature over all of
  it made with the key that signs licenses and leases, under a
  different prefix so one can never pass for the other. The engine
  verifies it with the keys it already trusts. The library is open to
  any signed-in account, so a signature proves where an app came from
  and who published it, not that it is good; the page says which, and
  the hosts of decision 2 are shown either way.

  Since the library reviews apps (logline-website#64, its DECISIONS.md
  entry 45; the engine's side is #279),
  it serves the versions its staff approved and nothing else, and the
  envelope of a reviewed version carries `reviewed` and `reviewer` (the
  word `staff`) as two more signed lines after `signed`. The engine
  verifies the nine-line text and the seven-line one of before, so a
  download from before review existed keeps installing and says so. The
  engine asks the library for no state: a submitted, declined or
  withdrawn version is a 404 like one that does not exist, and the
  signature is the proof of approval. The review travels with the app's
  source into `apps.json`, and the page and `logline apps list|show`
  print it in the same words: reviewed by staff on a date, published
  before review existed, built into the engine, or unreviewed.
- **A file.** An app from anywhere else installs only with
  `--unsigned` on the command line or a confirmation on the page that
  names the hosts it would talk to, and the page marks it **unreviewed**
  with its publisher's name for as long as it is installed: nobody
  looked at it but the operator.

## 8. Installed apps own what they bring

`apps.json` in the state store lists the installed apps: name, version,
source (built in, library and publisher, file), when and by whom, and
every object installed (sourcetype, dashboard, saved search, connector).
Installed objects are marked with the app's name. An upgrade installs
the new version's objects; one the operator changed since the install
is kept as it is and reported, as the sourcetype library's upgrades do.
Removing an app removes its objects and refuses while a connector input
uses one of its connectors. The engine checks the library for newer
versions of the apps that came from it when the Apps page is opened.

## 9. The engine's own apps first

Four apps prove the shape: the Okta System Log, the GitHub audit log,
AWS CloudTrail (through its lookup API) and Google Cloud's audit logs
(through the Logging API). Each is written from the vendor's public API
documentation, cited in the app, with sourcetypes whose samples are our
own and whose CIM mapping follows the library's. None of these services
has a free test account the engine can rely on, so each is tested
against a server that answers as the documentation says: its auth (AWS
signatures are checked against AWS's published example), pagination,
time filters and rate limits.

Four more followed under #280 (2026-11-16), the ones the library is to
be seeded with: Google Workspace, Cloudflare, Microsoft 365 and Duo.
The same rules held, and the services' APIs asked the connector model
for five small things rather than a new input kind: a Google service
account acting as an administrator (the Reports API wants domain-wide
delegation, so `auth.subject`); Duo's request signature (`auth.type`
`duo`, checked against Duo's published client vectors); a next page
named by a plain header (`pagination.type` `header`, Microsoft 365's
`NextPageUri`); an answer that lists documents to fetch instead of
records (`records.follow`, Microsoft 365's content blobs, fetched only
from the connector's hosts); and times written without a zone (the
`|datetime` filter for Microsoft's `startTime`, and a zone-less record
time read as UTC). Each was chosen over a vendor-specific input: all
four remain plain documents the library can carry. What each one
collects and does not: Google Workspace reads one application per
input, the operator choosing it, since every application is a separate
listing; Cloudflare reads the account audit log through its version 2
API with a cursor, not Logpull, which is Enterprise-only and not
JSON; Microsoft 365 reads one content type per input from the
commercial cloud only (the government clouds use other hosts and
scopes, which a document cannot template), and the subscription that
turns a content type on is the operator's one-time POST, documented in
the connector, since the engine's inputs only read; Duo reads the
authentication log and the activity log as two connectors of one app
(the administrator log they replace is deprecated), both into one
sourcetype that tells the two apart by their fields. None of the four
could be run against a tenant, so each ships saying "verified against
documentation only" in its description until a customer's run confirms
it, as the issue asked.
