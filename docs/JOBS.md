# Search jobs API

`POST /api/search` runs a search inside the request: the caller waits for
the answer, a search over a concurrency cap is refused with 429, and a
client that goes away kills the query. A search job is the other shape:
submit it, poll it or wait on it, read its result, cancel it. Jobs are
what scripts and other programs should use, and they live under
`/api/v1`, the versioned API the engine describes in OpenAPI 3.1 at
`GET /api/v1/openapi.json`. The unversioned `/api` endpoints are the web
UI's and may change with it.

## A job's life

```
POST /api/v1/jobs                      submit        -> 202, Location: /api/v1/jobs/{id}
GET  /api/v1/jobs/{id}?wait=10         poll or wait  -> state: queued | running | done | failed | cancelled
GET  /api/v1/jobs/{id}/results         read          -> the search response, paged, or CSV
POST /api/v1/jobs/{id}/search          slice         -> commands run over the result in the engine
POST /api/v1/jobs/{id}/share           share         -> a link to the result, kept a week
DELETE /api/v1/jobs/{id}/share         unshare
DELETE /api/v1/jobs/{id}               cancel, forget
```

A job is submitted with the same body as `POST /api/search` (`query`,
`earliest`, `latest`, `limit`, `tz`, `fields`, `timeline`) plus `ttl_s`,
how long to keep the result once it finishes, and `wait_s`, which makes
the submit wait up to that many seconds for the job to finish before
answering, so a short search needs one call:

```
curl -s -H "Authorization: Bearer ll_..." -H "Content-Type: application/json" \
  https://host/api/v1/jobs -d '{"query":"index=web | stats count by status","earliest":"-1h","wait_s":10}'
```

```json
{"job":{"id":"3fd50ce7b1406f4a","state":"done","user":"ci","via":"token",
 "query":"index=web | stats count by status","earliest":"-1h","latest":"now","limit":1000,
 "fields":false,"timeline":false,"ttl_s":600,
 "created":"2026-11-07T16:07:21Z","started":"2026-11-07T16:07:21Z","finished":"2026-11-07T16:07:21Z","expires":"2026-11-07T16:17:21Z",
 "queue_ahead":0,
 "result":{"events":false,"columns":["status","count"],"count":5,"limited":false,"elapsed_ms":41.2},
 "results":"/api/v1/jobs/3fd50ce7b1406f4a/results"}}
```

The answer is 200 when the job finished within `wait_s`, else 202 with
the job as it is.

**Reusing a result.** `reuse_s` (up to 3,600) says a result that old is
good enough: when the caller has a finished job with the same `query`,
`earliest`, `latest`, `tz` and `limit`, submitted at most that many
seconds ago, run over the indexes the caller would search now (a
token's own list included), and still held, the submit answers that job
with `"reused": true` and 200, and no search runs. Otherwise a job is
submitted as usual and kept at least `reuse_s`. A relative range is
compared as written, so a reused `-1h` ends up to `reuse_s` earlier than
a fresh one would; another account's job is never reused, whatever it
searched. The audit log has `job.reuse` with the job's id and age.
Dashboards ask for their base searches this way when a base sets a reuse
age ([DASHBOARDS.md](DASHBOARDS.md)). `GET /api/v1/jobs/{id}` returns the same document, and
`?wait=N` (at most 30 seconds) waits on it the same way. A job's `state`:

| State | Meaning |
|---|---|
| `queued` | waiting for a slot under the concurrency caps; `queue_ahead` is how many jobs wait ahead of it, every account's |
| `running` | its search is running; `started` is set |
| `done` | finished; `result` summarizes it and `results` is where the rows are |
| `failed` | the search failed; `error` is the body the synchronous search would have answered with, and the status it would have had |
| `cancelled` | cancelled while queued or running |

A running job carries `progress` when ClickHouse could be asked: the
rows and bytes its query has read so far, ClickHouse's estimate of the
rows it will read in all (`total_rows`, when it has one), the memory it
holds and how long it has run, summed over the search and its
subsearches from `system.processes`. It is best effort: a job whose
query has not reached ClickHouse yet, or an engine that cannot reach
it, has none. The search page shows it under the query box while a
search runs.

`GET /api/v1/jobs/{id}/results` returns the search response as
`POST /api/search` does (columns, rows, `sql`, `limited`, the histogram
and field summary when asked for), with `offset` and `count` paging the
rows (`count=0` means all from `offset` on) and `total` the whole
result's rows; `format=csv` returns a CSV file and `format=ndjson` one
JSON object a line: with `offset` or `count` that page, as 1.1.0's CSV
did, and with neither every row, streamed and flushed as they go (see
"Kept in ClickHouse"); and
`brief=1` leaves the field summary, the timeline, the stages and the
SQL out of a page, for the later pages of a result whose first page
was already read. Before the
job is done it answers 409 with the state (`queued`, `running`,
`cancelled`) and the job; a failed job's results answer with its own
error, status and body.

`DELETE /api/v1/jobs/{id}` drops a queued job, cancels a running one's
search (its ClickHouse query is killed) and forgets a finished one's
result, kept copy included. `GET /api/v1/jobs` lists the caller's jobs
newest first, this engine's and the kept ones, and the counts of queued,
running and kept jobs on this engine; an admin's list has every
account's. A job is visible to the account that submitted it and
to admins (the `searches.admin` capability), and, once it is shared, to
every signed-in account that may search (see "Sharing a result");
anyone else's reads as 404, so ids do not leak.

A job searches the indexes its owner may read when it runs, not when it
was submitted ([AUTH.md](AUTH.md), "Index access"). Its result keeps the
index list it ran with, and reading the job (whose status carries the
result's count and columns), reading the result or searching it later
answers 403 when that list is no longer within the reader's indexes, so
narrowing an account's access also closes the results it already holds;
submit the search again. The job list still shows such a job, without
its result summary. "Within" is the conservative check of AUTH.md
("Nobody grants more than they hold"): the reader's list must hold each
pattern the job ran with verbatim, or `*` (`_*`) for its kind, so an
account moved from `web` to `w*` also has to submit the search again.
A shared job is the exception: while it is shared, its result is open
to every account that may search, its owner's included, whatever their
index access, and to the API tokens whose `shared_results` allows it
("Sharing a result"). When the job read an index that some enabled
account that may search cannot, sharing answers a `warning` ("readers
outside these indexes will see the rows", with how many), which the
search page shows after the link is copied.

## Kept in ClickHouse

A job that ends (done, failed or cancelled) is written to ClickHouse: its
record (who submitted what, when, its state, the result's summary or its
error, the index list it ran with) and, for a done job, its rows, one
JSON object each, in order. So a job outlives the engine and every
engine of a cluster reads it: `GET /api/v1/jobs/{id}`, its results, a
slice and a delete work on any engine, the Jobs page and
`GET /api/v1/jobs` list it after a restart, and the view says
`"kept": true` when a job is read from there. The same checks hold as
for a job in memory: its owner and admins see it, and the index list it
ran with must still be within the reader's.

On one host the tables are in the events database (`job_rows`, `jobs`);
on a cluster in `logline_meta`, replicated at one path for the whole
cluster, as the shared state is ([STORE.md](STORE.md)). The engine makes
them when it starts. A done job's rows carry its expiry and a TTL drops
them then; the record stays seven days after the job ended (or until
its share ends, when that is later), so the list is a week of history,
and a done job whose rows are gone shows
`"result_expired": true` and answers its results with 410. A job still
queued or running is the engine's own: a restart cancels it, and the
history records the cancellation when the engine had time to.

**Large results.** Once a done job's rows are kept, an engine holding
more than 2,000 of them lets go of its copy and keeps the summary: a
page is read from ClickHouse by row number, `format=csv` and
`format=ndjson` without `offset` or `count` stream every row from ClickHouse to the client as it
arrives, and a slice loads the rows when it runs. A smaller result
stays in memory as well, for the dashboards that slice it many times a
minute. The result caps are unchanged: a job holds at most what a
search may return ([SEARCH-LIMITS.md](SEARCH-LIMITS.md)).

```
curl -s -H "Authorization: Bearer ll_..." "https://host/api/v1/jobs/3fd50ce7b1406f4a/results?format=ndjson" > result.ndjson
```

A job deleted on one engine is forgotten in ClickHouse at once; another
engine that ran it and still holds it in memory keeps that copy until
its TTL ends.

## Sharing a result

A done job can be shared by link: the link opens the search page with
the job's query, range and rows, without running the search again.

```
curl -s -X POST -H "Authorization: Bearer ll_..." https://host/api/v1/jobs/3fd50ce7b1406f4a/share
```

```json
{"job":{"id":"3fd50ce7b1406f4a","state":"done","user":"ci", "...": "...",
 "expires":"2026-11-25T16:07:30Z",
 "shared":true,"shared_by":"ci","shared_at":"2026-11-18T16:07:30Z","shared_until":"2026-11-25T16:07:30Z"},
 "link":"https://host/#earliest=-1h&job=3fd50ce7b1406f4a&latest=now&q=index%3Dweb+..."}
```

- **Who shares.** The job's owner, or an admin; the sharer must still
  read the result (its index list within theirs). A job that is not
  done answers 409, one whose result expired 410.
- **Who opens it.** Every signed-in account that may search (a
  session, or an API token scoped to search) reads the job, its results
  (paged, CSV, NDJSON) and slices of them as its owner does, whatever
  its index access: someone who cannot search the indexes the rows came
  from reads them all the same. An API token reads it only when its
  `shared_results` allows it: by default a token without an index list
  does and one with an index list does not; one that does not reads
  the job only as it would were it not shared, and otherwise as 404
  ([AUTH.md](AUTH.md), "API tokens"). Sharing is showing those rows to
  everyone signed in; share only what they may see. Nobody signed out
  reads it, and a job that is not shared, or no longer is, reads 404
  for anyone but its owner and the admins. It is not listed on the
  readers' Jobs pages, and they cannot delete, share or unshare it.
  Each read by another account is audited (`job.open_shared`).
- **Slices and Run again.** A slice (`POST /api/v1/jobs/{id}/search`)
  runs over the job's stored rows alone, in the engine: the commands
  that would read anything else (subsearches, `join`, `append`,
  `lookup`, `iplocation`, `ioc`) are refused there, so a reader reaches
  no event outside the result. Searching again (the search page's Run
  again, or submitting the query) is a new job of the reader's, run
  with the reader's own index access: it finds nothing in an index the
  reader may not search, so it may show fewer rows than the shared
  result, or none.
- **How long.** Sharing keeps the job's rows and record seven days from
  the share, and the job's `expires` says so (`shared_until`). Sharing a
  shared job again renews the week from then. The share lives in the
  job's record in ClickHouse, so it survives restarts and works on
  every engine of a cluster.
- **Unsharing.** `DELETE /api/v1/jobs/{id}/share` ends the share and
  puts the job's own lifetime back: the link stops opening it for
  others, and a result older than its own `ttl_s` reads as expired
  (410) from then on. Unsharing a job that is not shared answers 200
  with `was_shared` false. Deleting a shared job forgets it and its
  link with it.
- **Bounds.** An account shares at most 20 jobs at once, and at most
  512 MiB of their rows (counted as the JSON they are kept as); a share
  over either answers 409, `kind` `share_cap`, with the counts and what
  to do:

```json
{"error":"ci shares 20 of 20 jobs; unshare one on the Jobs page first","kind":"share_cap",
 "shared":20,"cap":20,"bytes":73400320,"adding":1048576,"max_bytes":536870912}
```

How it is kept: the kept rows' expiry is written into their parts, and
changing it in place would be a mutation that rewrites every part that
holds them. A share instead copies the job's rows, inside ClickHouse
(`INSERT ... SELECT` by the primary key, one new part), into a third
table, `job_rows_shared`, with the share's end as their expiry, and
reads a shared job's rows from there. The record table's TTL is the
later of seven days after the job ended and the record's expiry, so a
record written with the share's end lives as long. On a cluster both
are replicated in `logline_meta` like the other two. Sharing needs the
jobs kept in ClickHouse; an engine without them answers 503.

## Searching a result

`POST /api/v1/jobs/{id}/search` runs a pipeline of commands over a done
job's result in the engine, without another ClickHouse query: the job's
rows are the input, and the answer is a search response (`columns`,
`rows`, `count`, `limited`, `residual`, the `stages` of the commands as
they ran, and the range and `sql` of the job's own search). The body is
the commands, starting with a pipe:

```
curl -s -H "Authorization: Bearer ll_..." -H "Content-Type: application/json" \
  https://host/api/v1/jobs/3fd50ce7b1406f4a/search -d '{"query":"| where count > 10 | stats sum(count) AS total"}'
```

Every command with an in-process form is allowed
([COMPATIBILITY.md](COMPATIBILITY.md), "In-process execution"); one
without answers 400 (`kind` `plan`), a query that does not parse 400
(`kind` `parse`), and a job that is not done answers as its results
would. The job's own result is unchanged, so one job can be sliced many
times: this is how a dashboard runs a base search once and gives each
panel its own view of it ([DASHBOARDS.md](DASHBOARDS.md)).

A slice sees what the job's caps let through. A result that ends in a
transforming command (`stats`, `timechart`) is complete; raw events are
at most `limit` of them, newest first, and when `limited` is true a
slice aggregates only those. The engine's rows cap applies to a slice's
output as it does to a search's.

## Queueing and limits

A job runs under the same caps as a request's search
([SEARCH-LIMITS.md](SEARCH-LIMITS.md)): the host's concurrency cap and
the account's own (its role's, when the role sets one). Where a request
over a cap is refused, a job waits.
When a slot frees it goes to the waiting job whose account runs the
fewest searches now, the oldest among equals; one whose account's cap
is full is passed over and tried again when a slot frees, so one
account's backlog does not hold the others up. An account over an
hourly quota is refused at submission with 429, kind `quota`
([SEARCH-LIMITS.md](SEARCH-LIMITS.md), "Quotas"). A running job is a running search: it
shows in `GET /api/searches` and on the Health page, its query id is the
job id, and `DELETE /api/searches/{id}` cancels it as it would any
search. It runs as the account that submitted it, with that account's
event, row and byte caps, and the search profile's limits apply to its
query.

A finished job keeps its result for `ttl_s` seconds (default 600, at
most 3600) and is then dropped; results are bounded by the result caps,
so a job never holds more than a request could return, and a large one
is read from ClickHouse rather than held in memory (see "Kept in
ClickHouse"). An account holds at most 50 jobs at once in any state:
over that, its oldest finished jobs are dropped to make room, and when
every held job is still queued or running the submit is refused:

```
HTTP/1.1 429 Too Many Requests
Retry-After: 5

{"cap":50,"error":"too many search jobs for ci: 50 of 50 queued or running; wait for one to finish, or cancel or delete one",
 "held":50,"kind":"busy","queue_scope":"user","retry_after_s":5,"scope":"queue"}
```

The host holds at most 1,000 jobs in all, the same way (`queue_scope`
`global`). On shutdown every queued and running job is cancelled and
its query killed; finished jobs are kept in ClickHouse and read back
after the restart.

## Authentication and audit

Every endpoint takes a session or an API token, search-scoped tokens
included; a session must send `X-Logline-Client` on the submit and the
delete, as on every state-changing request ([AUTH.md](AUTH.md)). A
readonly account may run jobs, as it may search.

| Where | What |
|---|---|
| `index=_audit`, `event=job.create` | who submitted what: `target` is the job id, `details` the query, range, limit and `ttl_s` |
| `index=_audit`, `event=search` | the job's search as it ran: the same line a request's search writes, with `details.job` and `details.query_id` the job id, under the request id of the submit |
| `index=_audit`, `event=search`, `details.in_process=true` | a slice of a job's result: `details.job` the job id, `details.query` the commands, `details.residual` the steps as they ran, `details.count` and `details.elapsed_ms` (a job's own search has `details.stages` like any search; see [SELF-LOGGING.md](SELF-LOGGING.md), "Inspecting a search") |
| `index=_audit`, `event=job.cancel` | a queued or running job deleted; `details.state` is what it was |
| `index=_audit`, `event=job.delete` | a finished job deleted |
| `index=_audit`, `event=job.rejected` | a submit refused because the account or the host held its cap of jobs |
| `index=_audit`, `event=job.share` | a job shared, or its share renewed: `details.owner`, `details.query`, `details.until`, `details.rows`, `details.bytes`, `details.renewed`; refused over a cap with `ok=false` and the counts |
| `index=_audit`, `event=job.unshare` | a share ended: `details.shared_by`, `details.until` it would have lasted |
| `index=_audit`, `event=job.open_shared` | another account opened a shared job: `actor` is the reader, `details.owner` and `details.shared_by` |

```
index=_audit event=search details.job=* | stats avg(details.elapsed_ms), count by actor
```

## In the web UI

The search page runs every search as a job ([SEARCH.md](SEARCH.md),
"Running a search"): it submits with `wait_s` of two seconds and
`history: true`, so a short search answers in one call and a job's
search is remembered in its owner's history as a synchronous search is;
while the job queues or runs the page shows its place in the queue or
its progress with a Cancel button, and when it is done the page reads
the first thousand rows, draws them, and fetches the rest in pages of
two thousand with `brief=1` behind the view. A new search cancels the
job the page was following if it still runs. The address bar carries
`job=<id>` with the query, so a link to a result opens the job's rows
without running the search again while the job is kept. Share beside a
done job's result asks first (anyone signed in who may search will read
these rows, including people who cannot search the indexes they came
from, until it is unshared or the week ends), then shares it and copies
the link (see "Sharing a result"); then Copy link and Unshare. A shared
job opens with a banner over its result: a shared result, whose search
it was and who shared it, when it ran and until when it is kept, with
Run again to search afresh, which uses the reader's own access and may
show fewer results, or none.

The Jobs page (the Jobs link, anyone who can search) lists the account's
jobs, an admin's everyone's, with their state, submitter, query, range,
when they were submitted, how long they took or how far they have come,
and how many rows they returned; it refreshes every two seconds while
one is queued or running. A query opens the job's results on the search
page; Cancel stops a queued or running job and forgets it, Delete
forgets a finished one. A shared job has a badge, and the "kept until"
column says when each finished job's result goes (a shared one's is its
share's end); Share, Copy link and Unshare sit beside Delete. Every account's jobs also show as counts beside the running
searches under Settings, Search limits.

## Not yet

- A queue that outlives the engine: queued and running jobs are still
  cancelled by a restart.
- Results larger than the result caps, written by ClickHouse straight
  into the kept rows (`INSERT ... SELECT`).
