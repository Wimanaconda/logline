# Search jobs in the UI: decisions for review (#89)

Written for the owner with the pull request that puts the search page on
search jobs, adds progress and paged results, and builds the Jobs page.
Each decision says what was built, why, and what else was possible.
Numbered D89-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[JOBS.md](../JOBS.md) ("In the web UI") and [SEARCH.md](../SEARCH.md)
("Running a search").

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | The search page runs on jobs | every search is submitted as a job with `wait_s` 2 and followed; `POST /api/search` stays for scripts and the CLI | proposed |
| 2 | Progress from `system.processes` | read on demand by the engine's account for the running jobs asked about, in one query, best effort; nothing polled or stored | proposed |
| 3 | Pages behind the view, not streaming | the first 1,000 rows drawn at once, the rest fetched in pages of 2,000 with `brief=1`; the grid shows 2,000 at a time and sorts every loaded row | proposed |
| 4 | A new search cancels the last | the page follows one job; starting another cancels the previous while it runs | proposed |
| 5 | A job in the address bar | `job=<id>` beside the query, so a link opens the kept result without running it again | proposed |
| 6 | A job's search is history | a job with `history: true` is remembered in its owner's history as a synchronous search is | proposed |
| 7 | The Jobs page is a list, not a console | state, owner, query, range, timing or progress, rows, Cancel and Delete, refreshed while something runs | proposed |

## 1. The search page runs on jobs

**Built.** Search submits `POST /api/v1/jobs` with the same body the
synchronous endpoint took (`limit` 1000, `timeline`, `fields`,
`history`) plus `wait_s: 2` and `ttl_s: 600`, then follows the job with
`GET /api/v1/jobs/{id}?wait=2` until it is done, failed or cancelled.
A search that finishes within two seconds, which is most of them,
costs one request more than before (the results read). A failed job
shows the same error body the synchronous endpoint answered with, so
the position marker in the query and the limit messages work as they
did.

**Why.** A search over the concurrency caps was refused with 429 and
the page could only say "try again"; a job queues instead. A long
search gave the user nothing until it finished; a job can be asked how
far it has come and cancelled. The dashboards ran their base searches
as jobs already, so the engine had everything but the page.

**Else.** Keeping `POST /api/search` for short searches and switching
to a job for long ones was considered and dropped: the page cannot
know in advance which is which, and two code paths for one button is
how the two drift apart. `POST /api/search` stays for the CLI, scripts
that prefer it and tests, unchanged.

## 2. Progress from `system.processes`

**Built.** `GET /api/v1/jobs/{id}` on a running job, and the list,
carry `progress`: `read_rows`, `read_bytes`, `total_rows` (ClickHouse's
estimate, when it has one), `memory_bytes` and `elapsed_ms`, summed
over the job's query id and its subsearches' (`<id>-subN`) in one
`GROUP BY` over `system.processes`, run as the engine's own account
(the search account cannot see other sessions' processes) with a
three-second timeout. When the query cannot run or the job's query has
not reached ClickHouse yet, the job simply has no `progress`.

**Why.** ClickHouse keeps these counters for every running query and
answers in a millisecond; reading them when a client asks is cheaper
and simpler than a goroutine per job polling and storing them, and a
job nobody watches costs nothing. Best effort because progress is
decoration: a missing figure must never fail the request that asked
for the job.

**Else.** ClickHouse's `send_progress_in_http_headers` streams
progress on the search's own connection; the engine would have to
parse the headers off the response as it arrives and share them with
the request that asks. More code for the same numbers.

## 3. Pages behind the view, not streaming

**Built.** When the job is done the page reads
`results?offset=0&count=1000` and draws it, then fetches
`offset=N&count=2000&brief=1` until it holds `total` rows, appending
to the result in memory; the grid and the event list learn of each
page. `brief` leaves the field summary, the timeline, the stages and
the SQL out of a page; they came with the first. The grid draws 2,000
rows at a time with "Show more" in its footer and sorts over every row
loaded, replacing the old cap of 5,000 rows drawn and sorted.

**Why.** A result up to the rows cap (50,000 by default) is a few
megabytes of JSON; one request for it stalled the page until the last
byte arrived. Pages let the first rows show while the rest load, and
keep a result the user walks away from cheap. Drawing 2,000 table rows
at a time keeps the page responsive; sorting every loaded row is what
the user expects of a column header.

**Else.** Streaming the result (NDJSON, or a server-sent events feed)
as ClickHouse returns it is on the jobs "Not yet" list; it needs the
engine to stream from ClickHouse too, where today it holds the result
to run the in-process commands over it.

## 4. A new search cancels the last

**Built.** The page follows one job at a time. Submitting another
while the previous still queues or runs deletes the previous
(`DELETE /api/v1/jobs/{id}`, which kills its ClickHouse query); a
finished job is left for its TTL so its link keeps working.

**Why.** A user who retypes a slow query and presses Search again does
not want the first one to hold a slot under the caps and finish into
nothing.

**Else.** Letting both run and showing a list of the page's jobs was
considered; it is what the Jobs page is for.

## 5. A job in the address bar

**Built.** The hash carries `job=<id>` with `q`, `earliest` and
`latest` once a result shows. Opening such a link reads the job
instead of running the search, when the job is still kept; a job that
is gone answers 404 and the page says so (the query and range are
still in the box to run again). A new search drops `job` before it
runs. The Jobs page links to results through the same hash.

**Why.** A link that re-runs a search over a relative range shows
different rows a minute later; one that opens the kept result shows
what the sender saw. It also makes the Jobs page's "open" a link
rather than a form.

## 6. A job's search is history

**Built.** A job submitted with `history: true` records its search in
the owner's history when it finishes, with the same fields the
synchronous endpoint recorded (`recordHistoryFor`). The search page
asks for it; the dashboards, saved searches and scripts do not, as
before.

**Why.** The History tab lists what the account ran from the search
page; moving the page onto jobs must not empty it.

## 7. The Jobs page is a list, not a console

**Built.** `#jobs`, for anyone who can search: the account's jobs (an
admin's: every account's, as `GET /api/v1/jobs` already gives an
admin), with state, owner, query (a link to the results), range, when
submitted, how long it took or how far it has come, rows (and whether
the caps cut them), Cancel for a queued or running job, Delete for a
finished one, a filter box, and a refresh every two seconds while a job
is queued or running. The counts of queued and running jobs and kept
results head the list.

**Why.** The list answers the questions that come up: what is running,
why is my search waiting, what did I run an hour ago and can I see it
again. A job detail page with the inspect view DESIGN.md sketches
("inspect job") belongs with jobs that outlive the engine, when there
is a history to inspect; today a job is at most ten minutes of memory.

**Else.** Folding the list into Settings, Search limits (the running searches) was
considered; that page is for an admin killing queries, this one for
every searcher's own jobs.
