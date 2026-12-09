# Jobs round two: decisions for review (#134)

Written for the owner with the pull requests that build #134, the leftovers
of [JOBS.md](../JOBS.md)'s *Not yet* list: results that outlive the
engine, streaming a large result, and a jobs endpoint in the shape the
Splunk SDKs expect. Each decision says what was built, why, and what
else was possible. Numbered D134-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The first round's
decisions are in [JOBS-UI.md](JOBS-UI.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | A finished job is kept in ClickHouse | its record and its rows in two tables, in the cluster's shared database (replicated at one path, as the state table) or the events database on one host; any engine reads them; the rows expire with the job's TTL | built |
| 2 | A week of job history | the records stay seven days after a job ends, results or not: `GET /api/v1/jobs` and the Jobs page list them across restarts and engines | built |
| 3 | Large results are read from ClickHouse, a page or a stream at a time | a done job over 2,000 rows drops its rows from the engine's memory once they are kept; pages, CSV and a new NDJSON stream read them from ClickHouse; slicing loads them when asked | built |
| 4 | The Splunk-shaped endpoint is not built | the native jobs API is Logline's API | not planned |

## 1. A finished job is kept in ClickHouse

A job's result lived in the engine's memory: a restart lost it, and on
a cluster only the engine that ran it could read it. A job that ends
(done, failed or cancelled) now writes two things to ClickHouse: its
record (who, what, when, its state, the result's summary or its error,
the index list it ran with) and, for a done job, its rows, one JSON
line each in order. On a cluster they go to `logline_meta`, the
database the shared state lives in, as `ReplicatedMergeTree` tables at
the first shard's path, so every engine reads every job; on one host
to the events database, plain `MergeTree`. The engine creates them
when it starts. The rows carry the job's expiry and a TTL removes them
then, as the job's TTL removed them from memory.

The record keeps the column types the slicing needs (which columns
held times, which whole numbers), so a job read back from ClickHouse
can be searched with `POST /api/v1/jobs/{id}/search` as one held in
memory. The same checks hold: the owner and admins see a job, and the
index list it ran with must still be within the reader's.

Also possible: the state store's documents, which already replicate.
They are read whole and their names polled; a result of tens of
thousands of rows is not a document.

A queued or running job is still the engine's own: a restart cancels
it, and the cancellation is what the history records. A job deleted on
one engine is gone from ClickHouse at once; an engine that ran it keeps
its in-memory copy until the TTL, since asking ClickHouse on every read
of a held job would cost every dashboard refresh a query.

## 2. A week of job history

The record outlives the rows: seven days after the job ended, whether
its result was kept or not. `GET /api/v1/jobs` lists the account's jobs
(an admin's everyone's) from memory and from ClickHouse together,
newest first, the last 200; a job whose result expired says so. The
audit log stays the full history; this is the one with states and
summaries.

## 3. Large results are read from ClickHouse

Once a done job's rows are kept, an engine holding more than 2,000 of
them drops them from memory and keeps the summary. `GET .../results`
then reads the page asked for from ClickHouse (`LIMIT`/`OFFSET` on the
row number), `format=csv` and the new `format=ndjson` stream every row
from ClickHouse to the client as they arrive, flushed as they go, and
a slice loads the rows when it runs. A small result stays in memory as
well, for the dashboards that slice it many times a minute. The result
caps are unchanged: a job still holds at most what a search may return.

Also possible: jobs larger than the caps, written by ClickHouse
straight into the rows table (`INSERT ... SELECT`). That needs the
planner to say which searches run wholly in SQL and an order that
survives a parallel insert; it is a round of its own.

## 4. The Splunk-shaped endpoint is not built

The Splunk-shaped jobs endpoint is not planned: the native jobs API
([JOBS.md](../JOBS.md)) is Logline's API.
