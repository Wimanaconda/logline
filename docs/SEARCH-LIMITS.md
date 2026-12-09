# Search limits

One bad search must not take the host down. Every search runs under limits
on time, memory, how much it reads and returns, and how many searches run
at once, enforced in two places that agree with each other:

- **ClickHouse** runs searches as a dedicated account, `logline_search`,
  whose settings profile bounds each query. Constraints pin those bounds,
  so no query can change them, not even one a planner bug produced.
- **The engine** caps how many searches run, cuts results that are too
  large and says so, gives up on a search a little after ClickHouse
  should have, and then kills the query in ClickHouse by its id.

The installer derives every limit from the host's RAM, in the same
function that sizes ClickHouse and Vector (DESIGN.md 8.1), and an admin
can override any of them.

## What bounds a search

Defaults per resource profile (`small` up to 6 GiB of RAM, `medium` up to
24 GiB, `large` above). The memory and thread figures follow the host;
the examples are for 4 GiB and 2 CPUs, 16 GiB and 8 CPUs, 64 GiB and 32
CPUs.

| Limit | Enforced by | small | medium | large | Variable |
|---|---|---|---|---|---|
| Time per search | ClickHouse `max_execution_time`; the engine 5% (at least 5 s) later | 2 min | 2 min | 2 min | `LOGLINE_SEARCH_TIMEOUT` (seconds) |
| Memory per search | ClickHouse `max_memory_usage`: a quarter of ClickHouse's memory, 512 MiB to 16 GiB | 563 MiB | 2 GiB | 8 GiB | `LOGLINE_SEARCH_MAX_MEMORY` (bytes) |
| Memory of every search together | ClickHouse `max_memory_usage_for_user` on the search account: half of ClickHouse's memory, never under one search's | 1.1 GiB | 4 GiB | 16 GiB | `LOGLINE_SEARCH_MAX_MEMORY_ALL` (bytes) |
| Threads per search | ClickHouse `max_threads`: half the cores, 1 to 16 | 1 | 4 | 16 | `LOGLINE_SEARCH_MAX_THREADS` |
| Rows read per search | ClickHouse `max_rows_to_read` | 1 billion | 5 billion | 20 billion | `LOGLINE_SEARCH_MAX_ROWS_TO_READ` |
| Bytes read per search | ClickHouse `max_bytes_to_read` (uncompressed) | 1 TiB | 4 TiB | 16 TiB | `LOGLINE_SEARCH_MAX_BYTES_TO_READ` |
| Searches running on the host | the engine | 3 | 8 | 16 | `LOGLINE_SEARCH_CONCURRENCY` |
| Searches running per account | the engine; a role may set its own | 2 | 3 | 4 | `LOGLINE_SEARCH_PER_USER` |
| Searches running per admin | the engine; a role may set its own | 3 | 6 | 8 | `LOGLINE_SEARCH_PER_ADMIN` |
| Raw events returned | the engine (`LIMIT` in the query); a role may set its own | 5,000 | 10,000 | 20,000 | `LOGLINE_MAX_EVENTS` |
| Rows in a results table | the engine | 50,000 | 100,000 | 200,000 | `LOGLINE_SEARCH_TABLE_ROWS` |
| Bytes in a result | the engine | 32 MiB | 64 MiB | 128 MiB | `LOGLINE_SEARCH_TABLE_BYTES` |
| Rows a subsearch returns | the engine; a role may set its own | 10,000 | 10,000 | 10,000 | `LOGLINE_SUBSEARCH_ROWS` |
| Time a subsearch may take | the engine; a role may set its own | 60 s | 60 s | 60 s | `LOGLINE_SUBSEARCH_TIMEOUT` (seconds) |
| Subsearches nested | the engine | 3 | 3 | 3 | `LOGLINE_SUBSEARCH_DEPTH` |
| Length of a search, its macros expanded | the engine, before it is parsed | 64 KiB | 64 KiB | 64 KiB | `LOGLINE_SEARCH_MAX_QUERY_BYTES` (bytes) |
| Nesting of a search | the parser | 128 levels | 128 levels | 128 levels | none |
| Buckets `timechart` fills in | the engine, when the search is planned and in the pivot | ClickHouse's `max_result_rows` (at least 100,001) | the same | the same | follows the result caps |

A search longer than its length limit once its macros are expanded is
refused before it is parsed, with "the search is N bytes long after
its macros are expanded, more than the 65536 a search may be" (kind
`parse`). Saved searches, dashboards and Sigma conversions hold at most
20,000 characters before their macros, so the bound only reaches a
search typed or sent through the API, or one whose macros grow it.

The nesting limit counts parentheses, `NOT`, unary minus, a function's
parentheses and `[subsearches]` together: a search nested more than 128
levels is refused with "the search nests more than 128 levels" (kind
`parse`). The parser and every walk over what it builds recurse once
or more per level, and a goroutine that runs out of stack ends the
engine rather than failing the search, so the limit holds wherever a
search is read: the parser, the planner, the SQL compiler and the
search's formatting. A chain of operators that bind alike (`a + b + c`,
`x=1 OR x=2 OR ...`) nests nothing however long it is.

`timechart` with `cont=true` (the default) fills in every bucket of the
range, in the query without a split and in the engine's pivot with one.
A fill of more buckets than ClickHouse's `max_result_rows` for the
search's caps (the buckets times the series in the pivot) is refused
with "timechart would draw N buckets; use a larger span or a shorter
range": `earliest=0` with `span=1s` asks for about 1.8 billion.
`cont=false` draws only the buckets that hold events.

ClickHouse's own result limits, `max_result_rows` (twice the larger of
the event and table-row caps, plus one) and `max_result_bytes` (four
times the byte cap), sit above the engine's and throw rather than cut. A
normal search never reaches them, because the engine asks for one row more
than its cap and cuts there; they are a backstop for a planner bug.
ClickHouse applies them to the final result only, not to the subqueries
every search compiles to, which was checked on ClickHouse 26.8.

The time limit does not grow with the host, since a bigger host finishes
the same search sooner. The read limits are backstops behind it, sized to
roughly what such a host scans in that time.

## The search account

`users.xml` (written by `logline install`) has two accounts, both
reachable from loopback only:

- `logline`: ingest, the schema, backups, health, and `KILL QUERY`.
- `logline_search`: searches only. It may `SELECT` from the `logline`
  database and read its dictionaries (`dictGet`) and nothing else,
  under the `logline_search` profile: `readonly=2`, the limits above,
  `result_overflow_mode`, `timeout_overflow_mode` and
  `read_overflow_mode` set to `throw`, and
  `cancel_http_readonly_queries_on_client_close=1`. On a cluster node
  it also holds `REMOTE`, which `cluster(view())` needs to read the
  shards ([CLUSTER.md](CLUSTER.md)); a single host has no cluster and
  no `REMOTE`.

What the search account cannot do, checked on ClickHouse 26.8 with the
installer's files and held by an integration test: the table functions
that reach out of ClickHouse or onto its disk (`url`, `file`, `s3`,
`executable`, `mysql`, `postgresql`, `jdbc`, `hdfs`, `input`) and
`remote()` or `remoteSecure()` to any address are refused, since they
need `CREATE TEMPORARY TABLE` or a source grant the account never
holds; `cluster()` reaches only the cluster `config.d/cluster.xml`
lists. ClickHouse 26.8 accepts a `REMOTE` grant limited to hosts but
never lets one satisfy `cluster()`, so on a cluster node the grant is
whole and `<remote_servers>` is what confines it. The system tables and
`information_schema` need a grant, which the account has none of
(`select_from_system_db_requires_grant` and
`select_from_information_schema_requires_grant` in `config.xml`): the
query log, which holds every account's searches, the accounts and the
running queries are closed to it. The tables every account may read
(`system.one`, `system.tables` and `system.columns` filtered to what it
may see, `system.functions`) stay open. The whole corpus runs as such
an account, on one host and through `cluster()`.

`readonly=2` allows reading and changing settings; `readonly=1` would also
refuse the `SETTINGS` clause `spath` compiles to and the output-format
settings the engine sends with every query. Every limit and overflow mode
has a `const` constraint, so a query that tries to change one, up or
down, fails with `SETTING_CONSTRAINT_VIOLATION`.

The engine reads the account from `LOGLINE_CH_SEARCH_USER` and
`LOGLINE_CH_SEARCH_PASSWORD` in `engine.env`, and `logline spl run` does
the same. Without them, as in development, searches run as the main
account without the profile, and the engine logs a warning at start.

## Cancellation

Every search has a ClickHouse `query_id`: the request id (the
`X-Request-Id` response header and the `request_id` in the logs), with
`-timeline` for the histogram's query. When the engine gives up on a
search, it runs `KILL QUERY WHERE query_id IN (...) SYNC` as the main
account, which waits until ClickHouse has stopped it. It gives up when:

- its time limit passes, a little after ClickHouse's (`504`, kind
  `timeout`);
- someone cancels it with `DELETE /api/searches/{id}` (`409`, kind
  `cancelled`);
- the client goes away (the browser tab closes, curl gives up); nobody
  reads the answer, and the request log shows `499`.

Without the kill, ClickHouse goes on running a query nobody will read:
on ClickHouse 26.8 a query whose client had given up was still running
two seconds later, with `cancel_http_readonly_queries_on_client_close`
set. `logline spl run` kills its query on Ctrl-C too.

## Concurrency

The engine counts running searches against the host's cap and the
account's: `PER_USER`, or `PER_ADMIN` for an admin, unless the account's
role sets its own (below). An API token's searches count against the
account that owns it. Over a cap the search is refused at once with
`429`, `Retry-After: 5` and kind `busy`, naming the cap:

```
HTTP/1.1 429 Too Many Requests
Retry-After: 5

{"cap":2,"error":"too many searches running for alice: 2 of 2; wait for one to finish or cancel it",
 "kind":"busy","retry_after_s":5,"running":2,"scope":"user"}
```

`scope` is `user` for the account's cap and `global` for the host's. The
web UI shows the message and when to retry.

| Method and path | Who | Purpose |
|---|---|---|
| `GET /api/searches` | any account, search tokens too | the searches running now (own; admins see everyone's) and the caps: `per_user`, `per_admin`, `concurrency`, `max_events` |
| `DELETE /api/searches/{id}` | any account, search tokens too | cancel a running search by its request id: own, or any for an admin; someone else's reads as 404 |

A refused search does not wait in a queue. A search job does: it takes
a slot under the same caps when one frees ([JOBS.md](JOBS.md)), and
while it runs it is one of the searches here. A freed slot goes to the
waiting job whose account runs the fewest searches now, its own and its
jobs alike, the oldest among equals: one account's hundred jobs do not
keep another's one waiting.

### Per role

A role can carry its own limits (Settings, Roles and SSO; `search_limits`
in `POST` and `PATCH /api/roles`, [AUTH.md](AUTH.md)): `concurrent`,
the searches its accounts may run at once in place of `PER_USER` or
`PER_ADMIN`; `jobs`, the search jobs each may hold in place of the
jobs-per-account cap; and `max_events`, the raw events one search
returns in place of `LOGLINE_MAX_EVENTS`, lower or higher. A limit
left blank keeps the engine's default. An account with several roles
gets the most generous value of each, and a change applies to its next
search. `GET /api/searches` reports the caller's resolved caps as
`mine`. The ClickHouse profile and the result caps still bound every
search.

### Per account

An account may carry its own limits, the same fields as a role's and
the quotas below (Settings, Users, the Edit button in the limits
column; `search_limits` in `PATCH /api/users/{name}`, which needs
`roles.write`, as an account's own index list does). Each one it sets
wins over its roles', lower or higher; the rest come from the roles.
`{}` goes back to the roles' throughout. No account sets its own.

## Quotas

Two limits count over the last hour rather than at one moment, on a
role or an account: `searches_per_hour`, the searches it may start, and
`rows_per_hour`, the rows ClickHouse may read for them. Neither is set
by default. An account with several roles gets the most generous
quota, so a role without one leaves the account without one.

Every query a search sends carries its account in ClickHouse's
`log_comment`, so `system.query_log` knows whose it was. Before a
search starts, and when a job is submitted, the engine sums the
account's last hour there (on a cluster across every node, with
`clusterAllReplicas`) and refuses one over a quota at once:

```
HTTP/1.1 429 Too Many Requests
Retry-After: 1260

{"error":"dana is over its quota of 60 searches an hour (60 in the last hour); room frees in 21m0s",
 "kind":"quota","limit":60,"quota":"searches_per_hour","retry_after_s":1260,"used":60}
```

A search counts once (its subsearches and timeline carry its query id
with a suffix); rows count every query's. The sums are kept ten seconds
per account and a search admitted in between is added to them, while
ClickHouse writes its query log every 7.5 seconds: a burst of searches
that each read a lot can pass the rows quota by those seconds' reads. A
job is checked when it is submitted, not again when it leaves the
queue. When ClickHouse cannot answer the sums, the search goes ahead
and the engine logs `quota not checked`: a quota shares the host
fairly, the search profile is what keeps it safe. `GET /api/searches`
reports an account's quotas and its use (`mine.used`).

### On the command line

`logline spl run` on the host searches ClickHouse directly, as the
search account, so the search profile bounds each of its queries as it
does the engine's. How many run at once is bounded by slots of their
own: as many as an admin may run in the engine (`PER_ADMIN`), lock
files under the data directory (`cli-slots/`). A search holds one while
it runs; with all held it says so on stderr and waits up to a minute
for one, then gives up with an error. A slot is the operating system's
lock and goes with the process, so a search killed with its terminal
frees it. The engine's searches and the command line's are counted
apart: they are different processes, and the engine's caps are its
own. `--token` searches through the engine and takes the engine's caps
instead.

## Results that are too large

A search returns at most the event cap for raw events, and for a results
table at most the table-row cap. Any result is also cut once what the
engine has read from ClickHouse passes the byte cap. A cut result says so:
`limited` is `true` and `limited_by` is `events`, `rows` or `bytes`. The
caps apply to the rows ClickHouse returns, before any in-process step such
as the `timechart` pivot; a results table an in-process command makes from
them is then capped at the table-row cap too.

## When ClickHouse stops a search

A search that goes past one of the profile's limits fails with kind
`limit` and the limit's name:

| `limit` | Status | Meaning |
|---|---|---|
| `time` | 504 | ran past `max_execution_time` |
| `memory` | 422 | needed more than `max_memory_usage` |
| `scan` | 422 | would read more than `max_rows_to_read` or `max_bytes_to_read`; narrow the time range or the index |
| `result` | 422 | returned more than `max_result_rows` or `max_result_bytes` |
| `setting` | 422 | tried to change a pinned limit |

## Changing the limits

`engine.env` is rewritten by every install and tune, and its search-limit
lines are the installer's (it keeps only the lines of variables it does
not write, [INSTALL.md](INSTALL.md), "Settings of your own"), so
overrides go in `/etc/logline/engine.local.env`. The installer writes that file once, with
every variable commented out and set to this host's derived value, and
never rewrites it. Uncomment and change a line, then:

```
sudo logline tune
```

`logline tune` runs only the installer's steps the limits feed: it sizes
the profile from the host's RAM, applies the overrides on top, writes
the result to `engine.env`, to the `logline_search` profile in
`users.xml` and to Vector's buffer, and restarts ClickHouse, Vector and
the engine; binaries, certificates and accounts are left alone. Both
sides always come from the same values. A value that is not a positive
whole number stops it, naming the file and the variable.

The profile is chosen from the RAM unless one was forced: `--profile`
at install or at tune (`small`, `medium`, `large`) is remembered for
later tunes and upgrades, and `--profile auto` goes back to the RAM.
`sudo logline tune --dry-run` (with `--profile` to try another, `--json`
for a script) prints every value the tune would write (the profile,
ClickHouse's memory limits and caches, its query and thread counts,
Vector's buffer, each search limit) beside what the host runs now,
marks the ones that change, names the overrides it keeps, and changes
nothing. After the host's RAM changes, `sudo logline tune` resizes everything;
`logline doctor`'s `tune` check warns when the RAM differs from what
the limits were sized for by more than a tenth.

The Search limits page (Settings) edits the same overrides: a field per
variable, grouped as time, memory and scanning, at once, and results,
each with its unit, a tip saying what it bounds and the value in effect;
blank for the derived value. Above them the page shows the searches
running against the cap and what one search may take. Saving sends them to
`PUT /api/settings/limits`, the engine hands them to the root helper,
which accepts only these variables as whole numbers above zero, writes
them into `engine.local.env` and runs `logline tune --yes` as a
transient systemd unit. The services restart, so searches running then
fail; the page waits for the engine to come back. The change is in the
audit log as `settings.limits`.

| Method and path | Needs | Purpose |
|---|---|---|
| `PUT /api/settings/limits` | `settings.write` | `{"overrides": {"LOGLINE_SEARCH_CONCURRENCY": "5", "LOGLINE_SEARCH_PER_USER": ""}}`: the variables to set, `""` to clear one; 202 once the helper has written them and scheduled the tune, 400 naming a variable that is not a limit or a value that is not a whole number above zero, 503 without the helper |

`GET /api/settings` lists the variables with the values in effect under
`limits.variables` and the overrides set under `limits.overrides`.

**From the UI.** Settings, **Tune** (the `operations.run` capability:
administrators) runs the tune itself through the root helper
([SETTINGS.md](SETTINGS.md), "Steps through the helper"). **What each
profile means here** draws the three profiles as bands of RAM with the
host's RAM marked (as resource protection measures it, then as the dry
run reads it), and for the profile chosen how it shares that RAM
(ClickHouse's limit, one query's) and what it allows (memory per
search, searches at once, events returned, Vector's buffer), from the
sizing above; overrides win over those figures. Then a profile to keep,
force or leave to the RAM, **Show what would change** (`logline tune
--dry-run --json`, drawn as a table with each changed value marked),
then **Tune now** (`logline tune --yes`), whose output the page
follows while ClickHouse, Vector and the engine restart under it. Both
are audited as `ops.tune-plan` and `ops.tune` with the account that ran
them. The overrides themselves are the Search limits page's.

`logline doctor` and the Health page show the limits in effect in the
`search limits` check, read from the engine's environment, and compare
them with what ClickHouse applies, read back as the search account. A
mismatch (say, after a hand edit of `engine.env`) is a warning, and
`sudo logline tune` fixes it. The `engine.env` check warns about such an
edit too: the next install, upgrade or tune replaces it.

## Budgets for other expensive endpoints

A few endpoints that are not searches still cost something each time
they run: a render, a query, a call out of the host or a build. Each
account may call each of them 10 times a minute, as a token bucket (a
call's worth comes back every six seconds, and up to ten can be saved
up); past that the call answers `429` with `{"kind":"busy"}`,
`retry_after_s` and `Retry-After` saying when the next one is free.
Each endpoint's budget is its own, and an API token's calls count
against its owner.

| Endpoint | What it runs |
|---|---|
| `GET /api/dashboards/{id}/export` | a PDF or SVG of a dashboard ([DASHBOARDS.md](DASHBOARDS.md)) |
| `GET /api/cases/{id}/export` | a case's export |
| `POST /api/saved/preview` | an alert's actions, as they would be sent ([ALERTS.md](ALERTS.md)) |
| `POST /api/destinations/preview`, `POST /api/destinations/test` | a destination's preview and its Test button |
| `POST /api/mail/test`, `POST /api/egress/test` | the mail server's and the outbound settings' Test buttons |
| `POST /api/sso/providers/{id}/test` | an identity provider's test ([AUTH.md](AUTH.md)) |
| `POST /api/intel/preview`, `POST /api/intel/allowlist/preview` | a threat intelligence feed's and allow-list's previews ([INTEL.md](INTEL.md)) |
| `POST /api/baselines/preview` | an Unusual activity alert's preview ([BASELINES.md](BASELINES.md)) |
| `POST /api/agent-downloads` | an agent package built for download ([AGENT.md](AGENT.md)) |

Searches are not on the list: their own caps and quotas, above, bound
them. `LOGLINE_REQUEST_BUDGET` in `/etc/logline/engine.env` sets another
number of calls a minute, and `off` (or `0`) turns the budgets off;
`systemctl restart logline` after a change.

## What is recorded

| Where | What |
|---|---|
| `index=_audit`, `event=search.rejected` | a search over a cap: `details.scope`, `details.running`, `details.cap`; over a quota: `details.reason` `quota`, `details.quota`, `details.used`, `details.limit` (`job.rejected` for a job) |
| `index=_audit`, `event=search` | every search, a job's too (`details.job`, [JOBS.md](JOBS.md)); one that stopped early has `details.stopped` (`timeout`, `cancelled`, `client_closed`) and `details.killed` (was it still running in ClickHouse); one ClickHouse stopped has `details.clickhouse_limit`; a cut result has `details.limited_by`; `details.query_id` is the ClickHouse query id |
| `index=_audit`, `event=search.cancel` | who cancelled whose search |
| `index=_internal`, `sourcetype="logline:engine"` | `search rejected`, `search stopped` (an error when `KILL QUERY` failed), `search stopped by a ClickHouse limit`, `search capped` |

```
index=_audit event=search.rejected | stats count by actor, details.scope
index=_audit event=search details.stopped=* | stats count by details.stopped, details.killed
index=_audit event=search details.clickhouse_limit=* | stats count by details.clickhouse_limit
index=_internal sourcetype="logline:engine" msg="search stopped" | table _time, request_id, reason, killed
```

The Health page shows the searches running now against the caps, with a
Cancel button for each ([HEALTH.md](HEALTH.md)).
