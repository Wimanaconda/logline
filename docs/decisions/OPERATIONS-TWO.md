# Operations leftovers: decisions for review (#135)

Written for the owner with the pull requests that build #135, the leftovers
of the *Not yet* lists of [SEARCH-LIMITS.md](../SEARCH-LIMITS.md),
[SETTINGS.md](../SETTINGS.md), [BENCH.md](../BENCH.md) and
[SELF-LOGGING.md](../SELF-LOGGING.md): `logline tune`, limits per account
and over time, fair sharing of the queue, the CLI's own searches,
Settings pages that write, and what `index=_metrics` still lacked. Each
decision says what was built, why, and what else was possible.
Numbered D135-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | `logline tune` re-runs only what the RAM decides | the installer's configuration steps and the restarts, with the host's recorded choices; `doctor` warns when the RAM moved since | built |
| 2 | The Search limits page writes through the helper | the overrides go to `engine.local.env` by the root helper, which then runs `logline tune` as a transient unit | built |
| 3 | Vector's addresses stay fixed on loopback | the page shows them; not written | built |
| 4 | Limits per account, beside the role's | an account's own `search_limits` win over its roles' | built |
| 5 | Quotas over an hour, counted by ClickHouse | `searches_per_hour` and `rows_per_hour` on roles and accounts, counted from `system.query_log` by the account each query carries in `log_comment`, across the cluster | built |
| 6 | The queue shares slots between accounts | a freed slot goes to the waiting job whose account runs the fewest searches, then the oldest | built |
| 7 | One memory bound over all searches | `max_memory_usage_for_user` on the search account, pinned like the other limits | built |
| 8 | The CLI's searches take a slot | `logline spl run` holds one of the per-admin number of host-wide slots (file locks) while it runs | built |
| 9 | ClickHouse's latency percentiles in `_metrics` | the 50th, 95th and 99th percentile of the searches' durations each sample, from `system.query_log` | built |

## 1. `logline tune` re-runs only what the RAM decides

The installer sizes everything from the host's RAM (DESIGN.md 8.1) and
re-running it recomputed the limits, but also touched binaries,
certificates and the admin account. `logline tune` runs the same
installer with the host's recorded choices and only the steps the
profile feeds: ClickHouse's configuration and the search account,
`engine.env`, Vector's buffer, and the restarts. `--profile` forces a
profile as at install, remembered for later tunes and upgrades until
`--profile auto`; without one the RAM decides. The RAM and CPUs it
tuned for are recorded, and `doctor`'s `tune` check warns when the
host's RAM differs from them by more than a tenth.

DESIGN.md 8.1 also had it run at boot. It does not: it restarts
ClickHouse, Vector and the engine, and a restart the operator did not
choose, on a boot that may be a recovery, is worse than limits a tenth
off for a while. The warning says what to run.

## 2. The Search limits page writes through the helper

The limits live in `engine.env` and ClickHouse's `users.xml`, root's
files, and the operator's overrides in `engine.local.env`. The engine
runs as its own user and must not write them. The page sends the
overrides to the root helper, which accepts only the limit variables
and positive whole numbers, writes them into `engine.local.env` (a
blank value comments the line out, back to the derived one), and
starts `logline tune --yes` as a transient systemd unit, since the tune
restarts the engine and the helper themselves. The change is audited
(`settings.limits`); the page polls until the engine answers again,
started anew. Clearing a value comments its line out, so the file keeps
what it was.

Also possible: the engine writing a request file the helper watches.
The helper already answers the engine on its socket, with the same
checks as the cluster's membership; one more action is less to run.

## 3. Vector's addresses stay fixed on loopback

Vector's API and metrics listen on loopback ports the engine and doctor
read; nothing outside the host should. Making them writable would only
let someone open them wider. The Settings page keeps showing them; the
*Not yet* line goes.

## 4. Limits per account, beside the role's

A role's limits (concurrency, jobs, events, subsearches) apply to every
account holding it. An account may now carry its own `search_limits`
(Settings, Users; `PATCH /api/users/{name}`); a value it sets wins over
its roles', whether lower or higher; the rest come from the roles as
before. Setting them takes `roles.write`, as an account's own index
list does: a user administrator without it could otherwise raise an
account past what its role was given. No account sets its own.

## 5. Quotas over an hour, counted by ClickHouse

`searches_per_hour` and `rows_per_hour` (rows ClickHouse read) join the
role and account limits. Every query a search sends carries the
account in `log_comment`, so `system.query_log` knows whose it is; the
engine sums the last hour for the account before a search or a job
starts (across every node of a cluster, cached for ten seconds) and
refuses one over its quota with 429, kind `quota`, saying when room
frees. A search counts once (its subsearches and timeline ride on its
id); rows count every query's. ClickHouse writes its query log every
few seconds; a search admitted is added to the cached sums at once, so
only the rows of a burst can pass a quota by those seconds' reads. A
job is checked at submission. Several roles give the most generous
quota, and a role without one means none, as with every other limit.
When ClickHouse cannot answer, the search goes ahead and the engine
logs it: the quota is about sharing, the search profile about safety.

Also possible: ClickHouse's own quotas. They are keyed per ClickHouse
user, and every search runs as the one search account; keying by
`quota_key` gives every key the same numbers, not one per role.

## 6. The queue shares slots between accounts

The job queue was first come, first served, skipping an account whose
own cap was full. When a slot frees, it now goes to the waiting job
whose account runs the fewest searches, the oldest among equals, so one
account's hundred jobs do not keep another's one waiting.

## 7. One memory bound over all searches

`max_memory_usage_for_user` bounds the memory of every query of a
ClickHouse user together. All searches run as one ClickHouse user, so
it bounds them all: half of ClickHouse's memory by default, which
leaves the rest to ingest and merges when several large searches meet,
before `max_server_memory_usage` stops queries at random. It is pinned
like the other limits and overridable as they are. A bound per Logline
account is not something ClickHouse can see; the per-account search
concurrency is the lever for that.

## 8. The CLI's searches take a slot

`logline spl run` searched ClickHouse directly with no concurrency
cap. It now takes one of a number of host-wide slots, file locks under
the data directory, as many as an admin's own cap
(`LOGLINE_SEARCH_PER_ADMIN`), waiting up to a minute for one and saying
so. The engine's searches and the CLI's do not share a count: the
engine's process is not the CLI's. The search profile bounds both. A
lock (`flock` on Linux) is released by the kernel with the process, so
a killed search cannot leave a slot held, which a counter in a file
could.

## 9. ClickHouse's latency percentiles in `_metrics`

The ClickHouse sample carried the average select time. It now carries
the 50th, 95th and 99th percentile of the duration of the searches
ClickHouse finished since the previous sample (`search_p50_ms`,
`search_p95_ms`, `search_p99_ms`, `searches`), read from
`system.query_log` for the search account; a search's subsearches and
timeline are left out. Each node samples its own query log, so on a
cluster a search counts where it ran. Vector's internal metrics
(`source=vector`) and the Health page's figures were already there;
the stale lines in SELF-LOGGING.md and BENCH.md that said otherwise go.

Also possible: percentiles from the engine's own timings. They would
include the engine's planning and the network, but not a search the
command line ran; ClickHouse's log has every search's query.
