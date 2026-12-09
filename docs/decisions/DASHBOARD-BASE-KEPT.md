# A base result kept between runs: decisions for review (#105)

Written for the owner with the pull request that keeps a base search's job
between the runs that cannot change its result. Numbered D105-n and
indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md). The
behavior is in [DASHBOARDS.md](../DASHBOARDS.md) ("Base searches and
panels").

## 1. Kept in the engine as the job it already is

**Built.** The base's job is no longer deleted once the panels are
drawn; it stays for the engine's job TTL, keyed in the page by the
base's query (inputs in place) and range, and the next run that finds
the same key slices it again (`POST /api/v1/jobs/{id}/search`). The
page asks the engine for the job first and runs the base again when
the job is gone.

**Why.** The job store already holds the result, bounded by the result
caps and the account's cap of held jobs, with a TTL and an audit line;
keeping it is one less `DELETE`, and the engine's rules for memory and
fairness apply unchanged. Caching the rows in the page instead would
hold up to the event cap of rows in the browser per base and would not
let the engine's slice run over them.

**Else.** A result cache in the page; a server-side dashboard cache
keyed by query and range, shared across viewers (the "shared across
dashboards" item still open).

## 2. A refresh is always fresh

**Built.** The Refresh button, the auto-refresh and the time picker
run every base again and drop its kept jobs; so does a change to an
input the base mentions, since the key moves. An input only the panels
mention, a panel edited, added or duplicated, and a drilldown that
sets such an input, reuse the kept job. The strip says which happened
("ran once in 120 ms" or "kept from 12:03:14").

**Why.** A dashboard's range is relative (`-24h` to `now`), so a kept
result is a view of the data as of the moment it ran; the viewer asks
for a new view by refreshing, and everything else they do is a
different question over the same data. Reusing across a refresh would
make Refresh a lie, and a refresh-aware rule ("reuse when younger than
n seconds") would need a setting and a reason. The strip's "kept from"
keeps the moment visible.

## 3. Dropped when the dashboard is left

**Built.** Leaving the dashboard (another page, another dashboard)
deletes every kept job; a job the engine dropped first (TTL, the cap
of held jobs) is run again when needed.

**Why.** The jobs count against the account's cap of fifty held jobs;
a dashboard holds at most one per base and range (twenty bases at
most), which leaves room, and dropping them on the way out keeps a
browsing session from filling the cap with results nobody will slice
again. The TTL covers a tab closed without leaving.
