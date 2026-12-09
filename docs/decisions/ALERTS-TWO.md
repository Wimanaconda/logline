# Alerts round two: decisions for review (#130)

Written for the owner with the pull requests that build #130: missed
schedules, throttling per field value, reports, two more built-in
alerts, and lookups and apps in the configuration history. Each decision
says what was built, why, and what else was possible. Numbered D130-n
and indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md). The
behavior is in [ALERTS.md](../ALERTS.md) and
[CONFIG-HISTORY.md](../CONFIG-HISTORY.md). The first round's decisions
(D85-n) are in [ALERTS.md](ALERTS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | A missed schedule runs once, for its newest missed time | at the scheduler's first tick after a start or after it takes the lead, each enabled search whose newest due time since its last run (or its last change) was not run runs once, over the range as it stood at that time; 31 days back at most | built |
| 2 | Throttling per field value | `throttle_fields` (up to five fields): the alert acts once per distinct combination of their values, with that combination's rows, each throttled on its own; at most 20 a run, the rest on the next run | built |
| 3 | A report is an alert that always acts | the condition `always`: the actions run on every run, rows or none; an email can carry every row as a CSV attachment; the list calls it a report | built |
| 4 | The disk fill forecast gets its own built-in | `disk-forecast` on the `forecast` check (full within 30 days warns, 7 fails), hourly | built |
| 5 | Search latency regression is a search over `_metrics` | `search-latency`: the last hour's average ClickHouse select time against the week's, every 15 minutes | built |
| 6 | Lookups and the installed apps join the configuration history | `lookups/<name>.json` and, for a file lookup up to 1 MiB, `lookups/<name>.csv`; `apps.json` as a record; lookups restore, apps do not | built |

## 1. A missed schedule runs once, for its newest missed time

The scheduler ticks every minute and runs what is due that minute. A
schedule that fell due while the engine was stopped, upgrading or
between leaders was simply lost, so a nightly report missed during a
restart at midnight waited a day.

At its first tick after a start, and at the first tick after a cluster
node becomes the leader, the scheduler looks at each enabled scheduled
search for the newest minute its cron names that is before the current
minute and after both its last run and its last change (`updated_at`:
enabling or editing a schedule is a change). If there is one, the search
runs once for it, with the run recorded as `catchup`. Only the newest
missed time runs: an engine down for a day runs an hourly alert once,
not 24 times, because 24 identical notifications about the same window
help nobody and would hold the queue. The look-back stops at 31 days, so
a monthly report is caught and the cron scan stays bounded.

The run covers the range as it stood at the missed time: `earliest` and
`latest` are resolved against that minute and passed as epoch seconds,
so the nightly report missed at midnight still reports yesterday. Time
inside the query (`now()`, `earliest=` in the text) is not shifted. The
throttle applies as on any run.

Only the first tick does this. A run skipped because the previous run of
the same search was still going stays skipped (D85, "not doubled"), so a
slow search does not end up running back to back.

Else: run every missed time (Splunk's choice for some schedules; noisy
after an outage); a per-search setting for how many to catch up (no one
has asked for more than one); run late with the range at the moment of
the late run (the report would cover the wrong day).

## 2. Throttling per field value

An alert over `stats count by host` throttled for an hour kept quiet for
every host once one host fired. `throttle_fields` names up to five
fields. With them, the rows of a run are grouped by the values of those
fields, and each combination is its own firing: the actions run once per
combination with that combination's rows, and each combination is
throttled on its own for `throttle_s`. The condition is still checked on
the whole result first, so `count > 100` means the run's rows, not each
group's.

At most 20 combinations act in one run; the rest are left unrecorded
and act on the next run, so a result of a thousand hosts cannot send a
thousand emails at once. The state keeps the time each combination last
acted, up to 1,000 of them, the oldest dropped first, in
`saved-state.json` with the runs. A row without one of the fields
groups under an empty value. A health alert has no rows to group and
refuses the setting. `throttle_s` 0 with fields acts per combination on
every run: one email per host per run.

The index action writes one event per combination, and the webhook body
and the email carry the combination as `group`.

Else: one firing per run listing only the new combinations (fewer
messages, but the request was "one per host"); throttling per row
(rows of an aggregation are combinations already, and raw-event rows
would need the fields anyway).

## 3. A report is an alert that always acts

A digest, a scheduled report's rows on a schedule, needed a condition
before: `results` worked but sent nothing on a quiet day, which is when
a report saying "nothing happened" is most useful. The condition
`always` acts on every run, with rows or without. The list calls such a
search a report. A report with the email action can attach every row as
a CSV file (`attach_csv`, which any email action may set), up to 10,000
rows and 5 MiB, the body still showing the first 50; past either limit
the attachment is cut and the body says so. A report has no throttle and
no throttle fields, since it is meant to act every time; the store
clears them rather than refusing, so switching an alert to a report on
the page does not trip over the throttle it had.

Else: a separate report object with its own page (the alert already has
the schedule, the owner, the actions and the runs); CSV in the body
(mail clients wrap it); an HTML table (a second body format to keep
safe).

## 4. The disk fill forecast gets its own built-in

The `disk-space` alert fires when the disk is nearly full, which on a
busy host is hours before it is full. The storage status already
forecasts the fill date from the last day's ingest and reports it as the
`forecast` check (warn under 30 days, fail under 7, or the hot window
not fitting when a cold tier is set). `disk-forecast` watches that check
hourly, severity medium, throttled for a day. It and the next one are
seeded once into existing data directories by moving the seed version
to 2. Each built-in now records the version that brought it, so an
upgraded directory gets only these two: moving the version alone would
have brought back every built-in a tenant had deleted.

## 5. Search latency regression is a search over `_metrics`

DESIGN.md section 7 lists a search latency regression alert. The engine
samples ClickHouse's average select time into `index=_metrics`
(`source=clickhouse select_avg_ms`) every ten seconds, so the alert is a
search and needs no new code: over the last seven days, the last hour's
average against the whole week's, firing when the hour is more than
twice the week and above 500 ms, so a quiet host's 3 ms becoming 7 ms
does not page anyone. It runs every 15 minutes, severity low,
throttled for six hours. As a search it can be read, changed and
cloned like any other.

Else: a health check with the comparison in Go (one more check to keep,
and invisible as a query); percentiles (not sampled yet, SELF-LOGGING.md
"Not yet").

## 6. Lookups and the installed apps join the configuration history

CONFIG-HISTORY.md's "Not yet" named saved searches, alerts, lookups,
macros and settings. Saved searches and alerts and the settings the
engine keeps (retention, mail, SSO) went in with their features; there
are no macros. What remained were lookups and, since #117, apps.

A lookup is `lookups/<name>.json`: the description, the fields, the
definition and, for a URL lookup, the source without the header value
and without its fetch status (activity, not configuration). A file
lookup up to 1 MiB also writes its table as `lookups/<name>.csv`, so a
restore brings the rows back and a change shows as a diff of rows. A
larger table, a KV store lookup and a URL lookup are left as the
description: a KV store's rows are written by searches and a URL
lookup's by its fetches, so they are data, and committing them would
make a commit of every write. A restore puts back the lookup with its
table when the history has one. A lookup without a table in the history
gets its description and definition back when it still exists and is
named in the warnings when it is gone: a URL lookup is not fetched
again by the restore, since its header value was never in the history
and a restore that reaches out to the network can fail halfway for
reasons outside the configuration. A lookup added since is removed with
its rows, listed in the plan first. A small file lookup that a
scheduled `outputlookup` rewrites commits whenever its rows change;
that is configuration written by a search, and the commit says so.

`apps.json` is the installed apps with their versions, sources and what
each owns, so the history says when an app came and went. It is a
record and does not restore: an app's objects are in the history under
their own kinds and come back with them, and an app comes back by
installing it again.

The backup target is root's file in `/etc/logline`, not the engine's,
and stays out.

Else: every lookup's table whatever its size (a 50 MiB table in a git
repository on the data disk); lookups as descriptions only (a restored
lookup with no rows is not a restore).
