# Saved searches and alerts: decisions for review (#85)

Written for the owner with the pull request that builds saved searches,
schedules and alerts. Each decision says what was built, why, and what
else was possible. Numbered D85-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[ALERTS.md](../ALERTS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | One object, three shapes | a saved search is one record; a schedule and an alert are optional parts of it, so "save", "schedule it", "alert on it" are one page and one file | proposed |
| 2 | Runs are search jobs of the owner | a scheduled run goes through the jobs manager under the owner's name and index access, audited as any search; built-ins run as the platform with every index | proposed |
| 3 | Health alerts read the checks | an alert may watch a Health page check instead of a query; the nine built-ins are of that kind, so DESIGN.md's list needs no second implementation of each threshold | proposed |
| 4 | Where it lives | `searches.json` and `saved-state.json` in the data directory, not ClickHouse and not SQLite; the state is written by the engine and never restored | proposed (differs from DESIGN.md 5.4) |
| 5 | Secrets | webhook URLs and the SMTP password are sealed with the master key at rest, never returned by the API, left out of the configuration history, redacted in runs and the audit log | proposed |
| 6 | Throttle, not deduplication | once fired, an alert is held for `throttle_s`; no per-field suppression, no "fired state until it clears" | proposed |
| 7 | Missed minutes are missed | a schedule due while the engine was down is not run on start | proposed |
| 8 | The `_alerts` index is an action, not a given | the index action is the default and what the built-ins use, but an alert may have none; `_alerts` is one of the platform's indexes under `_*` | proposed |
| 9 | Capabilities as reserved in RBAC | `searches.save` (user), `searches.share`, `searches.schedule`, `alerts.write` (power), `searches.admin` over everyone's; the owner never changes | proposed |
| 10 | Email through net/smtp | plain text, STARTTLS/TLS/none, PLAIN auth, 30 seconds; no HTML, no templates, no third-party library | proposed |

## 1. One object, three shapes

A saved search, a scheduled search and an alert are one `Search` with
optional `Schedule` and `Alert` parts, listed together with a `kind`.
The alternative was three stores and three pages, as some products
have. The one record keeps "save this search" one step away from "run
it nightly" and "tell me when", the page shows the schedule and the
condition next to the query they apply to, and the configuration
history gets one file per object. The validation enforces the shape an
alert needs (a schedule; a health alert needs the alert).

## 2. Runs are search jobs of the owner

A scheduled run is submitted to the jobs manager as the owner, so it
waits under the per-user and global concurrency caps like a search they
would run by hand, cannot starve interactive searches by running outside
them, and is audited as `search` with the job id, so `index=_audit`
shows what each schedule costs. The owner's index access is read when
the run starts, so narrowing a role narrows their alerts at once, and a
deleted owner's searches run and read nothing (their runs fail and the
Health check names them). Built-in alerts are owned by `logline`, a name
no account can take, and run with every index (`jobs.Owner.System`),
since `auth-brute-force` reads `_audit`.

Alternative: run with the search user directly, outside the caps.
Rejected: a hundred alerts every five minutes would compete with people
and no cap would see them.

## 3. Health alerts read the checks

DESIGN.md section 7 lists the built-in alerts by threshold (disk above
80 and 90 percent, certificate within 14 days, ...). Every one of those
thresholds already exists as a Health page check with its own message
and fix, so an alert kind `health` watches a check by name and fires at
`warn` (warning or worse) or `fail`. The built-ins are nine of those,
plus one query alert (failed sign-ins) that the checks do not cover. One
health report is taken per scheduler tick and shared by every health
alert due in it. The thresholds are the checks' (15% and 5% free, 30
days for the certificate), not the design's 80/90/14: one set of
numbers, on the Health page and in the alerts.

## 4. Where it lives

JSON files in the data directory, like the dashboards and the other
stores, with the same `fsutil` read-and-write-whole-file pattern: they
are in the backups, the configuration history and the support bundle
without new code. DESIGN.md 5.4 said SQLite; nothing here has used it
and a second storage engine for a few hundred records is not worth its
weight. The run state (`saved-state.json`) is the engine's own record,
written after each run, kept out of the history and never restored: it
describes what happened, not what is configured.

## 5. Secrets

Webhook URLs usually are the secret (Slack, Teams, PagerDuty all put a
token in the path). They are sealed with the master key as the SSO
secrets are, returned as `url_set: true`, redacted to `scheme://host` in
the run records and the audit log, and stripped from the configuration
history's `searches/<id>.json`; a restore of a search whose webhook URL
is gone drops that action and says so in the warnings, so a restore
never silently posts to nothing. The SMTP password is handled the same
way, with `mail.json` exported only without it and only when a host is
set. Without a master key the files hold the clear text with the
`doctor` warning that already exists for the SSO secrets.

## 6. Throttle, not deduplication

The one suppression rule is time: once an alert fires it is held for
`throttle_s` seconds, and a held run is recorded as such. Per-field
throttling (one notice per host) and "fire once until it clears" are
left out; both are real wants and both multiply the state and the
explanation. The defaults (an hour for the fast built-ins, a day for the
slow ones) keep a disk that stays full from mailing every five minutes.

## 7. Missed minutes are missed

The scheduler ticks at the minute and runs what matches it. A schedule
due during a restart does not run on start. Catch-up runs are hard to
get right (how many? with which time range?) and surprising when they
all fire at once after an outage; the Health check and the next run
cover the gap.

## 8. The `_alerts` index is an action

Writing to `_alerts` is the `index` action, on by default in the editor
and used by every built-in, rather than something every alert does.
Keeping it an action keeps the model simple (fire does actions, that is
all) and lets a pure webhook alert leave no event behind if its owner
wants that. `_alerts` sits under the platform's `_*` with `_internal`,
`_audit` and `_metrics`: `index=*` skips it, so ordinary roles do not
see firings unless their index list says so.

## 9. Capabilities as reserved in RBAC

The RBAC round reserved `searches.save`, `searches.share`,
`searches.schedule` and `alerts.write` with the roles they would belong
to; they are made real with those roles and no new names. The split
means a user keeps private saved searches, a power user may schedule
and alert, and only a power user or admin can make the engine do
something on its own (run searches on a timer, send mail). The owner is
whoever created the search and never changes, even when an admin edits
it, so the audit of its runs stays theirs.

## 10. Email through net/smtp

Go's standard library sends mail well enough for plain-text
notifications: a dial with a timeout, implicit TLS or STARTTLS, PLAIN
authentication when a username is set, one message per firing. No HTML,
no templates, no third-party library (CONTRIBUTING.md's rule), no queue
and no retry beyond the next firing. The one subtlety found by the test:
`net/smtp`'s data writer dot-stuffs the body itself.
