# Saved searches, schedules and alerts

A saved search keeps a query and its time range under a title, private
or shared. A schedule runs it on its own. An alert is a scheduled search
with a condition checked on every run and actions taken when it holds:
an event in `index=_alerts`, a webhook, an email. A report is an alert
that acts on every run, an email of its rows each morning, say. Fourteen built-in alerts
watch the host itself (disk space and its fill forecast, ingestion
halted by resource protection, inputs gone silent, ClickHouse, the
certificate, backups, retention, the configuration history, failed
sign-ins, slower searches) and are on from the first start. Everything is on the Saved
searches page; "Save search" under a search's results starts one. A
Sigma rule turned on on the Detections page runs as a saved alert too,
`sigma-<rule>`, whose search, schedule, severity and throttle the rule
keeps ([DETECTIONS.md](DETECTIONS.md)), and an Unusual activity alert, which
compares each user, host or address with its own past, runs as
`baseline-<id>`, managed on its own page ([BASELINES.md](BASELINES.md)). Every firing of an alert, held
by the throttle or not, also becomes an item in the alert inbox, to be
assigned, commented and closed ([INBOX.md](INBOX.md)); "In the alert
inbox" in the editor chooses how its firings group, or keeps it out.

```
index=_alerts                                  every firing, as events
index=_alerts alert=disk-space | table _time, severity, message
index=_alerts | stats count by alert, severity  what fires most
```

## What a saved search is

| Field | Meaning |
|---|---|
| `title`, `description`, `tags` | how it is found; the id is made from the title once (`web-errors`) and never changes |
| `owner`, `shared` | the account that made it; shared is seen and run from the search page by everyone who can search, private by the owner and admins only |
| `query`, `earliest`, `latest` | what it runs, as on the search page; the range defaults to the last 24 hours |
| `health` | instead of a query, for an alert: the name of a Health page check (`disk`, `backup`, ...) to watch |
| `schedule` | `cron` (five fields: minute, hour, day, month, weekday; lists, ranges and steps), `tz` (an IANA zone, `UTC` by default), `enabled` |
| `alert` | `condition`, `op` and `value` (for `count`), `status` (for `health`: `warn` is warning or worse, `fail` is failing), `severity` (info, low, medium, high, critical), `throttle_s`, `throttle_fields`, `actions`, and `inbox`: how its firings become items in the alert inbox, `{"group_by": [fields]}`, `{"whole": true}`, `{"off": true}`, `on` for a report ([INBOX.md](INBOX.md)) |

Conditions: `results` (the run returned rows), `no_results` (it returned
none, for "the nightly job did not log"), `count` (the number of rows
compared with `op`/`value`: `>`, `>=`, `<`, `<=`, `=`, `!=`), `always`
(every run, rows or none: a report, below), `health` (the named check
is at `status` or worse). A count alert over an
aggregation counts the aggregated rows, so `index=web status>=500 |
stats count by host | where count > 100` with `results` fires when any
host crossed the line, and the hosts are in the actions' rows.

The throttle keeps an alert that keeps holding from acting on every
run: once fired, it stays quiet for `throttle_s` seconds (an hour for
most built-ins, a day for the slow ones), and the run is recorded as
held. 0 acts every time the condition holds. What it holds is counted,
not lost: the rows of the held runs (`held_matches` on each run) add up
until the alert acts again, and that firing reports them: `suppressed`
(the rows), `suppressed_runs` and `suppressed_since` (the first held
run) on the index action's event, `suppressed` (`{matches, runs,
since}`) in the webhook body, a line in the email, and the message ends
`; 37 matches in 4 runs held by the suppression window since ...`. The
count is kept in `saved-state.json` with the throttle's own times, for
up to seven days; the Detections page calls the throttle the
suppression window ([DETECTIONS.md](DETECTIONS.md)).

### Throttling per field value

`throttle_fields` names up to five fields ("Per value of" on the
page). With them, the rows of a run are grouped by those fields'
values, and each combination is its own firing: the actions run once
for it with its rows, and it is throttled on its own, and what the
throttle holds is counted for that combination's next firing. An alert over
`index=web status>=500 | stats count by host | where count > 100` with
`throttle_fields: ["host"]` and an hour's throttle emails once an hour
per host that crossed the line, so a second host failing ten minutes
after the first is not held behind it.

The condition is checked on the whole result first: `count > 100`
counts the run's rows, not each combination's. At most 20 combinations
act in one run; the rest act on the next run. A row without one of the
fields groups under an empty value. The run says how many combinations
acted, how many the throttle held and how many were left for the next
run, and each action's outcome names its combination. The index action
writes one event per combination with the combination's fields and
`group` (`host=web-1`); the webhook body and the email carry it as
`group`, and the email's default subject ends with it. With
`throttle_s` 0 each combination acts on every run. The engine
remembers when each combination last acted, up to 1,000 of them, in
`saved-state.json`. A health alert has no rows and refuses the setting.

Actions, up to ten (the inbox hears a firing first, so the actions can
name its items; [D333-2](review/DECISIONS.md)):

- `index`: one event in `index=_alerts`, sourcetype `logline:alert`, host
  the engine's. Its fields: `alert` (the id), `title`, `severity`,
  `condition`, `count`, `message`, `owner`, `query`/`earliest`/`latest`
  or `health`, `link` (to the search, when the public URL is set), and
  `results`, the first 50 rows as JSON (cut at 64 KiB); a search a
  Sigma rule runs adds `detection` (the rule) and `attack` (its ATT&CK
  tags as one text, [DETECTIONS.md](DETECTIONS.md)), and a correlation
  rule's firing for one group its count, `window_start`, `window_end`,
  `window`, `correlation` and `events_link`; a firing after held runs
  adds `suppressed`, `suppressed_runs` and `suppressed_since`. `_raw` is one
  line: `alert=... severity=... count=... title=... message=...`.
  `_alerts` is one of the platform's indexes: `index=*` skips it, a role
  reaches it through `_*` or by name ([AUTH.md](AUTH.md), "Index
  access"), and the retention policy applies to it like any other.
- `webhook`: `POST` of a JSON body to `url`, `Content-Type:
  application/json`, `User-Agent: logline-alert`, 15 seconds; any 2xx is
  success, anything else records the status and at most the first 64
  bytes of the body, control characters made spaces (*since 1.6.0*: a
  webhook pointed at an internal page cannot read it back through the
  run's error). The outbound address policy judges the address the URL
  reaches, at every redirect too ([OUTBOUND.md](OUTBOUND.md), "The
  address policy"): a webhook never reaches the cloud metadata
  address, link-local, this deployment's own ports or loopback (so not
  ClickHouse's or Vector's API); a private address is counted (the
  default) or refused, as the policy's mode says, unless its host is
  named as an internal service under Settings, Outbound and proxy
  (which also lets it reach loopback, such as a relay or one of the
  engine's HEC inputs on this host; a webhook on loopback set up before
  1.6.0 was kept that way on the upgrade, for review). The
  refusal is the run's error and names the setting:
  `egress: 10.0.0.5 is a private address and webhooks may not reach it;
  mark it as an internal service under Settings, Outbound and proxy`.
  The body is `{alert, title, description, severity, condition, message,
  count, fired_at, owner, query, earliest, latest, health, host, link,
  page, items, group, detection, attack, suppressed, correlation,
  columns, results}` with the
  first 50 rows (`page` is the alert's page and `items` the alert inbox
  items the firing went to, each with its `id`, `entity`, `label`,
  `case`, `new` and, with the public URL set, `link` and `case_link`)
  (`group` only for an alert throttled per field value, `detection` and
  `attack`, a list, only for a Sigma rule's, `suppressed` only after
  held runs, `correlation` (`type`, `group_by`, `metric`, `timespan`,
  `events`) only for a correlation rule's). The URL usually carries the
  secret, so it is stored encrypted with the master key, shown as "set"
  and never returned, left out of the configuration history, and
  redacted to its scheme and host in the runs and the audit log.
- `slack`, `teams`, `pagerduty`, `chat`: a message to a destination
  defined under Settings, Chat and paging (Slack, Microsoft Teams,
  PagerDuty, a chat webhook), naming the alert inbox items the firing
  went to, with a mention, top field values, the first rows and
  severity routing of its own; PagerDuty's incidents resolve with their
  items. [NOTIFICATIONS.md](NOTIFICATIONS.md) has the options, the
  preview and Send test.
- `email`: a plain-text message to `to` and `cc` (up to twenty
  addresses between them) with `subject` or the default `[Logline]
  <severity>: <title>`, through the SMTP server under Settings, Email.
  The body has the title, the severity, the time, the message, the
  description, the search and its range or the check and the host, the
  link and the first rows; with a `message` of the action's own, the
  body is that message instead. With `attach_csv` every row comes as a
  CSV file named `<id>-<yyyymmdd>-<hhmm>.csv`, up to 10,000 rows and
  5 MiB; past either the file is cut and the body says how many rows it
  has.

Every action but `index` can read the rows: an address, a subject or a
message can say `$result.email$`, and the action can send once for each
row rather than once per firing, within limits it sets. The next
section has it all.

### Tokens, modes and limits

A search that makes a field can send to it. `eval` an address, then
put the field in the action as a token:

```json
{"title": "Accounts locked out",
 "query": "index=auth action=locked | stats count by user | eval email=user.\"@example.com\"",
 "earliest": "-15m", "schedule": {"cron": "*/15 * * * *", "enabled": true},
 "alert": {"condition": "results", "severity": "medium",
   "actions": [{"type": "email", "mode": "each_row",
     "to": ["$result.email$"], "cc": ["helpdesk@example.com"],
     "subject": "Your account $result.user$ was locked",
     "message": "Hi $result.user$,\n\nyour account was locked $result.count$ times in the last 15 minutes. If this was not you, call the help desk.",
     "limits": {"max_per_run": 50, "max_per_day": 200, "allowed_domains": ["example.com"]}}]}}
```

Each locked user gets one message, about their own row, with the help
desk copied. Without `"mode": "each_row"` the action would send one
message to the first row's address with every row in it, which is
rarely what an address taken from the results wants; saving says so.

**Tokens.** A token is a name between dollar signs ([D390-1](review/DECISIONS.md)):

| Token | Reads |
|---|---|
| `$result.email$` | the field `email` of the row the send reads |
| `$email$` | the same, shorter: any name that does not start with `alert.` is a field |
| `$alert.title$` | the alert's own values: `id`, `title`, `description`, `severity`, `condition`, `count` (the rows of the firing, or of its combination), `message`, `owner`, `query`, `earliest`, `latest`, `health`, `host`, `link` (the search), `page` (the alert's page), `time` (when it fired, RFC 3339), `group` (the combination of throttle fields, `host=web-1`), `detection`, `item` (`#1042`, the first inbox item), `item_link`, `details` (the email's usual body) |
| `$result.user\|someone$` | the field, or the text after the bar when the field is missing or empty |
| `$$` | a dollar sign |

A dollar sign that does not start a token is text, so `costs $5` and
`$ 10` stay as written; `$name$` with no spaces in the name is always
a token. A token whose field is missing or empty reads as empty, or as
its fallback. A multivalue field ([SEARCH.md](SEARCH.md)) reads as its
values joined with a comma in text. The dashboards' `$name$` input
tokens are another thing: a saved search takes no dashboard inputs, so
in an action `$name$` is always a field of the row.

**Where tokens work, and how each value is written.** A value is
encoded for where it lands and never becomes a header, a recipient or a
host of its own:

| Where | Takes | Encoded |
|---|---|---|
| email `to`, `cc` | a token, or a token inside an address (`$result.user$@example.com`) | the value must be one address: a value with a comma or a semicolon, a line break, or anything that is not an address is refused, not split. A multivalue field is the deliberate way to send to several: each of its values is a recipient ([D390-4](review/DECISIONS.md)). A value composed into an address must be a plain word. The display name of an address taken from the results is dropped |
| email `subject` | tokens | on one line: a line break or a control character becomes a space |
| email `message`, chat `message` | tokens | as text; the chat products escape it as their messages need |
| webhook `url` | tokens in the query only, after the `?` | URL-encoded, so a value never adds a parameter; a token in the scheme, the host or the path is refused when the alert is saved, and a rendered URL whose scheme, host or path changed is not sent |
| webhook `body_fields` | tokens | added to the JSON body: a value that is one token alone keeps its type (a number, a list), any other is a string; a field may not take a name of the body's own |

**Once, or for each row** (`mode`, [D390-3](review/DECISIONS.md)). `once` (the
default, stored as nothing) sends once per firing: the tokens read the
first row, and under `throttle_fields` each combination's first row,
each combination still acting on its own. `each_row` sends once for
each row, the tokens reading that row, and, under `throttle_fields`,
once for each row of each combination that acts. A send for one row
carries that row alone: the email's body and its CSV attachment hold
that row and no other, the webhook's `results` that row with `row` its
place (from 1), the chat message that row. The `index` action writes
one event per firing whatever happens, and PagerDuty pages once per
inbox item (its dedup key follows the item), so neither has `each_row`;
group the inbox by the fields you want paged on instead.

**The same send once.** Within a run, two sends of an action that
render the same (the same addresses, subject, message, URL query and
body fields) are one: the second is counted as a duplicate and not
sent. An action whose texts read no row adds the row (or the
combination) to what makes a send itself, so a webhook for each row
still posts every row. Five lockouts of one user in a raw search with
`to: ["$result.email$"]` and a subject of `$result.user$` mail that
user once ([D390-5](review/DECISIONS.md)).

**No address.** A send whose recipients all read as empty is skipped:
not an error, counted as `empty` on the run with the token that had no
value. A send with a recipient refused (not an address, a list, outside
the allowed domains) is skipped whole, counted as `refused` with the
reason: a message to part of the people it was meant for is worse than
none.

**Limits** (`limits`, [D390-6](review/DECISIONS.md)), per action:

| Setting | Default | |
|---|---|---|
| `max_per_run` | 25 for `each_row`; none for `once` | the most sends in one run, across its combinations; 1 to 1,000 |
| (the ceiling) | 1,000 | no action sends more in a run, whatever it says |
| `max_per_hour` | none | the most in the last 60 minutes, this run's included; 1 to 100,000 |
| `max_per_day` | none | the most in the last 24 hours; 1 to 100,000 |
| `allowed_domains` | any | an email's addresses taken from the results must be in one of these domains or below one (`example.com` allows `mail.example.com`); a typed address is not checked |

When a limit stops an action, the rest of its sends are not made (held
back, not queued: the next run starts again). The run says how many and
which limit (`limited` on the run and on the action, `limit` in words,
and its message ends `; 975 sends held back by the action limits:
action 1 (email) at 25 per run`), the audit log's `alert.fired` lists
them, and the alert inbox gets **one** notice for the run, however many
were held back: an item of the alert's own, `limit=actions`, whose
message names each action, what it sent and held back, and links to the
saved search; later runs that hit a limit count on the same item until
it is closed ([D390-7](review/DECISIONS.md)). It comes whether the
alert's firings go to the inbox or not. The counts for the hourly and
daily limits are kept minute by minute in `saved-state.json` (so in the
state store on a cluster), for each action that sends for each row or
has limits, for a day; a send that failed counts, one a destination's
severity routing skipped does not. An action set before 1.5 has no mode,
no tokens and no limits but the ceiling, and sends as it did.

**Checked on save.** A token naming an alert value that does not exist,
a token outside a webhook URL's query, an address that is not one and
a limit out of range are refused. Where the search's fields can be
known (after `stats`, `top`, `table` or `fields`, followed through
`eval`, `rename`, `eventstats`, `streamstats` and `fillnull`), a result
token naming a field it does not return is a warning: the editor shows
it after the save, the search's page above its runs, and the API in
`warnings`. Over raw events any field may come, so nothing is said
([D390-9](review/DECISIONS.md)). Other warnings: an email that sends
once to an address from the results, and result tokens on an alert that
fires when there are no rows.

**The preview.** "Preview what they send" under the actions runs the
search now, as you and under your index access, and shows for each
action how many it would send, how many the limits would hold back
(with what it sent in the last hour and day), the duplicates, the
empty and refused ones with why, and its first twenty sends as they
would go: the addresses, the subject and the body, the webhook's host
with the query parameters the tokens fill (the rest of the URL may be a
secret and is not shown) and its added fields, the chat line. Nothing
is sent and nothing is counted. It works on the editor's unsaved
changes, and in the API on rows of your own (`POST /api/saved/preview`
with `rows`). The chat actions' own Preview draws the message with its
`message` rendered against the first row.

### Reports

A report is a scheduled search with the condition `always` ("every
run (a report)" on the page): its actions run on every run, with rows
or without, so a quiet day still sends "no results". It has no throttle
and no throttle fields; the store clears them. The list shows it as a
report. The usual shape is a daily search with an email action that
attaches the rows:

```json
{"title": "Errors by host, yesterday",
 "query": "index=web status>=500 | stats count by host | sort - count",
 "earliest": "-1d@d", "latest": "@d",
 "schedule": {"cron": "0 7 * * *", "tz": "Europe/Berlin", "enabled": true},
 "alert": {"condition": "always", "severity": "info",
           "actions": [{"type": "email", "to": ["ops@example.com"], "attach_csv": true}]}}
```

A report missed while the engine was down runs once when it is back,
over the range it would have covered ("Missed schedules" below).

## The pages

The page is **Content, Saved searches** in the top bar (`#saved`). Its
header says what a saved search is: a search you keep, run again or on
a schedule, and send as a report.

A card under the header, **Which one do I want?**, puts a saved search
and a detection side by side: what each is for, what happens when it
matches and where its results go, with this page marked and a link to
the other. A saved search is your own query, kept to run again, on a
schedule or as an emailed report, and acts only when you make it an
alert; a detection is a ready-made threat rule in the Sigma format that
raises an alert with the rule's severity and ATT&CK tags in the Inbox.
No path turns a search into a Sigma rule: a search of your own raises
alerts by being made an alert with a severity, and its firings reach
the Inbox like a detection's. Closing the card is remembered in that
browser.

**The list.** Chips over the table count the searches by kind (alerts,
reports, scheduled, saved only) and show the failing and disabled ones;
a press filters by it, and the filter bar narrows by text, state,
severity or your own. Each row has the title with the description (or
the query) under it, the kind, the severity (alerts only; blank for the
rest), the state (enabled, disabled, failing, fired on its last run, not
run yet, on demand), the schedule, the last and next run as "4 min ago"
and "in 11 min" with the exact time on hover, and the owner. The
headers sort; a row opens the search. On a phone each row is a card.

**One search.** The header carries the kind, severity and state with
the actions (open in search, delete, disable or enable, edit, run now).
A strip under it says the schedule in words, the last and next run, the
last firing and how many of the kept runs fired, drawn as a row of
squares, oldest first. Then the search, the condition and throttle, the
actions, the owner and sharing, and the runs, newest first. A failing
search says so above the strip with the last error; one a Sigma rule
runs says the Detections page manages it.

**The editor.** Six numbered sections: name and sharing, what to
search, when to run, when to alert, severity and throttle, and actions.
Schedules, throttles and severities are presets to press, with the
cron and its plain-words reading beside them; actions are cards, added
from the "Add action" menu. Each card that sends has "Send" (once per
firing or for each result row), a Message (the email's Cc too, the
webhook's added body fields), the tokens to press into the field the
cursor was in, and Limits; "Preview what they send" under the cards
shows what the actions would send now. Fields are checked as you leave them and
on save (a title, a query, five cron fields, an address for an email,
a URL for a new webhook), and the bar at the foot says when there are
unsaved changes. Everything works from the keyboard: Tab between
fields, the arrow keys within a set of presets, Space for a switch.

## Running

The engine's scheduler ticks every minute (on a cluster node the
leader's alone, so a schedule runs once per tenant; see
[CLUSTER.md](CLUSTER.md)) and runs every enabled
schedule whose cron matches, four at a time (the rest wait their turn
within the minute), each as a search job of its owner: it queues under
the concurrency caps like any other search ([SEARCH-LIMITS.md](SEARCH-LIMITS.md)), is
audited as a `search` by the owner with the job id, and reads the
indexes the owner may read at that moment. A built-in runs as the
platform with every index. A run is bounded to fifteen minutes,
queueing included. A search still running when its next minute comes is
skipped, not doubled. A health alert reads the Health page's checks (one
report per tick, shared by all of them) rather than running a search.

A run that fails (a bad query after an index was renamed, ClickHouse
down) is recorded with the error and the search keeps its schedule; the
`scheduled searches` check on the Health page and in `logline doctor`
names the searches whose last run failed, and those whose last firing
had an action fail (an email with no mail server, a webhook that
answered 500). Each search keeps its last twenty runs: when, by whom
(the schedule or a person), how many rows, whether it fired or was held,
and per action its target and error, how many it sent (`sent`, and the
addresses in `to`), and those it did not: `duplicates`, `empty`,
`refused` and `limited` with the `limit`, and a few `notes` saying why.
The page draws each action as a chip with those counts, and a run whose
limits held sends back with a "held back" mark.

### Missed schedules

A schedule that fell due while the engine was stopped, upgrading or, on
a cluster, between leaders runs once when the scheduler is back: at its
first tick after a start, or after a node takes the lead, each enabled
search runs for the newest minute its cron named since its last run and
its last change (enabling a schedule is a change), if that minute was
not run. It reads the runs from the store first, so on a cluster a
minute another node ran while it led is not run again. Only the newest:
an engine down for a day runs an hourly alert once, not 24 times. The look-back is 31 days, so a monthly report is
caught.

The run covers the range as it stood at the missed minute: `earliest`
and `latest` are resolved against it, so a nightly report of
`-1d@d` to `@d` missed at midnight still reports the day before. Time
inside the query (`now()`, `earliest=` in the text) is not shifted. The
run is recorded as `catchup` with the minute it was for (`due`), and the
throttle applies as on any run. Every scheduled run records its minute
in `due` too, and the search's `last_due`, since the timer may start a
run a moment before its minute and the run's own time would then read
as the minute before. A run skipped because the search was
still running from its last minute stays skipped.

"Run now" on a search's page runs it at once, with its actions, as
whoever presses it; the run says `manual` and names them. Opening a
saved search on the search page runs the query under the viewer's own
access and does nothing else.

## Who may do what

| Capability | Lets an account | Roles |
|---|---|---|
| `search` | see and open the shared saved searches and one's own | everyone |
| `searches.save` | save searches; change, run now and delete one's own | user and up |
| `searches.share` | mark one's own saved search shared | power and up |
| `searches.schedule` | give one's own saved search a schedule | power and up |
| `alerts.write` | add an alert (a condition and actions) to a scheduled search of one's own | power and up |
| `searches.admin` | change, run and delete anyone's, the built-ins included; restore the built-ins; changing what someone else's search runs needs access that covers the owner's (below) | admin |
| `settings.write` | the SMTP settings under Settings, Email, and the test message | admin |

A body that asks for more than the caller may give (a schedule from a
user, say) is refused with 403 naming the capability. The owner never
changes: an admin editing someone's search leaves it theirs.

### Someone else's saved search

A saved search runs as its owner, with the owner's indexes of the
moment. So changing what another account's search runs, or where its
results go (the query, time range, health check, schedule, alert and
actions), or running it now from its page, needs `searches.admin` and
access that covers the owner's: every index the owner may read now and,
for a schedule or an alert, `searches.schedule` or `alerts.write`
([AUTH.md](AUTH.md), "Objects that run as their owner"). Otherwise the
change is refused (`403`, `kind: "owner_access"`) and audited with the
owner. Renaming, describing, tagging and sharing are not changes of what
it runs.

When the owner is deleted, disabled, loses `search` or may read no
index, the search no longer runs as them: each run fails with the
reason, the page shows it in a banner (`owner_problem` in the API) and
the Health page's **run-as owners** check counts it, until the owner may
again or someone deletes it or makes a copy of their own.

## The built-in alerts

Seeded at the first start, owned by `logline`, shared, each with the
`index` action and a throttle of an hour to a day; change any of them
(the threshold is the check's, the schedule, severity and actions are
yours), disable or delete them. "Restore the built-in alerts" on the
Saved searches page (`searches.admin`) puts back the ones that were
deleted and leaves changed ones alone. An upgraded engine seeds the
built-ins that are new in its version once and leaves alone the older
ones a tenant deleted; `disk-forecast` and `search-latency` came this
way with 1.1, `agent-silent` with 1.3, `backup-target-access` with 1.6,
`resource-guard` with 1.7.

| Id | Watches | Runs | Severity |
|---|---|---|---|
| `disk-space` | the `disk` check: the data directory's filesystem under 15% free (warning), 5% or 2 GiB (failure) | every 5 minutes | high |
| `input-silent` | `inputs`: an input that normally receives data has received nothing for 15 minutes | every 5 minutes | medium |
| `agent-silent` | `agents`: a collector that checked in before has not for three of its intervals, at least five minutes ([AGENT.md](AGENT.md)) | every 5 minutes | medium |
| `clickhouse-down` | `clickhouse`: the engine cannot reach ClickHouse | every 5 minutes | critical |
| `clickhouse-errors` | `clickhouse errors`: insert, merge or write failures in the last hour | every 5 minutes | high |
| `certificate-expiry` | `certificate`: the TLS certificate expires within 30 days | hourly | medium |
| `backup-stale` | `backup`: the last backup is late or failed | hourly | medium |
| `backup-target-access` | `backup target access`: the backup target failed its check inside the nightly backup's sandbox ([BACKUP.md](BACKUP.md), "The nightly backup's sandbox"); throttled to once a day | hourly at :20 | medium |
| `retention-not-applied` | `retention`: the events table does not carry the policy | hourly | low |
| `config-history-failing` | `config history`: the last configuration commit failed | hourly | low |
| `resource-guard` | `resource guard`, at its failures only: a node halts ingestion, sheds load or has a disk or the memory at critical ([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)); give it an email, webhook, chat or paging action so a halt reaches the administrators | every minute | critical |
| `disk-forecast` | `forecast`: at the last day's ingest the disks for events fill within 30 days (warning) or 7 (failure); with a cold tier, the hot window does not fit (failure) or takes more than 80% (warning) | hourly at :15 | medium |
| `search-latency` | a search over `index=_metrics`: ClickHouse's average select time over the last hour more than twice the last seven days' and above 500 ms; throttled for six hours | every 15 minutes | low |
| `auth-brute-force` | `index=_audit event=login action=failure \| stats count by src \| where count >= 10` over the last 15 minutes | every 5 minutes | high |

The health checks themselves are described in [HEALTH.md](HEALTH.md). A
health alert fires with the check's own message and fix (`WARN disk:
...`), so what the Health page would show is in the event and the
email.


A built-in's search, time range and health check are the platform's and
read-only for everyone, admins included: a built-in runs with every
index, so letting `searches.admin` change what it reads would reach
indexes the editor may not (`403`, `kind: "builtin"`). Its schedule,
whether it is on, its threshold, throttle and actions stay editable.
**Duplicate** on the page of a saved search (a built-in with a search
included) makes a copy owned by the person who clicks it, with the
search and its range and without the schedule and actions, which the
copy's page adds; the copy runs with its new owner's indexes.
## Email

Settings, Email (`settings.write`) holds one SMTP server: host, port
(the security's default when empty: 587 for STARTTLS, 465 for TLS, 25
for none), security (`starttls`, `tls`, `none`), a username and
password (empty: no authentication) and the From address. The password
is stored encrypted with the master key ([INSTALL.md](INSTALL.md), "The
master key") and never shown again; saving with an empty password keeps
the stored one. "Send a test" mails an address with the saved settings
and reports the failure in words (`connecting to smtp...: refused`,
`535 authentication failed`). Without a server the email action fails
and the run says so; the other actions of the same alert still run.

The page starts with the mail service: picking Google (Gmail and
Workspace), Microsoft 365, Amazon SES (with its region), SendGrid,
Mailgun (US or EU) or Postmark fills in that service's documented host,
port and security, and says what its username and password are (an app
password, SMTP credentials, an API key as the password); Other leaves
them to you. A preset only fills the form: nothing is sent or saved
until **Send a test** or **Save**. **Turn email off** clears the server
after a confirmation.

## Where things are

```
/var/lib/logline/engine/searches.json          the saved searches; webhook URLs sealed
/var/lib/logline/engine/saved-state.json       each search's last runs and its actions' sends of the last day, written by the engine
/var/lib/logline/engine/searches-seeded.json   which built-ins were seeded, so a deleted one stays deleted
/var/lib/logline/engine/mail.json              the SMTP settings; the password sealed
```

The configuration history ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)) holds
`searches/<id>.json` (without the webhook URLs) and `mail.json` (without
the password; absent when no server is set), so a change is a commit by
whoever made it and a restore brings a deleted search back, its webhook
action dropped and named in the warnings until the URL is set again. The
audit log ([SELF-LOGGING.md](SELF-LOGGING.md)) has `savedsearch.create`,
`savedsearch.update`, `savedsearch.delete`, `savedsearch.run`,
`savedsearch.seed`, `alert.fired` (by the owner, via `schedule`,
`catchup` or `manual`, with the severity, the
count, the message, which actions failed, `sent`: what each action
sent and to whom (the addresses; a webhook by its host alone), and
`limited`: the actions a limit stopped), `mail.update` and
`mail.test`. The support bundle carries the three files redacted.

## Endpoints

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/saved` | `search` | the saved searches the caller may see, each with `kind` (saved, scheduled, alert, report), `schedule_text`, `next_run`, `state` (last run, count, error, fired), `running`, `can_edit`; plus `mail_configured`, the allowed conditions, operators, severities, action types and `modes`, the `alert_tokens`, and the `limits` (`each_row_default`, `ceiling`, `window_max`) |
| `GET /api/saved/checks` | `search` | the health check names an alert can watch |
| `POST /api/saved` | `searches.save` | create; the caller is the owner; `shared`, `schedule` and `alert` need their capabilities; `warnings` about the actions' tokens come back with it |
| `GET /api/saved/{id}` | `search` | one search with its last twenty runs, the token `warnings`, and `sent`: each counted action's sends in the last `hour` and `day`, by its place from 1; someone else's private one is 404 |
| `PUT /api/saved/{id}` | `searches.save` (own) or `searches.admin` | replace; send `updated_at` as read, a stale one is 409 `conflict`; an empty webhook `url` keeps the stored one; `warnings` as on create |
| `POST /api/saved/preview` | `alerts.write` or `searches.admin` | `{"id", "search", "rows", "columns"}`: a saved search by `id` (one the caller may see), or the editor's `search` (with `id`, its empty webhook URLs are the stored ones); runs it now as the caller unless `rows` are given, and answers `source` (`run`, `rows`, `check`), `count`, `first_rows`, `warnings`, `notes` and per action `mode`, `run_limit`, `sent_last_hour`, `sent_last_day`, `would_send`, `duplicates`, `empty`, `refused`, `limited`, `limit`, `notes` and the first 20 `sends` (`row`, `group`, `to`, `cc`, `subject`, `body`, `url`, `fields`, `text`); nothing is sent |
| `DELETE /api/saved/{id}` | `searches.save` (own) or `searches.admin` | delete |
| `POST /api/saved/{id}/run` | `searches.save` (own) or `searches.admin` | run now with the actions; the run comes back; 409 `running` while a run is in flight |
| `GET /api/saved/{id}/results` | `search` | the search's rows under the caller's access, as `POST /api/search` answers, without the actions; `?limit=` for raw events; the one endpoint a token limited to that saved search may call ([AUTH.md](AUTH.md), "API tokens") |
| `POST /api/saved/builtins` | `searches.admin` | put back the deleted built-ins; `added` lists them |
| `GET`, `PUT /api/mail` | `settings.write` | the SMTP settings, `password_set` instead of the password |
| `POST /api/mail/test` | `settings.write` | `{"to": ...}`; 502 `failure` with the reason when it cannot be sent |

Validation errors are 400 `invalid` with the reason (an unknown field,
a cron that parses to nothing, a query the parser refuses, a health
alert without a schedule).

## Not yet

- Tags and event types, the knowledge objects still missing (lookups
  and macros are built: [LOOKUPS.md](LOOKUPS.md), [SEARCH.md](SEARCH.md)).
- One message per address with all of its rows (a digest), rather than
  one per row: today `stats ... by email` makes the rows one per
  address first.
- Tokens in a chat action's mention, and in the `index` action's event.
- Keeping the last firing's rows, so the preview could show exactly
  what was sent rather than running the search again.
