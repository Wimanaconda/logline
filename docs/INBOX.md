# The alert inbox and cases

What fires is worked in the alert inbox. Every run of a saved alert or a
Sigma detection whose condition held becomes an **item**: one per rule
and entity (a user on a host, an address), so repeat firings of the same
rule about the same entity count on one item instead of piling up. An
item is assigned, given a status, commented on, tagged and snoozed; items
are grouped into **cases** with a timeline and an export; and the
**metrics** say how fast items are picked up and closed and which rules
make the noise. The inbox is the top bar's **Inbox** (with the count of
new items) and its bell.

The alerts themselves are unchanged: an alert with the `index` action
still writes its event to `index=_alerts`, its webhook and email go out
as before ([ALERTS.md](ALERTS.md)). The inbox is beside them, and the
chat and paging actions link to its items: a Slack message names them,
a PagerDuty incident is acknowledged when someone takes its item and
resolved when the item closes ([NOTIFICATIONS.md](NOTIFICATIONS.md)).

## Items

A firing becomes an item, or adds to the open item of the same rule and
entity:

| | |
|---|---|
| number | `#1042`, counted up across the tenant |
| source | `detection` (a Sigma rule, [DETECTIONS.md](DETECTIONS.md)), `alert` (a saved alert), `health` (a built-in health alert), `intel` (the threat intelligence match, [INTEL.md](INTEL.md), one item per indicator and entity), `baseline` (an Unusual activity alert, [BASELINES.md](BASELINES.md), one item per entity, and value for the value kinds), `support` (a reply from the Logline team on a support case this host sent, one item per case; below) |
| rule | the saved search that fired, with its title, the detection and its ATT&CK tags |
| entity | the grouping fields and their values: `user=alice host=web-1` |
| severity | the rule's; a rule whose severity was raised raises its open items, and a person may change an item's |
| first seen, last seen | the first and the latest firing |
| firings, events | how many firings the item took, and how many rows they carried; the item keeps the latest 60 firings for its strip |
| matching events | the rows of the latest firings, newest first, up to 50 rows and 64 KiB, each value cut at 1 KiB; and **Search again**, below |
| status | `new`, `in progress`, `resolved`, `false positive`, `benign`; the last three close it |
| assignee | an account, or a team: `role:<name>`, everyone with that role |
| tags, resolution, case, snooze | as the page sets them |
| timeline | the item's opening, every change with who and when, the comments, and its firings |

**Grouping.** By default an item's entity is the first of the "who"
fields the rows carry (`user`, `src_user`, `dest_user`, `user_name`,
`account`) and the first of the "where" fields (`src_ip`, `src`,
`dest_ip`, `dest`, `dest_host`, `host`, `dvc`), the CIM names
([D332-2](review/DECISIONS.md)). Rows without either make one item for
the rule as a whole, as a health alert does. A rule chooses its own:
"In the alert inbox" in a saved alert's editor (group by these fields,
one item for the alert, or keep it out of the inbox), and "In the alert
inbox, group firings" in a detection's panel. In the API it is the
alert's `inbox` (`{"group_by": ["user"]}`, `{"whole": true}`,
`{"off": true}`) and a detection's `settings.inbox_group_by`. A report
(condition "every run") stays out unless its `inbox` says `on`.

One firing opens at most 25 items; past that, and past the ceiling on
open items (the settings, 5,000 by default), the rule's remaining
entities go to its one **overflow item**, "other entities", so a rule
that suddenly matches every host is one more item, not thousands.

**An action's limit is one notice.** When an alert's actions hold
sends back at their limits (a misconfigured search that would mail a
thousand people, [ALERTS.md](ALERTS.md), "Tokens, modes and limits"),
the run files one item of the alert's own, entity `limit=actions`,
whatever the number held back: its message names each action, what it
sent and held back and at which limit, and links to the saved search,
and its rows say the same. Later runs that hit a limit count on it
until it is closed. It comes even for an alert kept out of the inbox,
at the alert's severity or medium, whichever is higher
([D390-7](review/DECISIONS.md)).

**The throttle quiets the actions, not the inbox.** A run the throttle
held (no email, no webhook) still counts on its item: the inbox's
firings are every run whose condition held ([D332-3](review/DECISIONS.md)).

**Closed items stay closed.** A firing for an entity whose item was
closed opens a new item that names the old one ("recurred after #1042
was closed"). Snooze an item to keep it quiet for a while instead: a
snoozed item is hidden from the open views until then, and its firings
still count on it.

## The inbox page

**The list.** On the left, the views and the facets. Views: Open,
Assigned to me (yours and your teams'), Unassigned, New, Critical and
high, Snoozed, Closed, Everything, and the saved views: one's own and
the shared ones ("Save view" keeps the filters, the search and the sort;
sharing needs `inbox.triage`). Facets: status, severity, assignee,
source, rule and tag, each with its count under the other filters, so
picking a second value shows what it adds. Above the list, the search
box (rule, user, host, tag, message, `#1042`), "seen within", the sort
(priority, latest firing, newest, oldest, most firings, severity), the
row density and Refresh. The active filters show as chips. Each row has
the severity, the number and rule, the entity, tags and ATT&CK
techniques, the firings of the last day as bars with the count, the
assignee, the status (and a moon when snoozed) and when it was last
seen. On a phone each row is a card; the facets open from "Filters".

**Bulk changes.** Select rows (their boxes, `x`, or Shift+click) and the
bar over the list assigns, sets the status, resolves, marks false
positive, snoozes, tags or adds them to a case. A change to more than
one item is previewed first ("12 will change, 2 already so, 1 cannot"),
made when you confirm, and made in batches of 25 with its progress.

**An item.** The header has the rule, the entity, the severity, status,
assignee, snooze, case and tags, and the quick actions: Assign to me,
Assign, Status, Resolve, False positive (or Reopen), and under "More"
snooze, tags, a case, the severity, open in search, the rule's page,
turn the rule off, and delete (`inbox.admin`). Resolving asks for a
resolution note with reasons to press (remediated, contained, the rule
matches too broadly, an authorized change...); a false positive offers
the rule's settings on the Detections page, or the alert's editor, to
tune it. Under the header: first and last seen, the firings as a strip,
the events, and how long it has been open and when it was acknowledged.
Then:

- **Matching events**: the rows kept with the item, each expandable to
  every field and linkable to a case; and **Search again**, which runs
  the rule's query narrowed to the entity (`| search host="web-1"
  user="alice"`) from the rule's range before the first firing to a
  minute after the last, as you and under your index access. A
  correlation rule's item ([DETECTIONS.md](DETECTIONS.md), "Correlation
  rules") is one per group, its message is the group's count and window
  (`src=203.0.113.9: 12 matching events within 5m, ...`), each kept row
  has `window_start`, `window_end` and, with the public URL set,
  `events_link`, and Search again searches the events of the rules it
  names rather than counting again.
- **Timeline**: the opening, every change, the comments, and the firings
  after the first, collapsed when they come in a row. Comment with `@`
  to name someone (suggested as you type); Ctrl+Enter sends.
- **Entity summary**: the CIM fields of the kept rows with their
  commonest values and counts, each a search; and "every item for
  host=web-1", the inbox filtered to the entity.
- **The rule**: on or off, its schedule, severity, throttle, what it
  groups by, the ATT&CK techniques (linked to MITRE) and its search, with
  "Tune on the Detections page" (or "Edit the alert") and "Turn off".
- **Same entity, other items**: what else the inbox holds about it.

The sample rows and the entity summary are shown to a reader whose index
access covers where they came from: the indexes the rows name, for raw
events, and otherwise the index list the rule's search ran with
([D332-4](review/DECISIONS.md)). Others see the item without them.

**Keyboard.** `?` shows the sheet. `j`/`k` move, `o` or Enter opens, `u`
or Escape goes back, `/` searches, `x` selects, Shift+`x` selects every
row shown or none; `a` assign, `m` assign to me, `s` status (then `1` to
`5`), `r` resolve, `f` false positive, `z` snooze, `t` tags, `c` add to a
case, on the selection or the item under the cursor; on an item `e`
searches its events again and `n` writes a comment; `g` then `i`, `c` or
`m` goes to the inbox, the cases or the metrics.

## Cases

A case gathers items under one investigation: a title, a description, a
severity (the items' highest unless chosen), an owner (an account or a
team), a status (`open`, `in progress`, `closed`), tags and a timeline.
Open one from the inbox (select items, `c`, "A new case"), from an item,
or on the Cases tab. An item is in one case at most; adding it to
another moves it, and both timelines say so.

The timeline holds the case's opening and every change, the items added
and taken out, and what people add: **comments** (with mentions),
**notes** (an attachment as text: a title and up to 32 KiB, for a
ticket, an analysis, pasted output), **linked searches** (a query and a
range anyone can run again) and **linked events** (an event's fields,
from an item's events or pasted as JSON). One's own comments, notes and
links can be removed; the changes stay. Closing a case asks for its
resolution and can resolve its open items with it.

**Export** gives the case as Markdown or as a PDF on A4 pages: the
facts, the description and resolution, the items with their severity,
status, rule, entity, firings and assignee, each item's ATT&CK tags,
resolution and search, and the timeline. A linked event whose item the
reader may not see the rows of is exported without its fields.

## Metrics

The Metrics tab, over the last 7, 30 or 90 days (UTC days):

- open now by severity, unacknowledged, unassigned and snoozed;
- opened and closed in the window, the firings, and the share closed as
  false positive or benign;
- **time to acknowledge** (opening to a person's first action on it:
  an assignment, a status, a comment, a case) and **time to resolve**
  (opening to closing), each as the median and the 90th percentile;
- opened, closed and firings per day;
- **top rules** (the most items) and **noisy rules** (many firings,
  mostly closed as false positive or benign), each with "Tune" (the
  Detections page, or the alert's editor) and "Turn off";
- the workload by assignee, and the oldest open items.

The metrics are worked out from the items kept, so a window longer than
the retention of closed items counts only what is still there.

## Support replies

A reply from the Logline team on a support case this host sent is an
item of source `support` and rule `support-reply`, grouped by `case`:
one open item per case, each further reply a firing of it
([SELF-LOGGING.md](SELF-LOGGING.md), "The conversation"). Its title is
"Reply from the Logline team", its severity `info`, its message the
case id and the reply's first 300 characters. The item shows the
replies, newest first, **Open the conversation** (Settings, About, the
case) and, for accounts with `services.control`, a box to answer; the
answer goes to the case on logline.cloud. Closing the item changes
nothing on the case; the next reply opens a new item.

## Notifications

The bell in the top bar counts the unread notifications of the account
signed in; it opens a list of them, newest first, each a link to the
item or the case, with "Mark all read". An account hears of an item or
a case given to it (or to a team it is in), a comment or a mention that
names it, and a change of status or a comment by someone else on an
item it is assigned or a case it owns. The accounts with
`services.control` hear of a reply from the Logline team on a support
case (kind `support`). Nobody is told of their own
change, and a team's notice skips whoever the same change told already.
Each account keeps its last 100 notifications, none older than 30 days.

When Settings, Email has a server and the inbox settings say so (the
default), a notification is mailed too, to the account's address, with
the link when the public URL is set. The Inbox link carries the count of
new items, not snoozed.

## Who may do what

| Capability | Lets an account | Roles |
|---|---|---|
| `inbox.read` | see the inbox, items, cases and metrics; keep views of one's own; the bell | power, admin |
| `inbox.triage` | assign, set the status, comment, tag and snooze items; bulk changes; open and change cases and add to their timelines; share a view | power, admin |
| `inbox.admin` | the inbox settings; delete items and cases; change or delete anyone's view or case entry | admin |

Searching an item's events again needs `search` too, and reads what the
reader may read. An item is assigned to an account that holds
`inbox.read`, or to a role. Tuning or turning off a rule from an item
needs what the Detections page or the Saved searches page needs.

## Where it is kept

Items and cases are documents in the state store
([STORE.md](STORE.md)), one each: `inbox/items/<n>.json` and
`inbox/cases/<n>.json`, with `inbox/seq.json` (the next numbers),
`inbox/settings.json`, `inbox/views.json` and
`inbox/notices/<account>.json` ([D332-1](review/DECISIONS.md)). So:

- **Backups** hold them, whatever the backend, and a restore brings them
  back with the rest of the state ([BACKUP.md](BACKUP.md)).
- **On a cluster** they are in `logline_meta.documents`, the state every
  engine shares: the leader's scheduler files the firings, and any
  engine serves the pages, each seeing another's change within a few
  seconds (the store's poll). Within an engine, changes to items and
  cases are made one at a time, and a change is written at the version
  it read, so a change another engine made earlier is not overwritten.
  Across engines the write is a compare-and-swap that Keeper decides
  (#338,
  [decisions/STATE-CAS.md](decisions/STATE-CAS.md)): of several engines
  changing one item or case in the same instant, one write lands, the
  others wait for it to reach their replica and are made again on top
  of it, after a short random pause, up to 20 times. Before #338 the
  version check read the engine's own replica, and three changes to one
  item from three nodes at once kept one (lab cluster, 2026-11-17); a
  test now makes four changes to one item and four notes on one case
  from each of three replicas at once, and keeps all of them.
- **The command line** reads and changes the same documents.
- **Retention**: a closed item is removed 90 days after it closed, a
  closed case 365 days after (both in the settings); an item in a case
  that is not closed stays with the case. The leader sweeps hourly, and
  `logline inbox sweep` sweeps now; a sweep that removed anything is
  audited as `inbox.sweep`.

The inbox is not configuration: the configuration history holds its
settings (`inbox-settings.json`) and its shared views
(`inbox-views/<id>.json`) as records, not the items or cases
([CONFIG-HISTORY.md](CONFIG-HISTORY.md)).

## Settings

The gear on the inbox page (`inbox.admin`), `PUT /api/inbox/settings`,
or `logline inbox settings`:

| Setting | Default | |
|---|---|---|
| `retention_days` | 90 | keep a closed item this long, 1 to 3650 |
| `case_retention_days` | 365 | keep a closed case this long, 1 to 3650 |
| `max_open` | 5000 | the ceiling on open items, 100 to 100,000 |
| `email` | on | mail notifications too, when Settings, Email has a server |
| `destination`, `destination_kinds` | none; `assigned` | post the notices of these kinds (`assigned`, `mention`, `comment`, `status`, `case`) to a chat destination too, once per change ([NOTIFICATIONS.md](NOTIFICATIONS.md)) |

## Audit

`inbox.change` (with what changed), `inbox.comment`, `inbox.bulk`,
`inbox.delete`, `inbox.view.create`, `inbox.view.update`,
`inbox.view.delete`, `inbox.settings`, `inbox.sweep`, `case.create`,
`case.update`, `case.entry`, `case.entry.delete`, `case.items`,
`case.export`, `case.delete`. A firing is audited as the alert's
`alert.fired`, as before.

## From the command line

```
logline inbox list [--status open] [--severity high,critical] [--assignee me|none|<account>|role:<name>] [--rule <id>] [--q text] [--json]
logline inbox show 1042 [--json]
logline inbox assign 1042 alice            # or role:soc, or none
logline inbox status 1042 false_positive --note "the backup job"
logline inbox comment 1042 "checked with the owner"
logline inbox tag 1042 change-1042 [--remove]
logline inbox snooze 1042 4h               # or off
logline inbox metrics [--days 30] [--json]
logline inbox cases [--json]
logline inbox export C-7 --format pdf --out case-7.pdf
logline inbox settings [--retention-days 30] [--case-retention-days 400] [--max-open 2000] [--email off]
logline inbox sweep
```

Changes are made as `--as` (default `cli`) and audited; notifications
are the engine's to send, so a change from the command line tells
nobody.

## Endpoints

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/inbox` | `inbox.read` | the list: `status` (statuses, `open`, `closed`, `all`; `open` by default), `severity`, `assignee` (`me`, `mine`, `none`, an account, `role:<name>`), `source`, `rule`, `tag`, `case` (`any`, `none`, a number), `entity` (`field=value`), `snoozed` (`hide`, `only`, `show`), `seen` (`24h`, `7d`), `q`, `sort`, `offset`, `limit` (200, at most 1,000); the items without their rows and timelines, `total`, the `facets`, and the open, snoozed and unassigned counts |
| `GET /api/inbox/{n}` | `inbox.read` | one item with its rows (or `rows_hidden`), `entity_summary`, the `rule` (exists, on, schedule, what it groups by, `can_edit`), its `case` and `related` items |
| `GET /api/inbox/{n}/events` | `inbox.read`, `search` | the rule's search narrowed to the entity over the item's time, run as the caller: `query`, `earliest`, `latest`, `columns`, `rows` (`?limit=`, 200) |
| `PATCH /api/inbox/{n}` | `inbox.triage` | `status`, `resolution`, `assignee` (`""` unassigns), `severity`, `tags`, `add_tags`, `remove_tags`, `snooze_until` (a zero time wakes it), `comment`; answers the item and the number of changes |
| `POST /api/inbox/{n}/comments` | `inbox.triage` | `{"text"}`; `@name` mentions |
| `DELETE /api/inbox/{n}` | `inbox.admin` | delete an item |
| `POST /api/inbox/bulk` | `inbox.triage` | `{"ids": [...], "change": {...}, "dry_run"}`, up to 500 ids: per id whether it changed (or would) |
| `GET /api/inbox/metrics` | `inbox.read` | `?days=` (30; 1 to 365): the metrics above |
| `GET /api/inbox/people` | `inbox.read` | the accounts that read the inbox and the roles, for assigning and mentions |
| `GET`, `POST /api/inbox/views`; `PUT`, `DELETE /api/inbox/views/{id}` | `inbox.read` (sharing `inbox.triage`) | the saved views: `name`, `filter` (the list's query string), `sort`, `shared` |
| `GET`, `PUT /api/inbox/settings` | `inbox.read`; `inbox.admin` | the settings, and whether mail is set up |
| `GET /api/cases` | `inbox.read` | the cases (`?status=active|open|in_progress|closed`) with their open items and severities |
| `POST /api/cases` | `inbox.triage` | `{"title", "description", "severity", "owner", "tags", "items"}`; 201 with the case |
| `GET /api/cases/{n}` | `inbox.read` | the case with its timeline and items |
| `PATCH /api/cases/{n}` | `inbox.triage` | `title`, `description`, `severity`, `status`, `owner`, `tags`, `resolution`, `close_items` |
| `POST /api/cases/{n}/entries` | `inbox.triage` | `{"kind": "comment"|"note"|"search"|"event", "title", "text", "query", "earliest", "latest", "event", "item"}` |
| `DELETE /api/cases/{n}/entries/{entry}` | `inbox.triage` | remove one's own comment, note or link (`inbox.admin`: anyone's) |
| `POST /api/cases/{n}/items` | `inbox.triage` | `{"add": [...], "remove": [...]}` |
| `GET /api/cases/{n}/export` | `inbox.read` | `?format=md|pdf` |
| `DELETE /api/cases/{n}` | `inbox.admin` | delete a case; its items stay |
| `GET /api/notifications`, `POST /api/notifications/read` | signed in | the caller's notifications, unread count and new items; mark `{"ids"}` or `{"all": true}` read |

Errors are 400 `invalid` with the reason, 403 with the capability, 404
for an item, case or view that is not there (or not yours), and 409
when an item kept changing under a change eight times running.

## Not yet

  (#334,
  #336).
- Rules that assign new items by themselves, and service levels with
  reminders.
- Files as case attachments (notes are text).
