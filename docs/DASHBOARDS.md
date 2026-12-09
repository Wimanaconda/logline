# Dashboards

A dashboard is a grid of panels, each drawing one search: pie, bar, line
and area charts, tables, gauges, single values, scatter plots, heatmaps,
maps and event lists. Base searches are
defined once at the top of the page and extended by the panels that
reference them, and inputs (text boxes and dropdowns) feed values into
the searches as `$tokens$`. Dashboards are saved on the server, so
everyone who signs in sees the same ones; a user (the `dashboards.write`
capability) may create dashboards and change or delete their own, an
admin (`dashboards.admin`) any, and a readonly account (`dashboards.read`)
views them ([AUTH.md](AUTH.md) has the roles). A panel's search runs as
the viewer, so it only reads the indexes the viewer may search.
Logline ships four of its own for watching itself, and three over the
Common Information Model fields the sourcetype library fills
([INGESTION.md](INGESTION.md), "Sourcetypes"): web access,
authentication and network traffic.

## The list

**Content, Dashboards** in the top bar opens your home dashboard when you have
one (see "Home dashboard"), else the list; **All dashboards** is the
list (`#dashboards?all=1`). The list has a folder column on the left and
two sections:

- **Your dashboards**: the tenant's, each with a picture of its layout
  (drawn from the panels' places, no search), its folder, its owner, when
  it last changed and by whom, and its tags. Favorites come first. A
  dashboard marked **private** is seen by its owner and by admins only,
  and by the accounts and roles it is shared with; the rest are shared
  with everyone who can view dashboards.
- **Built in**, marked Logline: the dashboards that ship with the engine
  for watching the platform itself. They are read-only, change with the
  engine (they are part of the binary, never stored with the tenant's),
  and **Clone to edit** on one makes a copy of your own; the copy no
  longer changes with the engine. A built-in that reads only indexes the
  viewer may not search is left out of that viewer's list.

| Built in | Reads | Shows |
|---|---|---|
| Ingest | `index=*`, `index=_*` | events per index, by sourcetype, input (source) and host, and the indexing delay |
| Search activity | `index=_audit` | searches by account, their duration, the slowest, those cut at a cap or refused, the failed ones |
| Engine health | `index=_internal`, `index=_metrics` | errors and warnings by component, the engine's requests by status and duration, the latest errors; then the Health page's figures over time from `index=_metrics` ([HEALTH.md](HEALTH.md)): the data disk's use now and the last hour's average select time, CPU and memory by service, disk use by disk, ClickHouse selects, inserts and select time, Vector's events in and out, and the running searches and jobs |
| Audit | `index=_audit` | sign-ins and failures; account changes (`user.*`: creation, role or disabling, password reset, deletion), token and password changes; service control; events by kind |
| Web access | `index=*` | requests over every Web-model sourcetype (`nginx:access`, `apache:access`, `haproxy:http`, `iis:w3c`, `caddy:json`, `traefik:json`, `zeek:json`'s http records; a line with no `http_method` is no request): requests and clients, 4xx and 5xx, status classes over time, status codes, the top URLs and clients, bytes, latency where the server logs a `duration`, methods, by sourcetype and server, the slowest URLs |
| Authentication | `index=*`, `index=_audit` | sign-ins over every Authentication-model sourcetype (`linux_secure`, `postgresql`, `mysql:error`, `windows:event:json`, `aws:cloudtrail` console sign-ins, `auditd`, `postfix` SASL, `cisco:asa` AAA, `logline:audit`; the events with `action` `success` or `failure`): successes and failures over time, by application, failures by sourcetype, lockout-like bursts (five or more failures from one address in five minutes), the top users and sources, failures by user and source |
| Network traffic | `index=*` | connections over every Network Traffic-model sourcetype (`cisco:asa`, `pfsense:filterlog`, `suricata:eve`, `zeek:json`'s conn records; the events with `action` `allowed`, `blocked` or `teardown`): connections, blocked, sources and destinations, by action over time, by transport, blocked sources, destination ports, bytes, top talkers, and what blocks (the rule, or the sensor's signature) |

The search box matches the title, description, owner and tags; the
scope picks all, your own, your favorites or those shared with you; a
tag under it narrows to that tag.

**Folders.** A dashboard's folder is a path of up to three names, such
as `Ops/Web`, set in the editor under the tags. The folder column lists
every folder of the dashboards you can see, with how many sit in each
and under it; picking one shows that folder and the ones below it, and
**All** shows everything. A folder exists while a dashboard is in it:
there is nothing to create, share or delete, and a dashboard's own
privacy is the only permission. The built-ins sit in `Logline`.

**Sparklines.** The **Sparklines** switch draws a small line on each
card from its first panel (the top row, then the leftmost), run as you
over the dashboard's default range with the inputs at their defaults,
when that panel's result is a time series. Each card's search runs as
the card comes into view, no more at a time than your concurrent-search
cap allows (at most four), so a long list costs a search per card you
scroll past. The switch is remembered in this browser and is off until
you turn it on; off, the list runs no search. The star on a card marks a favorite; favorites are each
account's own (`dashboard-favorites.json` in the data directory) and go
when the account is deleted, as a dashboard's stars go when it is. A
favorites file the engine cannot read is logged and the list shows
without stars. Tags are set in the editor, under the description: up to
ten lower-case words (letters, digits, dashes and underscores); the
editor keeps the first ten and says so, and the server refuses more or
a tag with other characters.

**Private or shared.** The editor's "Private: only you and admins see
it" decides who sees a dashboard. Sharing one takes the
`dashboards.share` capability ([AUTH.md](AUTH.md): the `power` and
`admin` roles): without it the box is locked on, so a `user` account's
dashboards, its imports and its copies of others' are private, and only
an account that can share (or an admin, on anyone's) can make one
shared. A dashboard that is already shared stays shared when its owner
edits it without the capability, and anyone who can edit a dashboard
may make it private. To everyone but its owner, admins and those it is
shared with, a private dashboard does not exist: it is not listed, and
its URL answers 404.

**Shared with chosen people.** Under the private box, **Also visible
to** takes accounts and roles (comma separated, with the existing ones
offered): those accounts, and every account holding one of the roles,
see the private dashboard and can open it, but not change it. On their
list it says "shared with you"; on the owner's, "private, shared with
3" with the names in its tooltip. Adding a name takes
`dashboards.share`, as sharing with everyone does; removing one never
does, so an owner without the capability can narrow a list an admin
set. Names are kept as written, so an account or role created later
with that name sees it. Each panel still runs as the viewer, over the
viewer's indexes. A dashboard shared with everyone ignores the list.

## Home dashboard

**Make this my home dashboard** in the view's menu (the button beside
**Present**) makes **Content, Dashboards** in the top bar open that dashboard
instead of the list; **Stop using as home** undoes it, and the list
marks it "home". Each account has its own, kept beside its favorites
(`dashboard-homes.json`), and it goes when the dashboard is deleted or
the account is. A home the account can no longer see is ignored and the
list shows. The search page stays where a sign-in lands.

## Using them

**New dashboard** opens the editor on an empty one and **Import JSON**
creates one from an exported file. On the search page, **Add to dashboard**
next to a result puts that search on a dashboard of yours, or on a new
one, as the visualization that fits the result. In the editor:

- The title and description are at the top, with the default time range
  (the range every panel uses unless it has its own), the time zone and
  the auto-refresh period.
- **Inputs** is the bar under the head. **Add input** gives one an id
  (lower-case letters, digits and underscores), a label, a type and a
  default. A text box passes what is typed; a dropdown lists fixed
  choices (one per line, `value` or `Label=value`) or the rows of a
  search of its own, such as `index=app | stats count by service`, with
  the value and label columns named (the first column when not) and an
  optional **All** choice. The searches read an input as `$id$`. An
  input set to one panel (**Panel: ...** instead of **Whole dashboard**)
  shows in that panel's head; see "Inputs and tokens".
- **Base searches** is the strip under the inputs. **Add base search**
  gives it an id and a query; a base search can have its own time range.
  Removing one that panels extend turns its query into theirs.
- **Add panel** opens the panel editor: a title, the visualization, the
  search (its own, or a base search extended with commands that start
  with a pipe, such as `| stats count by status`), a time range, and the
  settings of the chosen visualization, with a live preview on the right
  (`Enter` in the query runs it). **Add to dashboard** puts it on the grid.
- On the grid, drag a panel by its head and resize it by its edges. Each
  panel's tools open it in the search page, download its result as CSV,
  edit, duplicate or remove it.
- **Save** stores the dashboard; **Cancel** drops the changes. Saving a
  dashboard someone else changed in the meantime is refused, so nobody's
  work is overwritten unseen. **Export JSON** downloads the dashboard as
  the document below, for a backup, a copy on another host, or editing
  by hand.

Viewing a dashboard, the inputs sit under the head; changing one reruns
the panels whose searches mention it. The time picker overrides the
dashboard's default range for that visit; a base search's or a panel's
own range still wins, as it does in the editor. The URL carries the
range and the input values (`#dashboards/web?earliest=-7d&in.host=web1`),
so a link shares a filled-in view. **Refresh** reruns every panel (the
time it last ran is shown beside it), and the auto-refresh select keeps
doing so. The base-search strip shows, per base search, how many panels
extend it, the range they ran over, the slowest one and the first
error. Clicking a slice or a bar opens the search page with that value
added to the search, or, when the panel says so, sets a dashboard input
to the value (a pie of services that fills the service input, say), or
opens another dashboard with the value in one of its inputs (see
"Drilldown into another dashboard"); the arrow in a panel's head opens
its whole search. On a dashboard you can
edit, the pencil beside it opens the panel editor over the view (the
search, the visualization and its settings, the range, the live
preview), and **Apply and save** stores the dashboard with that change
and reruns the panel; a dashboard someone else changed in the meantime
is not overwritten, the dialog says so and offers the saved copy.
Built-ins and dashboards you cannot edit have no pencil. **Present** shows the
dashboard alone, full screen, for a wall display; `?kiosk=1` on the URL
opens it that way. The menu button beside it exports the dashboard as
JSON or duplicates it.

The Light/Dark switch redraws every chart in the other palette.

## Examples

Two dashboards over the fixture dataset (`bin/logline dev load`:
indexes `web`, `app` and `os`) are in
[examples/dashboards/](examples/dashboards/), as **Export JSON** writes
them:

- [web-and-app-overview.json](examples/dashboards/web-and-app-overview.json):
  traffic, errors and latency over two base searches, `web`
  (`index=web sourcetype=nginx:access`) and `app`
  (`index=app sourcetype=json`). Requests per five minutes, the 5xx rate
  as a gauge, app latency p95, SSH failures from
  `index=os sourcetype=linux_secure`, requests by status over time, a pie
  of status codes, the top paths, p50 and p95 latency, log levels by
  service, and the latest warnings and errors. The last four hours,
  refreshed every minute.
- [service-drill-down.json](examples/dashboards/service-drill-down.json):
  one base search over `index=app`, narrowed by three inputs: a Service
  dropdown filled by a search, a Status text box and a Level dropdown
  with fixed choices. Events per five minutes, a p95 latency gauge, a pie
  of statuses and a bar of events by service that set the Status and
  Service inputs when clicked (`"drilldown": "token"`), p95 latency by
  service, and the recent events.

They fit any tenant whose `web`, `app` and `os` indexes carry those
sourcetypes and fields (`status`, `uri_path`, `service`, `level`,
`duration_ms`, `action`); elsewhere the panels stay empty until the
searches are edited. To import one, **Import JSON** on the Dashboards
page and pick the file, or post it with a token:

```bash
curl -H "Authorization: Bearer ll_..." -H "Content-Type: application/json" \
  --data-binary @docs/examples/dashboards/web-and-app-overview.json https://host/api/dashboards
```

The import takes the id from the title (`web-and-app-overview`), the
caller owns the copy, and it is an ordinary dashboard from then on: edit,
tag or delete it like any other. The repository's tests import both, so
they stay in step with the dashboard model.

## Inputs and tokens

An input's value replaces `$id$` wherever a base search, a panel's
commands or a panel's own search mentions it, before the search runs:
with the base search `index=app service=$svc$` and `checkout` chosen,
the panels run `index=app service=checkout ...`. The value is put in as
it is, so a token can stand for a field value, a field name
(`| stats count by $field$`) or a whole clause; an input left empty, or
a dropdown's **All** choice, becomes `*`, so a blank text box matches
everything. The server checks on save that every token names an input
and that the searches parse with the defaults in place. A dropdown fed
by a search runs that search over the dashboard's range (or its own) when
the dashboard opens; its choices are the rows, so keep it to a `stats`
or `top`.

A **multi-select** has the same choices as a dropdown, fixed or from a
search, in a box of checkboxes, and its token is built from the values
chosen: each between `value_prefix` and `value_suffix`, joined by
`delimiter` (` OR ` unless set), the whole between `prefix` and
`suffix`. With `(` and `)` around, `host="` and `"` around each value,
the base search `index=web $hosts$` runs as
`index=web (host="a" OR host="b")`; with `host IN ($hosts$)`, `"` on
both sides of each value and `, ` between, it runs as
`host IN ("a", "b")`. Nothing chosen is the one value `*` with the same
fixes around it (`(host="*")`), so a blank box matches everything. Its
default is the values separated by commas.

A **time range** input is a time picker in the inputs bar, with the
dashboard's presets and a custom pair, and its value is a range rather
than text: a base search or a panel follows it by picking *Follows
input* in its own time range (saved as `$id$` for both `earliest` and
`latest`), so one dashboard can show two periods side by side, or let a
section follow a picker of its own while the rest follows the
dashboard's range. Its default range is the input's `earliest` and
`latest`; empty, it starts at the dashboard's range. A search cannot
mention a time input's token; the server refuses a `$id$` in a range
that names anything but a time input, and one that names it as only
one end.

Every input's value goes into the view's URL (`in.hosts=a,b`,
`in.t=-7d,now`), so a link carries the choices.

**An input of one panel.** An input whose `panel` names a panel is drawn
under that panel's head instead of in the bar, and only that panel's
own commands may mention its token (the part after its base search, or
its whole search when it has none); a time input of a panel may set
only that panel's range. A base search is shared, so it may not mention
a panel's input, and neither may another panel; the server refuses
both on save. Changing it reruns that panel alone, slicing its base's
kept result when it has one, so a "top N" box on one table costs no
base search. Ids stay unique across the dashboard, so `in.<id>` in the
URL still names one input. Removing the panel in the editor leaves its
inputs for the whole dashboard; duplicating it copies them, renamed
(`n` becomes `n_p7`) in the copy's search.

## Drilldown into another dashboard

A pie or bar panel's click can open another dashboard: **Open another
dashboard with the value**, the dashboard, and the input there that
takes the clicked value (`drilldown: dashboard`, `drilldown_dashboard`,
`drilldown_input`). The target opens over the clicking panel's time
range, with every input this dashboard has a value for that the target
also has (a host chosen here stays chosen there), and the clicked value
in the input named; an input the target lacks is dropped. A pie of
services on an overview can open a service drill-down with
`in.service=checkout` filled in. A target that was deleted, or that the
viewer cannot see, answers as any missing dashboard does.

## Time zone

A dashboard's searches run in UTC unless it names a time zone (`tz`, an
IANA name such as `Europe/Berlin`, set beside the default range in the
editor). With one, every search the dashboard runs (base searches,
panels, the choice searches of dropdowns) is sent with that zone, as the
search API's `tz` ([README](../README.md), [JOBS.md](JOBS.md)): `earliest=-7d@d` snaps to
the zone's midnight, a time without an offset is the zone's, and
`timechart span=1d` or `bin span=1w` buckets start at its midnight (a
day with a daylight-saving change is 23 or 25 hours long). Times on the
dashboard (chart axes and tooltips, table cells, when it last ran) show
on the zone's clock, and the view's head names the zone. Spans shorter
than a day count from the epoch in UTC whatever the zone, so in a zone
whose offset is not whole hours an hourly bucket starts at :30.

## Base searches and panels

A base search is the shared part of a query, and its result is shared
too: when two or more panels extend the same base over the same range,
the dashboard runs the base once as a search job ([JOBS.md](JOBS.md))
and each panel's own commands run over the job's result in the engine
(`POST /api/v1/jobs/{id}/search`), so the dashboard costs one ClickHouse
search per base rather than one per panel. The base strip says so ("ran
once in 120 ms, 125 rows, sliced for 5 panels"), and a sliced panel's
header says "from the base".

The job is kept once the panels are drawn, for the engine's job TTL
([JOBS.md](JOBS.md): ten minutes), and a later run that cannot change
the base's result slices it again instead of running the base: a change
to an input only the panels' own commands mention, a panel edited,
added or duplicated in the editor, a drilldown that sets such an input.
The strip then says "kept from 12:03:14, 125 rows, sliced for 5
panels", and a panel alone on its base slices the kept result too. A
run that may change the result is fresh and drops the kept jobs:
**Refresh**, the auto-refresh, the time picker, and a change to an
input the base mentions (the base's query with the inputs in place and
its range are what a kept result is keyed by). Leaving the dashboard
drops them too; one the engine has already dropped (its TTL ran out, or
the account's cap of held jobs pushed it out) is simply run again. The
kept jobs count against the account's held jobs while the dashboard is
open, at most one per base and range.

**Reusing a result across refreshes and dashboards.** A base search can
say how old a result may be and still be used: **Reuse up to** 1, 5 or
15 minutes or an hour in the editor (`reuse_s`, up to 3,600). Its runs
then ask the engine for a job with `reuse_s` ([JOBS.md](JOBS.md)): your
own finished result of the same search (the query with the inputs in
place, the range as written, the zone and the event limit) that is
young enough answers instead of a new search. **Refresh**, the
auto-refresh, another dashboard whose base is the same search, and
another tab all reuse it, and the strip says "reused from 12:03:14". The
job is not dropped on a refresh or on leaving the dashboard; it is kept
for the reuse age (or the job TTL, if longer) and then expires. It is
always your own: another account's result is never used, since its
indexes, roles or macros may differ, and a change to your index access
gets a fresh search. A relative range is compared as written, so with a
five-minute reuse a `-24h` panel may end up to five minutes ago; leave
it at **Fresh every run** where that matters, or for a base that returns
raw events past the cap (its panels run their own searches anyway).

A panel runs its own search instead, the base query with its commands
appended, when sharing would save nothing or change what it shows:

- a panel alone on its base: one search beats a job and a slice;
- a panel whose commands do not start with a pipe, or cannot run in the
  engine, such as `transpose` (the slice answers 400 and the panel
  falls back to its own search);
- every panel of a base that returns raw events when the event cap cut
  them. The base is asked for the host's cap of events
  ([SEARCH-LIMITS.md](SEARCH-LIMITS.md)); when more matched, the panels'
  aggregations would see part of the data, so each runs its own search,
  whose `stats` or `timechart` run in SQL over everything. A base that
  ends in a transforming command is complete and always shared; a base
  of raw events is shared while its events fit under the cap.

So keep a base to the filter and the first aggregation
(`index=web | bin _time span=1m | stats count by _time, status`) and let
the panels sum, pick and chart from there. Panels with the same query
and range share one request either way. A dashboard runs its searches
through a pool the size of the account's concurrent-search cap and waits
out a busy answer, so it never trips the 429 by itself; it still counts
against the host's cap while it runs, and a shared base is one job under
the account's jobs cap while its panels are drawn.

How a panel reads its result:

| Type | What it draws |
|---|---|
| `line`, `area` | one series per numeric column over `_time` (a `timechart`), or over the first text column; smooth, stacked, points, axis from zero |
| `bar` | one series per numeric column by the first text column (`stats count by host`, `top`, `chart ... over ... by ...`); vertical or horizontal, stacked, value labels |
| `pie` | the first text column as slices, the first numeric column as values; donut or full, rose, labels, slices kept before the rest fold into "other" |
| `table` | every column, sortable by clicking a header; rows shown |
| `gauge` | one number: the chosen field, or the first numeric column, of the first row (a `stats`) or of the newest complete bucket (a `timechart`); minimum, maximum, unit, decimals, amber and red thresholds, "lower is worse" |
| `single` | the same number, large, with the change against the previous bucket and a sparkline when the result is a time series; the thresholds colour it |
| `scatter` | one point per row: x and y from two numeric columns (named, or the first two), one series per value of a text column when there is one (`stats avg(cpu) as cpu avg(mem) as mem by service`), points sized by a third numeric column when named |
| `heatmap` | a grid of cells shaded by a value: from two text columns and a number (`stats count by source, host`, the first as columns), or from a row column and one numeric column per value (`chart count over host by status`); values in the cells optional |
| `map` | the world's countries (Natural Earth, 110 m): points where the result has latitude and longitude columns (`lat`/`latitude`, `lon`/`lng`/`longitude`, or named), sized by a number; else countries shaded by a number where a text column holds country names. Names are Natural Earth's (`Germany`, `United States of America`, `Bosnia and Herz.`), matched without case, with common other spellings (`United States`, `USA`, `UK`, `Czech Republic`, `Russian Federation`); a name not on the map is listed under it. Drag to pan, scroll to zoom |
| `events` | raw events, newest first, as the search page lists them: the time, `_raw`, and chosen fields under each; events shown (50 unless set), long lines wrapped or cut |

The category and value fields can be named instead of detected, and a
unit and decimals apply to every chart. The engine has no IP location
lookup yet: a map needs coordinates or country names that a sourcetype,
a lookup or an `eval` already gives. A `timechart`'s newest bucket is
still filling, so gauges and single values skip it by default ("Skip the
newest, still-filling bucket").

## Downloads, reports and embedded panels

These draw the dashboard on the engine, where no browser runs: each
panel's search runs as an account (a job under its caps, two at a time),
and the result is drawn from scratch as PDF or SVG in the light palette,
the dashboard's grid kept: axes, series, legends, the first rows of a
table, the newest events, the map's countries. It is a plain drawing of
the results, not a copy of what ECharts draws in the browser: no
tooltips, no animation, at most 40 bars, and text in the PDF's standard
Helvetica and Courier (a character those cannot show prints as `?`). A
panel whose search fails shows its error in its place.

**Download.** **Download PDF** and **Download SVG** in the view's menu
draw the dashboard as you see it: your indexes (an API token's own index
list when you download through one), the range and inputs in
the view, the dashboard's time zone (`GET
/api/dashboards/{id}/export?format=pdf`, with the view's `earliest`,
`latest` and `in.<id>` parameters). The PDF is A4 landscape, the
dashboard's title, range, zone and when it was drawn at the top, a new
page where the next row of panels would not fit, and page numbers; the
SVG is one image 1,200 pixels wide. Each download is audited
(`dashboard.export`).

**Scheduled reports.** **Reports and embed links** in the menu (for
those who can edit the dashboard) holds up to five reports. A report
has a schedule (five cron fields, as a scheduled search's, read in the
dashboard's time zone: `0 8 * * 1-5` is weekdays at eight), up to 20
recipients, PDF or SVG, a subject (`Logline report: <title>` unless
set), its own range or the dashboard's, and can be paused. Adding or
changing reports takes `searches.schedule` and `alerts.write`, as a
scheduled search with an email action does. At its minute the cluster's
leader (or the one engine) draws the dashboard as its owner (the owner's
indexes, the inputs at their defaults) and mails it through Settings,
Email with the file attached, 5 MiB at most. The minute is claimed in
the engine's store first, so an engine that takes over the lead does not
send it twice, and a minute the engine missed is not caught up: a
report is a summary of now. The dialog shows each report's next run and
its last one, sent with its size or failed with the reason (no email
set up, an owner deleted, disabled, without `search` or
`dashboards.read`, or reading no index, a file too large); each run is
audited (`dashboard.report`) and a failure logged.

**Who may change what runs as the owner.** Reports and embed links draw
the dashboard as its owner, so while a dashboard has either, an account
other than the owner (`dashboards.admin`) may change its base searches,
inputs, range, time zone or panel searches, change or add its reports,
or make an embed link, only when its access covers the owner's: every
index the owner may read now, and `search` and `dashboards.read`
([AUTH.md](AUTH.md), "Objects that run as their owner"). Otherwise the
save is refused (`403`, `kind: "owner_access"`) and audited with the
owner; a title, a description, sharing and the layout are not changes of
what runs. When the owner no longer may (deleted, disabled, without the
capabilities, reading no index) the dashboard's page says so in a
banner (`owner_problem` on `GET /api/dashboards/{id}`), its reports fail
with the reason, its embed links answer 404, and the Health page's
**run-as owners** check counts it.

**Panel options and the drawing.** The engine's drawing takes its
colours from its own palette, never from a panel's options, and writes
every text through an escape. A panel option that names a colour (a key
with `color` or `colour` in it, or `palette`) must still be `#rgb`,
`#rrggbb` or one of the palette's names (`ok`, `warn`, `bad`, `accent`,
`muted`, `text`, `chart-1` to `chart-10`), alone or in a list; a
dashboard with another value is refused when it is saved (`400`,
`invalid`), so nothing that reaches the PDF, SVG or an embed can carry
markup.

## Embedding a panel

**Make a link** in the same dialog, for a panel, makes a secret link
that shows that panel on another page without signing in:
`/embed/<id>.<secret>` is a page that draws it and reloads every minute,
`/embed/<id>.<secret>.svg` the image alone, and an `<iframe>` snippet is
offered. Any site may frame these two addresses; nothing else of the
engine may be framed. The link is shown once: the engine keeps a hash of
the secret, never the secret, so a lost link is revoked and made again.
The panel runs as the dashboard's owner with the inputs at their
defaults, at most once a minute per link (later views in the minute get
the same drawing), and the dialog counts the searches each link ran.
Anyone who has the link sees what the owner sees in that panel, so
making one takes `dashboards.share` as well as the right to edit the
dashboard; making and revoking are audited (`dashboard.embed.create`,
`dashboard.embed.delete`). A link stops when it is revoked, when its
panel or dashboard is deleted, or when the owner's account is deleted or
disabled, loses `search` or `dashboards.read`, or may read no index;
it then answers 404. The links live in
`dashboard-embeds.json` and are not part of the configuration history;
up to 20 per dashboard.

## API

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/dashboards` | `dashboards.read` | list: id, title, description, owner, panel count, `updated_at`, `updated_by`, `can_edit`, `private`, `builtin`, `reads`, `tags`, `favorite` (the caller's), `home`, `folder` (`Logline` for a built-in), `shared_with` (to those who can edit it) or `shared` (a private dashboard that reached the caller by name or role), `first` (the first panel's type, query with the inputs at their defaults, range and zone, for a sparkline), `thumbnail` (each panel's type and place); another account's private dashboards are left out unless shared with the caller; the answer also has `home`, the caller's home id |
| `GET /api/dashboards/{id}` | `dashboards.read` | the dashboard and `can_edit`; built-ins included (`builtin: true`, never editable); another account's private dashboard is 404 |
| `PUT /api/dashboards/{id}/favorite` | `dashboards.read` | `{"favorite": true}` marks it one of the caller's favorites, `false` unmarks it |
| `GET /api/dashboard-home` | `dashboards.read` | `{"id": ...}`, the caller's home dashboard, `""` with none or when the caller can no longer see it |
| `PUT /api/dashboard-home` | `dashboards.read` | `{"id": "web"}` makes it the caller's home (it must be one the caller can see), `{"id": ""}` clears it |
| `POST /api/dashboards` | `dashboards.write` | create; the caller owns it; an empty `id` is made from the title; `"private": false` (the default) or a `shared_with` needs `dashboards.share` too, else 403 `forbidden` naming it |
| `PUT /api/dashboards/{id}` | `dashboards.write` or `.admin` | replace own (`dashboards.admin`: any); send the `updated_at` you loaded and a dashboard changed since answers 409 `conflict`; turning a private dashboard shared, or adding to its `shared_with`, needs `dashboards.share` |
| `DELETE /api/dashboards/{id}` | `dashboards.write` or `.admin` | delete own (`dashboards.admin`: any); a built-in answers 403 to both |
| `GET /api/dashboards/{id}/export` | `dashboards.read` | the dashboard drawn as the caller: `format=pdf` (the default) or `svg`, `earliest`, `latest`, `in.<id>` as the view's URL has them; a file to download |
| `GET /api/dashboards/{id}/reports` | `dashboards.read`, and the right to edit it | per report id: `next` run, the cron's `schedule` in words, and the `last` run (`last_due`, `last_run`, `ok`, `error`, `bytes`) |
| `GET /api/dashboards/{id}/embeds` | the right to edit it | its links: `id`, `panel`, `panel_title`, `created_by`, `created`, `draws`, `last_draw`; never the secret |
| `POST /api/dashboards/{id}/embeds` | the right to edit it and `dashboards.share` | `{"panel": "p1"}` makes a link; 201 with `url` (`/embed/<id>.<secret>`) and `image`, shown this once |
| `DELETE /api/dashboards/{id}/embeds/{embed}` | the right to edit it | revokes a link |
| `GET /embed/<id>.<secret>`, `GET /embed/<id>.<secret>.svg` | the link | the panel's page or image, without a sign-in; 404 for a link that does not exist or was revoked |

Every id starting with `logline-` is the built-ins', the seven shipped
today and any added later, so a tenant dashboard never gets one:
creating or importing a dashboard with such an id answers 400
`reserved`, and a title that would make one ("Logline metrics") gets the
owner's name in front (`ann-logline-metrics`). Clone posts the built-in
under a new title; the copy drops `builtin` and `reads` and belongs to
the caller.

A dashboard:

```json
{
  "id": "web", "title": "Web traffic", "description": "", "private": false,
  "folder": "Ops/Web",
  "earliest": "-24h", "latest": "now", "tz": "Europe/Berlin", "refresh_s": 60,
  "inputs": [
    {"id": "host", "label": "Host", "type": "dropdown", "default": "*", "all": true,
     "search": "index=web | stats count by host", "value_field": "host", "label_field": ""},
    {"id": "status", "label": "Status", "type": "text", "default": ""},
    {"id": "top", "label": "Top", "type": "text", "default": "10", "panel": "paths"}
  ],
  "searches": [{"id": "web", "query": "index=web sourcetype=nginx:access host=$host$ status=$status$", "earliest": "", "latest": "", "reuse_s": 300}],
  "panels": [{
    "id": "status", "title": "By status", "type": "pie",
    "base": "web", "query": "| stats count by status",
    "earliest": "", "latest": "",
    "layout": {"x": 0, "y": 0, "w": 4, "h": 4},
    "options": {"donut": true, "drilldown": "token", "drilldown_token": "status"}
  }, {
    "id": "paths", "title": "Top paths", "type": "bar",
    "base": "web", "query": "| top limit=$top$ uri_path",
    "earliest": "", "latest": "",
    "layout": {"x": 4, "y": 0, "w": 8, "h": 4},
    "options": {"horizontal": true, "drilldown": "dashboard", "drilldown_dashboard": "path-detail", "drilldown_input": "path"}
  }],
  "reports": [{"id": "r1", "cron": "0 8 * * 1-5", "to": ["ops@example.com"], "format": "pdf", "subject": "", "earliest": "-24h", "latest": "now"}]
}
```

An input is `text`, `dropdown`, `multiselect` or `time`; a dropdown or
multi-select has `choices` (`[{"label": "Errors", "value": "error"}]`)
or a `search` with `value_field` and `label_field`, and `all` adds a
dropdown's All choice; a multi-select has `prefix`, `suffix`,
`value_prefix`, `value_suffix` and `delimiter` (each up to 200
characters); a time input's `earliest` and `latest` are its default
range. An input's `panel`, when set, is the one panel it belongs to.
`folder` is up to three names separated by `/`, each up to 64
characters (spaces around them and empty names are dropped).
`shared_with` is `{"users": [...], "roles": [...]}`, up to 100 of each,
read on a private dashboard only. `reports` holds up to five reports:
`cron`, `to` (1 to 20 addresses), `format` (`pdf` or `svg`), `subject`,
`earliest` and `latest` (time modifiers; empty is the dashboard's
range), `paused`.
`tz` is an IANA zone name, checked on save; `UTC` is stored as empty.
A panel's `options.drilldown` is `search` (open the search page, the
default), `token` (set the input `drilldown_token` to the clicked
value), `dashboard` (open `drilldown_dashboard`, setting its input
`drilldown_input` to the clicked value) or `none`.
The same document is what **Export JSON** writes and **Import JSON**
reads; `owner` and the timestamps are dropped on import, `private` is
kept (and set when the importer cannot share), and an `id` that is
taken or reserved gives way to one made from the title.

`type` is one of `pie`, `bar`, `line`, `area`, `table`, `gauge`,
`single`, `scatter`, `heatmap`, `map`, `events`. The drilldown options
apply to `pie`, `bar`, `scatter` (the point's series value), `heatmap`
(the cell's column value) and `map` (the country, or the point's label). With `base`, `query` is the commands appended to that base
search (starting with a pipe, or empty for the base result as it is);
without, it is the whole search. `layout` places the panel on a
12-column grid (`x` + `w` at most 12, `h` and `y` in rows). `options`
are the visualization's settings as the UI writes them; the server only
bounds their size. Every query is parsed and every time range checked on
save; a refused dashboard answers 400 `invalid` with what is wrong.
Limits: 12 inputs with 200 choices each, 20 base searches, 60 panels,
10,000 characters per query.

Dashboards live in `dashboards.json` under the engine's data directory
and go into backups with the rest of it ([BACKUP.md](BACKUP.md)).
Creating, changing and deleting one is audited (`dashboard.create`,
`dashboard.update`, `dashboard.delete`, with `private` and `shared_with`
in the details). The favorites, homes, embed links and the reports' last
runs sit beside it (`dashboard-favorites.json`, `dashboard-homes.json`,
`dashboard-embeds.json`, `dashboard-reports.json`) and go into backups
too.

## Not yet

- PNG images; reports draw PDF and SVG only.
- An IP location lookup, so a map could place addresses itself.
- Edit rights for chosen people: sharing with accounts and roles lets
  them view.
