# Dashboards round three: decisions for review (#132)

Written for the owner with the pull requests that build #132, the leftovers
of [DASHBOARDS.md](../DASHBOARDS.md)'s *Not yet* list: inputs on one
panel, drilldown into another dashboard, a dashboard's time zone,
sharing with chosen people, a home dashboard, folders, sparklines on
the cards, base results kept across a refresh and across dashboards,
`index=_metrics` on Engine health, scheduled reports, embedded panels,
and four more panel types. Each decision says what was built, why, and
what else was possible. Numbered D132-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The earlier rounds'
decisions are in [DASHBOARDS-PAGE.md](DASHBOARDS-PAGE.md),
[DASHBOARD-INPUTS.md](DASHBOARD-INPUTS.md),
[DASHBOARD-BASE-KEPT.md](DASHBOARD-BASE-KEPT.md),
[PANEL-EDIT-VIEW.md](PANEL-EDIT-VIEW.md) and
[PRIVATE-DASHBOARDS.md](PRIVATE-DASHBOARDS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | An input can belong to one panel | `panel` on an input: shown in that panel's head, its token allowed only in that panel's own commands | built |
| 2 | Drilldown can open another dashboard | `drilldown: dashboard` with a target dashboard and the input there that takes the clicked value; the range and same-named inputs go along | built |
| 3 | A dashboard has a time zone | `tz`, an IANA name, sent with every search of the dashboard; snaps and bins follow it | built |
| 4 | A private dashboard can be shared with chosen accounts and roles | `shared_with`: `users` and `roles` that may view it; setting it takes `dashboards.share` | built |
| 5 | A home dashboard per account | `PUT /api/dashboard-home`; the Dashboards item opens it, the list stays a click away | built |
| 6 | Folders are a path on the dashboard | `folder`, up to three `/`-separated names; the list groups and filters by it | built |
| 7 | Sparklines are the viewer's choice | a switch on the list runs each visible card's first panel when it is a time series; off by default | built |
| 8 | Base results reused by age, per account | `reuse_s` on a base search and on a job: a finished job of the same account, query, range and time zone younger than that is answered instead of a new search | built |
| 9 | Scatter, heatmap, map and event list panels | drawn by the vendored ECharts; the map over Natural Earth's 110 m countries, by coordinates or by country | built |
| 10 | Engine health reads `_metrics` | a section of panels from the Health page's figures in `index=_metrics` | built |
| 11 | Reports are drawn by the engine, as PDF or SVG | a renderer in Go for every panel type, writing PDF and SVG; no browser on the server | built |
| 12 | A dashboard schedules its own reports | `reports` on the dashboard: cron, recipients, format, run on the leader as the owner, mailed with the file attached | built |
| 13 | Embedding is a secret link to one panel | `POST /api/dashboards/{id}/embeds`: a link that draws one panel without signing in, run as the owner with the defaults, cached a minute, revocable | built |

## 1. An input can belong to one panel

Every input today sits in the bar under the head and feeds every search
that mentions it. A filter that only one panel wants (the top N of a
table, the field a bar chart splits by) then reads as if it changed the
whole page. An input with `panel` set to a panel's id is drawn in that
panel's head instead, and only that panel's own commands may mention
its token: a base search may not (it is shared, so the token would
change panels that do not show the input), and neither may another
panel. Changing it reruns that panel alone. Ids stay unique across the
dashboard so a URL's `in.<id>` still names one input.

Also possible: a whole panel-local input list inside `Panel`. Keeping
inputs in one list keeps the editor, the URL, export and import as they
are; `panel` is one field.

## 2. Drilldown can open another dashboard

`drilldown` was `search`, `token` or `none`. `dashboard` adds a target:
`drilldown_dashboard` (an id) and `drilldown_input` (the target's input
that takes the clicked value). The click opens
`#dashboards/<target>?earliest=..&latest=..&in.<input>=<value>`, and
every input of this dashboard whose id the target also has goes along,
so a host chosen here stays chosen there. A target that does not exist
or the viewer cannot see answers as any missing dashboard; the editor
lists only dashboards the editor can see.

## 3. A dashboard has a time zone

Searches run in UTC unless the request names a zone (`tz` on
`POST /api/search` and on jobs already exists for the search page).
A dashboard gets `tz` (an IANA name, checked with the zone database on
save); every search the dashboard runs sends it, so `@d` snaps to the
dashboard's midnight and a `timechart span=1d` buckets by its days. The
time axis is drawn in that zone. Empty is UTC, as before.

That needed the engine's buckets to follow the zone, which they did not
(`toStartOfInterval(..., 'UTC')`, and the same in the engine's own
`timechart` and `bin`). Spans of a day or longer now start at the
search's midnight, in SQL and in the engine alike, and the empty buckets
are filled by the zone's days; shorter spans still count from the epoch
in UTC, so nothing changes for a search without a zone, and an hourly
bucket differs from Splunk's only where the offset is not whole hours.
The search page sends no zone, so it is unchanged.

## 4. A private dashboard can be shared with chosen accounts and roles

A dashboard was private (owner and admins) or shared with everyone.
`shared_with: {"users": [...], "roles": [...]}` on a private dashboard
lets those accounts, and every account holding one of those roles,
view it; it does not let them edit. Setting or widening the list takes
`dashboards.share`, as sharing with everyone does; narrowing it never
does. Names are kept as written, so a role or account made later with
that name gains the view; the editor offers the existing ones. A
dashboard shared with everyone ignores the list. The panels still run as
the viewer, under the viewer's indexes.

Also possible: per-person edit rights. Editing stays with the owner and
`dashboards.admin`; a second editor can clone.

## 5. A home dashboard per account

`PUT /api/dashboard-home {"id": "web"}` (or `""` to clear) records the
account's home beside its favorites (not under `/api/dashboards/`, where
`home` would read as a dashboard's id). With one set, **Dashboards** in the
top bar opens it, with **All dashboards** above it; the list marks it.
A home that is deleted or no longer visible is ignored and the list
shows. Not a landing page after sign-in: the search page stays the
start.

## 6. Folders are a path on the dashboard

`folder` is up to three names separated by `/` (each up to 64
characters, no leading or trailing spaces), such as `Ops/Web`. The list
gains a folder column on the left with counts, built from the
dashboards the viewer can see; picking one shows that folder and those
under it. A folder is not an object: it exists while a dashboard is in
it, so there is nothing to create, share or delete. Built-ins sit in
`Logline`.

Also possible: folders as objects with their own sharing. That makes a
second permission path to reason about; the dashboard's own stays the
only one.

## 7. Sparklines are the viewer's choice

A sparkline costs a search per card, which the layout picture does not.
A **Sparklines** switch on the list (remembered in the browser) draws
one on each card as it scrolls into view: the first panel's search, run
as the viewer over the dashboard's default range, at most four at a
time, drawn only when the result is a time series. Off, the list runs
no search, as today.

## 8. Base results reused by age, per account

A refresh reruns every base because the data may have changed. A base
search gains `reuse_s` (0 to 3,600): a result up to that old is good
enough. The jobs API gains the same field: `POST /api/v1/jobs` with
`reuse_s` answers a finished job of the same account with the same
query, range, time zone and event limit, created within that many
seconds and still held, instead of starting a search (`reused: true`
in the answer). The dashboard asks for its bases that way, so a refresh
within the age, another dashboard with the same base, or a second tab
reuses the result, and the strip says "reused from 12:03:14". The job
is kept at least `reuse_s`, and a dashboard does not drop a reusing
base's job on a refresh or when it is left, as it does other kept jobs,
so the next run can find it. The result must also have been run over the
indexes the account would search now.

Per account, never across accounts: two accounts' indexes, roles and
macros can differ, and a result is only safe to hand to whoever could
have run it. A relative range (`-24h`) is compared as written, so the
reused result ends up to `reuse_s` earlier than a fresh one would.

## 9. Scatter, heatmap, map and event list panels

ECharts, already vendored, draws scatter (two numeric columns, an
optional series column, an optional size column) and heatmap (a
category or time column by a category column, a numeric value, as
`chart count over a by b` writes). The map uses ECharts' `geo` over
Natural Earth's 110 m countries (public domain), vendored from the
`world-atlas` package as GeoJSON: points from `lat` and `lon` columns
(named or detected), or countries shaded by a value where a column
holds country names (Natural Earth's, with common other spellings).
ISO codes were left out: the data carries only the numeric code, and a
table of letter codes would be a second file to keep right. The event list shows raw events as
the search page does (time, `_raw`, a few chosen fields), with the
newest first. The engine has no IP location lookup yet; the map takes
coordinates a sourcetype or lookup already gives.

## 10. Engine health reads `_metrics`

The Engine health built-in read only `_internal`. It gains a section
from `index=_metrics` with the Health page's figures over time: CPU and
memory by service, disk use, ClickHouse selects and inserts and their
average time, Vector's events in and out, and the running searches and
jobs. `reads` gains `_metrics`, so a role without it still sees the
`_internal` panels, and a role with `_metrics` but not `_internal` (the
built-in readonly, user and power roles) now finds Engine health on its
list, where the `_metrics` half answers. The panels run their own
searches: a base over raw `_metrics` events would pass the event cap at
once.

## 11. Reports are drawn by the engine, as PDF or SVG

A report needs the dashboard drawn where no browser runs. A headless
browser on the server would be a large dependency and a sandbox to
keep; the panels are simple enough to draw directly. `internal/render`
lays the dashboard out on the page as the grid does and draws each
panel from its search result to a small canvas with two writers: SVG,
and PDF (the 14 standard fonts, so nothing to embed). Charts are drawn
plainly in the light palette: axes, series, labels, a legend; tables
show their first rows. It is not a screenshot of the browser's drawing,
and the docs say so.

Also possible: PNG. That needs a rasterizer; SVG is an image every
browser and most mail clients open, and PDF prints.

## 12. A dashboard schedules its own reports

`reports` on the dashboard is a list (up to five) of
`{cron, to, format, subject, earliest, latest}`; the owner, or an
admin, sets them, and adding or changing one takes `searches.schedule`
and `alerts.write`, the capabilities a scheduled search with an email
action needs (there is no separate email capability). The leader runs each due report as the dashboard's
owner (the owner's indexes, the inputs at their defaults), draws it and
mails it through the engine's mail settings with the PDF or SVG
attached (5 MiB at most). Each run is audited as `dashboard.report`;
a failure is logged and shown on the dashboard's report list with its
last run. A missed minute is not caught up: a report is a summary of
now.

Also possible: reports as saved searches. A saved search has one
query; a dashboard has many, and its schedule belongs with it.

## 13. Embedding is a secret link to one panel

`POST /api/dashboards/{id}/embeds {"panel": "p1"}` by someone who can
edit the dashboard and holds `dashboards.share` makes a link,
`/embed/<secret>`, shown once: a page with that panel alone, drawn by
the engine as SVG, that needs no sign-in, and `/embed/<secret>.svg`
for the image itself. The search runs as the dashboard's owner with the
inputs at their defaults, at most once a minute (the result is cached);
the page may be framed by any site, unlike the rest of the UI. The
engine keeps a hash of the secret, never the secret; the dashboard's
embeds are listed and revoked by anyone who can edit it, and deleting
the dashboard or the panel, or disabling the owner, ends them. The links
stay out of the configuration history, as the audit events for them
do: a restore cannot bring back a revoked link. Each
draw is counted; making and revoking are audited.

Anyone with the link sees what the owner can see in that panel, so
making one is a share decision and needs the capability.
