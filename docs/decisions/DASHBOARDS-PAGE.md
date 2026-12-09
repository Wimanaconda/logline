# Dashboards page: decisions for review (#32)

Written for the owner before the merge of the Dashboards page overhaul.
Each decision says what was built, why, and what else was possible.
The ones marked **needs answer** are open. The decisions are numbered
(D32-n) and indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md).
The behavior is described in [DASHBOARDS.md](../DASHBOARDS.md), "The
list".

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Where built-ins live | in the binary, never in `dashboards.json`; ids `logline-*` reserved; owner `logline` | proposed |
| 2 | Which built-ins | Ingest, Search activity, Engine health, Audit; Engine health reads `_internal` until `_metrics` (#5) | proposed |
| 3 | Clone to edit | a copy titled "X (copy)" that the caller owns; it no longer changes with the engine | proposed |
| 4 | Thumbnail | a picture of the layout, not a sparkline: costs no search | proposed |
| 5 | Tags, not folders | up to 10 lower-case tags; filter chips on the list | proposed |
| 6 | Favorites | per account, beside the dashboards; any signed-in account; removed with the account | proposed |
| 7 | Section order | your dashboards first, built-ins below | proposed |
| 8 | The two sample dashboards | examples in `docs/examples/dashboards/`, imported with Import JSON; not built-ins, no third section | agreed |
| 9 | Built-ins and index access (with #35) | a built-in whose indexes the viewer reads none of is left out of the list | done in the merge with main (settles D35-16) |
| 10 | SPL fix found here | `coalesce` passes over a missing search-time field | proposed (changes SPL behavior) |

## 1. Where the built-ins live

The four built-ins are JSON files in `internal/dashboard/builtin/`,
embedded in the binary. The store lists and reads them with the tenant's
dashboards, but never writes them, so an engine upgrade updates them
everywhere and a backup or a restore never holds an old copy. Their ids
start with `logline-`, and the whole namespace is reserved, not just the
four ids shipped today, so a built-in added later cannot shadow a
tenant's dashboard: creating one with such an id answers 400, and a
title that would slug into it ("Logline metrics") gets the owner's name
in front (`ann-logline-metrics`). Changing or deleting a built-in
answers 403. Each built-in declares the indexes it reads (`reads`),
which the list shows and decision 9 uses.

*Alternative:* seed them into `dashboards.json` at install. They would
then go stale on upgrade, unless an upgrade step rewrote them, and that
step would overwrite a tenant's edits.

## 2. Which built-ins, and what they show

The issue's four. Every panel is a search, so it can be opened in the
search page and rerun. An integration test runs every panel against a
real ClickHouse over audit lines built from `auth.AuditEvent` and
engine-log lines shaped as the engine writes them, checks they all
return rows, and checks eight of the numbers exactly.

- **Ingest:** events, indexes, sourcetypes and hosts; events per index
  over time; by index and sourcetype, by input (source); the indexing
  delay (`_indextime - _time`); the busiest hosts.
- **Search activity:** from `index=_audit event=search`: counts,
  duration over time, the slowest searches, searches cut at a cap or
  refused, failed searches.
- **Engine health:** from `index=_internal`: errors and warnings by
  component (engine, Vector, ClickHouse), the engine's requests by
  status and duration, the slowest paths, the latest errors. The issue
  says "from the Health report and `_metrics` when it exists". The
  Health report is the live state, not searchable history, so this
  dashboard is the history from the platform's own logs. When #5 adds
  `_metrics`, it gains memory, disk and throughput panels.
- **Audit:** sign-ins and failures; account changes (`user.*`, a role
  change among them: `user.update` is the event, there is no `role.*`),
  token and password changes; service control; events by kind.

## 3. Clone to edit

**Clone to edit** on a built-in creates a copy titled "<title> (copy)"
that the caller owns. The copy drops `builtin` and `reads`, can be
edited like any other dashboard, and no longer changes with the engine.
Duplicate on a tenant's dashboard now also posts without the original's
id, so it no longer meets a 409 first.

## 4. A layout thumbnail instead of a sparkline

The issue allows a thumbnail or a sparkline of the first panel. A
sparkline means running a search for every card each time the list
opens, which would be dozens of searches for a big tenant, counted
against the concurrency caps. The thumbnail draws each panel's place
and kind (chart, table, single value) from the definition, so it costs
nothing and still tells dashboards apart at a glance.

## 5. Tags, not folders

Tags (up to 10 lower-case words, set in the editor) put a dashboard in
several groups at once, and the list's tag chips filter by one. Folders
would add a hierarchy to manage and a place-only-once rule. The
built-ins carry the tag `logline`, which is not shown as a chip, plus
`ingest`, `search`, `health`, `audit` and `security`.

## 6. Favorites

Each account's favorites are kept in `dashboard-favorites.json` beside
`dashboards.json` (account to ids), so a favorite is personal and
survives a restart. Any signed-in account may star a dashboard,
including readonly ones and built-ins. Deleting an account removes its
favorites, as it removes its search history, and deleting a dashboard
removes its stars from every account. Favorites sort first in both
sections, and the scope menu can show favorites only.

## 7. Section order

Your dashboards come first, then the built-ins. The tenant's own
dashboards are what people open daily; the built-ins are for the
operator. *Alternative:* built-ins first, as the issue lists them.

## 8. The two sample dashboards are examples (agreed)

The issue says the existing sample dashboards (`web-and-app-overview`,
`service-drill-down`) become examples, not built-ins. They lived only in
the test host's `dashboards.json`, as ordinary tenant dashboards. The owner
exported both (⋯, Export JSON) and they are in the repository as
[docs/examples/dashboards/](../examples/dashboards/), described in
[DASHBOARDS.md](../DASHBOARDS.md), "Examples". They are examples in the
plain sense: files a tenant imports with **Import JSON** and then owns,
not a third section of the list and not read-only, since they fit the
fixture dataset's `web`, `app` and `os` indexes and a tenant whose data
differs edits the searches. A unit test imports both through the
validator, so they stay in step with the dashboard model.

*Alternative, not taken:* a third list section, read-only with Clone
like the built-ins. The built-ins earn that treatment by reading
Logline's own indexes, which every install has; the examples read a
tenant's, which may not exist, so a copy to edit is the natural first
step and the import gives one.

## 9. Built-ins and index access, once #35 merges

RBAC (#35) makes `_internal` and `_audit` admin-only by default. A
non-admin opening Search activity, Engine health or Audit would see
empty panels (D35-16). With both merged, the list hides a built-in
whose `reads` the viewer cannot search, and opening it by its URL shows
the same empty panels any search over those indexes gives, so nothing
leaks. Ingest reads `*` and `_*`, so a non-admin sees it with their own
indexes only. Whichever of #35 and this merges second adds that filter:
a few lines in `handleDashboards`, using `auth.IndexesCover`.

## 10. An SPL fix found here

Writing the Search activity dashboard found that `coalesce` over a
search-time field an event lacks returned an empty string instead of
passing on to its next argument: `toString` of a missing JSON path is
`''` in ClickHouse, not NULL. `coalesce` now keeps such a field null,
using the conversion `table` and `fields` already use. SPL's own
`coalesce` returns its first non-null argument (public reference:
https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/ConditionalFunctions#coalesce).

A corpus case (`eval_coalesce_missing`, web events lacking `service`)
has its expectation from a real ClickHouse run: app events give their
service (217) and web events fall through to their method (766 `GET`,
137 `POST`). No other corpus plan or expectation changed. It is its own
commit.

Writing the dashboards also confirmed two SPL rules (now noted in the
queries): in `eval`, a dotted field name needs single quotes
(`'details.limited_by'`), because `.` concatenates; and `stats ... by`
drops events that lack any of the by-fields.

## For the owner to test

1. **The built-ins on real data.** On the test host, open each of the
   four: every panel shows data where the host has some (Service
   control may be empty if nothing was restarted), and the numbers agree
   with the Health page and `audit/audit.jsonl`.
2. **Read-only.** A built-in has no Edit, and Clone to edit makes "X
   (copy)" under Your dashboards; change and save the copy, and the
   built-in is unchanged.
3. **Updated with the engine.** Change a built-in's JSON in a build,
   install it, restart: the built-in shows the change, its clone does
   not.
4. **Your existing dashboards.** `web-and-app-overview` and
   `service-drill-down` show under Your dashboards with owner, last
   change and a layout picture. Tag them in the editor and filter by the
   tag. Their exports are the examples in `docs/examples/dashboards/`
   (decision 8): import one on a host without them and it shows data
   over the fixture indexes.
5. **Favorites.** Star dashboards as two accounts in two browsers; each
   sees only their own stars, and Favorites shows them. Delete one
   account: its entry leaves `dashboard-favorites.json`.
6. **A readonly account** sees both sections and can star, but has no
   New, Import or Clone.
7. **In your browser on Windows**: the thumbnails, the ★ and ☆ glyphs,
   and the Logline mark render.

### What already ran

- `gofmt -l .` empty, `go vet ./...`, `go test -count=1 ./...`.
- `go test -tags integration ./...` against ClickHouse 26.8.34.13: the
  SPL corpus with the new `eval_coalesce_missing` case, and every panel
  of every built-in over synthetic self-logs, eight values exact.
- The page in headless Chromium against a local `logline serve` with
  self-logs in the last hour: the list's two sections, a built-in's
  view with data and Clone to edit, tags set in the editor, a star, the
  Favorites scope and a tag filter, with no script errors.
- Not run: anything on a systemd host, or with the test host's
  dashboards and real self-logs.
