# The search page

The search page is a query box with a time range, and under it what the
search returned: a timeline and an event list for events, a grid with a
chart above it for statistics. To its left, a panel with three tabs
helps find data, pick fields and run earlier searches again.

The query box is the page's main control: a size up from the controls
beside it, it grows as the search is typed and shrinks back, and it
can be dragged taller by the grip at its corner, a height the browser
keeps for the next visit until the box is dragged back to one line.
`Enter` runs the search; `Shift+Enter` makes a new line; `Tab` takes
the editor's suggestion. The time range is a list of the usual windows
and **Custom**, which takes an earliest and a latest time (a relative
time such as `-7d@d`, `now`, or a date).

## The first look

A page opened with no search in its address, before anything has been
searched on it, is a welcome rather than an empty results page: the
query box big and centred under a greeting, with the time range and
Search beside it and the cursor already in the box. A line under the
greeting says what there is to search (the indexes, the events in the
All data window and how long ago the newest arrived), and under the box
are starter searches, each a click that runs it:

- **Pick up where you left off**: the account's last three different
  searches from its history, each over its own range.
- **Start from your data**: the two busiest indexes and the two busiest
  sourcetypes in the All data window (the platform's own `_` indexes
  only when there is nothing else), and a count of each index and
  sourcetype, built from the same `GET /api/datasources` figures as the
  panel.
- When nothing arrived in the window, no starters but a note on where
  data comes from, with **Add data** (the Inputs page) and **Set up a
  collector** for the accounts that may see them. A collector is the
  small program installed on another machine to collect its logs and
  send them here.

**Browse all data**, **All your searches** and **How to search** open
the panel's tabs or this guide. The first search (typed, a starter or
from the panel) leaves the welcome for good on that page: the box moves
to the top, the panel and the results come in, and **This search**
comes to the front. A soft glow drifts behind the welcome and things
settle in as it opens; under the system's reduced-motion setting there
is no animation and the switch is immediate. A link with a search or a
job in it (a dashboard drilldown, a shared result, a reload) opens
straight on the results.

## The panel

Each tab opens with its title and an "i" tip saying what it holds,
and says so in words when it has nothing to show. The tabs are a tab
list: the arrow keys, `Home` and `End` move between them.

**All data** shows what every index on the host holds over a window (the last hour,
24 hours or 7 days): every index with its event count, a trend across
the window and when its newest event arrived; expanded, the sourcetypes
in it with their counts and newest events, and the 20 busiest hosts and
sources. The filter box narrows the tree to the names that contain the
text. A click on an index runs `index=web`; a click on a sourcetype,
host or source adds that term to the search on screen, replacing a term
for the same field (`index=*` becomes `index=web`), and runs it, so the
panel is both a map of the data and a way to start a search. The figures
come from `GET /api/datasources?hours=24` (1 to 720 hours), which runs
four `GROUP BY` queries as the search user and keeps the answer for a
minute per window; the refresh button (`refresh=1`) asks again.

**This search** is about the search that ran, not the text in the
box: editing the query changes nothing here until the search runs
again. It opens on that search's query, range and count. Its fields
come from the job's own result (its field summary over the events the
search returned, at most the first thousand): **Core fields** (host,
source, sourcetype, index), then **Most common**, the ten fields the
most of those events carry, then the rest folded under **N more
fields**, each with how many of the events carry it and a thin bar of
that share. A filter box (for more than eight fields) narrows them by
name; the filter and the fold stay for the next search while the page
is open. When the search matched more events than it returned, a line
says the counts are of the ones it returned. A click lists the top values with their
share, saying they are of this search's result, with **Add to table**
to show the field as a column (added to a `| table` at the end of the
query, or a new one) and **Count by** for `| stats count by field`; a
value adds `field=value` to the search. A field with
several values in an event (a JSON array, an XML element `spath` met
more than once) counts the event once for each of its values, and the
keys of the objects inside an array are fields of their own, named as
`spath` names them (`items{}.id`). The tab
comes to the front when an events result arrives; a statistics result
has no fields here, its columns are the grid's. A search that matched
nothing says **No events matched** and lists none, with a button to
run it again over the next longer preset range (the last 7 days after
the last 24 hours, and so on); a search that failed or was cancelled
lists none either.

Under it, collapsed, **Fields seen in index=web (not this search)** (or
"in every index" for a search that names none) is a catalog for
building a search: the fields that events of the search's `index=` and
`sourcetype=` terms carry over its range, whatever the rest of the
search says, so a field listed there need not be in any event the
search matched. It is loaded only when opened, stays open or shut for
the next search while the page is open, and says it is a sample: the
core columns, then the search-time fields found in the newest 20,000
events of those terms in the range (so the answer costs the same
whatever the index holds), with a bar for the share of the sample that
has each. A click lists the field's top values among the newest events
of the index that carry it, labelled as the index's and not the
search's, with the same **Add to table** and **Count by**. The catalog
comes from `GET /api/fields?index=web&sourcetype=x&earliest=-24h&latest=now`
(`index` and `sourcetype` may repeat and take `*`; none means every
index but the platform's own; `field=name` lists that field's top ten
values among the sampled events carrying it), kept for a minute per
question.

**History** lists the searches this account ran from the search page,
newest first, each with its range, when it last ran, what it returned
and, for one run more than once over the same range, how often. A click
runs it again over the same range; the cross on an entry forgets it and
the one at the top forgets them all. Only searches typed here are kept
(a request with `"history": true` in `POST /api/search` or in a job's
submission), not a
dashboard's panels or a script's calls. An account's history is its own:
`GET /api/history` lists the caller's, `DELETE /api/history/{id}` and
`DELETE /api/history` forget one or all, and nobody reads anyone else's
through the API. It is stored as `history/<account>.json` under the
engine's data directory, 200 entries at most, and goes with the account
when an admin deletes it.

The arrow at the panel's top right hides it; the choice is remembered
in the browser. The panel is set a size up from the rest of the page's
small print, with room between its rows and its headings in the text
colour, since it is read for long stretches.

## Running a search

Search submits the query as a search job ([JOBS.md](JOBS.md)) rather
than waiting inside one request, so a search over the concurrency caps
queues instead of being refused, and a long one shows what it is doing.
While the job waits, the line under the query box says so and how many
jobs are ahead of it; while it runs, how long it has run and, when
ClickHouse reports it, the rows and bytes read so far and the rows it
expects to read in all. Cancel beside it stops the search and kills its
ClickHouse query. Running another search cancels the one on screen if
it has not finished. A failed search shows the error the synchronous
endpoint would have answered with, at the position in the query where
it can.

When the job is done the page reads its first thousand rows and draws
them at once, then fetches the rest in pages of two thousand while the
result is on screen; the grid's footer counts them as they arrive. The
status line names the job, and the address bar carries it (`job=`), so
a link copied from it opens the same rows without running the search
again as long as the job is kept (ten minutes after it finishes). The
Jobs page lists the account's jobs with their state and progress, and
opens any of them.

**Share** in the status line asks first, then shares the result for a
week and copies its link ([JOBS.md](JOBS.md), "Sharing a result"):
anyone signed in who may search opens the link to the same rows,
without running the search again, including people who cannot search
the indexes they came from, until it is unshared or the week ends. The
page then says it is a shared result, whose search it was and who
shared it, when it ran and until when it is kept; **Run again**
searches afresh over the same range with the reader's own access, so it
may show fewer results, or none. The job's owner, or an admin, has Copy
link and Unshare in its place.

## Result views

What a search returns decides how it is shown:

- **Events**, the raw text with its time, host, source, sourcetype and
  index, expandable to every field, a page at a time with "Show more"
  under them. **Per page** above them sets the page: 50, 100 (the
  default), 250 or 500, or Custom for any whole number from 1 to 500;
  the browser keeps the choice for the next visit, and a change draws
  the events again from the first. **Table** next to it shows the same
  events as a grid of their fields.
- **A grid** for a result of chosen fields (`| table index, sourcetype,
  url`, `| fields`) and for every transforming command (`stats`,
  `timechart`, `top`, `chart`): row numbers, sortable columns (over
  every row loaded, not only those on screen), two thousand rows at a
  time with "Show more" in the footer, numbers
  right-aligned with a bar for their share of the column's largest (in
  statistics), times in the local zone, empty values dimmed, long values
  cut with the whole on hover (**Wrap** shows them in full). A cell of a
  category column adds `field=value` to the search.
- **A chart above the grid** when the result charts well. A result over
  time (`timechart`, `stats ... by _time`) draws as a line by default,
  with area and column as alternatives; a result by category (`stats
  count by status`) draws as columns when it has 60 rows or fewer, with
  horizontal bars and a pie (the 12 largest and "other") as
  alternatives. **Table** hides the chart. A click on a category adds
  it to the search, on a time bucket zooms the range to it. The chart
  type chosen stays for the next result that can draw it.

**CSV** downloads the result as it stands, every row and column, from
the job's results (`format=csv`) when the search ran as one.

## Fields an event does not have

An event that does not have a field matches no comparison on it in a
search: `status=404`, `status!=404`, `status=""`, `status<500` and
`status IN (...)` all leave it out, and `status=*` means "has the
field". A field that is there with an empty value is there: `status=""`
and `status=*` match it. `NOT` turns that around, so `NOT status=404`
matches the events without `status` as well as the other statuses, and
`NOT status=*` finds the events without it. The same holds for every
kind of field: the event's own JSON fields, a sourcetype's extractions,
aliases, calculated fields and lookup outputs, and what `eval`, `rex`
or `stats` made earlier in the pipeline. A field with several values
(a multivalue field, or any field after `spath` without a path) is
there when it has at least one value, an empty array being none.

`where` and `eval` read a missing field as null rather than as empty
text: a comparison with it, `LIKE`, `like()` and `match()` are null,
which `where` drops and `if()` takes as false. So `where status!=404`
leaves out the events without `status`, and so does
`where NOT status=404`, unlike the search command; `isnull(status)`
asks for them. `regex status!="^4"` keeps them, as it says
([COMPATIBILITY.md](COMPATIBILITY.md)).

## Search-time fields

A sourcetype's `search_time` half ([INGESTION.md](INGESTION.md),
"Sourcetypes") is applied when its events are searched: regex
extractions over `_raw`, aliases, calculated fields and then automatic
lookups, as layers of SQL right after the base search (an automatic
lookup that runs in the engine moves the rest of the search there, as a
`lookup` does), over the rows of that sourcetype only, so
another sourcetype's field of the same name is left alone. They are
applied when the search shows events, or when the pipeline names one of
their fields; a search pinned to a sourcetype (`sourcetype=web`) applies
that sourcetype's only. A term on such a field in the leading search
(`sourcetype=app level=ERROR`) cannot be answered by the base query,
which does not have the field yet: it is lifted out and applied after
the layers, so it is correct but reads that sourcetype's events in the
range. The Inspect panel shows the layers in the SQL. A `rex` in the
pipeline over the same name replaces the value, as it does for an
index-time field. The field extractions made with the field extractor
([EXTRACTIONS.md](EXTRACTIONS.md)) join these layers: their regexes after
the sourcetype's own, for the accounts that see them.

A wildcard in `table` or `fields` matches the columns the planner knows:
the default fields, what `eval`, `rex`, `stats` and the search-time
extractions made so far. The fields inside an event's JSON are only
known from the events themselves, so a wildcard that matches none of
those columns (`table structured_data.*` over syslog's structured data,
`fields data.*` over a JSON object) is answered by a probe: one query
over the search so far, within its time range and under its limits,
for the distinct paths that match, each becoming a string column, at
most a thousand of them. A path hidden by `fields -` stays hidden; a
name a wildcard `rename` gave a search-time field is not found this
way, since the probe sees the paths as the events hold them, so name
it explicitly after such a rename. The probe runs under the search's
query id with `-paths` appended, so it is killed with the search.

## The editor

The query box, and the query boxes of the dashboard panel editor, the
base searches, the dropdown inputs and the saved search form, are one
editor (`editor.js`): a layer behind the textarea paints what the
engine knows, so a command visibly turns on as it is completed. The
commands the parser knows are coloured (a word in command position it
does not know stays plain), and so are their options (`span=`,
`limit=`), the clause words (`by`, `AS`, `OVER`, `OUTPUT`, `AND`,
`OR`, `NOT`), the eval and aggregation functions before a
parenthesis, `field=value` terms, quoted strings, numbers, macros, the
pipes and the brackets. The names come from the engine
(`GET /api/spl/vocabulary`: the parser's commands with their options,
the keywords, the SQL compiler's eval functions and aggregations and
the pattern a percentile matches), so the UI carries no list of its
own and a command added to the engine is coloured with no UI change.
The answer is the same for a build and the browser keeps it for an
hour.

As the query is typed it is parsed (`POST /api/parse`, 350 ms after the
last keystroke): the first stage that does not parse is underlined and
the parser's message is shown under the box and on hover. The run
button stays enabled, since the server has the last word; a word in
command position the parser accepts as a generic command (`heads`)
is refused when the search is planned, not here. A query with a macro
is parsed expanded, so its positions do not match the text and nothing
is underlined; the message still shows.

Completion opens as a command name is typed after a pipe, from the
second letter of a word elsewhere, and anywhere with `Ctrl+Space`.
After a pipe it offers the commands; in a command, its options
(`name=`), the fields and, in `eval` and `where`, the eval functions,
in `stats`, `eventstats`, `streamstats`, `timechart` and `chart` the
aggregations; after `by`, `over` or `sortby` the fields alone; nothing
after an `=` outside eval, where a value follows. The fields are those
the panel knows on the search page (the result's, and the catalog's
once opened), the last preview's columns in the panel editor, and, on
every page, the fields of the `index=` and `sourcetype=` terms being
typed over the last 24 hours (`GET /api/fields`, asked once per set of
terms while the list is open). Down and Up choose, Tab or Enter
accept (a command gets its space, an option its `=`, a function its
parenthesis), Escape closes. Until an item is chosen Enter keeps its
meaning, so typing straight through and pressing Enter runs the
search. The colours are the chart tokens, so both themes have them.

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/spl/vocabulary` | `search` | the commands, their options, the keywords, the eval functions, the aggregations and the percentile pattern the editor colours and completes with |
| `POST /api/parse` | `search` | `{query}` to the commands as parsed, or 400 with `kind: parse` and the byte position `pos` of the error |

## Macros

A macro is a named piece of search text. Written in a query between
backticks, it is replaced by its definition before the query is parsed:

```
`web_errors` | stats count by host
`errors_for(app, 500)` | timechart count
```

A macro is defined under Settings, Macros (`macros.write`) with a name,
its arguments' names, the definition and a description. In the
definition `$name$` stands for each argument, so `errors_for` with the
arguments `idx` and `status` and the definition
`index=$idx$ status>=$status$` makes the second line above
`index=app status>=500`. A macro is known by its name and how many
arguments it takes: `web_errors` and `web_errors(1)` are two macros. A
call's arguments are split at commas outside quotes and brackets
(`` `by(coalesce(a, b))` `` passes one), and are put in as written.

Expansion happens wherever a search starts: the search page, search
jobs, dashboards' base searches, panels and inputs, saved searches and
alerts, the API and the terminal (`logline spl` with the data
directory), so every command can use a macro and the planner never sees
one. A macro may use another, up to ten deep; one that uses itself, an
unknown macro and a backtick with no partner are errors that name the
macro, answered as 400 with `kind: macro`. A backtick inside a
double-quoted string is the string's. The expanded query is bounded by
the length a search may be, 64 KiB unless the host sets
`LOGLINE_SEARCH_MAX_QUERY_BYTES` ([SEARCH-LIMITS.md](SEARCH-LIMITS.md)):
each argument put into a definition, and each macro a macro uses, is
measured against what the query holds so far before the text is built,
so a macro that doubles itself ten deep stops at the bound rather than
after building it. The search text a subsearch returns (`return`,
`format`) is data: a backtick in it is text, never a macro call.

Macros are shared: everyone who may search uses them and sees them on
the page, which also expands a query to show what it becomes
(`POST /api/macros/expand`). The page shows each macro with how a
search calls it, its text and its description, a filter once there are
more than five, and **Try** beside each, which expands a call of it in
the box below; while one is changed its name and arguments stay. A saved search or a dashboard is checked
against the macros when it is saved, so an unknown macro is refused
then. A macro that a saved search or a dashboard calls is deleted only
with `force`, after the page names who uses it; those then fail until
the macro is back. The search's history and saved searches keep the
query as typed; the audit line of a search carries it and the text it
expanded to (`expanded`). Macros are in the configuration history as
`macros/<id>.json` ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)).

Not built: macros whose definition is computed by an expression
(Splunk's eval-based macros) and argument validation expressions.

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/macros` | `search` | every macro with its `id`, arguments, definition and description |
| `PUT /api/macros/{id}` | `macros.write` | create or replace `{name, args, definition, description}`; the id is `name` or `name(n)`; send `updated_at` as read, a stale one is 409 |
| `DELETE /api/macros/{id}` | `macros.write` | delete; 409 `in_use` with `used_by` while a saved search or dashboard calls it, unless `?force=1` |
| `POST /api/macros/expand` | `search` | `{query}` to `{expanded, changed}` |

## Not yet

- The fields a sourcetype extracts shown next to it in the Global
  Sources tab. Lookups are in ([LOOKUPS.md](LOOKUPS.md)).
- Summary indexing in the `collect` sense (results written back as
  events). Summaries of `stats` and `timechart` searches, which a
  matching search over a long range reads on its own, are in
  ([SUMMARIES.md](SUMMARIES.md)).
- A history shared with a search's saved form (saved searches, TODO.md).
- The grid's column widths and order are not adjustable.
- The editor knows the commands by name and their options, not their
  grammar, so a wrong argument is found by the live parse alone, and
  what the planner refuses (an unknown command, an unsupported function)
  is found when the search runs. Completion of lookup and macro names
  and of option values (`span=1h`).
