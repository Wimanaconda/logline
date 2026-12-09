# Lookups, join, append and subsearches

Lookup tables are CSV files that searches enrich events from, and the
commands around them: `lookup`, `inputlookup`, `outputlookup`, `join`,
`append`, `return`, `format`, and a `[subsearch]` inside search terms.
Built under #87 and
#120; the decisions
are in [decisions/LOOKUPS.md](decisions/LOOKUPS.md) and
[decisions/LOOKUPS-TWO.md](decisions/LOOKUPS-TWO.md). The GeoIP database
`iplocation` reads is loaded on the same page ("GeoIP" below).

## Lookup tables

A lookup is a CSV file: the first line names the fields, every other line
is a row, every value a string. Names are 1 to 63 of `a-z`, `0-9`, `_`
and `-` (`.csv` at the end is dropped, upper case lowered); field names
are what a search can type (no spaces, quotes, commas, pipes, equals
signs or brackets). The limits are 50 MiB, 500,000 rows and 100 fields.

Where they live: `lookups/<name>.csv` under the engine's data directory
(`/var/lib/logline/engine/lookups/` on a host), listed in `lookups.json`
beside it with each one's description, fields, row count, size, hash and
who changed it last. They are part of the backups ([BACKUP.md](BACKUP.md))
and listed in the support bundle. The configuration history
([CONFIG-HISTORY.md](CONFIG-HISTORY.md)) holds each lookup's
description, fields and definition, and the rows of a file lookup of
1 MiB or less; a larger table, a KV store's rows and a URL lookup's rows
are data and stay out of it, since a 50 MiB CSV has no place in a git
repository of settings.

Each lookup is also a ClickHouse table, `lookup_<name>` in the events
database, every column a `String` and a `__row` column with each row's
place in the file (from 0), the CSV's SHA-256 in the table's comment
with the layout's version (`logline-lookup:2 sha256:...`; a table in an
older layout is pushed again). The engine keeps the two the same: an upload or `outputlookup`
pushes the table (a new one is filled beside the old and swapped in, so
a search in flight reads one or the other whole); a delete drops it; at
start the engine reconciles the tables with the files; and a search
checks the table it is about to read, pushing it again when it is missing
or stale (after a restore, or a push that failed while ClickHouse was
down). A lookup whose table cannot be made still works: the engine
applies it in-process.

### Definitions

A lookup has a definition, which says how `lookup` matches its rows. A
lookup without one is the plain lookup: exact, case-sensitive keys, the
first matching row. The definition is kept with the lookup, set on the
lookup's page or with `PUT /api/lookups/{name}` and
`{"definition": {...}}` (`null` makes it plain again):

| Field | Default | Meaning |
|---|---|---|
| `case_insensitive` | false | the key fields match in any case |
| `match_type` | none | per field, `WILDCARD` (the table's values hold `*`, any run of characters) or `CIDR` (the table's values are networks, `10.0.0.0/8`, or addresses; IPv4 and IPv6); other fields match exactly |
| `max_matches` | 1 | how many matching rows give values, 1 to 1000; with more than one, an output field takes every match's value, a multivalue field, in the table's order |
| `min_matches`, `default_match` | 0, empty | when fewer than `min_matches` rows match, the outputs take `default_match` for each one missing |
| `time_field`, `time_format` | none | a time-based lookup: a row matches an event only when the row's time (the field read with the strptime format, or as epoch seconds without one, in the search's time zone) is at or before the event's `_time`; the closest rows first |
| `min_offset_secs`, `max_offset_secs` | 0, none | how far before the event the row's time may be |

The definition is checked against the fields: a field it names must be
in the lookup, `min_matches` is at most `max_matches`, and the offsets
need a `time_field`. Replacing the contents keeps the definition when
the new fields still have what it names, and is refused otherwise.

Where it runs: the exact and case-insensitive kinds, with one match and
a default, compile to the ClickHouse join (`lower()` on both sides for
the case). Wildcard and CIDR fields, more than one match, a
`min_matches` above 1 and a time-based lookup run in the engine, over
the rows the query returned (the event cap applies to a `lookup` right
after the search terms; [SEARCH-LIMITS.md](SEARCH-LIMITS.md)).

```
index=web | stats count by uri | lookup uri_kinds uri OUTPUT kind
index=web | stats count by clientip | lookup networks net AS clientip OUTPUT zone
index=os action=success | lookup oncall user OUTPUT role
```

### Automatic lookups

A sourcetype's search-time half may list automatic lookups
([INGESTION.md](INGESTION.md), "Sourcetypes"; the sourcetype editor's
"Automatic lookups"), each the text of a `lookup` command without the
word, one per line:

```
hosts host OUTPUT team AS owner, tier
networks net AS clientip OUTPUTNEW zone
```

Their outputs then show on that sourcetype's events without a
`| lookup`, and a search may use them anywhere, the leading search terms
included (`sourcetype=nginx:access owner=platform`). They apply after the
sourcetype's extractions, aliases and calculated fields, to its events
only: another sourcetype's field of the same name keeps its value. Like
the other search-time fields, they apply when the search shows events
or names one of their outputs, which is why each must name its outputs
with `OUTPUT` or `OUTPUTNEW`. The lookup's definition applies as it does
to `lookup`: the exact kinds are part of the query, the others run in
the engine and take the rest of the search with them. An automatic
lookup whose lookup does not exist (it was deleted) is left out, so the
sourcetype's searches still run.

### KV store lookups

A KV store lookup is one whose rows have a key and are written one at a
time: a watchlist an alert adds to, an asset table another tool keeps
current, state a scheduled search carries from run to run. It is made
empty with its fields (Settings, Lookups, New lookup, "KV store", or
`PUT /api/lookups/{name}` with `{"kind": "kv", "fields": [...]}`), or
from a file with `"kind": "kv"`. Its first field is `_key`, which holds
each row's key; a row without one gets a new key (24 hexadecimal
characters), and no key is on two rows.

Its rows are read and written through the row API, a field the lookup
does not have yet being added to it:

| Call | What |
|---|---|
| `GET /api/lookups/{name}/rows/{key}` | the row |
| `POST /api/lookups/{name}/rows` | a new row from a JSON object; its `_key` when it has one (409 when that key is taken), a new one otherwise; 201 with the key |
| `PUT /api/lookups/{name}/rows/{key}` | the row becomes the object: fields left out are emptied; made when missing (201) |
| `PATCH /api/lookups/{name}/rows/{key}` | the fields given change; 404 when there is no such row |
| `DELETE /api/lookups/{name}/rows/{key}` | the row goes |

From a search, `| outputlookup append=true <name>` adds the results as
new rows, keeping a `_key` they carry, and
`| outputlookup key_field=<field> <name>` writes them by key: a result
whose field holds a row's key changes that row's fields it has, the
others are added with that key. `| inputlookup <name>` gives `_key`
with the rest, and writing those results back keeps the keys.

Everything else is as for any lookup: `lookup`, definitions, the
ClickHouse table, the backups. A row write rewrites the file and leaves
the ClickHouse table to the next search that uses the lookup, which
finds its hash changed and pushes it once, rather than a push on every
write.

### Lookups from a URL

A lookup can be fetched from an HTTP or HTTPS URL that gives a CSV or a
JSON array of objects: a threat list, an export from an asset system.
On the page (New lookup, "From a URL") or with `PUT /api/lookups/{name}` and

```
{"kind": "url", "url": "https://feeds.example/threats.csv", "format": "csv",
 "every_s": 3600, "header": "Authorization", "value": "Bearer ...", "description": "..."}
```

it is made from its first fetch; a first fetch that fails makes
nothing and says why (502). `format` is `csv`, `json`, or empty to tell
by the response (a JSON content type, or a body that starts with `[`).
`every_s` fetches it again on a schedule, every 5 minutes to every 7
days, or never with 0, and `POST /api/lookups/{name}/fetch` (or "Fetch
now") fetches it at once. Each fetch replaces the contents whole, so the
definition and description stay and the rows are the source's; a fetch
that fails keeps what the lookup had and records the error. The page
and the API show the last fetch's time, size, rows and error.

`header` and `value` send one header with each request, for a source
that wants a token. The value is sealed with the engine's master key
where it is stored and never returned: the API says only that one is
set (`value_set`), and a change that leaves `value` out keeps it.

A fetch runs under these rules: 60 seconds, 50 MiB, at most five
redirects and only to HTTP or HTTPS, through the outbound proxy
(*since 1.6.0*, [OUTBOUND.md](OUTBOUND.md)), and never to this host's
loopback, link-local (the cloud metadata address among them), multicast
or unspecified addresses (through a proxy, the URL's host is resolved
here and checked before the proxy is asked, redirects included);
private addresses are allowed, since asset
exports live on them. On a cluster the leader runs the schedule, as the
lookups are shared. Uploading or editing a URL lookup's rows by hand
lasts until the next fetch.

### Import and export

A lookup comes in as a CSV file or as a JSON array of objects, one per
row: the fields are every key, in the order they first appear; a value
is its text (a number as written, `true` or `false`, an object or array
as its JSON), and a `null` or a missing key is empty. It goes out the
same two ways, the JSON as an array of objects with every value a
string. An upload is checked before it is stored: the page shows the
rows and fields it has, the fields it adds to and removes from the
lookup it replaces, its first ten rows, and whether the lookup's
definition still fits, and stores it only on a yes (a definition that
does not fit blocks it). The API does the same with `?check=1`.

The rows can also be edited in place, in the lookup's table editor
(below). The changes go as one edit made against the lookup's hash as
it was read; if the lookup changed in the meantime the edit is refused
(409) and nothing is written, so two people editing never overwrite
each other unseen. Cell and row changes go as `PATCH`; a change to the
columns (added, renamed, moved, deleted) replaces the table whole with
`PUT` and the same hash, under the upload's limits and checks. An edit
rewrites the CSV and pushes the table as an upload does.

Every lookup is in the backups with the rest of the data directory
([BACKUP.md](BACKUP.md)); the support bundle lists them (`lookups.json`:
names, fields, sizes, hashes) without their contents, which are the
customer's data.

### Settings, Lookups

The page (Settings, Lookups) has three views.

**The list.** A row of tiles says how many lookups there are and how
big, how many are used by a saved search or a sourcetype, how many are
automatic, how the URL lookups' last fetches went and whether a GeoIP
database is loaded. A URL lookup whose last fetch failed is called out
on top. Each lookup is a card: its name, kind (a file, a KV store, from
a URL), description, rows, columns, size, when it changed, its columns,
where it is used and an "Automatic" mark when a sourcetype applies it,
with Open, a CSV download and Delete. A filter box, a kind filter and a
sort order find one among many. "Where it is used" is the saved
searches the viewer can see whose query names the lookup with
`lookup`, `inputlookup` or `outputlookup`, and, for an account that
may read the inputs, the sourcetypes whose automatic lookups name it;
a search typed by hand, a dashboard panel or a macro is not found. The
GeoIP database is the folded section at the end ("GeoIP" below).

**New lookup** (`#settings/lookups/new`) is four steps: where the rows
come from (upload a file, paste rows, start empty, a KV store, from a
URL), the rows, a name and a check. A file is dropped on the page or
picked; a CSV, a TSV or a semicolon- or pipe-separated file is read in
the browser (the separator is told by the text, or chosen), and a
first line that holds values rather than names (an address, a number)
is read as data, with the columns called `column1`, `column2` and so
on until they are named in the preview's head. The preview shows the
first rows and marks a line with too many values, a column name the
engine refuses and two columns of one name, each on its line, before
anything is sent. Pasted rows (cells copied from a spreadsheet are
separated by tabs) work the same way. Start empty takes the column
names and makes a table with no rows to fill in the editor. The check
is the upload's `?check=1`: the rows and columns the engine read, the
columns a replace adds and removes, whether the lookup's definition
still fits, and its first ten rows; the lookup is stored on Create (or
Replace). "Replace from a file" on a lookup's page opens the same flow
for that lookup.

**One lookup** (`#settings/lookups/open/<name>`): its size against the
limit, columns, last change and where it is used; then the table. A
table of 20,000 rows and 8 MiB or less is read whole, so the filter
and the sort cover every row and its columns can change; a larger one
opens a page of 100 rows at a time (filter and sort within the page,
saving before moving on, columns changed by download and replace).
With `lookups.write` a cell is changed by clicking it, or by moving to
it with the arrow keys and pressing Enter or typing; Enter and Tab keep
the change and move on, Escape drops it. A row is marked for deletion
with its bin button (and unmarked the same way), "Add a row" adds one
at the end, and "Columns" adds, renames, moves and deletes columns (a
KV store's `_key` stays first and is set by the engine). Every change
is held in the page until it is saved: a bar at the bottom counts the
changed cells, added and deleted rows and column changes, with Undo
(also Ctrl+Z), Discard and Save. Unsaved changes stay while you look at
other pages, until the tab is closed (the browser asks first); if the
lookup changed meanwhile, the save is refused and the page offers to
download your version or load the new one. **Try it** looks a value up
in the saved table as `lookup` would, with the lookup's definition
(`GET /api/lookups/{name}/try`), shows the rows it returns, and gives
the `| lookup` line to use and a `| makeresults` search that tries the
value on the search page. **How it matches** edits the definition
(case, wildcard and CIDR columns, how many matches, a default,
time-based matching). A URL lookup shows where it is fetched from and
how the last fetch went, with Fetch now and Change the address. The
header downloads the table as CSV or JSON and deletes it.

Anyone who can search sees the page and uses the lookups; `lookups.write`
(power and admin roles) makes, edits, replaces and deletes them. There
is no per-lookup ownership or sharing.

### API

| Call | Capability | What |
|---|---|---|
| `GET /api/lookups` | `search` | every lookup's description and the limits; each with `used_by`, where it is used: `{"kind": "saved", "id", "title", "command"}` for a saved search the caller can see whose query names it (`command` is `lookup`, `inputlookup` or `outputlookup`), `{"kind": "sourcetype", "id", "title", "command": "automatic"}` for a sourcetype that applies it automatically, listed only to an account with `inputs.read` |
| `GET /api/lookups/{name}` | `search` | one lookup with a page of its rows (`?offset=` from 0, `?limit=` up to 1000, 100 by default); `?download=1` is the CSV, `?download=1&format=json` the JSON |
| `PUT /api/lookups/{name}` | `lookups.write` | create or replace: a JSON body `{"csv": "...", "description": "...", "definition": {...}}` (or `"rows": [{...}, ...]` in place of `csv`), the CSV itself as `text/csv`, or a JSON array of objects (the description then in `?description=`); a JSON body with a description or a definition and no contents changes those alone. 201 for a new lookup, 200 for a replaced one. `?check=1` stores nothing and answers what the replace would do: `rows`, `fields`, `added`, `removed`, `old_rows`, `definition` (why it would not fit), `preview`. `"hash"` in a JSON body makes it a replace of a lookup that exists, made only while it still has that hash (the one read): 409 (`kind` `changed`) when it changed since, 404 when it is gone; the kind, description and definition stay (`kind` may not be given with it) |
| `GET /api/lookups/{name}/try?field=<f>&value=<v>` | `search` | the rows `lookup` would give for the key values now (the pair repeated for up to 10 key fields), matched with the lookup's definition by the engine's own matcher; a time-based lookup matches against the present. Writes nothing, runs no search: `fields`, `keys`, `rows`, `definition` |
| `POST /api/lookups/{name}/fetch` | `lookups.write` | fetch a URL lookup now ("Lookups from a URL"); 502 with the error when the fetch fails, the lookup unchanged |
| `GET /api/lookups/{name}/rows/{key}`, `POST /api/lookups/{name}/rows`, `PUT`, `PATCH` and `DELETE /api/lookups/{name}/rows/{key}` | `search` to read, `lookups.write` to write | a KV store lookup's rows ("KV store lookups") |
| `PATCH /api/lookups/{name}` | `lookups.write` | edit rows: `{"hash": "<the lookup's hash as read>", "set": [{"row": 0, "field": "team", "value": "ops"}], "delete": [3], "add": [{"host": "web-04"}]}`; cells first, then deletes (by row number before the edit), then the added rows at the end. 409 when the hash is no longer the lookup's |
| `DELETE /api/lookups/{name}` | `lookups.write` | remove the lookup and its table |

```
curl -k -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/csv" \
  --data-binary @hosts.csv "https://logline.example/api/lookups/hosts?description=hosts+and+teams"
```

Every change is audited: `lookup.create`, `lookup.update` (also for
`outputlookup`, with the query and whether it appended, for a
definition, for an edit with its counts of cells, deletes and adds,
for a KV row write with the key and the operation, for the editor's
whole-table replace (`replace: editor`), and for a URL
lookup's source and its fetches by hand; scheduled fetches are in the
engine's log)
and `lookup.delete`, with the row count and the fields. An
`outputlookup` that its options leave alone writes nothing and is not
audited.

**Who reads a lookup.** Every account that may search reads every
lookup and KV row, whatever indexes it may search; there is no
per-lookup access list ([AUTH.md](AUTH.md), "Lookups and shared
results"). So `outputlookup` copies rows out of the indexes its search
read to every searcher: the search answers a message saying so
(`messages` in the response), and the lookup records the indexes the
search could read (`written_from` in its description), which the
Lookups page shows as "Written from". An upload or an edit replaces the
rows and clears it.

## GeoIP

`iplocation` adds a place to each result from the address in a field,
read from a city database the administrator downloads under its own
license and loads into ClickHouse. **Logline ships no GeoIP data and
downloads none**: it never contacts DB-IP or MaxMind, and a host
without a loaded database has no locations. Built under
#319; the
decisions are in [decisions/GEOIP.md](decisions/GEOIP.md).

### Getting a database

| Database | Where to get it | License | The file to load |
|---|---|---|---|
| DB-IP IP to City Lite | [db-ip.com, IP to City Lite](https://db-ip.com/db/download/ip-to-city-lite), the CSV download; a new one each month | [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/): free, with the attribution below | `dbip-city-lite-YYYY-MM.csv.gz` as downloaded, or the `.csv` inside it |
| MaxMind GeoLite2 City | [maxmind.com](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data), after signing up for a free GeoLite account of your own: GeoLite2 City, "CSV format"; updated twice a week | the GeoLite2 End User License Agreement, accepted with the account, with the attribution below | `GeoLite2-City-CSV_YYYYMMDD.zip` as downloaded |

MaxMind's paid GeoIP2 City CSV zip loads the same way, under your
agreement with MaxMind. The file is told by what it holds, not by its
name. Anything else is refused with what it is and what to load
instead: a `.mmdb` or its `.tar.gz` (Logline reads the CSV editions),
a Country or ASN edition of either, one file taken out of MaxMind's zip
(the zip carries the places as well as the networks), or a file that is
no GeoIP database at all. A line that does not read stops the review
with its number.

### The attribution its license requires

Both free databases ask that their data be credited where it is shown:

| Database | The text |
|---|---|
| DB-IP IP to City Lite | IP Geolocation by DB-IP, linked to https://db-ip.com |
| MaxMind GeoLite2 City | This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com. |

Logline shows it in the GeoIP section of Settings, Lookups, beside the
loaded database and on the review before a load, in `logline geoip
status`, and in `GET /api/geoip` (`attribution`, `attribution_url`,
`license`, `license_url`). A dashboard, report or export that shows
`iplocation`'s results to other people should carry it too; that is
for whoever publishes it, as the license is the administrator's.

### Loading one: Settings, Lookups, GeoIP

The GeoIP section is at the end of the Lookups page, folded until it
is opened (`#settings/lookups/geoip`, where a search's error points,
opens it). Anyone who
can search sees which database is loaded, its date and its
attribution; loading, replacing and removing need `lookups.write`, the
capability that changes lookups (power and admin roles).

1. **Drop the file** on the drop zone, or choose it. It goes to the
   engine with its progress (a City file is a few hundred megabytes;
   up to 4 GiB), streamed to disk under the data directory, never held
   in memory.
2. **The review.** The engine reads the whole file and the page shows
   what it holds before anything is loaded: the source, the release
   date (DB-IP's month from the file's name, MaxMind's day from the
   zip's directory), the file's size, its rows of networks with how
   many are IPv4 and IPv6, the rows that give no location, the license
   and the attribution, and the database it would replace. Cancel
   discards the upload; an upload nobody loads is removed after a day.
3. **Load.** The rows are written in the background with their
   progress (writing the rows, checking them, loading the dictionaries,
   on each node of a cluster, switching searches to it); you may leave
   the page. A City database takes a minute or two. Until the new one
   is whole on every node, searches read the one loaded before.
4. **Loaded**: the source, date, file, rows, the networks and places in
   ClickHouse, when and by whom, the attribution, and a search to try.
   **Replace** opens the drop zone again; **Remove** unloads it, and
   searches with `iplocation` fail until one is loaded.

Every load and remove is audited (`geoip.load`, `geoip.remove`, with
the source, file, date and rows).

### The fields

`iplocation [prefix=<string>] [allfields=<bool>] <field>` gives City,
Region, Country, lat and lon; `allfields=true` adds Continent,
CountryCode, Timezone, PostalCode and MetroCode. `prefix=` goes in
front of every name (`prefix=src_` gives `src_City`). Every value is a
string as the database writes it (`lat` too), and a field of the same
name is replaced.

| Field | DB-IP IP to City Lite | MaxMind GeoLite2 City |
|---|---|---|
| City | the city | the city, where MaxMind knows it |
| Region | the state or province | the first subdivision's name |
| Country | the country's English name (DB-IP gives a code, which Logline names) | the country's English name |
| lat, lon | the city's coordinates | the network's coordinates |
| Continent | the continent's name | the continent's name |
| CountryCode | the ISO 3166 code | the ISO 3166 code |
| Timezone | empty | the IANA time zone |
| PostalCode | empty | the postal code, where known |
| MetroCode | empty | the US metro code, where known |

A network MaxMind places only in a country (no city) gives the country
and the coordinates alone. Private, reserved and unparseable addresses
give **empty strings**, never an error, whatever the file holds:
`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`,
`169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, the documentation
networks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
`2001:db8::/32`, `3fff::/20`), `192.88.99.0/24`, `192.168.0.0/16`,
`198.18.0.0/15`, multicast and `240.0.0.0/4`; `::`, `::1`,
`100::/64`, `2001::/23`, `fc00::/7`, `fe80::/10`, `fec0::/10` and
`ff00::/8`. So do a missing field and a value that is not an address
(`1.2.3.4:80`, a host name). An IPv4 address written as IPv6
(`::ffff:1.2.3.4`) is the IPv4 address; spaces around it are ignored;
a multivalue field's first value is the one read.

```
index=web | iplocation clientip | stats count by Country
index=os sourcetype=linux_secure action=failure | iplocation prefix=src_ src | stats count by src_Country, src_City
index=web | stats count by clientip | iplocation allfields=true clientip | table clientip count City Country Timezone
```

### Where it lives

`iplocation` compiles to SQL (two `dictGet` calls per row), so every
command after it, `stats` included, sees every event rather than the
event cap; it must come before any command that runs in the engine
(`transaction`, `join` and the like), and says so otherwise. The rows
are a ClickHouse table, `geoip` in the events database, a partition per
load; two dictionaries per load read it: `geoip_v<N>_net`, an
`ip_trie` from each network (IPv4 kept as IPv4-mapped IPv6, so one trie
serves both families) to a place number, and `geoip_v<N>_loc`, the
places. The state document `geoip.json` names the load searches read;
a replace writes a new partition and new dictionaries beside the old,
and only that document's write moves searches to them, so no search
reads a part of a database. The older load's dictionaries and rows are
removed after. The table and the dictionaries survive restarts; the
engine loads the dictionaries at its start, and again before a search
whenever ClickHouse has not (after ClickHouse restarted).

DB-IP's rows are ranges of addresses, which become the fewest networks
that cover them; MaxMind's are networks already. The ClickHouse memory
the dictionaries hold is about 40 bytes per network: a few hundred
megabytes for a City database. A synthetic file of four million
ranges cut into 27 million networks took 1.1 GiB and loaded in two
minutes on a laptop, which is the far end.

**On a cluster** the table is replicated under the first shard's path
on every data node (`/clickhouse/tables/1/<database>/geoip`), as the
kept jobs are, so a load written on one node reaches every data node
whatever its shard, and a node that joins later or was down fetches it.
Each node keeps its own dictionaries: a load makes and loads them on
every data node before searches switch, and a search that reads the
shards checks them on each data node first, making them on a node that
lacks them once its replica holds the rows. Reading the shards, each
shard's events take their places on their own node, so a `stats` after
`iplocation` still aggregates in two stages.

The search account reads the dictionaries with `dictGet`, granted in
`users.xml` from 1.4.0 (`logline upgrade` writes it, as does `logline
tune`). The database is data rather than configuration: it is not in
the configuration history, the backups leave out both it and the
uploads waiting under `<data>/geoip-uploads`, and a restored host loads
the file again (a search says so).

### API

| Call | Capability | What |
|---|---|---|
| `GET /api/geoip` | `search` | `database`: the loaded one (source, format, date, file, rows, IPv4, IPv6, networks, places, attribution, license, when and by whom) or null; `load`: this engine's last load and its progress |
| `POST /api/geoip/uploads?name=<file name>` | `lookups.write` | the file as the body: kept and read, answered with its review (201) and the database it would replace; nothing is loaded. 422 with what it is when it is not a database Logline reads |
| `GET`, `DELETE /api/geoip/uploads/{id}` | `lookups.write` | a kept upload's review; discard it |
| `POST /api/geoip/uploads/{id}/load` | `lookups.write` | load it in the background (202, then follow `GET /api/geoip`); `?wait=1` answers when it is loaded. 409 while another load runs on this engine |
| `PUT /api/geoip?name=<file name>` | `lookups.write` | for a script: the file as the body, reviewed and loaded before the answer; `?check=1` reviews only |
| `DELETE /api/geoip` | `lookups.write` | unload it; 404 when none is loaded |

```
curl -k -H "Authorization: Bearer $TOKEN" -X PUT --data-binary @dbip-city-lite-2026-11.csv.gz \
  "https://logline.example/api/geoip?name=dbip-city-lite-2026-11.csv.gz"
```

### Command line

`logline geoip status [--json]` shows what is loaded and its
attribution; `logline geoip load <file> [--check] [--name <file
name>]` reviews (`--check`) or loads a file on the host, `--name` when
a DB-IP file was renamed and its month is in the original name;
`logline geoip remove` unloads it. On a cluster node the rows reach the
other data nodes through the replicated table, and each node makes its
dictionaries when a search first needs them there.

## The commands

| Command | Where it runs | Notes |
|---|---|---|
| `lookup <table> <field> [AS <local>] [, ...] [OUTPUT\|OUTPUTNEW <field> [AS <local>] ...]` | pushed (a `LEFT ANY JOIN` with the lookup's table); in-process after a command that runs there | the first row of the table whose key fields equal the result's (as strings, exactly) gives the output fields, null where nothing matches. No `OUTPUT` takes every field that is not a key. `OUTPUTNEW` keeps the value the result had unless it was empty or missing. `AS` renames on both sides: `lookup hosts ip AS clientip OUTPUT team AS owner`. A key field the results do not have gives null outputs. Options `local=` and `update=` are accepted and ignored; a table with several rows for one key gives one of them |
| `iplocation [prefix=<string>] [allfields=<bool>] <field>` | pushed (two dictionary reads per row) | the place of the address in the field from the loaded GeoIP database ("GeoIP" above): City, Region, Country, lat, lon, and with `allfields=true` Continent, CountryCode, Timezone, PostalCode, MetroCode, each with the prefix in front; empty strings for private, reserved and unparseable addresses. Fails, saying where to load one, when no database is loaded. `lang=` is refused |
| `inputlookup [start=<n>] [max=<n>] [append=<bool>] <table> [where <search>]` | pushed (reads the table); with `append=true` later in a search, in-process | the table's rows as results in the file's order, every field a string, with the default time range: from row `start` (0 the first) and at most `max` of them (0 every one), then those the `where` search terms match (`where tier=prod OR team=data`). As the first command only, unless `append=true`, which adds the rows after the results anywhere in a search. `strict=` is accepted and ignored: a lookup that is not there is always an error |
| `outputlookup [append=<bool>] [max=<n>] [create_empty=<bool>] [override_if_empty=<bool>] [key_field=<field>] <table>` | the engine, after the search | the results replace the lookup (or make it): every column that does not start with `_` (a KV store lookup's `_key` kept), values as text, at most `max` rows. `key_field` writes a KV store lookup's rows by key ("KV store lookups"). `append=true` adds them after the lookup's rows instead, its fields first and any new ones after. No results make an empty lookup (with the old fields, when there was one), unless `create_empty=false` (a lookup that is not there stays so) or `override_if_empty=false` (one that is stays as it was); `append=true` with no results changes nothing. The caller needs `lookups.write`; the last command only, not in a subsearch; the table is pushed to ClickHouse at once |
| `join [type=inner\|left\|outer] [overwrite=<bool>] [max=<n>] [usetime=<bool> [earlier=<bool>]] <field-list> [subsearch]` | in-process | each result takes the subsearch rows with the same values in the fields (every field both sides share when none are named), in the subsearch's order: `max` of them (1 by default, 0 for every one), each making a result of its own. `inner` (the default) keeps the results that matched, `left` and `outer` keep them all; the subsearch's values replace the result's unless `overwrite=false`, which keeps a value the result has. `usetime=true` joins only subsearch rows whose `_time` is at or before the result's (`earlier=true`, the default) or at or after it (`earlier=false`); a row without a `_time` joins nothing then |
| `append [maxtime=<seconds>] [maxout=<rows>] [subsearch]` | in-process | the subsearch's rows follow the results, with their columns added. `maxout` and `maxtime` bound this subsearch below the account's subsearch limits (never above them) |
| `return [count] [<field> \| $<field> \| <alias>=<field> ...]` | in-process | the first `count` rows (default 1) become one row with a `search` field: `field="value"`, `$field` the value alone, `alias="value"`, a multivalue field's values ORed in parentheses; a row's items ANDed, the rows ORed, as Splunk's `return`. No items takes the first field whose name does not start with `_`. No rows gives `NOT ()`, which matches nothing when used as a subsearch |
| `format [mvsep=<s>] [maxresults=<n>] ["<row prefix>" "<column prefix>" "<column separator>" "<column end>" "<row separator>" "<row end>"] [emptystr=<s>]` | in-process | the rows become one `search` field: every field of a row (`_` fields left out) ANDed, the rows ORed, a multivalue field's values joined by `mvsep` (`OR`) in parentheses. With the six strings each row is the column prefix, its fields joined by the column separator, the column end, and the whole the row prefix, the rows joined by the row separator, the row end, every part separated by a space; without them the parentheses are only where they are needed. `maxresults` formats that many rows (0, the default, every one); `emptystr` is what no rows give (`NOT ()`) |

| `appendcols [override=<bool>] [maxtime=<seconds>] [maxout=<rows>] [subsearch]` | in-process | the subsearch's rows join the results by position: its first row the first result, its second the second, and so on; subsearch rows past the last result follow as results of their own. A value the result has stays unless `override=true`. `maxout` and `maxtime` as for `append` |
| `appendpipe [run_in_preview=<bool>] [<command> \| <command> ...]` | in-process | the commands in brackets run over a copy of the results so far, and the rows they give follow the results: `appendpipe [stats sum(count) AS count \| eval host="total"]` adds a total row. The bracket holds commands, not search terms, and may hold any command that runs in the engine, `lookup` and `join` included. When those commands make results (`stats` and the like), so does the search. `run_in_preview` is accepted and ignored |
| `union [maxtime=<seconds>] [maxout=<rows>] [subsearch] [subsearch] ...` | first: every dataset a search of its own, then the engine; later: in-process | first in a search (`\| union [search ...] [search ...]`), each dataset runs as a search of its own, under the search's limits on events and rows rather than the subsearch limits, and their rows together are the results; when every dataset gives events they are events, newest first. Later in a search it adds each dataset's rows after the results, as `append` does, under the subsearch limits (`maxout`, `maxtime` below them). Datasets are subsearches; named datasets are not built |
| `multisearch [search] [search] ...` | every search a search of its own, then the engine | two or more searches of events at once, their events together, newest first. It is the first command only, and its searches may use only commands that work on each event alone (`search`, `where`, `eval`, `fields`, `rename`, `rex`, `spath`, `lookup`, `fillnull`, `mvexpand`, `bin`). Each search runs under the search's limits, so the events cap applies to each and then to all of them together |
| `selfjoin [overwrite=<bool>] [max=<n>] [keepsingle=<bool>] <field-list>` | in-process | each result joins the results after it with the same values in the fields, `max` of them (1 by default, 0 for every one), each pair a result of its own; the later result's values replace the earlier's unless `overwrite=false`. The last result of a group joins nothing and is dropped; a result alone in its group (or without every field) is dropped too unless `keepsingle=true` |

`join`, `append`, `appendcols`, `appendpipe`, `union`, `selfjoin`,
`return` and `format` move the rest of the pipeline in-process
([COMPATIBILITY.md](COMPATIBILITY.md), "In-process execution"), which is
the usual place for them: they come after a transforming command in most
searches. A search that starts with `union` or `multisearch` has no
query of its own: its datasets are the queries, named `<query id>-sub1`,
`-sub2`, ... as subsearches are, and there is no timeline above its
events.

### Subsearches

A `[subsearch]` inside search terms runs first and becomes search terms:
one `field="value"` per field of a row, the fields of a row ANDed, the
rows ORed. Fields whose names start with `_` are left out; a `search` or
`query` field is taken as search text (what `return` and `format` give).
So

```
index=web [search index=os "Failed password" | stats count by host | fields host]
index=web [| inputlookup bad_hosts | fields host]
index=web [| inputlookup hosts | where tier="canary" | return 10 host]
```

are each `index=web (host="a" OR host="b" ...)` by the time ClickHouse
sees them, and a subsearch that returns no rows matches nothing. A
subsearch starts with search terms or with `inputlookup`, runs under the
same account, index access and time range defaults as the search, and
is subject to the search limits. Its own limits are the host's (Settings,
Search limits; `LOGLINE_SUBSEARCH_ROWS`, `LOGLINE_SUBSEARCH_TIMEOUT`,
`LOGLINE_SUBSEARCH_DEPTH`): 10,000 rows (`join` and `append` take at most
that many; search terms are made from at most that many), 60 seconds,
and three levels deep by default. A role may set its own rows and
seconds (`search_limits.subsearch_rows`, `subsearch_seconds`;
[AUTH.md](AUTH.md)), and `append`'s `maxout` and `maxtime` go below the
account's, never above. On the API and in the jobs
list a subsearch's ClickHouse query is named `<query id>-sub1`, `-sub2`,
..., so killing the search kills them.

### Subsearches in eval and where

A `[subsearch]` may also stand for a value or a condition inside `eval`
and `where`:

```
index=web | stats count by host | eval share=round(count * 100 / [search index=web | stats count | return $count], 1)
index=web | stats count by host | where count > [search index=web | stats count by host | stats avg(count) AS a | return $a]
| inputlookup hosts | eval in_prod=if([| inputlookup hosts | where tier="prod" | return 10 host], "yes", "no")
```

The planner runs it, takes the search terms it gives (as above: a
`search` field, or the rows' fields), and reads them as an expression:
`field="value"` is a comparison, a bare value (`return $field`) is a
literal, a number when it reads as one, `AND`, `OR` and `NOT` are
themselves, a value with `*` is a `LIKE`, `field IN (...)` an `OR` of
comparisons, and no rows (`NOT ()`) is `false()`. The expression then
compiles to SQL like any other. The subsearch limits apply. Only `eval`
and `where` read them; in any other command's expression (a `stats`
`eval()`, `streamstats` `reset_before`) a subsearch is an error that
says so.

The planner runs subsearches while it plans, so `logline spl plan` on a
search with a subsearch needs ClickHouse unless the subsearch starts
with `inputlookup`; the corpus tests run those subsearches in the engine
alone from `testdata/lookups`.

## Not yet

- External (scripted) lookups.
- `iplocation lang=`: the databases' English names only. MaxMind's
  `.mmdb` editions, and updating a GeoIP database on a schedule (the
  administrator downloads and loads each release; Logline downloads
  nothing).
- `outputlookup` with `createinapp`.
- `union` over named datasets (saved searches, data models);
  `extendtimerange` on `append` and `appendcols`.
