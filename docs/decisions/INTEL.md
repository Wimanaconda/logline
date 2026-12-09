# Threat intelligence feeds: decisions (#334)

The decisions made building the Threat Intel page and the `ioc`
command. Numbered D334-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md); the behaviour is in
[INTEL.md](../INTEL.md). No feed's data is in the repository: the tests
read indicators written for them (`internal/intel/inteltest`) from
local fake servers, a TAXII 2.1 one among them.

## 1. Matching happens at search time, against dictionaries

**Built.** Indicators are loaded into ClickHouse dictionaries; the
`ioc` command, the enrichment of events searches and the built-in
detection all match in SQL when a search runs. Nothing is added to
events as they arrive. **Why.** An indicator is often published after
the traffic it names: matching at search time finds last week's
connection to an address listed today, a retro-hunt is any search with
`ioc`, and removing a false indicator removes its matches at once. A
dictionary read is a hash or trie lookup per row, so the detection's
run over five minutes of events costs a scan of those events, which
it reads anyway. **Else.** Matching in Vector at ingest (an enrichment
table per input): a match frozen into the event when it arrived, no
CIDR matching in Vector's tables, every input's configuration
rewritten on each refresh, and older events never matched.

## 2. A feed's indicators are a partition of a ClickHouse table; what people type is in the state store

**Built.** A refresh writes the feed's indicators to `intel_indicators`
as a batch, a partition of its own `(feed, batch)`, then the feed's
document names the new batch. Feed settings, list feeds' indicators,
the allowlist and the matching settings are state documents
(`intel/...`). **Why.** A feed can hold a million rows: they belong
in ClickHouse, not in a document every engine polls. A batch per
refresh makes a refresh whole or nothing, as a GeoIP load is (D319-2).
What a person types (a pasted list, an allowlist) is configuration
and must survive a restore.

## 3. A build merges the feeds into one set of indicators, and three dictionaries per build

**Built.** A build inserts into `intel_active` one row per value: the
enabled feeds' current batches, each row's confidence (the feed's, or
the source's own when the feed says to use it) and expiry (the
source's `valid_until`, else last listed plus the feed's days) worked
out from its feed's settings; the expired and the allowlisted left
out; the feeds that list a value joined. Then per build an `ip_trie`
of the addresses and networks, a hash of the other values, and a hash
of the indicators by id are made on every data node, and only then do
searches switch to the build. The previous build stays until the next
one, for a search compiled against it. A build runs after every
refresh and change, and hourly, so indicators that expired leave.
**Why.** Feed settings change without a fetch (a confidence slider,
an expiry, turning a feed off), and applying them at build time makes
them take effect in seconds. One merged row per value gives one answer
per match with every feed that lists it. Versioned dictionaries are
the GeoIP way (D319-2): no search reads half a build.

## 4. How a value matches

**Built.** A field's value is trimmed and put in lower case. An
address matches the longest network that holds it; any other value
matches whole; then the host of a URL or the domain of an email
address is tried as an address or a name, and a name with each of its
parent domains (`a.b.evil.example` finds `evil.example`). An
allowlisted network or domain is in the dictionaries with id 0, so a
lookup that reaches it stops with no match: an allowlisted
`safe.evil.example` is not matched by its listed parent. Indicators
are refanged (`hxxp`, `[.]`) and classified by their value; an
address with a port loses the port. URLs match in lower case whole.
The fields tried by default are the CIM ones (`src_ip`, `src`,
`dest_ip`, `dest`, `url`, `query`, `domain`, `file_hash`, `sender`,
`recipient`), in that order, the first that matches winning.
**Why.** These are the ways an indicator shows up in logs: a
connection's address, a DNS query for a subdomain of a listed domain,
a proxy's URL whose host is listed, a sender at a listed domain.
Lower case on both sides because feeds and logs disagree on case;
a URL's path is case-sensitive in principle, and the false positives
that lowering it could cause are rarer than the misses it avoids.

## 5. `ioc` is a command, and events searches are enriched after their cap

**Built.** `ioc [field=...] [type=...] [min_confidence=N] [feed=...]
[prefix=...] [only=true] [<field> ...]` compiles to SQL row by row (so
on a cluster it stays on each shard, and `stats` after it aggregates
in two stages), adding `ioc_value`, `ioc_type`, `ioc_field`,
`ioc_feeds`, `ioc_confidence`, `ioc_threat`, `ioc_tags`,
`ioc_first_seen`, `ioc_last_seen`, `ioc_expires` and `ioc_ref`.
Every events search (one whose result is events and that does not run
`ioc` itself) takes the same fields from the match fields, computed
over the events it keeps, after its order and cap, unless the Threat
Intel page turns the enrichment off. **Why.** A command lets a search
join on matches, filter by confidence, type or feed and aggregate
them; the enrichment puts a match in front of whoever looks at an
event with no command at all. Enriching after the cap reads at most
the event cap's rows (1,000 by default), never the millions an
events search may scan. **Else.** An automatic lookup per sourcetype,
which would apply to every event the search reads.

## 6. A source's form is told by its contents, and its columns are mapped on the sample

**Built.** A body starting with `{` or `[` is a STIX bundle when its
head names a bundle or `spec_version`, JSON otherwise (an array, an
object with a list, or one object per line); a body whose lines mostly
hold a delimiter is CSV; anything else is text, one indicator per
line. A CSV's column names come from its first row or from the comment
above it (abuse.ch's exports), and roles are guessed from the names
and, for the value, from which column's contents are indicators. The
wizard shows the first rows with a role per column, and reading again
with a changed mapping is one press. **Why.** The brief asks for
format detection and a column mapper; feeds rename and move files,
so the contents are what to trust (D319-4's reasoning).

## 7. TAXII 2.1: discovery, then incremental reads

**Built.** Discovery reads the server's discovery document (or takes
the URL as an API root) and each root's collections; a feed is one
collection. A refresh asks for the objects added after the last
refresh's `X-TAXII-Date-Added-Last`, following `next`, and adds them
to what the feed had; indicators then leave by their expiry (90 days
by default for TAXII feeds) or their `valid_until`, and revoked ones
are left out. "Read from the start" reads the collection whole.
**Why.** A collection can be large and grows; asking for all of it
every hour would load the server and the engine for nothing. STIX
patterns are read for the equality comparisons on the common
observables (addresses, domains, URLs, email addresses, file hashes);
other comparisons cannot be matched as values and are skipped.

## 8. Presets are only feeds whose terms allow this use, and keys are the administrator's

**Built.** The presets are Feodo Tracker, Spamhaus DROP (IPv4, IPv6),
the CERT Polska warning list, the CINS Army list and the Tor exit
list without a key; URLhaus, ThreatFox and MalwareBazaar with the
administrator's abuse.ch Auth-Key, put in the URL path where abuse.ch
wants it. Each preset carries its terms in short, a link to them, the
shortest refresh they allow, and a caution where one applies; the
wizard asks the administrator to say they have read them. A key is
sealed with the master key, never returned, and replaced in any error
text by `{key}`. Logline ships and downloads no indicators until an
administrator adds a feed. The terms were read on 2026-11-17 and are
recorded in INTEL.md, with the feeds left out and why. **Why.** The
brief: presets only where the terms allow an organization's own
monitoring, keys asked for and kept as secrets.

## 9. lookups.write changes the threat intelligence; search reads it

**Built.** Everyone who can search sees the page and checks values;
adding, changing, refreshing and removing feeds, the allowlist and
the matching settings need `lookups.write` (power and admin). The
built-in detection is changed under the Detections page's
capabilities. The matches the page counts are those from the indexes
the reader may search. **Why.** Indicator lists are lookup tables of
a kind; the GeoIP database made the same choice (D319-1), and a new
capability would be one more box on every custom role. Matches name
hosts and users from events, so they follow index access as the
inbox's rows do (D332-4).

## 10. Indicators are data; feeds are configuration

**Built.** The ClickHouse tables are left out of the backups and the
configuration history; the feeds (without their secrets, state and
history), list feeds' indicators up to 1 MiB, the allowlist and the
settings are records in the history, and the state documents are in
the backups. A restored host whose tables lack a feed's batch fetches
it again within ten minutes. **Why.** Feed data is public and
refetched hourly; backing it up nightly costs more than fetching it.

## 11. The built-in detection is a detection of a new kind

**Built.** Detections gain a `kind`: "Threat intel match" is on the
Detections page from the start, off, and is turned on, scheduled,
given a severity, a hold, an index scope, inbox grouping and chat and
paging actions like any rule, but its search is written from the
Threat Intel page's settings, its text cannot be replaced, and it is
not deleted. It runs as the saved search `intel-match`, every 5
minutes over the minutes since the last run, held per `ioc_value`,
and cannot be turned on before a build exists (it turns itself off
when the last feed goes). Its firings are inbox items of the source
`intel`, grouped by the indicator and the entity (the CIM who and
where fields the rows carry). **Why.** The brief asks for a detection
"managed like the others"; making it a Sigma rule would need a rule
text that is not Sigma. Grouping by indicator and entity is what an
analyst works: one host that talked to one address.

## 12. Matches are kept as sightings

**Built.** Each firing of the detection is also written to
`intel_sightings`: one row per indicator, field, entity, index,
sourcetype and host, with the count, the first and last event and the
inbox item; 180 days. The overview, the feed cards and an indicator's
"where it matched" read it. **Why.** The overview must be cheap to
draw; counting matches by searching every event of 30 days on each
visit is not. Matches older than the detection, or outside its
settings, are found by a search with `ioc`.

## 13. On a cluster

**Built.** The three tables are replicated under the first shard's
path on every data node (as the GeoIP table, D319-3); a refresh writes
on one node and a build waits for each node's replica before making
the dictionaries there; a search that reads the shards checks every
data node's dictionaries first and makes them where missing. The
leader runs the schedules and the hourly build; a refresh asked on any
engine runs there.
