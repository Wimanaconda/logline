# Threat intelligence

Threat intelligence feeds are lists of indicators: addresses and
networks, domains, URLs, file hashes and email addresses known to be
used by attackers. Logline fetches the feeds you choose on a schedule
and matches their indicators against your events three ways: the `ioc`
command in any search, the enrichment of every events search, and the
built-in detection "Threat intel match", whose matches become items in
the alert inbox ([INBOX.md](INBOX.md)) and can page or post to chat
([NOTIFICATIONS.md](NOTIFICATIONS.md)). Built under
#334; the
decisions are D334-1 to D334-13 in
[decisions/INTEL.md](decisions/INTEL.md).

Logline ships no indicators and fetches nothing until an administrator
adds a feed. The presets below are public feeds; adding one is your
use of it under its terms.

## The Threat Intel page

**Threat intel** in the top bar. Above the tabs, a box checks any
values (an address, a domain, a URL, a hash, an email address; several
separated by spaces or commas, `/` puts the cursor there): each gets
a verdict, **match** (with the indicator, which may be wider than the
value, and how it was reached), **allowlisted**, **listed, not
matching** (the feed is off or the indicator expired), **no match** or
**not an indicator**, and a link to its detail.

- **Overview**: the indicators held, by type; the feeds' health; the
  matches in the last 24 hours, 7 or 30 days with the change on the
  period before; the indicators and entities they involved; the
  detection's state; matches over time stacked by indicator type; the
  top indicators and entities (an entity links to its inbox item); the
  feeds' health with a sparkline of matches per day; and what the
  feeds hold. A first visit shows how it works and three presets to
  start from.
- **Feeds**: a card per feed with its kind, source, state, indicator
  count by type, a sparkline of its matches over 14 days, its last and
  next refresh, its confidence, an on/off switch and Refresh. A filter
  by name or URL and chips by state; Refresh all; **Add a feed**. A card
  opens the feed's panel: its state and a running refresh's progress,
  the settings (name, schedule, expiry, confidence, using the source's
  own confidence, keeping what the feed stops listing, the types to
  keep, the URL and replacing the key), the refreshes (indicators per
  refresh, added and removed, how long, who, errors), the source and
  its terms, a list feed's indicators (add, replace or remove by paste
  or file, search, page), and **Remove**: what goes (its indicators,
  how many no other feed lists, its matches in 30 days), typing the
  feed's id to confirm, then the removal's progress.
- **Indicators**: every indicator of the current build, with facets by
  type, feed, confidence (90 and up, 70 to 89, 40 to 69, below 40) and
  expiry (never, within a day, a week, 30 days, later), each counted
  under the other filters; a search over values, threats and tags;
  "matched in 30 days"; sorting by value, confidence, dates, expiry or
  matches; paging. An indicator's panel has the verdict, its
  confidence, feeds, dates and expiry, tags and reference, what each
  feed says of it, where it matched in the last 30 days (by index,
  field and entity, a strip by day, the latest matches with their inbox
  items), a search of the last 7 days and **Allowlist**.
- **Allowlist**: values that never match whatever a feed says, with
  what each suppresses. Adding takes several at once with a note and
  an expiry, previews how many indicators stop matching, and saves on a
  yes.
- **Matching**: the fields matched (a list, with the CIM defaults back
  in one press), the enrichment of events searches on or off, the
  least confidence and the types the detection alerts on; the built-in
  detection's state, last run, how often it fired, its search, and
  links to its schedule, severity and routing on the Detections page,
  its inbox items and its search; and examples of `ioc` to copy or
  run.

### Adding a feed

The wizard has four steps: the source, reading it, the settings, and a
review.

1. **The source**: a preset, a URL, a TAXII server, an uploaded file
   or pasted indicators.
2. **Reading it**. A preset shows its provider, description and terms;
   you say you have read them, and give your key where the source
   wants one. A URL takes its address (`{key}` where a key goes in the
   path), its format (told from the body by default: text, CSV, JSON or
   STIX) and how requests authenticate (a header, user and password, or
   a key in the URL). A TAXII server takes its discovery URL or an API
   root and the same authentication, lists its API roots and
   collections (the ones you may not read are shown greyed), and you
   pick one. A file is dropped or chosen; a paste is typed. Then a
   sample is read the way a refresh reads it: how many indicators, of
   which types, in how many rows, the notes on what the parser decided,
   the first indicators, and for CSV and JSON the columns with a role
   each (value, type, confidence, threat, tags, reference, first seen,
   last seen, valid until), to change and read again.
3. **The settings**: name and description, the refresh (a preset's
   shortest allowed is enforced), expiry, confidence, the source's own
   confidence, keeping what the feed stops listing, the types to keep,
   on or off.
4. **Review**, then **Add the feed**: the first refresh runs at once
   and the page follows its phases (fetching, reading, writing to
   ClickHouse, building the dictionaries) to the feed's panel.

## Feeds and indicators

| | |
|---|---|
| kinds | `preset`, `url` (text, CSV, JSON or a STIX 2.1 bundle at an HTTP or HTTPS address), `taxii` (one TAXII 2.1 collection), `list` (indicators uploaded or pasted, kept here) |
| refresh | on demand, every 15 or 30 minutes, 1, 3, 6 or 12 hours, a day or a week; a failure retries after a quarter of the schedule, between 5 minutes and an hour |
| confidence | 1 to 100, given to every indicator, or only to those without their own when the source's is used (STIX `confidence`, a ThreatFox level, a CSV or JSON column) |
| expiry | days after the feed last listed an indicator (0: while it lists it); a STIX `valid_until` wins |
| keep | hold what the feed stops listing until it expires, for feeds of recent additions; a TAXII feed always adds to what it had |
| types | `ip`, `cidr`, `domain`, `url`, `md5`, `sha1`, `sha256`, `email`; a feed may keep some only |

A value is refanged (`hxxp`, `[.]`, `[@]`), trimmed, put in lower case
and classified by its form; an address with a port loses the port; a
row that holds no indicator is counted and skipped. A feed holds at
most 2 million indicators, a fetch 200 MiB, a list feed 200,000.

A fetch follows the rules URL lookups do ([LOOKUPS.md](LOOKUPS.md)):
two minutes, five redirects at most and only to HTTP or HTTPS, through
the outbound proxy (*since 1.6.0*, [OUTBOUND.md](OUTBOUND.md)), never
this host's loopback, link-local (the cloud metadata address among
them), multicast or unspecified addresses: checked on each address
dialed, or through a proxy on every address the feed's host resolves
to before the proxy is asked. A gzip body
is read. A key, token or password is sealed with the master key where
it is stored, never returned (the API says `secret_set`), and replaced
by `{key}` in any error.

A refresh that fails keeps the indicators the feed had and records why;
the card turns red and the error shows on it.

### How a value matches

The value of each match field is trimmed and put in lower case, then:

1. an address matches the most specific listed network that holds it
   (an address is a /32 or /128);
2. any other value matches a listed value whole;
3. a URL's host and an email address's domain are tried as an address
   or a name;
4. a name matches a listed parent domain: `a.b.evil.example` matches
   `evil.example` (a top-level domain alone never).

The fields are tried in order and the first that matches wins. An
allowlisted network or domain stops the walk: `safe.evil.example`
allowlisted is not matched by a listed `evil.example`. An indicator
matches until it expires, and from the confidence and of the types
asked.

## In a search

```
ioc [field=<f>[,<f>...]] [type=<t>[,<t>...]] [min_confidence=<n>] [feed=<id>[,<id>...]]
    [prefix=<string>] [only=<bool>] [<field> ...]
```

adds, for the first field that matches, `ioc_value` (the indicator),
`ioc_type`, `ioc_field` (the field that matched), `ioc_feeds` (the
feeds that list it, by id, comma-separated), `ioc_confidence`,
`ioc_threat`, `ioc_tags`, `ioc_first_seen`, `ioc_last_seen`,
`ioc_expires` and `ioc_ref`, each null on a row that matched nothing;
`prefix=` names them otherwise. With no fields named it tries the
Matching tab's. `type=ip` covers networks too and `type=hash` the three
hash types. `only=true` keeps the rows that matched.

```
index=fw | ioc only=true | stats count by ioc_value, ioc_threat, src, dest
index=dns | ioc query | where isnotnull(ioc_value) | table _time, src, query, ioc_value, ioc_feeds
index=* | ioc only=true type=ip min_confidence=80 src_ip dest_ip
index=web | ioc only=true feed=feodo-c2 clientip
```

`ioc` runs in ClickHouse, row by row: every command after it, `stats`
included, sees every event, and on a cluster it runs on each shard. It
must come before any command that runs in the engine (`transaction`,
`join` and the like) and says so otherwise. With no indicators loaded
it fails with the reason.

### Automatic enrichment

Every events search (one whose result is events and that does not run
`ioc` itself) takes the same fields from the match fields, so an event
that met an indicator carries `ioc_value` and the rest in the field
list with no command. It is computed over the events the search keeps,
after its order and cap, so it costs at most one lookup per kept event.
Turn it off on the Matching tab. Searching by `ioc_value=...` needs the
command: the enrichment comes after the search's own filters.

## The built-in detection

"Threat intel match" is on the Detections page ([DETECTIONS.md](DETECTIONS.md))
from the start, off. It is turned on, scheduled, given a severity, a
hold, an index scope, inbox grouping and chat and paging actions there
like any rule; its search is written from the Matching tab:

```
index=* | ioc only=true min_confidence=50 src_ip src dest_ip dest url query domain file_hash sender recipient
```

It runs as the saved search `intel-match`, every 5 minutes over the
minutes since the last run (a minute behind now), at high severity,
held for an hour per `ioc_value` once it fired. It cannot be turned on
before a feed holds indicators, and turns itself off if the last feed
goes. Its firings are inbox items of the source **Threat intel**, one
per indicator and entity (`ioc_value=203.0.113.250 user=alice
src_ip=10.20.1.40`), so one host meeting one indicator is one item
however often it happens. Each firing's matches are also kept for the
page (180 days), counted for each reader over the indexes they may
search.

## Presets and their terms

Read on 2026-11-17 from each provider's own pages. A preset is offered
only where the terms allow an organization to fetch the feed for its
own monitoring; the shortest refresh is the one the terms allow.

| Preset | Source | Key | Terms in short | Refresh |
|---|---|---|---|---|
| Feodo Tracker botnet C2 addresses | abuse.ch, `ipblocklist_recommended.txt` | none | CC0, commercial and non-commercial use, no attribution ([terms](https://abuse.ch/terms-of-use/)); nearly empty since takedowns in March 2026 | 30 min (15 at most) |
| Spamhaus DROP (IPv4, IPv6) | The Spamhaus Project, `drop_v4.json`, `drop_v6.json` | none | free for any use under the DROP fair use policy; no more than hourly; the copyright and date lines stay with the data; the Spamhaus name not used in marketing ([policy](https://www.spamhaus.org/blocklists/drop-fair-use-policy/)) | 12 h (1 h at most) |
| CERT Polska warning list | CERT Polska, `domains.txt` | none | any purpose, commercial included; no attribution; no suggestion of endorsement ([page](https://cert.pl/en/warning-list/)) | 1 h |
| CINS Army list | Sentinel IPS, `ci-badguys.txt` | none | the provider invites use "in any way you see fit"; commercial use not mentioned; plain HTTP only ([site](https://cinsscore.com/)) | 6 h |
| Tor exit nodes | The Tor Project, `torbulkexitlist` | none | Tor Metrics data is CC0 ([about](https://metrics.torproject.org/about.html)); context, not a threat: confidence 40 | 1 h |
| URLhaus recent malware URLs | abuse.ch export `recent.csv` | your abuse.ch Auth-Key, in the path | free for not-for-profit purposes; use for profit may need a subscription through Spamhaus; no more than every 5 minutes ([terms](https://abuse.ch/terms-of-use/)) | 1 h |
| ThreatFox recent indicators | abuse.ch export `recent.csv` | as above | as above | 1 h |
| MalwareBazaar recent samples | abuse.ch export `recent.csv` | as above | as above | 1 h |

Left out, with the reason:

- **abuse.ch SSL Blacklist**: deprecated, empty since 2025.
- **Emerging Threats compromised IPs**: no license stated for the list.
- **OpenPhish community feed**: its terms forbid commercial use,
  security operations included.
- **blocklist.de**: no license or terms for the lists' use.
- **LevelBlue (AlienVault) OTX**: free to end users for non-commercial
  use only.
- **PhishTank**: new registrations closed; its terms page is gone.
- **DShield block list**: allowed for protecting one's own network,
  but each request must carry a contact address, and it lists 20
  networks; add it as a URL feed if you want it.

Any of these can still be added as a URL feed by an administrator who
has their own agreement with the provider.

## Where things are

| | |
|---|---|
| `intel/feeds/<id>.json` | each feed: its source, settings, state and last 60 refreshes (its secret sealed) |
| `intel/lists/<id>.json` | a list feed's indicators |
| `intel/allowlist.json`, `intel/settings.json` | the allowlist; the match fields, the enrichment and the detection's threshold and types |
| `intel/active.json` | the build searches read: its number, counts, the batches it merged, the last failure |
| `intel_indicators` | (ClickHouse, the events database) every feed's batches, a partition per refresh |
| `intel_active` | the builds, a partition each: one row per indicator |
| `intel_v<N>_net`, `_val`, `_ind` | a build's dictionaries: the trie, the values, the indicators |
| `intel_sightings` | the detection's matches, 180 days |

**On a cluster** the three tables are replicated under the first
shard's path on every data node, as the GeoIP table is
([LOOKUPS.md](LOOKUPS.md), "GeoIP"): a refresh writes on one node, a
build waits for each node's replica before making the dictionaries
there, and a search that reads the shards checks each data node's
dictionaries first and makes them where missing (a node that joined
since, a ClickHouse that restarted). The leader refreshes the feeds on
their schedules and builds hourly; a refresh asked on any engine runs
there. The search account reads the dictionaries with the `dictGet`
grant that GeoIP added in 1.4.0.

**Backups and history.** The state documents are in the backups. The
ClickHouse tables are not: indicators are public data fetched again
within ten minutes of a restore (a feed whose batch is missing is due
at once). The configuration history ([CONFIG-HISTORY.md](CONFIG-HISTORY.md))
keeps the feeds (without their secrets, state and history), list feeds
up to 1 MiB, the allowlist and the settings as records. The audit log
has `intel.feed.create`, `intel.feed.update`, `intel.feed.delete`,
`intel.feed.refresh`, `intel.list.edit`, `intel.allowlist`,
`intel.settings`, `intel.build`, `intel.preview` and
`intel.taxii.discover`.

## Who may do what

Everyone who can search (`search`) sees the page, the indicators and
the matches from the indexes they may search, and checks values.
Adding, changing, refreshing and removing feeds, the allowlist and the
settings need `lookups.write` (the power and admin roles). The
built-in detection is changed with the Detections page's capabilities.

## Endpoints

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/intel` | `search` | the build, the feeds (each with its next refresh, a refresh under way here and matches per day), the settings, the allowlist's size, the detection, `can_edit` |
| `GET /api/intel/presets` | `search` | the presets with their terms, and which are added |
| `GET /api/intel/overview?hours=` | `search` | matches over time by type, totals, the change on the period before, top indicators and entities, matches by feed and type |
| `GET /api/intel/indicators` | `search` | `q`, `type`, `feed`, `confidence` (`90`, `70`, `40`, `0`), `expiry` (`never`, `1d`, `7d`, `30d`, `later`), `matched=1`, `sort`, `desc=1`, `offset`, `limit`: a page with the facets |
| `GET /api/intel/indicator?value=` | `search` | the verdict for a value and where its indicator matched |
| `POST /api/intel/check` | `search` | `{"values": [...]}` or `{"text": "..."}`, up to 100: a verdict each |
| `POST /api/intel/preview` | `lookups.write` | `{"feed": {...}, "text": "..."}`: the source read as a refresh would, nothing stored |
| `POST /api/intel/taxii/discover` | `lookups.write` | `{"url", "auth"}`: the API roots and collections |
| `POST /api/intel/feeds` | `lookups.write` | `{"feed": {...}, "list": {...}, "wait": bool}`: add a feed; its first refresh runs in the background (201 with its progress), or before the answer with `wait` |
| `GET`, `PUT`, `DELETE /api/intel/feeds/{id}` | `search`; `lookups.write` | a feed; change it (`updated_at` as read, a stale one is 409; a change of source refreshes it); remove it, `?preview=1` first says what goes, then 202 and the progress |
| `POST /api/intel/feeds/{id}/refresh` | `lookups.write` | `?full=1` reads a TAXII collection from the start; `?wait=1` answers when done |
| `GET`, `POST /api/intel/feeds/{id}/list` | `search`; `lookups.write` | a list feed's indicators (`q`, `offset`, `limit`); add, replace (`replace`) or remove (`remove`) |
| `GET /api/intel/progress/{id}` | `search` | the refresh or removal this engine runs or ran (`_build` for a build) |
| `GET`, `PUT /api/intel/allowlist` | `search`; `lookups.write` | the entries with what each suppresses; replace them |
| `POST /api/intel/allowlist/preview` | `lookups.write` | entries checked and what each would suppress |
| `GET`, `PUT /api/intel/settings` | `search`; `lookups.write` | the matching settings |
| `POST /api/intel/build` | `lookups.write` | build now |

## Command line

```
logline intel status [--json]                  the build, its counts and the settings
logline intel feeds [--json]                   the feeds and their state
logline intel presets                          the presets, whether a key is needed, their licenses
logline intel add --preset <id> [--key-file f]   add and fetch a preset
logline intel add --url <url> [--name n] [--format f] [--key-file f] [--every s] [--confidence n] [--expire-days n]
logline intel add --list <name> --file <indicators>
logline intel refresh <feed> | --all [--full]
logline intel enable|disable|remove <feed>
logline intel check <value>... [--json]
logline intel allow list | add <value> [--note n] | rm <value>
logline intel build
```

On a cluster node the rows reach the other data nodes through the
replicated tables, and each node makes its dictionaries when a search
first needs them there.

## Not yet

- Matching inside free text (`_raw`) rather than fields.
- MISP feeds and MISP's own format; TAXII 2.0 and 1.x.
- Severity of the detection's alerts by the indicator's confidence.
- A feed's own routing to a destination (routing is the detection's).
- Wildcard and regular-expression indicators.
