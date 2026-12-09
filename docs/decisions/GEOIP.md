# iplocation and the GeoIP database: decisions (#319)

The decisions made building `iplocation` over a GeoIP database in
ClickHouse. Numbered D319-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md); the behaviour is in
[LOOKUPS.md](../LOOKUPS.md), "GeoIP". No GeoIP data is in the
repository: the tests write small files of made-up places in each
format (`internal/geoip/geoiptest`).

## 1. The capability that changes lookups loads the database

**Built.** `lookups.write` uploads, loads, replaces and removes it;
`search` sees which one is loaded and its attribution. **Why.** The
database is a lookup table of a special kind, on the Lookups page;
the roles that change lookups (power, admin) are the ones that should
change it, and a new capability would be one more box for every custom
role. **Else.** `settings.write`, which would leave the power role out.

## 2. One table, a partition per load, two dictionaries per load

**Built.** `geoip` in the events database holds every load's rows,
partitioned by a version number; per version an `ip_trie` dictionary
maps each network to a place number and a `HASHED` dictionary holds the
places (a hash of their values, so equal places are one entry without a
table of them in memory while loading). `geoip.json` names the version
searches read; a search's SQL names that version's dictionaries.
**Why.** A City database is millions of networks: ClickHouse's
`ip_trie` is the one structure that answers a longest-prefix match per
row in SQL, and it is a dictionary. Splitting the places out keeps the
trie at one number per network: the strings of a place once rather than
per network. A version per load makes the replace atomic without
`EXCHANGE`: the new rows and dictionaries are made whole beside the old,
the document's write is the switch, and the old version is dropped
after. **Else.** A range table read with an `ASOF JOIN`, which builds
the whole table in memory for every search; one string attribute per
field in the trie, about five times the memory.

## 3. On a cluster the table is replicated and the dictionaries are per node

**Built.** The table is a `ReplicatedMergeTree` under the first shard's
path on every data node (as the kept jobs and the state table are);
each node has its own dictionaries over its copy. A load writes on one
node, waits for each node's replica, makes and loads the dictionaries on
every data node, and only then switches searches; a search that reads
the shards checks every data node first (once a minute) and makes them
where they are missing. **Why.** `iplocation` is row by row, so it runs
on each shard as `lookup` does and `stats` after it still aggregates in
two stages; each shard's node therefore needs the dictionaries. Lookups
are pushed to each node by the engine from the shared CSV (D128-8), but
a GeoIP file is hundreds of megabytes on the disk of the engine that
received it; replication delivers it to every node, including one that
joins later or was down. **Else.** Gathering the events to the
initiator before `iplocation`, which sends every row across the network.

## 4. Formats are told by their contents, and every network is 16 bytes

**Built.** A zip with `*-City-Blocks-IPv4/IPv6.csv` and
`*-City-Locations-en.csv` is MaxMind's (GeoLite2 or GeoIP2 by the
names); a gzip or plain CSV whose lines are eight columns starting with
two addresses is DB-IP's City Lite. DB-IP's ranges are cut into the
fewest networks; IPv4 networks are kept as IPv4-mapped IPv6 (length plus
96), and an IPv6 file's networks inside the mapped block are dropped as
copies. **Why.** One trie for both families, read with `toIPv6` of the
field, which maps an IPv4 address the same way. Names change (browsers
rename downloads); contents do not.

## 5. Reserved networks always give empty strings

**Built.** The private, loopback, link-local, multicast, documentation
and other special-purpose networks are rows of every load with no
place, and a file's rows inside them are left out; an address that does
not parse reads as `::`, itself reserved. Every field is then an empty
string, as is a missing field. **Why.** The brief asks that private,
reserved and unparseable addresses never error and never take a place
a file gives them; a reserved row as the most specific match holds
whatever the file says. Empty strings rather than nulls: our reading of
"empty fields" (COMPATIBILITY.md has it).

## 6. The upload is kept on disk and reviewed whole before a yes

**Built.** The page sends the file as the request body; the engine
streams it to `<data>/geoip-uploads`, reads it through and answers the
review (rows, IPv4, IPv6, date, license, attribution); the load runs in
the background on a yes, its progress on `GET /api/geoip`. `PUT
/api/geoip` does both for a script, and `logline geoip load` on a host.
The uploads are out of the backups and expire after a day. **Why.** A
City file is hundreds of megabytes: sending it once and holding it on
disk lets the review count every row and the load read it again, never
in memory. The browser does not parse a zip.

## 7. The dictionaries read their table as the engine's account

**Built.** A dictionary's ClickHouse source names the engine account
(ClickHouse keeps the password in its own metadata, shows it as
`[HIDDEN]`, and has no `default` user to fall back on). The search
account reads the dictionaries with a `dictGet` grant in `users.xml`,
written from 1.4.0 by `upgrade` and `tune`; a host whose `users.xml`
predates it says so on the first `iplocation` search. **Why.** The
search account's profile caps result rows and would refuse loading a
dictionary of millions; and an account of its own for the source would
need access management on every node. **Else.** A separate SQL user per
node with a derived password.

## 8. The database is data: not in the backups or the history

**Built.** Neither the rows nor the uploads are backed up or in the
configuration history; `geoip.json` is, with the state. A restored
host's searches say the database is not in ClickHouse and to load the
file again. **Why.** It is a public file the administrator keeps and
replaces monthly; backing up hundreds of megabytes of it every night
would cost more than reloading it.

## 9. Field names and the extra fields

**Built.** City, Region, Country, lat, lon by default; `allfields=true`
adds Continent, CountryCode, Timezone, PostalCode and MetroCode, the
union of what the two formats fill (DB-IP leaves the last three empty).
DB-IP's country and continent codes are named in English from a table
in the engine, so both databases give the same names. `lang=` is
refused. **Why.** Splunk's names where they exist, and the two codes
and postal code that people group and filter by.

## 10. Logline downloads nothing

**Built.** No GeoIP data in the repository, the packages or the
binary; no fetch from DB-IP or MaxMind. The page links to both download
pages and shows the license and attribution of what is loaded. **Why.**
DB-IP's Lite license allows redistribution with attribution, but
MaxMind's requires each user's own account and agreement; one rule for
both keeps Logline out of either license.
