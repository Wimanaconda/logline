# A cold tier (#124): decisions for review

Written for the owner with the pull request of the scaling track's third
issue: a cold tier for older events. Numbered D124-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The operator's view
is in [INSTALL.md](../INSTALL.md), "A cold tier", and the hot window in
[RETENTION.md](../RETENTION.md). Everything below was verified against
ClickHouse 26.8.34 in a container, with a local S3-compatible server
(RustFS) for the bucket.

## 1. One cold tier at a time, retired rather than removed

**Built.** A host's events table has the `default` volume (ClickHouse's
disk and every disk `add-disk` added) and at most one active cold
volume, named `cold`, then `cold2` and so on. `remove-tier` retires a
tier the way `remove-disk` retires a disk: the move clause comes off the
table first, the volume is marked to take nothing (`max_data_part_size_bytes`
of one byte, taken on a reload), the parts are moved back to the host's
disks oldest first, and the command reports the tier empty only when
no active part, no outdated part and no move remains. The entry stays
in the configuration; the next tier gets the next name.

**Why.** ClickHouse never lets a volume leave a table's storage policy
once the table is on it, and a volume named in a TTL must exist. Two
tiers at once (hot, warm, cold) would be two move clauses and two
windows per index, and the benchmark host has not shown the need: the
case at hand is a host whose disks hold the recent weeks and a bucket
that holds the year. A second tier is one more volume when it is
needed.

**Else.** Deleting the volume from the policy and rewriting the table
(a copy into a new table): hours on a large table and a window with two
copies.

## 2. The hot window is retention's

**Built.** The hot window lives in `retention.json` beside the days: a
default (`hot_days`) and per index (`hot`), edited with `retention set
<index|default> --hot DAYS`, on the Indexes page and through
`PUT /api/retention`. The retention reconciler renders it into the same
`ALTER TABLE ... MODIFY TTL` as the `DELETE` clauses, as `expr TO VOLUME
'<tier>'`, where the volume comes from `storage.json`'s active tier. The
volume is part of the hash of what was applied, so adding or retiring a
tier re-applies the policy and the clause comes and goes with the tier.

**Why.** Retention already owns the table's TTL, its state file, its
"applying" status, its audit event and its place in the configuration
history and the backups; a second owner of the TTL would race it. And
the two numbers are read together: how long events are kept, and how
long they stay fast.

**Else.** A slider per index on the Storage page, as the design
sketched: the Storage page is the host's view (disks, backups), the
Indexes page the data's; the window moved to where retention is edited.

## 3. Moves are by day, as ClickHouse does them, and the documentation says so

**Built.** ClickHouse moves a part when every row in it is past its move
TTL (verified with a part of two indexes: the longest window wins). The
events table is partitioned by day and ordered by index and sourcetype,
so a day's part holds that day's events of every index. A per-index
window is a `multiIf` over `index`; an index set to never move gets an
expression in 2105, which pins every day it has events in. The forecast
sizes the host's disks by the longest window, or by retention alone when
any index never moves (`EffectiveHot`). INSTALL.md and RETENTION.md say
all this in plain words: per-index windows pin an index or let one go
early on days it has to itself, and the host's disks are sized by the
longest.

**Why.** The alternative, a table per index or a partition key of day
and index, changes the table every operator has, multiplies parts and
merges, and makes a search over several indexes a union. Day granularity
is what one host needs: a window of fourteen days moves the fifteenth
day whole.

**Else.** `TO DISK` per row: ClickHouse has no such thing; a TTL move is
a part's.

## 4. A bucket is a reload, a mount is a restart

**Built.** `add-tier s3` writes to `storage.xml` an s3 disk (endpoint,
bucket and prefix as one URL, the keys, the region) and in front of it a
`cache` disk, ClickHouse's filesystem cache, under the data directory
(`clickhouse/cache/<tier>`, sized at a tenth of the data filesystem
between 1 and 64 GiB, or `--cache-gib`), and the tier's volume; then
`SYSTEM RELOAD CONFIG`, and a check that ClickHouse knows the disk and
the volume. No restart: both paths are inside ClickHouse's sandbox
already. `add-tier path` is `add-disk`'s path: the directory, the
systemd drop-in, one restart, and the previous files back if ClickHouse
does not come back with the tier. The bucket is probed with a written
and removed object first (`--no-test` skips it), as a backup target is.

**Why.** A policy gains a volume on a reload and the cache sits under a
directory ClickHouse may already write; a new mount is outside the unit's
`ReadWritePaths` until the drop-in is loaded, which takes a restart. The
cache is what makes a search over the bucket bearable: the first read
of a day is at the bucket's speed, the next at the disk's, and a bucket
that stops answering still serves what the cache holds.

**Else.** No cache, reading the bucket on every search: simpler, and
every `stats` over a month would wait on the network each time.

## 5. Both disks skip the access check at start

**Built.** `skip_access_check` is set on the s3 disk and on the cache
disk in front of it. Doctor probes the bucket itself, with the master
key opening the secret, and fails the `cold tier` check with the error
when the bucket does not answer.

**Why.** Verified: with the check skipped on the s3 disk alone, a
ClickHouse start with the bucket unreachable hung before loading any
table, retrying a write of a marker object through the cache disk's own
check (twenty-nine attempts over two minutes, until the bucket came
back). With both skipped it started in six seconds, the host's parts and
the cache answered, and a search needing an uncached part waited for
the bucket until its own time limit. A log host whose bucket is down
must still take events and answer over the hot window; the bucket's
state is doctor's to report.

**Else.** Leaving the checks on and documenting that ClickHouse needs
the bucket to start: an outage of the bucket would be an outage of the
host.

## 6. The secret never crosses a page or the command line

**Built.** The bucket's secret key comes from `--secret-key-file` or
`LOGLINE_S3_SECRET_KEY`, as for a backup target; it is refused on the
command line. In `storage.json` it is sealed with the master key under
its own purpose (`storage.tier_secret`); in `storage.xml` it is in the
clear, since ClickHouse signs requests with it, and that file is
readable by ClickHouse's account alone (0640). The Settings pages show
the tier but do not add one.

**Why.** The repository's rule for secrets: files and the environment,
never arguments (they are in the process list and the shell history) and
never a page. `storage.json` is in every backup; the master key is what
makes a backup's secrets safe.

**Else.** The bucket form the design sketched: a secret typed into a
page and sent to the engine, which would have to write ClickHouse's
configuration and reload it from the helper. It can come later behind
the helper; today the operator who mounts a volume or makes a bucket is
at a shell already.

## 7. No move on insert

**Built.** The tier's volume sets `perform_ttl_move_on_insert` to 0: a
late event older than the hot window lands on the host's disks and moves
with the next TTL pass.

**Why.** With the default, an insert holding such an event writes its
part straight into the bucket, at the bucket's speed, inside the
ingestion path. A straggler is a part of its own either way; it may as
well move in the background.

## 8. The forecast with a tier is the hot window against the host's disks

**Built.** Without a tier, or with one and no hot window, `doctor`, the
Health page and `storage list` forecast the days until the host's disks
fill as before (and say the tier takes nothing while no window is set).
With a tier and a window, they say what the window holds at the daily
rate against the room the host's disks have for events: a failure when
it does not fit, a warning past 80%, and a `path` tier's own days until
full. `add-tier` sets a first window when none is set: six tenths of
that room at the daily rate, at most the default retention, seven days
before a full day has been measured.

**Why.** With a tier the host's disks do not fill at the daily rate; the
window does. Six tenths leaves room for a busy day and for the moves
themselves (a part is on both sides while it moves).

## 9. Doctor's `cold tier` check probes the tier itself

**Built.** `skip` without a tier (with the command that adds one); for a
bucket, a probe object written and removed with the sealed secret
opened, failing with the error otherwise; for a mount, the directory and
mount checks a disk gets, with the same recovery lines; a failure when
ClickHouse does not know the tier's disk (the parts there are
unreachable and moves fail); a warning while a retired tier still holds
parts.

**Why.** The bucket's state is not in `system.disks` (an s3 disk reports
no bound and no error until a read fails), so the check has to ask the
bucket.

## 10. The hot window shows on the Indexes page only when it means something

**Built.** The retention status carries `cold_volume`; the Indexes page
shows the "on the host's disks" column, the default hot window and the
per-index inputs when the host has a cold tier or a window is already
set, and the page as it was otherwise.

**Why.** A host without a tier has nothing to set; a column of "never
moves" would raise the question it answers.

## Verified, and not

- Verified on ClickHouse 26.8.34: a policy gains a volume on a reload
  and never loses one; `MODIFY SETTING storage_policy` from `default`;
  a TTL with `DELETE WHERE` clauses and one `TO VOLUME`; a part moves
  when its longest move TTL has passed; `perform_ttl_move_on_insert`
  belongs on the destination volume; `max_data_part_size_bytes` of one
  refuses moves after a reload; an s3 disk with a cache disk in front
  comes up on a reload; `BACKUP TABLE` with most parts in a bucket and
  the restore with every row; a start with the bucket down (above); the
  end-to-end test in `internal/e2e` (`TestStorageTier`) adds a `path`
  tier with a restart, applies a window, watches the day move and the
  pinned day stay, counts the rows, retires and drains.
- Not verified: a bucket on AWS itself (the endpoint form
  `https://s3.<region>.amazonaws.com/<bucket>/<prefix>/` follows the
  documentation), and a day's move of hundreds of gigabytes against a
  bucket over a slow link; the cache size default is a judgment.
