# Cluster, step two (#129): decisions for review

Written for the owner with the pull requests of the scaling track's fifth
issue: the events table split across shards, searches that read every
shard and aggregate in two stages, nodes that only take events, and
retention, backups, health and the doctor that know a shard. Numbered
D129-n and indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md).
Each decision says whether it is built or decided and still to build;
the behavior, as it lands, is in [CLUSTER.md](../CLUSTER.md). Step one's
decisions (D128-n) stand unless one below says otherwise.

## 1. A shard is a number on a node; the Distributed table is the way in

**Built.** A node in the membership carries a shard number; step
one's nodes are shard 1 (a membership without the field reads as 1).
`cluster.xml` renders one `<shard>` per number in `remote_servers` with
that shard's data nodes as its replicas, and the `{shard}` macro is the
node's number, so `ReplicatedMergeTree` on a node of shard 2 places the
events table under `/clickhouse/tables/2/logline/events` and replicates
with shard 2's other nodes alone. Every data node holds
`logline.events_all`, `ENGINE = Distributed(logline, logline, events,
cityHash64(host))`: a table with no data of its own that routes an
insert to the shard the host's hash picks and reads every shard. Vector
on a cluster node writes to `events_all` from the moment the node is in
a cluster, with `distributed_foreground_insert` on, so an acknowledged
event is on its shard, not in a queue; with one shard that write is the
local write D128-7 describes, since the Distributed engine writes to a
local replica directly, and when a second shard comes the routing
starts without touching Vector.

**Why.** The sharding key by host was decided in advance (DESIGN.md,
"Decided now so the steps stay possible"): a host's events sit on one
shard, so a search for one host can skip the others and a host's data
is one thing to move. Day partitions stay as they are, so the restore
and the cold tier work on a shard as they do on one host. Letting
ClickHouse route the inserts keeps Vector's configuration the same on
every node (D128-13 renders it from one tenant configuration) and gives
the ingest nodes of D129-8 their router for free.

**Else.** Vector choosing the shard: Vector's sink takes one endpoint,
and a routing decision in the engine would have to be re-rendered on
every membership change. Sharding by time or at random: a host's events
would be on every shard, and the per-host move of D129-9 impossible.

## 2. The state table keeps the first shard's path on every node

**Built.** `logline_meta.documents` is one table for the whole
cluster, whatever the shard: a node that joins a shard other than the
first creates its replica of the documents table at
`/clickhouse/tables/1/logline_meta/documents` (the path written out,
not the `{shard}` macro), so every engine on every shard reads and
writes the one membership, the one set of inputs, the one lease.

**Why.** The default path carries `{shard}`, and a node on shard 2
would otherwise get a second, empty state store: two memberships, two
leaders, two sets of inputs. The first shard's path is where step one's
clusters already keep their state; writing it out on the other shards
leaves them untouched.

**Else.** A path of its own for the state (`/clickhouse/tables/meta/...`)
would be cleaner to read but would need every step-one cluster to move
its state table to it first. The macros `{shard}` set to 1 for the meta
database alone cannot be done in ClickHouse.

## 3. `add-shard` is a join with a bundle for a new shard

**Built.** `cluster bundle --new-shard` reserves the next shard
number in the membership along with the join; `cluster add-shard
--bundle FILE` on the fresh host is `cluster join` that insists the
bundle opens a shard, and makes the host that shard's first replica.
`cluster bundle --shard N` makes a bundle for another replica of shard
N; without either, a bundle is for the bundling node's shard. The join
creates the events replica under the new shard's path and the state
table's replica under the first shard's (D129-2), creates `events_all`,
and the reconciler of D128-1 rewrites every other node's `cluster.xml`
with the new shard, which ClickHouse reloads: from then on the
Distributed tables on every node route to it. A data node of any shard
runs a Keeper as in step one, so the quorum has as many votes as there
are data nodes plus witnesses; `doctor` and `cluster status` say when
the count is even, since an even count tolerates no more failures than
the odd count below it.

**Why.** The membership, the bundle and the reconciler are step one's
machinery; a shard is one more field in each. A separate command for the
first replica of a shard is what the issue and DESIGN.md name, and it
keeps a mistyped `join` from opening a shard by accident.

**Else.** Shards declared by hand in `cluster.xml`: the reconciler would
overwrite them. A Keeper on the first three nodes only: a cluster of
shards whose first two data nodes are down would be read-only everywhere,
even with the other shards up.

## 4. Searches read every shard through `cluster(view())` and aggregate in two stages

**Built.** The engine turns it on when the membership has a second
shard (`Picker.Sharded`, `search.Options.Cluster`). With `chsql.Options.Cluster`
set, the SQL generator compiles a search in two parts
(`internal/chsql/shards.go`). The base search and every command after it
that works row by row (search, where, eval, rex, fields, rename, table,
bin, lookup, fillnull, spath, mvexpand) make the shard-side query. The
node that runs the search reads it with `cluster('logline', view(<shard
query>))`, which sends the query to one replica of every shard and
unions what comes back. The first command that needs every row decides
how the parts meet: `stats`, `chart`, `timechart`, `top` and `rare`
aggregate in two stages, each shard grouping its rows and returning
aggregate states (`countState()`, `uniqExactState(...)`,
`quantileExactState(0.5)(...)`, every function's `-State` form) and the
initiator grouping the states by the same keys and finishing them (the
`-Merge` forms), so a shard's rows never cross the network, only one
row of states per group. `eventstats`, `streamstats` and `head` with a
condition are window functions over the whole result: they gather the
shards' rows first. A search with none of these gathers at the end. Once
gathered, the rest of the query runs on the initiator as on one host.
The corpus has a golden plan for every case on shards
(`testdata/corpus/<case>/plan.cluster.txt`, written by `go test
./internal/plan -update`), and the e2e suite runs the corpus through the
distributed forms with `LOGLINE_CH_CLUSTER` set, so the results on a
cluster must be the ones on one host.

The search still has one initiator, chosen as D128-10 chooses a replica:
the local node while it is fit, else the fittest other. Each shard's
replica is ClickHouse's choice; the engine sends
`prefer_localhost_replica = 0` and `max_replica_delay_for_distributed_queries`
at the picker's lag limit with the query, so the shard the initiator
belongs to follows the same rule as the others rather than always
reading the local replica.

**Why.** The generator wraps each command around the previous one as a
subquery, and ClickHouse runs a subquery on a Distributed table on the
shards but the query around it on the initiator, so `SELECT count()
FROM (SELECT ... FROM events_all WHERE ...)` would ship every matching
row. `cluster(name, view(query))` sends the whole shard-side query
as written, and the State/Merge pair is ClickHouse's own way of
merging partial aggregates, exact for every function the generator
emits (`uniqExact` and `quantileExact` included, at the cost of their
states' size). The form depends on no optimizer decision, so the golden
plans say what runs where.

**Else.** Flattening the first aggregation onto the base query so that
ClickHouse's own two-stage processing of a Distributed table applies:
the generator's whole layering would change, for one host too. Reading
the Distributed table and accepting the initiator-side aggregation:
correct, and ruinous for `stats count by host` over a day.

## 5. No `GLOBAL IN`, no `GLOBAL JOIN`

**Built** (as a finding). DESIGN.md and the issue expected the `GLOBAL`
forms for subsearches and `join`. The generator never emits a
correlated subquery: a subsearch is run first and its rows become
literal terms in the outer search (`knowledge.go`), and `join`,
`append`, `return` and `format` run in the engine over the finished
results. The one SQL join is `lookup`, a `LEFT ANY JOIN` of the lookup
table, and it runs inside the shard-side query against the copy of the
lookup table on the shard's node: D128-8 gives every data node its own
copy, built by that node's engine from the shared CSV documents, which
is exactly the replication a distributed join needs. A `lookup` after
the aggregation runs on the initiator against its copy.

**Why.** There is nothing to make global. Writing it down keeps the
next reader from looking for it.

## 6. Order and limit run on each shard, then on the union

**Built.** `head N`, `dedup` and `sort` with a limit (10,000 by default,
as in Splunk) run on every shard first, keeping every column, and again
over the union with the same order and limit: a shard sends at most
what the whole keeps, and the result is exactly the one-host result for
all three (`LIMIT N` of the union of per-shard `LIMIT N`s under one
order is the global `LIMIT N`; `LIMIT N BY key` likewise). A search
whose output is events does the same with its newest-first order and
its event cap at the end. `sort 0` (no limit) sorts the union once.

**Why.** Without the shard-side pass, `index=web | head 10` would ship
every web event to the initiator.

## 7. Retention and backups run per shard from the leader

**Built.** The leader (D128-9) runs the retention `ALTER` on one
in-step replica of every shard, which replicates within the shard, and
reads the TTL back from each. The nightly backup is one `BACKUP TABLE`
per shard, started by the leader on one in-step replica of each and
written to that node's backup disk; the status the leader records names
every shard's backup; a restore runs on a node of the shard whose
backup it is and moves partitions as D128-11 does. The storage policy
(`add-tier`, `add-disk`) stays per host, as in step one; `doctor`
checks that every data node has the volume the policy names before the
leader applies a `TTL ... TO VOLUME`.

*As built:* the leader does not start the other shards' backups
itself. It records the node for each shard (the replica it finds
furthest ahead), and that node's own nightly timer takes the backup,
so the node that holds the files also archives them and copies them to
its target; the node records the result in the store, where the
leader's doctor reads every shard's.

**Why.** A `Distributed` table has no TTL and no parts; a shard's
replicas are a replicated table of their own, so each shard needs the
`ALTER` once and a backup of its own. One leader doing them keeps one
place to watch. `ON CLUSTER` DDL would do the same through the Keeper's
task queue, one more thing to be in step.

## 8. An ingest node carries a ClickHouse that owns no events

**Built.** `cluster bundle --ingest` and `cluster join` make a node
with the roles `engine` and `ingest`: the engine, Vector and a
ClickHouse that holds the Distributed table under the name
`logline.events` (so everything that writes or reads the node's events
table routes to the shards), a replica of the state table at the first
shard's path (D129-2) and no `ReplicatedMergeTree` of events. It runs
no Keeper and is not in `remote_servers`, so no search reads from it
and nothing replicates to it; it never takes the leader lease. Vector
writes to its local ClickHouse as on any node; the Distributed engine
queues on the node's disk and ships to the shards, retrying and moving
to another replica of a shard when one is down. The HEC front and the
Vector follower (D128-13) run in its engine unchanged. Its engine serves
the UI and searches too, reading the shards as any initiator does,
which is how it is "stateless": it holds no events, and a lost ingest
node loses nothing but the queue of events acknowledged and not yet
shipped, which `distributed_foreground_insert` keeps empty.

*As built:* Vector on an ingest node writes to `events_all` like every
node's, with async inserts off (`events` is the same Distributed table,
for whatever else reads or writes it). With the foreground insert
nothing queues on the node: a shard with no replica answering fails the
insert, and Vector keeps the batch in its disk buffer and retries.

**Why.** Vector's ClickHouse sink has one endpoint and no failover;
the engine, the HEC front and the follower are written around a local
ClickHouse. A ClickHouse with a Distributed table is the router with
retries that ClickHouse ships, and it leaves every other piece of the
node as it is on a data node.

**Else.** Vector pointed at one data node's `events_all`: a stall when
that node is down. The HEC front and the follower moved into a process
of their own with a remote state store: a second way to run the engine,
to test and to keep.

## 9. Rebalance moves hosts, not partitions, and is optional

**Built.** `cluster rebalance [--dry-run]` on a data node lists the
hosts whose events sit on a shard other than the one the hash now picks
(ClickHouse computes the hash, so it is the Distributed table's), with
their rows and bytes, and moves them one host at a time: `INSERT INTO
events_all SELECT * FROM events WHERE host = ...` on the old shard,
which routes to the new one, a count on both, then `ALTER TABLE events
DELETE WHERE host = ...` on the old shard. It stops on the first error
and can be run again. Searches are right throughout, since they read
every shard; a cluster that never rebalances is merely unbalanced.

*As built:* only the rows up to the host's newest `_indextime` on the
old shard move, and the delete takes the same bound, so a straggler is
left for the next run. The count on the new shard is exact: what it
held up to the bound before the copy is written to a journal in the
state store first, and the copy is right when the new shard holds that
plus the rows copied; the journal also tells a later run whether a
stopped copy landed.

**Why.** Day partitions hold every host, so a partition cannot move to
follow the hash; a host's events can, as rows, without the senders
sending them again. Doing it host by host keeps the step small and
restartable.

## 10. Health, `cluster status` and `doctor` read per shard

**Built.** `GET /api/cluster` and the Cluster page show the shards:
each shard's nodes, each replica's state, the shard's rows, bytes and
parts from one replica, and the Distributed queue on this node
(`system.distribution_queue`). `cluster status` prints the same.
`doctor` on a cluster node checks that every shard has an in-step
replica, that `events_all` exists and its cluster has the membership's
shards, that the Distributed queue is empty, that the Keeper count is
odd and that every data node has the volume the retention policy names.

**Why.** A shard with every replica down is a search that fails and
events that queue; the page and the doctor must say which.

## What the bench can show

The issue asks for the bench at four times the single-host rate across
the shards. The test hosts are containers on one machine, and the
measured ceiling (BENCH.md) is that machine's; the two-shard run on it
shows the split (each shard taking the hosts the hash gives it) and the
per-shard rates, not a higher ceiling, and BENCH.md says so. The
four-times run is for bare hosts, with the 24-hour runs.

*Run:* 10,000 and 30,000 events a second for two minutes each, sent to
A and C over 64 hosts: every event on its shard (27 hosts on shard 1,
37 on shard 2), a second's lag, nothing failed (BENCH.md, "Two
shards").
