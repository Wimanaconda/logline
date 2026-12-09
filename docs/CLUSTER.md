# A cluster: replicas, failover and shards

One host holds a tenant: ClickHouse, Vector and the engine on the same
machine ([INSTALL.md](INSTALL.md)). A cluster gives that host a twin,
so a dead host loses nothing that was replicated and two engines serve
the same tenant. That is step one of the roadmap's clustering
(#128). Step two
(#129) splits the
events across **shards**, for ingest and storage beyond one host; its
first pieces are here ("Shards" below) and the rest lands in pieces
too. This document describes what is in the engine today and says
plainly what is not yet.

## The shape

```
A: engine + Vector + ClickHouse (replica a, Keeper 1)   B: engine + Vector + ClickHouse (replica b, Keeper 2)
W: Keeper only (witness)                                 state: logline_meta.documents, replicated
senders  -> the operator's load balancer or VIP -> HEC or syslog on A or B; Vector writes to its local replica
browsers -> the operator's load balancer (sticky)  -> engine A or B
```

Every node runs the same binary. A node has a set of **roles** in the
membership: `data` (a ClickHouse replica), `engine` (the HTTP front and
the searches), `ingest` (Vector), `witness` (a Keeper vote and nothing
else). A full node has the first three; the witness exists so a node can
be down without the other losing its quorum. Step two adds the ingest
node, with `engine` and `ingest` alone ("Ingest nodes" below).

ClickHouse replicates through **Keeper**, the coordination service that
ships with it. Logline runs Keeper embedded in each data node's
ClickHouse and standalone on the witness; three votes make a quorum
that survives one host. With one or two Keepers the cluster works, but
a Keeper down leaves the replicas read-only until it is back, and
`doctor` says so.

## Making the first node

On an installed single host, as root:

```
logline cluster init --addr 10.0.0.11
```

`--addr` is this host's private address, the one the other nodes will
reach it on; it must be one of the host's own addresses and not
loopback. `--name` names the node (default: the host name's first
label; lower-case letters, digits and hyphens, 32 characters at most),
`--cluster` names the cluster (default `logline`). The command asks
before it goes on unless `--yes` is given; `--root DIR` rehearses it
under a directory, writing the files and restarting nothing.

What it does, in order, with each step in `/var/log/logline/install.log`:

1. **Preflight**: the host is installed, ClickHouse answers, the host
   is not already in a cluster, the address is the host's.
2. **A backup first**, `pre-cluster-<time>`, like the one `upgrade`
   takes (two are kept); `--no-backup` skips it.
3. **ClickHouse's own certificate**: `/etc/logline/clickhouse/tls/` gets
   a copy of the local CA and a certificate issued from it for the
   host's names and addresses, readable by the ClickHouse user (the
   engine's key under `/etc/logline/tls` is not). The replicas and the
   engines talk to ClickHouse over TLS with that certificate; the CA
   is the tenant's, so every node trusts every other.
4. **Configuration**: `config.d/cluster.xml` beside ClickHouse's
   `config.xml` (the ports below, the embedded Keeper, the cluster
   `logline` with one shard per shard number in the membership and
   that shard's data nodes as its replicas, the `{cluster}`, `{shard}`
   and `{replica}` macros, a default replica path
   `/clickhouse/tables/{shard}/{database}/{table}`); a unit
   drop-in that lets ClickHouse write `/var/lib/logline/keeper`;
   `config.xml` listens on loopback and `--addr` instead of loopback
   alone; `users.xml` admits the engine's accounts from loopback and
   every node's address. A random interserver credential protects the
   part exchange between replicas; it is sealed with the master key in
   the membership.
5. **One restart of ClickHouse.** Searches pause for it and Vector
   buffers. If ClickHouse does not come back on the new configuration
   within two minutes, the previous files are put back, ClickHouse is
   restarted on them, and the command fails saying so: the host is not
   left without its database, and `init` can be run again once the
   cause (`journalctl -u logline-clickhouse`) is fixed.
6. **Conversion in place.** The engine is stopped, then `logline.events`
   and `logline_meta.documents` become their replicated engines
   (`ReplicatedMergeTree`, `ReplicatedReplacingMergeTree`) without
   rewriting a part: `DETACH`, `ATTACH ... AS REPLICATED`,
   `SYSTEM RESTORE REPLICA`. Data, TTLs and skip indexes stay; each
   table is checked writable afterwards. The lookup tables are not
   converted (below).
7. **The state moves into ClickHouse** when the host used the `files`
   backend, the same migration as `logline store migrate clickhouse`
   ([STORE.md](STORE.md)): the second engine has to share it.
8. **The membership is written**, as the document `cluster/membership.json`
   in the state store, where every engine reads it, and as
   `/etc/logline/cluster.json` on the node (root:logline 0640) for the
   root commands and for a node whose engine is not running. The
   engine starts again. The audit log records `cluster.init`.

The host keeps working as before. Nothing is replicated until a second
node joins, and `doctor` warns about that until one does.

## The second node

A node joins with a **bundle**: a file a data node writes that carries
what the new host cannot make up for itself, and a one-time token that
lets the new host record itself in the membership. On a data node, as
root:

```
logline cluster bundle --for 10.0.0.12 --out /root/join.json
```

`--for` is the new host's private address, the one the nodes will reach
it on. The bundle (root, 0600) holds the membership, the cluster's
master key, the tenant's CA certificate and key, the ClickHouse
passwords (sealed with the master key, as `install.json` keeps them)
and the engine version. (The format keeps a `license` field for 1.8
and older; a 1.9 node writes it empty and a 1.9 joiner ignores it.) It
reserves a join in the membership (the token's hash, the address, a
Keeper id), and from that moment the data nodes' ClickHouse admits the
new host's address, since the join has to reach it: this node rewrites
its `users.xml` at once, the others follow (below). `cluster status`
lists the bundles not yet used with their addresses; a join not used
within 24 hours expires, and a second bundle for the same address is
refused while the first is good. The command's audit event is
`cluster.bundle`. The file holds the keys that
unlock every stored secret, so it travels over `scp`, is used once, and
is deleted: the join deletes its copy, the node that made it keeps the
other until the operator removes it.

On a fresh host that has the Logline binary and nothing else installed,
as root:

```
scp /root/join.json root@10.0.0.12:/root/
logline cluster join --bundle /root/join.json
```

The join installs Logline, and like `logline install` it asks nothing
about a license: `--yes` alone runs it unattended, and
`--accept-license`, which 1.8 needed, is accepted and ignored
([LICENSING.md](LICENSING.md)).

The node's address is the bundle's; `--addr`, when given, must agree
with it. `--name` means what it means to `init` and must be new to the
membership. `--profile` picks the ClickHouse profile as `install` does,
`--yes` skips the question, `--root DIR` rehearses the join under a
directory. What it does, in order, in `/var/log/logline/install.log`:

1. **Preflight**: the host is not installed and not in a cluster, the
   token is in the bundle's membership and not expired, the bundle's
   address is one of this host's, and a data node answers over TLS
   (ClickHouse HTTPS on 8443, trusted through the bundle's CA).
2. **The cluster's keys first**: `/etc/logline/master.key`, the CA
   certificate and key under `/etc/logline/tls`, and
   `/etc/logline/cluster.json` with this node in it, so every secret
   the install stores is sealed with the cluster's key and the
   certificates it issues chain to the cluster's CA.
3. **The ordinary install** then runs ([INSTALL.md](INSTALL.md)) with
   three differences. It takes the cluster's ClickHouse passwords
   instead of making new ones, so `users.xml` on every node holds the
   same hashes; it writes `cluster.xml` and the Keeper drop-in before
   ClickHouse starts, so ClickHouse comes up as a replica with an
   embedded Keeper; and it creates no admin account and no default
   inputs, because the accounts, inputs and the rest are the cluster's,
   in the shared state store, which the engine runs on
   (`LOGLINE_STORE=clickhouse`); the engine applies the cluster's inputs
   to this node's Vector once it starts ("Ingest on every node").
4. **The Keeper joins the quorum**: the new Keeper is added to the
   running Keepers' Raft configuration (`reconfig add`), and the
   command waits until it reports itself a follower.
5. **The tables become replicas**: `logline.events` and
   `logline_meta.documents` are created from the data node's own
   `CREATE TABLE` statements (so the metadata matches what Keeper
   holds), and the parts arrive from the other replica in the
   background. The state table is waited for until it is in step, so
   the engine starts on the current state.
6. **The membership is written**: the token is consumed, the node is
   added, the document goes into the shared store and the local
   `cluster.json`. The audit log records `cluster.join`. The other
   nodes' engines take the new node up within ten seconds (below).

A join that stops (ClickHouse did not come up, the state table did not
catch up within two minutes) says so and is run again with the same
bundle once the cause is fixed: every step is written to be repeated,
and the host is not a node until the last one.

The engine on the new node serves the tenant as the first does: the
same accounts, inputs, dashboards and searches. The events replicate
in the background; `cluster status` shows the queue draining.

## Ingest on every node

Each data node's Vector takes events into its own replica, with the
same inputs. The inputs and sourcetypes are documents in the shared
store, but what Vector runs is a file on each node (`vector.yaml` and
`secrets.json` under the engine's data directory, the HEC tokens
unsealed with the cluster's master key), so an apply has to reach
every node. It does without a hand on each: an apply on any engine
(Apply on the Inputs page, or `logline vector apply`) records which
versions of the two documents it rendered, in `vector/applied.json` in
the store; every other engine looks at that record every ten seconds
and, when it names the current documents and this node's files differ
from them, renders and applies the same documents to its own Vector,
validated by Vector as the apply was, and logs "Vector follows the
inputs applied on the cluster". Inputs saved and not yet applied
anywhere stay pending on every node, as on one host. A node that joins
takes the cluster's inputs within ten seconds of its engine starting
(the join's installer writes Vector's self-logging inputs alone and
says so); until the first apply is recorded, a node takes the documents
as they are. The HEC front on each node listens on the inputs' ports
from the moment its engine starts and answers 503 until Vector has the
source.

The firewall's rules for the syslog, tcp, udp and http inputs go into
Vector's configuration with the inputs ([FIREWALL.md](FIREWALL.md),
"Vector's inputs"). The record also names `firewall.json`'s version
and the rules the apply gave Vector's inputs (`firewall`,
`firewall_rules`); a node whose render of the current rules differs
from the recorded ones leaves its Vector as it is until the next
apply, so every node takes the same rules within ten seconds of an
apply and none takes rules nobody applied. A change that renders
nothing for Vector (the UI's own rules) does not hold the nodes back;
a record from before 1.6.0 has neither field and means the current
rules. The Health page warns when a node's Vector runs other rules
than the record for more than a minute.

## The witness

Two Keepers are a majority of two: when either host is down the other
has no quorum and its replicas go read-only. A third vote on a small
host fixes that without a third copy of the data:

```
logline cluster bundle --for 10.0.0.13 --out /root/join.json   # on a data node
logline cluster join --bundle /root/join.json --witness        # on the third host
```

A witness installs the ClickHouse binary (the Keeper is in it) and
nothing else: no engine, no Vector, no database, no master key.
`/etc/logline/keeper/keeper.xml` configures the Keeper (its id, the
Raft servers, the log and snapshots under `/var/lib/logline/keeper`,
listening on loopback and `--addr`), the unit `logline-keeper.service`
runs it as the ClickHouse user, and it joins the quorum as a data
node's Keeper does. The witness records itself in the membership
through a data node's ClickHouse over TLS; `cluster status` on it
probes the Keepers and says the replicas show on a data node. A witness
is small: a core, a gigabyte and a few gigabytes of disk.

The witness has no engine, so no reconciler keeps its `cluster.json`
and `keeper.xml` in step with the nodes that join after it (#271; until
1.3.0 both stayed as the day it joined). It follows through its own
Keeper instead: every data node's reconciler, when it applies a
membership, also writes it to the znode `/logline/membership` through
`keeper-client` on its own Keeper, and the quorum replicates it to the
witness like any other node. On the witness `logline cluster
witness-sync` reads that copy from the Keeper on loopback and rewrites
the two files where they differ; the join installs
`logline-witness-sync.timer`, which runs it a minute after the Keeper
starts and every minute after. The running Keeper needs nothing from
the file: a joining data node adds its Keeper to the quorum through
`reconfig`, and `keeper.xml`'s Raft list is for the Keeper's next
start. `cluster status` on the witness shows the membership from the
Keeper and says when the file is behind it. A witness made before
1.3.0 gets the timer from the first `sudo logline cluster witness-sync`
run on it (the data nodes write the copy once they run 1.3.0; their
engines write it when they start).

## Keeping the nodes in step

The membership changes on one node and the others have to follow:
`cluster.xml` lists the replicas and the Keepers, `users.xml` admits
the nodes' addresses. Each engine on a cluster node runs a
**reconciler**: every ten seconds it reads the membership document's
version from the shared store, and when it has changed, asks the root
helper (`cluster-apply`) to render `cluster.json`, `cluster.xml` and
`users.xml` again from the membership and the files only root reads
(the master key, `install.json`), writing each only when its content
differs, then runs `SYSTEM RELOAD CONFIG` so ClickHouse picks the
files up without a restart. Nothing in the request reaches the files
but the membership itself; the engine logs what changed. A node whose
engine is down catches up when it starts. A node with a Keeper writes
the membership to Keeper as well, for the witness ("The witness"
above), and says so in the same log line.

An ingest node's `cluster.xml` and `users.xml` follow too since 1.4.0
(until then they stayed as the day it joined, so a shard opened or a
Keeper changed later did not reach it). The rendering leaves a drained
node out of its shard's replicas and admits the address a node is
moving to; on the node whose own address changes it rewrites the
listen addresses in `config.xml` and the ClickHouse certificate, and
restarts ClickHouse once the new address is written ("Removing a node,
draining it, changing its address" below). A node that is no longer in
the membership says so once in its log and is left alone.

### Tried on the test containers (2026-11-10)

Three Ubuntu 24.04 containers on one machine, the first installed and
made a node with `cluster init`, holding 154 thousand events.

| step | what happened |
|------|---------------|
| `cluster bundle --for B` on A | A's `users.xml` admitted B at once; the bundle was 2.4 KB |
| `cluster join` on B | 16 seconds from the bundle to an engine answering, replicas created, the state table in step before the engine started; both tables 2 of 2 active with an empty queue a minute later |
| sign in on B | the admin account and the inputs made on A, through the shared store |
| `cluster join --witness` on W | 3 seconds; three Keepers, A the leader with two followers in sync |
| the reconciler | A's and B's `cluster.xml` and `users.xml` rewritten within ten seconds of each join, ClickHouse reloaded, no restart |
| B's ClickHouse stopped | A's replicas stayed writable (an insert into the state table went through) with the witness's vote; B caught up on return |
| B's ClickHouse stopped, with searches across replicas | B's engine logged `replica no longer takes searches` for its own replica 25 seconds after the stop was asked for (most of it ClickHouse shutting down) and A's engine, probing B over HTTPS, the same; B's own replica took searches again within ten seconds of the start. A led throughout |
| a backup on A, a row inserted, a restore on A | one partition replaced; B at A's count seconds later; the row kept in `events_pre_restore` on A alone; both replicas active, empty queue. `backup --scheduled` on B exited naming A; the same backup restored onto a fresh single host as a plain table with every row and none of the cluster's files |
| A stopped (engine, Vector, ClickHouse); 500 events sent to B's HEC; A started | within 35 s B signed the admin in, served the inputs, showed A's Keeper not answering and took the lease; B's HEC took all 500, into its own replica (B's Vector ran the cluster's inputs, which it had taken from the record within ten seconds of its engine starting); A back and in step within 45 s, both replicas with the 500 and at the same total, queue empty; the lease stayed with B |

Two things the first attempt taught, both fixed before this landed:
ClickHouse reads `interserver_https_host`, not `interserver_http_host`,
for an HTTPS interserver port, and without it each replica registers
its host name in Keeper, which the other host cannot resolve; and a
Keeper that is not in the quorum's configuration yet does not open its
client port, so the witness asks the leader to add it before waiting
for that port.

## Shards

Step one's nodes are replicas of one shard: every data node holds every
event. A **shard** is a second events table, replicated among its own
nodes, holding a share of the hosts; a cluster of two shards holds
twice the events and takes them in at twice the rate, each shard
searching its own half. The decisions are in
[decisions/CLUSTER-STEP-TWO.md](decisions/CLUSTER-STEP-TWO.md).

A node in the membership carries a shard number; step one's nodes are
shard 1 (a membership written before shards reads as shard 1), a
witness has none. `cluster.xml` on every node lists one `<shard>` per
number with that shard's data nodes as its replicas, and the `{shard}`
macro is the node's own number, so `ReplicatedMergeTree` on a node of
shard 2 places the events table under `/clickhouse/tables/2/logline/events`
and replicates with shard 2's nodes alone. The state table
(`logline_meta.documents`) is one for the cluster whatever the shard: a
node joining shard 2 creates its replica at the first shard's path,
written out, so every engine shares the one membership, the one set of
inputs, the one lease.

**The Distributed table.** Every data node holds `logline.events_all`,
`ENGINE = Distributed(logline, logline, events, cityHash64(host))`: a
table with no data of its own that sends an insert to the shard the
sending host's hash picks and reads every shard. `cluster init` and the
join create it, and an engine on a node from before shards creates it
when it starts. Vector on a cluster node writes to it (`vector.yaml`
says `table: "events_all"`; the engine renders it so, and `logline
vector apply` defaults to it on a data node), and so does the engine
for the events it writes itself (the `_metrics` samples, a saved
search's index action), with
`distributed_foreground_insert` on in the accounts' profile, so an
acknowledged event is on its shard, not in a queue, and with async
inserts off for that sink (`query_settings.async_insert_settings.enabled: false`).
ClickHouse turns `async_insert` on by default, and the flush of an
async insert reaches the other shards without the sender's address;
the shards' login through the cluster's secret checks the account's
networks against that address, 0.0.0.0, and refuses the batch. An
insert of your own into `events_all` needs `SETTINGS async_insert = 0`
for the same reason. With one shard that
write is the local write of step one, since the Distributed engine
writes to a local replica directly; when a second shard comes, the
routing starts without touching Vector. A host's events sit on one
shard, so a search for one host can skip the others and a host's data
is one thing to move.

**Opening a shard.** On a data node, as root:

```
logline cluster bundle --new-shard --for 10.0.0.14 --out /root/join.json
```

The bundle reserves the next shard number along with the join and the
Keeper id, and says so. On the fresh host:

```
scp /root/join.json root@10.0.0.14:/root/
logline cluster add-shard --bundle /root/join.json
```

`add-shard` is `cluster join` that insists the bundle opens a shard,
and makes the host that shard's first replica: the same preflight,
keys, install and Keeper steps; the events table created from a data
node's definition under the new shard's path, empty; the state table's
replica at the first shard's path, waited for until it is in step;
`events_all`; the membership written with the node on its shard. A
plain `cluster join` refuses a bundle that opens a shard, so a mistyped
join cannot open one, and a witness refuses it too (a witness takes no
shard). The reconciler on every other node rewrites `cluster.xml` with
the new shard within ten seconds and ClickHouse reloads it: from then
on every node's Distributed table routes the hosts whose hash picks the
new shard to it. The events already on shard 1 stay where they are;
searches read every shard, so they are found. A second replica of a
shard is a bundle with `--shard N` (without either flag a bundle is for
the bundling node's shard) and an ordinary `cluster join`.

Every data node runs a Keeper, as in step one, so the quorum has as
many votes as there are data nodes plus witnesses. An even count
tolerates no more failures than the odd count below it; `cluster
status`, the join and `doctor` say so when the count is even, and a
witness on another host makes it odd.

**Searches on shards.** Once the membership has a second shard, every
engine compiles its searches for the cluster: the base search and the
commands that work row by row make a query each shard runs, which the
node running the search reads with `cluster('logline', view(...))`,
one replica of every shard; `stats`, `chart`, `timechart`, `top` and
`rare` return aggregate states from the shards and merge them on that
node, so a shard's rows never cross the network; `head`, `dedup` and a
limited `sort` run on each shard and again over the union; `eventstats`,
`streamstats` and `head` with a condition gather the shards' rows
first; and once gathered the rest runs where the search runs, as on
one host. The node running the search is the replica the engine bound
it to ("Searches" above), which is now the initiator; each shard's
replica is ClickHouse's choice, and the search carries
`prefer_localhost_replica = 0` and `max_replica_delay_for_distributed_queries = 30`
so the initiator's own shard follows the same rule as the others and
a replica further behind than the picker allows is not read while
another is in step. On a cluster node the search account has `GRANT
REMOTE ON *.*` for `cluster()`, which reaches only the cluster
`cluster.xml` lists: `remote()` to any other address also needs `CREATE
TEMPORARY TABLE`, which the account never holds
([SEARCH-LIMITS.md](SEARCH-LIMITS.md), "The search account"). Every
node keeps the grant whatever the membership's shape, so a shard added
later is searched at once; a single host has none. The plan corpus
holds a golden `plan.cluster.txt` for every case whose SQL differs on
shards, and the e2e suite runs the corpus on a cluster of two shards
with the dataset split by host, expecting the one-host results.

**Retention on shards.** The leader applies the retention policy on
one replica of every shard, which replicates it within its shard: this
node's for its own shard while it is in step, else the shard's replica
the search picker finds furthest ahead among those that answer, are
writable and are no more than thirty seconds behind. It reads the TTL
back from each, and the policy is in step when every shard's TTL reads
as applied (`GET /api/retention` lists them under `shards`). A shard
with no replica in step fails the apply, which says which shard and is
tried again a minute later; right after an engine starts, the other
shards' replicas are not probed yet, so the first apply on a new leader
can wait that minute. The cold tier stays per host: a hot window moves
parts to the volume the leader's host names, so every data node needs
it, and `doctor` says when one has not (`cluster cold tier`).

**A cold tier in a bucket, through a proxy.** ClickHouse's client on a
node trusts the cluster CA alone, so each node with a bucket tier gets
`config.d/egress.xml` and a CA file that holds the cluster CA, the
system's roots and the trusted CA bundle, plus the outbound proxy with
every node's address among the hosts it never proxies
([OUTBOUND.md](OUTBOUND.md), "The cold tier"). Before 1.6.0 a bucket on
a public endpoint failed its certificate check on a cluster node. The
files are each node's own: after the outbound setting changes, apply it
on each node (its Outbound page, or `sudo logline egress clickhouse
apply`), one node at a time, since each apply restarts that node's
ClickHouse; a shard with another replica stays readable meanwhile. A
membership change rewrites the node list in the files, which ClickHouse
takes up on its own.

**Backups on shards.** Each shard is backed up once a night by one of
its nodes: the leader takes its own shard's and records, for every
other shard, the replica it finds furthest ahead; the timer on each
node reads that record ([BACKUP.md](BACKUP.md), "On a cluster").
Every shard's last backup is in the store, the leader's doctor checks
them all, and a shard's backup restores on a node of that shard.

**How fast.** The bench sends to several nodes' HEC ports over many
hosts (`bench load --hec ... --hec ... --hosts N`); on the test
containers two shards took 30,000 events a second with every event on
its shard and a second's lag, which shows the split rather than a
ceiling, since the containers share one machine
([BENCH.md](BENCH.md), "Two shards").

**Rebalance.** A host's events stay where they were written: when a
shard is opened, the hosts the hash now sends to it keep their earlier
events on the shard they were on. Searches read every shard, so nothing
is missed; the cluster is only unbalanced. `logline cluster rebalance`
on a data node, as root, moves them:

```
logline cluster rebalance --dry-run      # the hosts on a shard the hash no longer picks, with their events
logline cluster rebalance [--host H]     # move them (or one), one host at a time
```

For each host, on a replica in step of its old shard: the rows up to
the host's newest `_indextime` there are copied with `INSERT INTO
events_all ... SELECT`, which routes them to the shard the hash picks;
the new shard is counted (it must hold what it held before the copy,
up to that bound, plus the rows copied); then the rows are deleted from
the old shard (`ALTER TABLE events DELETE ... SETTINGS mutations_sync =
2`). What the new shard held before the copy is written first to a
journal in the state store (`cluster/rebalance.json`), so a run that
stopped knows on the next one whether its copy landed, copies again
only when it did not, and stops for a look by hand when the count is
neither. It stops on the first error; the hosts moved stay moved. A
row that reaches the old shard during a move is past the bound and is
left for the next run. It needs a replica of every shard in step and
this node's `cluster.xml` with the membership's shards.

### Tried on the test containers: two shards (2026-11-10)

The containers of step one (A and B the replicas of shard 1, W the
witness) and a fourth, C, fresh.

| step | what happened |
|------|---------------|
| `cluster bundle --new-shard --for C` on A | the bundle reserved shard 2 and Keeper 4 |
| `cluster add-shard` on C | about a minute from the bundle to an engine answering, the install included: Keeper 4 a follower, an empty events replica under shard 2's path, the state table's replica at the first shard's path and in step, `events_all`, the membership written with C on shard 2; `doctor` 29 ok and 5 warnings, one of them the even Keeper count |
| the reconciler | A's and B's `cluster.xml` rewritten with two `<shard>`s and reloaded: `system.clusters` lists A and B as shard 1 and C as shard 2 |
| Vector and the engines on A, B and C | Vector re-rendered to `events_all` with async inserts off; each host's events, Vector's and the engine's own `_metrics`, on the shard its hash picks |
| the e2e corpus on two shards (`LOGLINE_CH_CLUSTER=logline`) | the dataset loaded through `events_all`, one host's 487 events on shard 1 and three hosts' 1013 on shard 2, the lookups on all three nodes; 128 of 128 cases gave the one-host results, in 3.3 seconds |
| a search through A's API | compiled for the cluster and run as `logline_search` through `cluster('logline', view(...))`, rows from the hosts of both shards |

What the first attempt taught, fixed before this landed:

- ClickHouse 26.8 turns `async_insert` on by default, and the flush of an
  async insert into `events_all` reached shard 2 as from 0.0.0.0, which
  its login refused (`Connections from 0.0.0.0 are not allowed`): every
  batch for shard 2 failed and Vector retried it. Vector's sink and the
  engine's own writes to `events_all` now turn async inserts off. A
  Vector already retrying such a batch held the old request, and its
  reload with it, until Vector was restarted; the events were in its
  disk buffer and reached shard 2 then.
- `sort` left tied rows in chance order, which two shards changed; it
  keeps the order the rows came in now (#170).
- The engine wrote its `_metrics` samples to the local events table, so
  a host's samples and its other events could sit on different shards;
  it writes through `events_all` now.
- Replacing the binary and restarting the engine alone left the root
  helper (`logline-helper`) on the old build, which rewrote
  `cluster.xml` without the shard numbers. Restart both
  (`systemctl restart logline-helper logline`) after replacing the
  binary by hand.

## Ingest nodes

An **ingest node** takes events in and holds none: the engine, Vector
and a ClickHouse whose `logline.events` (and `events_all`) is the
Distributed table over the shards, so everything Vector and the engine
write goes to the shard the host's hash picks, and everything read from
the node's events table reads the shards. It carries a replica of the
state table (at the first shard's path), runs no Keeper, is not in any
shard's `remote_servers` entry, so no search reads from it and nothing
replicates to it, and never stands for leader. Add one to spread the
intake of a busy cluster, or to put the HEC and syslog ports on a host
apart from the data:

```
logline cluster bundle --ingest --for 10.0.0.20 --out /root/join.json   # on a data node, as root
scp /root/join.json root@10.0.0.20:/root/
logline cluster join --bundle /root/join.json                           # on the fresh host, as root
```

The join installs Logline with the cluster's keys as for a full node,
creates the state table's replica and the two Distributed tables, and
writes the node into the membership with the roles `engine` and
`ingest`, no Keeper id and no shard; the data nodes' reconcilers admit
its address. Its Vector takes the cluster's inputs as every node's does
and writes through `events_all`, synchronously and with
`distributed_foreground_insert`, so an event Vector acknowledged is on
its shard: when a shard's replica is down another replica of the shard
takes the insert, and when none of a shard's replicas answers the insert
fails and Vector keeps the batch in its disk buffer and retries; a
retried batch is not written twice (the replicated tables drop a block
they already have). Its engine serves the UI and searches, which read
every shard through `cluster()`, and the Cluster page, `cluster status`
and `doctor` read the shards from there; `doctor` says the events
table, the schema, retention and backups are the shards'. A lost ingest
node loses nothing that was acknowledged; a new bundle makes another.

Everything that writes Vector's configuration on a cluster node names
the same sink: the engine, the installer's render on `upgrade` and
`tune`, and `logline vector apply` (`install.EventsTable`). On an ingest
node that matters twice over, since its `events` is a Distributed table
too: a configuration naming `events` without the sink's query settings
inserts asynchronously, the flush reaches the shards as from 0.0.0.0 and
they refuse it (403), which Vector does not retry. Until 1.3.0 the
installer and `vector apply` rendered exactly that on an ingest node
(#270): the batches Vector sent between the installer's render and the
engine's own, a few seconds across a restart, were dropped, and a
`vector apply` run on the ingest node itself dropped every batch until
the next apply elsewhere. An engine's follower now also puts its own
render back when its files were rewritten under it.

### Tried on the test containers: an ingest node (2026-11-10)

The cluster of two shards above, and a fifth container, fresh.

| step | what happened |
|------|---------------|
| `cluster bundle --ingest` on A, `cluster join` on the new host | 19 seconds; the state table's replica, `events` and `events_all` Distributed; the node in the membership as `engine, ingest`; its engine logged that it holds no events and does not stand for leader |
| `doctor` there | the state table 4 of 4 replicas, both shards read, `events_all` over 2 shards, the queue empty; the events table, schema, retention and backup lines say they are the shards' |
| 50 events for each of six hosts to its HEC | every event on the shard its host's hash picks: two hosts on shard 1, four on shard 2, nothing on the ingest node |
| a search through its API | run through `cluster('logline', view(...))`; the six hosts, 50 events each |
| A's ClickHouse stopped, a round sent | accepted; shard 1's events went to B |
| C's ClickHouse stopped (shard 2 has no other replica), a round sent | accepted into Vector's buffer, Vector retrying, none of the batch written; C started: every host up by exactly 50, nothing lost or doubled |

### Tried on the test containers: a rebalance (2026-11-10)

On the cluster of two shards, after shard 2 was opened under a running
cluster: five hosts sat on shard 1 while the hash picked shard 2, among
them node B's own, whose engine had written its `_metrics` to shard 1
while its Vector wrote to shard 2 (fixed in the same step), so shard 2
held 12,444 of its rows from before the bound. `--dry-run` listed the
five with their events; `--host db-01` moved 13,850 events in 0.6 s;
the first full run stopped on node B's host, since the check of the time
counted the rows already on shard 2 as a copy cut short (the journal
came from that); the run with the journal moved the other four,
176,858 events, in 7 s, every host's count kept (node B's host gained
the events it sent meanwhile, all on shard 2), and a dry run after it
found nothing to move.

## Removing a node, draining it, changing its address

*Since 1.4.0 (#318).
The decisions are D318-1 to D318-6 in
[review/DECISIONS.md](review/DECISIONS.md).*

**From the Cluster page.** Each node's row has its actions, for an
account with `operations.run`: **Remove** on every node, **Drain** on
a data node (**Return to service** once it is drained), and **Change
address** on a data or ingest node. Every action first shows its
preview, worked out on the spot from the Keepers, the replicas, the
leader and the records: what will happen, step by step; what is refused
and why, with what to do first; the warnings; and what to do on the
node afterwards. A preview that refuses offers nothing more. One that
does not asks for the node's name to be typed, and then runs the change
on the node the page is signed in to, as a job ([SETTINGS.md](SETTINGS.md),
"Steps through the helper") whose steps show as a progress bar over
its output; leave the page and come back, and the page finds the job
and follows it. The change refuses to start without its preview, for
the same node, within the hour.

**From a shell**, as root on a data or ingest node, the same plan and
the same steps:

```
logline cluster remove NODE [--dry-run] [--yes] [--force]
logline cluster drain NODE [--dry-run] [--yes]
logline cluster undrain NODE [--dry-run] [--yes]
logline cluster set-address NODE IP [--dry-run] [--yes] [--force]
```

`--dry-run` prints the preview and changes nothing (`--json` prints it
for a program); without `--yes` the command prints the preview and asks
for the node's name. `--force` passes the two refusals an operator may
know better about: an upgrade round under way, and a node whose engine
has not been heard from (one gone for good). Each change is audited as
`cluster.remove`, `cluster.drain`, `cluster.undrain` or
`cluster.set_address` with the account that asked (the page's job
passes it on), and committed to the configuration history, whose
`cluster.json` holds the nodes ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)).

**What a drain is.** The replicas of a shard hold the same events, so a
data node is drained by taking the work off it, not by moving its data:
the membership marks it drained, every node's `cluster.xml` lists the
shard's replicas without it within ten seconds (the Distributed tables
send its share of the inserts, and the shards' reads, to the others),
the search pickers skip it, and its engine gives up the leader lease.
It stays a replica in Keeper and keeps replicating, so it can be
stopped for maintenance, returned to service, or removed. The drain
then waits until every node's `system.clusters` has the new list and
until the shard's other replicas hold what the drained one holds:
`SYSTEM SYNC REPLICA` on each for every table they share with it, then
the events counted on both (since the drain every insert reaches them
first, so they hold at least as many).

**What a removal does**, by kind of node:

| node | steps |
|------|-------|
| ingest (or engine alone) | at once: its state table's replica detached on it (`DETACH ... PERMANENTLY`, the parts stay on its disk) and its replica records dropped from Keeper (`SYSTEM DROP REPLICA ... FROM ZKPATH`), or, when it does not answer, the records dropped from here; then the membership |
| data | the drain first, unless it is drained already; its replicated tables detached on it and its replica records dropped from Keeper, as above, for every table it held (the shard's events, the state table, the kept jobs, the GeoIP table); its Keeper taken out of the Raft configuration (`reconfig remove`) through a Keeper that stays, and every remaining Keeper checked until none lists it; then the membership |
| witness | its Keeper out of the Raft configuration, checked on every Keeper; then the membership, and its version record in Keeper |

The membership write is where the other nodes learn of it: each node's
reconciler rewrites `cluster.xml` (the shards' replicas, the Keepers)
and `users.xml` (the address is no longer admitted) within ten seconds,
the witness's sync timer its files within a minute, and the node's
version record goes. The node itself is not touched beyond its tables:
its services keep running until `sudo logline uninstall` there (which
warns on a host whose `cluster.json` still names it, and stops a
witness's Keeper and sync timer too), or the host is shut down; on a
witness, `sudo systemctl disable --now logline-keeper.service
logline-witness-sync.timer` first. Take an ingest node out of the load
balancer first: from the removal the shards refuse its inserts.

**What is refused**, with the way round each preview gives:

| refusal | why | first |
|---------|-----|-------|
| the last replica of a shard (remove, drain) | the shard's events would be lost or unreachable | add a replica of the shard (Add a node), wait until it is in step |
| no other replica of the shard in step (remove, drain) | nobody takes over: the others are drained, read-only, behind or not answering | bring one back in step |
| the Keepers' quorum (remove a Keeper member, set-address of one) | the change needs a majority of the Keepers to agree, and the Keepers left must still make a quorum | bring the Keepers back, or add a witness |
| the only Keeper | no replica would be writable | add a data node or a witness |
| the node the command runs on (remove) | its engine serves the page and the command, and its state store goes with it | sign in on another node, or run it there |
| a witness's address (set-address) | its Keeper's configuration is all it is | remove it and join it again at the new address |
| an upgrade round under way (`--force` passes) | while versions are mixed the cluster changes nothing | finish the round or roll it back |
| a rebalance stopped part-way (a data node) | the counts it checks would change under it | run the rebalance to its end |
| another node moving to a new address | a change of address has not finished | finish it, or put the old address back |
| the node's engine not heard from (set-address on another node; `--force` passes) | its engine does that node's side of the change | start it, or run the command on the node itself |

The warnings say what holds but is weaker: two Keepers left (no failover
while one is down), an even count, the leader moving.

**Changing a node's address.** For a node whose address is changing
(renumbering, a move), give the host the new address and keep the old
one until the change is done; then **Change address** (or `cluster
set-address NODE IP`) from any node:

1. The membership marks the node as moving to the new address: every
   node's ClickHouse admits it beside the old within ten seconds, and
   the node's own engine adds it to what its ClickHouse listens on and
   to its ClickHouse certificate, which a reload takes up.
2. The command checks that the node answers at the new address as
   itself: its ClickHouse over TLS with the cluster's CA (the
   certificate must name the new address) answering `getMacro('replica')`
   with its own name, and a Keeper's Raft port. When it does not within
   two minutes, the mark is taken back and nothing else has changed.
3. A node with a Keeper has it moved: `reconfig remove N`, then
   `reconfig add server.N=IP:9234` with the same id (ClickHouse Keeper
   does not change an endpoint in place; the Keeper follows again at
   once), checked on every Keeper.
4. The address is written in the membership; every node rewrites its
   files within ten seconds, the old address no longer admitted.
5. The node's own engine rewrites its listen addresses and interserver
   host and restarts its ClickHouse once, since both are read at start
   (the replicas register their interserver host in Keeper at startup,
   and the embedded Keeper opens its client port then). Searches bound
   to it fail for those seconds and go to its shard's other replicas;
   an ingest node's Vector holds what arrives in its buffer.
6. The command waits until the node's replicas are registered at the
   new address in Keeper.

When the old address is gone already, the node's ClickHouse cannot start
on it (a listen address the host lacks stops ClickHouse), and the node
cannot take its side of the change. Run `sudo logline cluster
set-address NODE IP` on that node itself: it writes its own files for
the new address first, restarts ClickHouse on them, and goes on as
above through the store. The engine's own certificate for the UI is not
reissued; `logline install --name` adds a name to it. A witness's
address is changed by removing it and joining it again.

### Tried on the test containers (2026-11-17)

A cluster of four containers made for this (two data nodes `a` and `b`
on one shard, a witness `w`, an ingest node `i`, the small profile), on
a network where addresses could be added and taken away, then the lab
cluster and the upgrade pair.

| step | what happened |
|------|---------------|
| `set-address i` from `a`, `i` holding both addresses | six steps in about 20 s: `i` listened on both after a reload, its certificate named both, answered at the new one as itself; after the write its ClickHouse restarted once and its state table's replica registered at the new address; the old address taken off the host afterwards and doctor on `i` without a failure |
| `set-address b` from `a` (a data node with Keeper 2) | seven steps: Keeper 2 removed and added again at the new address, every Keeper agreeing, the leader with 2 of 2 followers in sync; `b`'s replicas registered at the new address; after the old address went, `cluster status` whole, both replicas active and in step |
| `drain b`, then `undrain b` | `system.clusters` on every node without `b` within the wait, `a` holding 23,847 events as `b` did; `b`, which led, logged that it does not stand for leader and `a` took the lease; returned to service, listed again |
| a Keeper stopped, `remove b` and `set-address b` previewed | both refused: the Keepers left would have 1 of 2 answering |
| from the page: drain `b`, return it, change its address back | the preview, the name typed, the job's bar step by step; a reload mid-change found the running job and followed it to the end |
| `set-address i` on `i` itself, its address taken away and ClickHouse restarted first (it failed to start) | the command wrote `i`'s own files for the new address, restarted ClickHouse, and finished through the store |
| from the page: remove `i` | the state table's replica detached on `i` and dropped from Keeper, then the membership; `users.xml` on every node without it; `cluster.remove` audited by the account and committed to the history |
| `remove w` (the witness) | Keeper 3 out of the Raft configuration, Keepers 1 and 2 agreeing; `b`'s `cluster.xml` without it within ten seconds |
| `remove b` | drained, `a` holding all 39,278 events, both tables detached on `b`, both replica records dropped, Keeper 2 out, the membership left with `a`; doctor on `a` without a failure |
| `remove a` previewed on `a` | three refusals: the node it runs on, the shard's last replica, the only Keeper |
| the lab cluster (ubuntu2 to 6), previews only | `remove node-c` refused (shard 2's last replica), `remove` of the node signed in to refused naming the others, the witness's address refused, `drain node-b`, `remove witness`, `remove node-i` and `set-address node-i` planned; the ingest node's `users.xml` rewritten once by 1.4.0's rendering, as it now follows the membership |
| the upgrade pair: the stray ingest node `i271`, stopped since #271 | `cluster remove i271` from `up-a`: it did not answer, so its replica record was dropped from Keeper from there, then the membership; `up-a` and `up-b` whole afterwards, the witness's `cluster.json` without it within a minute, and the container deleted |

What the run taught, fixed before this landed: ClickHouse keeps the
interserver host a replica registered until it restarts (a `SYSTEM
RESTART REPLICA` does not re-register it), so the moved node restarts;
`SYSTEM RELOAD CONFIG` does open listeners on a new address, which the
check before the commit relies on; and a small node's ClickHouse just
restarted can turn the preview's probe away (`TOO_MANY_SIMULTANEOUS_QUERIES`),
so the probe asks again before it counts the node as down.

## Removing a shard

*Since 1.4.0 (#327).
The decisions are D327-1 to D327-5 in
[decisions/CLUSTER-LEFTOVERS.md](decisions/CLUSTER-LEFTOVERS.md).*

`cluster remove` refuses a shard's last replica, since its events would
go with it. To retire a whole shard (its hosts' events moved to the other
shards first, then its nodes removed), use **Remove shard** on the shard's
row under Shards on the Cluster page, or from a shell on a node of another
shard (or an ingest node), as root:

```
logline cluster remove-shard N [--dry-run] [--json] [--yes] [--force]
```

**The preview** is worked out on the spot: every host on the shard with
its events and the size of its text, the shard the hash will put it on
once the shard is gone, what each of those shards takes (hosts, events,
an estimate of the size on disk) against the free space on each of its
nodes' hot volume, before and after, and an estimate of the time (the
events at about 20,000 a second, what the test containers moved). The page
draws the nodes' disks as meters; without `--yes` the CLI asks for
`shard-N` to be typed, the page the same.

**What it does**, in order:

1. The membership marks the shard as being removed. Within ten seconds
   every node's `cluster.xml` lists it with `<weight>0</weight>`: no new
   insert reaches it (the hash now picks among the shards that stay,
   which is where those hosts' events will live), and searches still
   read it.
2. It waits until every node that answers has the weight
   (`system.clusters`) and no insert for the shard in its queue.
3. It moves the shard's events host by host, as `cluster rebalance`
   does, with the rebalance's journal (`cluster/rebalance.json`): each
   host's rows copied through `events_all`, counted on the shard they
   reach, then deleted on the leaving shard. A search may count a host
   twice for the seconds between its copy and its delete.
4. It counts the shard: nothing may be left (a host that reached it
   before every node had the weight is moved in another pass).
5. The membership marks the shard emptied; every node lists the shards
   without it within ten seconds.
6. Each of its nodes is removed as `cluster remove` removes one: its
   replicated tables detached on it, its replica records dropped from
   Keeper, its Keeper out of the quorum, then the membership. The
   shard's last backup record goes with the last node.

A removal that stopped (a node restarting, a disk filling) goes on from
where it stopped when it is run again, on any node: `cluster status`
says `removing: shard N`, the shard's row on the page says "being
removed" with a **Resume removal** button. While it is under way the
other changes refuse, and so does `rebalance`.

**Shard numbers.** A shard's number is its identity: the `{shard}` macro
names its events table's path in Keeper, so the shards that stay keep
their numbers and a removed one leaves a gap (shards 2 and 3 after
removing shard 1). `cluster.xml` lists the shards in order without a
gap, and the Distributed table's `_shard_num` is a shard's place in that
list; `rebalance` and the removal map it to the shard's number. The next
`--new-shard` takes one past the highest number in use.

**Refused**, with the way round each preview gives: the only shard; a
join bundle that reserves a place on the shard (cancel it, below); the
node the command runs on being on the shard; no replica in step on the
shard, or on a shard that takes its events; the Keepers' quorum once the
shard's Keepers are gone; a shard that cannot hold its share, when the
estimate on disk, with room for the merges after (times 1.5), would leave
less than 10% of a node's disk free (a warning under 20%); an upgrade
round (`--force` passes it), a node moving, another shard being removed,
a rebalance stopped part-way.

## Cancelling a join bundle

*Since 1.4.0 (#328).
The decisions are D328-1 to D328-3 in
[decisions/CLUSTER-LEFTOVERS.md](decisions/CLUSTER-LEFTOVERS.md).*

A bundle made with `cluster bundle` (or Add a node on the Cluster page)
reserves a join for a day: the data nodes admit its address, its Keeper
id and shard are taken, and `upgrade` refuses while it waits. The Cluster
page lists the bundles waiting (the address, what it makes, who made it
and when, until when, its file), each with **Cancel**; from a shell, as
root on a data or ingest node:

```
logline cluster bundle --cancel ADDRESS [--dry-run] [--json] [--yes]
```

The preview says what the reservation holds and where the bundle's file
is; the cancel, after the address is typed, takes the join out of the
membership (its Keeper id and shard free again, its token void, so a
join with it is refused), waits until no node that answers admits the
address, and deletes the file on the node that made it. A join running
on that host at that moment fails at its last step, and the host then
needs `sudo logline uninstall` before it joins with a new bundle; the
preview says so. Audited as `cluster.bundle_cancel`, and in the
configuration history, whose `cluster.json` lists the bundles waiting
(without their tokens' hashes).

**The bundle's file.** Since 1.4.0 the node that makes a bundle records
the file (`/var/lib/logline/cluster-bundles/`, root's), and its
helper deletes the file at the next membership change once the bundle is
done with: used (a node has its address), cancelled, or expired. The
helper cannot see root's home, so it starts `logline cluster
bundle-sweep` in a unit of its own for that. It deletes the file only while it still
holds that bundle's token. A bundle made before 1.4.0 is not recorded:
delete its file by hand.

### Tried on the test containers: a shard removed, a bundle cancelled, the witness from the page (2026-11-17)

Three containers made for this (`a` on shard 1, `c` on shard 2, a
witness `w`; the small profile), with two builds of this branch, 1.4.0 and
1.4.1, signed with a throwaway release key.

| step | what happened |
|------|---------------|
| `cluster bundle --for 10.33.27.30` on `a`, then `bundle --cancel` from `c` | the preview named the Keeper id, the shard and `/root/join-x.json` on `a`; the cancel took the join out, both nodes stopped admitting the address within the wait, and `a`'s helper deleted the file through `cluster bundle-sweep`. The first run found two faults, fixed before this landed: the helper's `ProtectHome` hid `/root`, so it forgot the record and left the file; and a sweep that took "not in the joins" as done raced the bundle's own write |
| 2,000,000 events over 40 hosts, then `remove-shard 2` from `a` | the preview: 950,000 events of 19 hosts to shard 1, 27.5 MiB of text, the room on `a`; the removal: weight 0 on both nodes, 4,000 events inserted through `a`'s `events_all` during the move all landed on shard 1 and none on shard 2, 19 hosts moved in 44 s, shard 2 counted empty, out of `cluster.xml`, `c` removed with Keeper 2; afterwards all 2,000,000 events and the 4,000 on shard 1, `c` no longer admitted, the witness's files without it |
| `c` uninstalled and joined again with `--new-shard` | the number 2 handed out again (its Keeper path was gone with its last replica); `rebalance` moved 19 hosts back through the new place mapping |
| from the page: Remove shard 2, then Cancel a bundle for an ingest node | the preview's tiles and the disk meter; `shard-2` typed; the job's bar to 7 of 7 while the shard's row said "being removed"; the cancel the same way, its file deleted on `a` |
| from the page: Upgrade on `w` to 1.4.1, then Roll back | the witness took the request within a minute; it read the release from `a`'s ClickHouse (35 MiB in 0.3 s), verified the signature and the sum, staged it and ran the check, whose report the page showed; the version typed, the upgrade ran in its own unit and `w` recorded 1.4.1; the rollback's check, then the rollback to 1.4.0; no account or table left on `a` |

The containers and their network were removed afterwards.

## Ports

A node listens on its private address, so a cluster wants a private
network or a firewall between the nodes and everything else: the
engine's HTTPS port is the only one meant for people and senders.

| port | what                                                   |
|------|--------------------------------------------------------|
| 8443 | ClickHouse HTTPS, for the other engines                |
| 9440 | ClickHouse native protocol over TLS, between replicas  |
| 9010 | the interserver part exchange (HTTPS, with a credential) |
| 9181 | Keeper, for the other ClickHouse servers (plain; closed once the cluster is strict) |
| 9281 | Keeper over TLS, from the TLS steps on (below)         |
| 9234 | Keeper's Raft traffic, between Keepers (TLS from the keeper step on) |
| 8123 | ClickHouse's plain HTTP port is no longer loopback-only; the accounts still need their passwords and are admitted from the nodes' addresses alone |

The firewall ([FIREWALL.md](FIREWALL.md)) covers the engine's ports:
its HTTPS port (the UI, the API and the agents) and the HEC inputs, and
the inputs Vector listens for, through Vector's configuration. Its
rules are one document in `logline_meta`, so every node enforces the
same ones on its own listeners (Vector's inputs from the next apply,
"Ingest on every node"), and `@cluster` names the nodes' addresses on
the engine's own listeners. The ClickHouse
and Keeper ports above are ClickHouse's own and outside it: they need
the host's firewall or the network's, which Logline never changes;
FIREWALL.md, "What it does not do", has a snippet to apply yourself.

## Encrypting the cluster's own traffic

*Since 1.6.0 (#414).
The decisions are D414-15 to D414-30 in
[review/DECISIONS.md](review/DECISIONS.md).*

ClickHouse's ports between the nodes (8443, 9440, 9010) have always
been TLS with the cluster's CA. The Keepers' traffic was not: their
client port and their Raft traffic were plain text, and no node asked
another for a certificate, so anyone who reached those ports could talk
to the Keepers. Four steps move a running cluster to TLS for all of it,
with every node asking the others for a certificate from the cluster's
CA. Nothing changes on an upgrade: the administrator starts each step,
from a data or ingest node as root or from the Cluster page, and each
step has its way back.

| step | what it does | restarts | writes pause |
|------|--------------|----------|--------------|
| 1, `certs` | every data and ingest node issues itself a certificate with the server and client purposes from the cluster's CA (it has the CA's key since its join), ClickHouse presents it to the other nodes and the engine its own; a witness, which has no CA key, gets a file to install | nothing (a reload) | no |
| 2, `keeper` | each Keeper opens its TLS client port 9281 beside the plain 9181 and speaks TLS to the other Keepers | each Keeper once: a data node's ClickHouse, the witness's Keeper | once, at the flip (below): 3 to 6 s on the test cluster |
| 3, `clients` | every Keeper client moves to 9281: each ClickHouse's `<zookeeper>` list, the engines' probes, `keeper-client`, the witness's sync | nothing (a reload) | about a second per node, while its session is opened again |
| 4, `strict` | every node's ClickHouse (and the witness's Keeper) asks every client for a certificate from the cluster's CA on 8443, 9440, 9010, 9281 and 9234, and the plain 9181 closes | each node once, one at a time, the Keeper leader's last after it hands the lead to another | well under a second at each restart; about 5 s once, when the lead moves |

```
logline cluster tls status                   # where the cluster is, each node, the next step and its pause
logline cluster tls enable [--dry-run]       # the next step: its plan first, then the step's name typed
logline cluster tls enable --all --yes       # every step left, one after the other
logline cluster tls disable [--all]          # one step back (or all of them)
logline cluster tls rotate                   # new certificates everywhere (a reload)
logline cluster tls bundle --for WITNESS     # a witness's certificate file, on a data node
logline cluster tls install --bundle FILE    # on the witness
```

Each step prints what it will do, in what order, which nodes restart
and how long writes may pause, and asks for the step's name unless
`--yes`. Before it changes anything it checks that every node runs
1.6.0 or later (an engine before it would drop the fields when it
writes the membership), that every node's ClickHouse answers with its
replicas writable and in step, that every Keeper answers and the
quorum's side is whole, and that no upgrade, join bundle, shard removal
or address change is under way; a refusal says what to do first, and is
looked at again for half a minute in case a node is still settling
from the step before. A step that another node started and that has
not finished is waited for; one that stopped (the command killed, the
host rebooted) is taken over after 30 minutes, from where it stopped.

**How a step moves the nodes.** The step writes each node's level into
the membership, phase by phase; every node's reconciler renders its
files at its level within ten seconds and restarts ClickHouse where the
level changes what it listens on or asks for (a witness's sync, within
a minute, its Keeper). A phase that restarts sets a time for it: until
then every Keeper client moves its session off the Keepers that go (a
reload), so no session waits for its timeout. A few seconds before the
time the step looks again at every node it needs and, when all answer,
confirms the phase in Keeper (`/logline/tls-go`); a node reads it in the
seconds before the time, while the quorum is whole, and restarts only
on it, so a phase the step called off (a node stopped
answering) or a step that died restarts nothing. A Keeper of the flip
that finds no quorum within 90 s of its restart (a node of the new side
lost at the flip itself) puts its files back and restarts again on its
own, since the step cannot write the membership without a quorum
either. After each phase the step waits until every node it moved shows
the change from
outside (its ports, whether it asks for a certificate, the certificate
it serves), the quorum has a leader with a majority behind it and a
write goes through. A phase that does not get there within `--wait`
(three minutes) undoes the whole step, with the same phases the other
way, and the command says where each node is; a node that could not be
reached for the undo takes the membership up when it is back. Writes
are tried through every node twice a second all along, and the longest
time no node took one is said after each phase.

**The flip.** A Keeper with Raft over TLS cannot talk to one without, so
the quorum moves to the TLS side once, in step 2 (and back, in its way
back): a majority of the Keepers restart together at the phase's time,
the witness first (a Keeper alone restarts in a few seconds), and the
others one at a time after, the leader's last. No Keeper is cut off
ahead of the flip: on the test cluster one cut off for a minute and a
half had fallen 13 thousand entries behind, and the new side committed
nothing for 27 s while it caught up. With the majority restarted
together and the sessions moved off the Keeper left behind first,
writes stopped for 3.1 s going to TLS and 4.4 s coming back with three
Keepers, and 5.6 s going to TLS and 2.8 s coming back with four (three
restarted together, two of them data nodes). With two
Keepers both restart at the flip, and the cluster has no quorum while
either is down.

**Certificates.** A data or ingest node issues its own from its copy of
the cluster's CA: ClickHouse's at `/etc/logline/clickhouse/tls/` and,
for the engine, `/etc/logline/tls/cluster.crt` (root:logline 0640; the
engine cannot read ClickHouse's key). The engine reads its pair from
disk at each handshake, so a rotation needs no restart. A witness has
no CA key: step 1 writes `/root/tls-<witness>.json` (root's alone; it
holds the key), which is copied there and installed with `logline
cluster tls install --bundle FILE` into `/etc/logline/keeper/tls/`; the
witness's record in Keeper then says it has one, and the next `enable`
takes it up. `rotate` issues every node's again (and a new file for each
witness), `doctor` and the Health page warn 30 days before one expires
and fail when one has expired on a strict cluster. Certificates are two
years.

**Who presents what once the cluster is strict.** ClickHouse its own
certificate to the other nodes (interserver fetches, the Distributed
table's inserts, `cluster()`, its Keeper sessions, Raft); the engine its
client certificate to the other nodes' ClickHouse (searches, the
Cluster and Health pages, lookups) and the Keepers (`mntr`); root's
commands (`cluster status`, `doctor`, the TLS steps, `keeper-client`)
ClickHouse's on a data or ingest node and the Keeper's on a witness;
the witness's upgrade transfer the witness's. A tool of your own that
reads another node's ClickHouse over HTTPS (8443) needs a certificate
from the cluster's CA too; the plain HTTP port 8123 and the native port
9000 are not changed (they need the accounts' passwords, and are
admitted from the nodes' addresses alone).

**Joining after.** A node that joins while the cluster is at a stage
joins at it: its bundle carries the membership, the join issues its
certificates from the bundle's CA before ClickHouse first starts (a
witness's too, whose CA key it then does not keep), reaches the data
node with a certificate of its own, and its Keeper starts with Raft over
TLS. A bundle cannot be made while a step is under way or stopped part
way, and a join whose bundle saw another stage than the cluster's now is
refused (make a new one).

**Health.** `doctor` and the Health page carry `cluster tls`: a warning
while any of the Keepers' traffic is plain (with the next step), while
it is encrypted but not yet authenticated, and while a step is under
way or stopped; ok once strict. `cluster tls certificates` checks this
node's. The Cluster page has an **Encryption** section: the stage, each
node's level, this node's certificates, and for `operations.run` the
next step and the step back (the preview first, then the step's name
typed, run as a job through the helper, recorded in the helper's own
log since it restarts services), the rotation, and a witness's file
with the commands to copy and install it. Each step is audited as
`cluster.tls.<step>` with its phases, its pauses and whether it was
undone, beside `ops.start` from the page.

An upgrade is refused while a step is under way, and an upgrade (or a
rollback) to an engine before 1.6.0 on a cluster that uses TLS: turn it
off first (`cluster tls disable --all`).

### Tried on the test containers: the TLS steps (2026-11-22)

Four Ubuntu 24.04 containers on their own network: node-a and node-b,
data nodes of one shard, a witness, and an ingest node; ten events
every half second to the HEC of node-a and of the ingest node all
along, and inserts four times a second on each data node.

| step | what happened |
|------|---------------|
| `enable` (certs) | the three data and ingest nodes took their certificates by a reload; writes 0.3 s at most; the witness's file written |
| `tls install` on the witness, then `enable` (certs) | the witness's level taken up; no restart |
| `enable` (keeper), first form | one data node cut off ahead of the flip, then the witness at the flip: 27 s without writes while the cut-off Keeper caught up 13 thousand entries; the order was changed to the flip below |
| `disable` (keeper-off) and `enable` (keeper) | the witness and node-a restarted together at the set time, sessions moved off node-b first: writes stopped for 4.4 s back to plain, 3.1 s to TLS; node-b after, writes 0.6 s |
| `enable` (clients) | every Keeper session on 9281 within 10 s; writes 0.9 s at most |
| `enable` (strict) | the ingest node, node-a, node-b, the witness last after its lead moved to node-a: writes 0.4 to 1.1 s per restart, 5.0 s at the lead's move (with five nodes later: 0.5 to 0.8 s per restart); afterwards a client without a certificate refused on 8443 and 9281, 9181 closed everywhere, replication, the Distributed inserts, the engines' searches across nodes and `doctor` (cluster tls ok) working |
| a Keeper down before a step | refused, naming it |
| `disable` (strict-off) with node-b frozen (`docker pause`) as its phase began | its phase timed out after `--wait 60s`, the step was undone: the ingest node back to strict; node-b could not be reached for the undo and took the membership up when it was unfrozen (two restarts within 3 s, ending strict). HEC took every batch throughout |
| `disable --all` and `enable --all` | every step down to plain and back up; two bugs found and fixed on the way: the witness's sync restarting its Keeper a second time while it was still starting (the flip cost 11.4 s), and the engine's reconciler and the step's own apply restarting node-a's ClickHouse twice (the step then could not write the membership and stopped part way; the next enable took it over) |
| `cluster join` of a fifth host as a data node, the cluster strict | 21 s; its certificates from the bundle's CA before ClickHouse started, Raft over TLS, 9181 closed and a client without a certificate refused from the start; its replicas 3 of 3 and 4 of 4 active and in step |
| the keeper step back (four Keepers), a data node of its flip stopped (`docker stop`) 80 s before the flip | first form (a call-off by writing the membership): the phase's own nodes, already waiting for the time, restarted anyway, the Keepers split two and two, and the quorum was gone for about four minutes until node-a and the witness came back by themselves; this is why the confirmation in Keeper and the self-revert above exist. With them: the phase called off, nothing restarted, the quorum held with three Keepers; the stopped host itself cost 26 s of writes, as Keeper sessions on it waited for their timeout |
| the flip both ways with four Keepers, the confirmation read after the time | going back to plain, 29.7 s without writes; going to TLS again, the witness found no quorum to read the confirmation from once the flip's data nodes had restarted, did not restart, and those two went back on their own 90 s later; writes stopped for about five minutes (their ClickHouse took over three minutes to stop without a quorum) and the step stopped part way, put right by hand. The confirmation is now read in the seconds before the time |
| with the confirmation read before the time, four Keepers | `enable --all` from certs to strict: the flip 5.6 s, the clients 0.6 s, the strict restarts 0.5 to 0.8 s each; the keeper step back 2.8 s. Over the whole day HEC answered 21,965 of 21,980 batches; the 15 others timed out at the client during the incidents above and node-a's slowest restarts, and Vector's buffer kept what it had accepted |

## Watching it

`logline cluster status` on a node prints the membership (name, id,
when it was made), this node, the Keeper count and whether one may be
down, the bundles not yet used and the addresses they are for, the nodes with their roles and
addresses, each Keeper's state from its `mntr` answer (leader with its
followers in sync, follower, or not answering), whether each other
data node's ClickHouse answers over TLS, then the replicas of
`logline.events` and `logline_meta.documents` from `system.replicas`
(active of total, seconds behind, queue length, read-only or not), each
shard as one of its replicas reports it (the replica read, active of
total, seconds behind, events, size and parts, or why no replica was
read), this node's insert queue for other shards, and which engine
leads.

The **Cluster page** (beside Health, for anyone with `health.read`;
it appears on a cluster node alone) and `GET /api/cluster` show what
this node knows, read on the spot: the nodes with their roles,
addresses, each Keeper's state from `mntr`, which one leads, and a
health for each (`health` and `problems`: its Keeper not answering or
out of the quorum, its replica not answering, read-only or behind as the
search picker last saw it, its engine without a version record or not
heard from, drained, moving to another address); the replicas as the
search picker sees them (which takes searches, how far behind, when it
was last probed); the replicated tables from this node's
`system.replicas` (active of total, seconds behind, queue, read-only);
the shards (`shards`), each read on one replica in step, this node's
for its own shard, the others through the clients the picker opened:
its nodes, the replica read, active of total, seconds behind, the
events table's rows, bytes and parts there, or why none was read;
`events_all`'s queue on this node (`insert_queue`: inserts waiting for
a shard, ones a shard refused for good, the last error); the leader;
whether this node takes the nightly backup and its last backup; the
bundles not yet used. The page refreshes every thirty seconds while
open. Nothing is asked of the other engines, so the page works with
one node up; a shard none of whose replicas answers shows why. `/api/health` carries `cluster` (the name and
this node) on a cluster node, which is how the UI knows to show the
page.

**From the UI.** Below the tables the page lists the **upgrade order**
("Upgrading a cluster" below; `upgrade_order` in `GET /api/cluster`):
the witness, the data nodes one replica of every shard at a time with
the leader last, the ingest nodes, each with the engine version its
record carries, whether that is the newest any node records, and why it
stands where it does. For the `operations.run` and `upgrades.run` capabilities the page
then runs the cluster's steps on this node through the root helper,
each as a job whose output it shows as the CLI prints it
([SETTINGS.md](SETTINGS.md), "Steps through the helper"):

- **Check this node** runs `logline upgrade --check`: the compatibility
  report with the cluster's refusals (D234-6) in the CLI's words; it
  changes nothing. **Cluster status** runs `logline cluster status`. The
  upgrade itself runs from a shell, node by node, with the new binary.
- **Add a node**: the new host's private address and what it becomes (a
  replica of this node's shard or of the one named, a witness, the first
  node of a new shard, an ingest node) make `logline cluster bundle` on
  this node, written to `/root/join-<address>.json`; the page then shows
  the commands to copy, each with a Copy button: on this node the `scp`
  of the binary and of the bundle, on the new host the `cluster join` or
  `cluster add-shard`. The bundle is one-time as from the shell, and
  while it waits `upgrade` refuses (a reserved join). The page cannot run
  anything on the new host.
- **Remove**, **Drain** (or **Return to service**) and **Change
  address** on each node's row: the preview first, then the change
  after the node's name is typed ("Removing a node, draining it,
  changing its address" below).
- **Rebalance**: the dry run (`cluster rebalance --dry-run`, optionally
  for one host) lists what would move; **Rebalance** then moves it, one
  host at a time, with the CLI's progress in the job's output, and goes
  on if the tab is closed.

Each step is audited as `ops.start` and `ops.<step>` with the account
that ran it; the CLI's own records (the bundle's reservation, the
rebalance in `cluster/rebalance.json`) are as from the shell.

`logline doctor` gains these checks on a cluster node, and the Health
page shows them with the others:

- `cluster`: the node's place in the membership.
- `cluster quorum`: a warning with one node (nothing is replicated
  yet), with fewer than three Keepers (no failover while one is down)
  or with an even count.
- `cluster keeper`: ClickHouse reaches a Keeper; with none, the
  replicas are read-only.
- `cluster replica events` and `cluster replica documents`: the
  table is replicated, not read-only, its Keeper session is fine, and
  it is less than a minute behind.
- `cluster shard N`, on a cluster of shards: a replica of the shard is
  in step (answering, writable, no more than thirty seconds behind),
  read on this node for its own shard and over TLS for the others,
  with its events, size and parts; a failure names each node tried.
  The Health page reaches the other nodes with the engine's own
  connections, `sudo logline doctor` with root's from `install.json`,
  which stays readable by root alone: it holds the ClickHouse passwords.
- `cluster events_all`: the Distributed table exists and its cluster in
  `cluster.xml` has the membership's shards.
- `cluster insert queue`: nothing waits in `events_all`'s queue for a
  shard (a warning), and nothing was refused for good (a failure).
- `cluster cold tier`, when this host has a cold tier: every data node's
  events table has its volume, since the leader's hot window moves
  parts there on every shard.
- `cluster leader`: an engine holds the leader lease.

The support bundle carries `cluster.xml` (its credential redacted) and
`cluster.json`.

## Searches

A search on a cluster node runs on one replica from start to finish:
the search, its subsearches and timeline, the progress the Jobs API
reads and the kill a cancel sends all go to the replica the engine
bound it to. Every five seconds each engine asks every data node's
ClickHouse how its `events` replica is (its own over loopback, the
others over HTTPS on port 8443 with the cluster's CA,
`/etc/logline/tls/ca.crt` unless `--cluster-ca` or
`LOGLINE_CLUSTER_CA` says otherwise): whether it answers, whether it
is read-only, how far behind it is. A replica that answers, is
writable and is no more than thirty seconds behind takes searches.

A new search binds to the engine's own replica while that one is fit,
so a healthy node behaves as one host does and no result set crosses
the network. When it is not, the search binds to the fittest other
data node, round-robin among those equally far behind; with none fit
it binds to the engine's own, so the error the search reports is
ClickHouse's own. The replica a search ran on is in its audit event as
`node`, and the log says `replica takes searches` and `replica no
longer takes searches` as that changes. Without the CA file searches
stay on the node's own replica and the log says so at start.

On a cluster of shards the engine's own figures read every shard as a
search does, through `cluster()`: the search page's data sources and
its index field catalog (**Fields seen in ...**, `GET /api/fields`), and the events an
input and a HEC token took in the last hour and day. A node's own
`events` table holds its shard alone.

An engine reads its own state (sessions, users, inputs, the
membership) from its local ClickHouse, so an engine whose ClickHouse
is down searches on the other node but cannot sign anyone in: until
it is back, point clients at the other node.

## The leader

Two engines on one tenant share sessions, users, inputs and the rest
through the state store ([STORE.md](STORE.md)). Some things must run
once per tenant, and on a cluster node they run on the **leader**: the
retention reconciler's `ALTER`s ([RETENTION.md](RETENTION.md); the
table is one per shard, so one engine alters each, "Shards" above),
the scheduled searches and
alerts ([ALERTS.md](ALERTS.md); once per schedule, not once per
engine) and the push to the configuration mirror
([CONFIG-HISTORY.md](CONFIG-HISTORY.md); every engine commits the
shared configuration into its own history, the leader alone pushes)
and the nightly backup ([BACKUP.md](BACKUP.md), "On a cluster"; the
timer on another node finds the leader and exits; on a cluster of
shards the leader takes its own shard's and names the node for each
other shard).

The leader holds a **lease**, the document `cluster/leader.json`
written with the store's version check: the holder renews it every
ten seconds, and an engine takes it when it has not been renewed for
thirty. The engine logs `this engine leads the cluster` and `this
engine no longer leads the cluster`; `status` and `doctor` show the
holder. An engine that takes the lease applies the retention policy
at once and ticks the schedule from its next minute, running once each
schedule that fell due while no engine led (ALERTS.md, "Missed
schedules"); `logline
retention apply` on any node alters the table by hand as before. On a
host that is not in a cluster the engine runs as before.

The mirror follows one engine's history. The engines' histories hold
the same configuration but not the same commits, so after the leader
changes the new leader's push is refused as non-fast-forward until the
mirror's branch is emptied or made a parent of its history, as
[CONFIG-HISTORY.md](CONFIG-HISTORY.md) describes; the `config mirror`
check warns meanwhile.

## Backups

The table is one, so it is backed up once a night, on the leader; a
restore on a data node replaces the live table's partitions from the
backup rather than exchanging tables, and the other node follows; a
cluster node's backup restores onto a single host as a plain table;
the cluster's own files are never restored. [BACKUP.md](BACKUP.md),
"On a cluster", has all of it and what the run on the containers
showed.

## Upgrading a cluster

*Written for 1.2.0 and run on the test containers on 2026-11-15 ("Tried
on the test containers: an upgrade", below): the first cluster upgrade in
the field is the one after 1.2.0. The reasons for each step are in
[decisions/CLUSTER-UPGRADE.md](decisions/CLUSTER-UPGRADE.md).*

A cluster is upgraded one node at a time with the same command as one
host, `logline upgrade` ([INSTALL.md](INSTALL.md), "Upgrading"), in a
fixed order, and each node is whole again before the next one starts.
Senders and browsers stay on the other nodes meanwhile. Since 1.3.0
`upgrade` looks at the other nodes before it touches this one and
refuses what the procedure forbids ("What `upgrade` refuses on a
cluster node", below); the checks below are what it makes, said in the
operator's terms, and `upgrade --check` prints them without changing
anything.

**From the Cluster page** (since 1.4.0; [decisions/UPGRADE-UI.md](decisions/UPGRADE-UI.md),
D305-9). The **Upgrade order** table has an *Upgrade...* and a *Roll
back...* on each node's row, in the order below. Upgrade asks for the
release (the newest on logline.cloud by default) and runs the check on
that node: the node's own engine takes the request from the cluster's
state store, fetches the release there unless
it is staged there already, verifies it, and runs `upgrade --staged V
--check` through its own helper; the page shows the report with every
cluster refusal below. When it passed, type the version and the node
runs the upgrade as a job, its steps marked as they pass; the page
follows it while the node's engine restarts, then waits for the node's
version record to say the new version, and the next node may go. A node
that is not the next in the order is refused with the node that comes
first; **Out of order** (force) passes that refusal and is passed to the
node as `--force`, for a node that is gone for good. One node runs at a
time, a request the node sees more than 15 minutes late is not run, and
a reload of the page finds a node's upgrade that is running. An offline
cluster stages the release on each node from that node's Settings,
Upgrade (an upload with its manifest) before the check. The witness goes
first, from the same buttons: it runs no engine, so the node whose page
asked relays it through Keeper and hands it the release ("Upgrading the
witness from the page" below).

**Upgrading the witness from the page** (since 1.4.0,
#330; decisions
D330-1 to D330-5 in [decisions/CLUSTER-LEFTOVERS.md](decisions/CLUSTER-LEFTOVERS.md)).
The witness's row has Upgrade and Roll back like every node's. The node
the page is signed in to runs the request as a job through its own
helper (`logline cluster witness-upgrade`, its output on the page): it
writes the request to `/logline/witness/<name>/request` in Keeper; the
witness's sync timer, which looks every minute, takes it and runs it in
a unit of its own (`logline-witness-op-<id>`), writing what it prints to
`/logline/witness/<name>/status`. A check fetches the release onto the
page's node first unless it is staged there;
when the witness does not have it staged, that node offers it from its
own ClickHouse for this request alone (a table, and an account only the
witness's address may use, read-only, on that table), the witness reads
it over HTTPS with the cluster's CA, verifies the signed manifest and the
binary's sum as every node does, stages it, and runs the staged binary's
check. The upgrade follows a check of the same version that passed on the
witness within the hour; the rollback runs its own check first. Its
version reaches the page through Keeper within a minute, and the next
node may go. Since 1.4.0 the witness's timer also keeps its version
record in Keeper, so a witness that joined on 1.4.0 shows its version
before its first upgrade. A witness on a release before 1.4.0 takes no
request: the page says so and shows the two commands to run there with the new binary
(Shell steps), this once. So does a witness of another architecture than
the release staged on the page's node.

**What the cluster knows about its versions.** Each engine records what
its node runs (`cluster/nodes/<name>.json` in the state store: the
engine, ClickHouse and Vector versions, written at start and every
minute); `upgrade` on the witness records the witness's through its
Keeper, and the data nodes' engines copy it in. `cluster status` prints
them under `versions:`, the Cluster page shows them per node, and
doctor's `cluster versions` says when the nodes differ ("two versions:
an upgrade is under way, or was left unfinished"). The first `upgrade`
of a round writes `cluster/upgrade.json` (the target, who started it
and when, each node as it finishes, each shard's pre-upgrade backup);
the last node closes it. An engine before 1.3.0 leaves no record, so
the first upgrade to 1.3.0 sees every node as "no record", which counts
as older: the witness first, then the others, exactly the order below.

**Before the first node**

- Every node is on the same version, one minor release or less behind
  the new one. A cluster goes through each minor release; it does not
  skip one as a single host may.
- `logline cluster status` on a data node shows every Keeper answering
  (a leader with its followers in sync), every replica active, not
  read-only and zero seconds behind, no bundle waiting to be used, and
  the engine that leads. Note which node leads: it goes last among the
  data nodes.
- `logline doctor` on every node has no failure.
- No `rebalance`, `add-shard`, `storage` change or `restore` is running.

**While the versions are mixed, change nothing.** Every engine writes
the same shared state, and an older engine that saves a document drops
what the newer one added to it. So until the last node is done: no
changes to inputs, sourcetypes, accounts, roles, dashboards, saved
searches, lookups, retention or settings, and no `cluster bundle`,
`join`, `add-shard` or `rebalance`. Events keep arriving, searches,
schedules and alerts keep running, and the nightly backup is taken.

**The order**

1. **The witness.** It runs a Keeper and nothing else. `sudo ./logline
   upgrade --check` there says what moves (the logline binary; the
   pinned ClickHouse, which the Keeper is in, when the release moved it)
   and refuses while any other Keeper is out of the quorum, since this
   one restarts. `sudo ./logline upgrade` keeps the previous binary,
   copies the new one, downloads and extracts the pinned ClickHouse when
   it moved, rewrites the units, restarts `logline-keeper.service` only
   when something moved, waits for the Keeper to be back in the quorum
   (a second on the test containers), and records the witness's version
   in Keeper. No backup: a witness holds nothing but the Raft log, which
   the other Keepers hold too. `upgrade --rollback` on the witness puts
   the previous binary and ClickHouse back. Before 1.3.0 `upgrade`
   answered "no install found" on a witness and the Keeper was moved by
   hand.
2. **The data nodes, one at a time, the leader last.** With shards, take
   one replica of every shard, then the other of every shard. On each:

   ```
   sudo ./logline upgrade --check
   sudo ./logline upgrade
   sudo logline doctor
   sudo logline cluster status
   ```

   Go on to the next node when doctor has no failure and `cluster
   status` shows this node's replicas active and zero seconds behind and
   every Keeper answering. The first node of each shard changes the
   events table's skip indexes or codecs when the release has new ones,
   and its twin gets the change through replication; doctor shows the
   build under `events schema` on both, and the upgrade goes on while it
   runs.

   The pre-upgrade backup of the events table is taken once per shard,
   by the first node of the shard to upgrade, and recorded in
   `cluster/upgrade.json`; the shard's other node sees it there, backs
   up its files alone and says whose backup covers the events. Every
   node's files backup carries a copy of the state store, so the
   cluster's configuration is in each. `upgrade` on a data node refuses
   while another data node's replica is unfit or a Keeper vote is
   missing, while this node's shard has no other fit replica (a shard
   with one replica passes with `--force`, with the pause below), while
   the witness is behind, and on the leader while another data node is
   behind.

   The leader's engine stops for a few seconds when its turn comes.
   When it is back within the lease's thirty seconds, as on the test
   containers, the lease stays with it; otherwise another engine takes
   the lease and runs once whatever schedule fell due meanwhile.

   A shard with one replica has no twin to take over: every search
   fails for the seconds its node restarts, and its events wait in the
   senders' buffers. Give a shard its second replica before the upgrade
   when that matters.
3. **The ingest nodes, one at a time.** Take each out of the load
   balancer first, upgrade it the same way, check doctor, put it back.
   `upgrade` refuses an ingest node while a data node is behind; it
   backs up the node's files (an ingest node holds no events), and the
   last node of the round closes `cluster/upgrade.json` ("every node is
   on 1.3.0; the round is closed"). A rollback takes its node out of the
   round, and the last node rolled back closes it ("no node is on it any
   more"), so a round tried on one node and rolled back does not hold up
   the next upgrade (#368).
   A round an older rollback left open, every node of it back on another
   version, is read as over by the upgrade's check and by doctor's
   `cluster upgrade` check alike; the next upgrade starts a new one.
   An ingest node that is still receiving when it restarts keeps what
   it acknowledged: the HEC front answers 503 while Vector restarts and
   senders retry, and Vector's disk buffer holds the accepted batches
   until the shards take them. Before 1.3.0 the installer's render on an
   ingest node sent those batches to the shards asynchronously and they
   were refused (#270, "Ingest nodes" above); a 1.2.0 ingest node is
   upgraded with the balancer step, or with nothing arriving.

**After the last node**, `cluster status` and doctor on every node, and
the freeze ends: `versions:` names one version for every node, doctor's
`cluster versions` is `ok`, and the `cluster upgrade` warning is gone.

**What `upgrade` refuses on a cluster node** (D234-6). `upgrade --check`
reports each as a `cluster ...` line and `upgrade` stops at the first
failure; each names the way round. `--force` passes the two marked, as
it passes a downgrade.

| refusal | why | way round |
|---------|-----|-----------|
| `cluster nodes`: a Keeper not answering or out of the quorum, another data node's replica not answering, read-only or behind | this node's restart would take the shard or the quorum below what survives a failure | wait, or fix that node; `cluster status` |
| `cluster shard`: this node's shard has no other fit replica | the shard would stop while this node restarts | wait or fix the twin; a shard with one replica passes with `--force` and pauses |
| `cluster versions`: three versions (another node on a version that is neither the oldest nor this binary's) | a cluster holds two versions at most (D234-4) | finish the round to that version first, or roll it back |
| `cluster versions`: this binary more than one minor past the oldest node | a cluster goes through each minor (D234-4) | upgrade every node to the minor between first |
| `cluster order`: a data node while the witness is behind; the leader while another data node is behind; an ingest node while a data node is behind | D234-2 | the node it names first; `--force` when that node is gone for good |
| `cluster changes`: a bundle reserved and not used, a rebalance running | the membership is about to change under the upgrade | finish or cancel it; `cluster status` lists them |
| `cluster round`: a round to another version is unfinished, with a node still on it | D234-4 | finish it with that binary, or roll its nodes back; a round whose nodes are all rolled back is over and does not refuse (#368) |

A node without a record counts as behind (an engine before 1.3.0, or
one that is down; a witness not yet upgraded by a 1.3.0 binary). A
change to the events table still running from the node before is said
by doctor, not refused. `upgrade --rollback` on a cluster node is
refused when it would leave three versions in the cluster.

**What happens to a search meanwhile.** A search runs on one replica.
While a node restarts, the searches bound to it fail and new ones go to
the other replica; an engine that is down serves nobody, so the load
balancer has to send browsers to the other. When the release moved the
pinned ClickHouse, a search from an upgraded engine that lands on a
replica not yet upgraded can fail with ClickHouse's own error, until
that node is done.

**What happens to replication meanwhile.** With two ClickHouse versions
in one shard, a merge done on one replica does not match the other's
own merge of the same log entry, so the other logs
`CHECKSUM_DOESNT_MATCH` and fetches the merged part instead; the
replicas stay in step (zero seconds behind, an empty queue) and doctor
warns under `clickhouse errors` on both until every node is on the new
pin. A replica is read-only for a few seconds when the Keeper its
ClickHouse was connected to restarts, then reconnects; inserts retry.

**Going back.** `sudo logline upgrade --rollback` on each node, in the
reverse order: the ingest nodes, the data nodes starting with the last
one upgraded, the witness (its previous binary and, when it moved, its
previous ClickHouse back, the Keeper restarted). A rolled-back node
records the version it is back on, so `cluster status` and doctor show
it, and the round stays open until the last node is on one version
again. The events table keeps the indexes and
codecs the upgrade gave it, on every replica, as on one host; an older
engine does not use them and is not harmed. Changes made to the
configuration on the new version are not promised to survive a
rollback, which is one more reason for the freeze.

**If the cluster is not whole**, do not upgrade round a broken node:
fix or replace it first. The way out of a cluster that will not get
whole is to stop Vector and the engine on every node, upgrade each
node, and start them: an outage of minutes instead of none.

### Tried on the test containers: an upgrade (2026-11-15)

The lab cluster (A and B on shard 1, C alone on shard 2 and leading, a
witness, an ingest node I), 600 events a second into the ingest node and
a search every three seconds on each engine throughout, upgraded from a
build of `main` to the 1.2.0 candidate in the order above, rolled back
in the reverse order, then upgraded leader first; and a fresh cluster of
two data nodes and a witness built from a branch pinned to ClickHouse
26.3, upgraded to the 26.8 pin.

| step | what happened |
|------|---------------|
| `upgrade --check` on the witness | "no install found"; the binary was copied by hand (D234-7) |
| A, B, C, I in order | 12 to 18 seconds each; C's table, seven statements behind, got them from the schema step; doctor without a failure and `cluster status` whole after each |
| searches | 12 of 1,092 failed, every one bound to the node restarting at that moment; C's restart failed every engine's search for one tick, since shard 2 has one replica |
| the lease | stayed with C: its engine was back in under ten seconds, within the thirty-second lease; the same leader first |
| events | the data nodes' restarts cost nothing (the ingest node's Vector retried); the ingest node's own restarts dropped the batches in flight, 6,763 events over three restarts, the case the balancer step is for. *Found and fixed on 2026-11-16 (#270): the installer's render named `events` on the ingest node, so Vector's batches went to the shards asynchronously and were refused; with the fix, the same restart under 600 events a second lost none (below)* |
| a build with one more skip index on A | the index on B within seconds (the newer build's own `doctor` judged B's table complete), B's older engine searching as before |
| `upgrade --rollback` on I, C, B, then A | 6 to 16 seconds each, doctor without a failure, the extra index still on the table and harmless |
| leader first | nothing refuses today; the lease moved zero times, for the reason above |
| the witness's Keeper by hand, 26.3 to 26.8 | back as a follower in four seconds; a quorum of one 26.8 and two 26.3 Keepers held through both data nodes' upgrades |
| B then A, 26.3 to 26.8 | 9 and 16 seconds; replication both ways while mixed, the 26.8 engine's searches fine; `CHECKSUM_DOESNT_MATCH` on merges in both ClickHouse logs and doctor's `clickhouse errors` warning on both until A was done, then quiet; A's replica read-only for ten seconds while its Keeper session moved |

Two things the run found that are not in the procedure: an ingest node
that restarts under load drops the batches in flight (above; #270, fixed
2026-11-16), and a
witness's `/etc/logline/cluster.json` and `keeper.xml` are not rewritten
when later nodes join (the running Keeper learns them, the files do
not), so `cluster status` on a witness shows the cluster as it was when
the witness joined (#271, fixed 2026-11-16: the witness follows the
copy in Keeper, "The witness" above).

### Tried on the test containers: an ingest node's restart (2026-11-16)

The lab's ingest node, 600 events a second into its HEC from a sender
that retries a batch until it is acknowledged, and `upgrade` run on the
node meanwhile (the same install steps and restarts as a release).

| step | what happened |
|------|---------------|
| `upgrade` with the 1.2.0 binary | the installer's `vector.yaml` named `events`; Vector reloaded it 18 seconds before its own restart and, once ClickHouse was back, the batch to the shards went asynchronously, as from 0.0.0.0, and was refused (`AUTHENTICATION_FAILED`, 403): "Not retriable; dropping the request", 341 events dropped, the node's own self-logging this time (the sender's batches in that window were refused with 401 and retried, since the installer renders the HEC tokens from the node's local mirror of the inputs and the test token was not in it yet); the engine's follower put `events_all` back a second after it started. The sender's 43,020 acknowledged events were all on the shards |
| `upgrade` with this build, the same load | the installer wrote `events_all` with async inserts off and said so; no batch dropped, no 403, nothing in Vector's log; the sender's 51,480 acknowledged events all on the shards; four answers of 401 and one of 503 while Vector restarted, retried |

### Tried on the test containers: the upgrade's own checks (2026-11-16)

The upgrade pair (two data nodes on one shard, A leading, a witness, an
ingest node I), every node on a 1.3.0 build that recorded no versions
yet, upgraded with a build of this section by `upgrade` alone, in the
order it enforces.

| step | what happened |
|------|---------------|
| `upgrade --check` on A, the leader, first | refused: `cluster order` named the witness ("has no version record ... the witness goes first") and B ("this engine leads the cluster and the leader goes last"); nine other lines ok |
| `upgrade --check`, then `upgrade` on the witness | the check read the witness's versions (engine stays; `versions.json` still said the 26.3 ClickHouse of the 2026-11-15 run, the running Keeper 26.8) and the other two Keepers in the quorum; the upgrade kept the previous binary, re-extracted the pinned ClickHouse from the cache, found `cluster.json` and `keeper.xml` matching the copy in Keeper, restarted the Keeper, which was back as a follower after one second, and recorded engine and ClickHouse at `/logline/nodes/up-w` |
| `upgrade --check` on A again | `cluster versions` showed the witness from Keeper ("1.3.0-dev: up-w; no record: up-a, up-b, i271"); refused for B alone |
| `upgrade` on B | "in order: this is a data node; up-a leads and goes last"; started the round (`cluster/upgrade.json`); "the first node of shard 1 to upgrade: this backup covers the shard's events": a complete copy of 577,511 rows, recorded as shard 1's; the install steps; its engine recorded its versions at start; "still to upgrade: up-a, i271" |
| `cluster status` on A, doctor on B | `versions:` with B and the witness recorded, A and I "no record"; `upgrade: to 1.3.0-dev, started on up-b ...; done: up-b`; doctor's `cluster versions` and `cluster upgrade` warnings |
| `upgrade` on A, the leader | "in order: this is the leader, last among the data nodes"; "shard 1's events are in up-b's pre-upgrade backup ...; this node backs up its files" (65 KB against B's 136 KB); "still to upgrade: i271" |
| `upgrade` on I | "in order: this is an ingest node, after the data nodes"; files alone; "every node is on 1.3.0-dev; the round is closed" |
| afterwards | `cluster status` names one version for every node, doctor's `cluster versions` ok, no `cluster upgrade` line |
| the witness's Keeper stopped, `upgrade --check` on B | refused: `cluster nodes`: "keeper 3 (up-w): not answering: ... connection refused; this node's restart would take the shard or the quorum below what survives a failure"; passed again four seconds after the Keeper's start |

Not run on the containers: a shard with one replica (the pair has two),
a reserved bundle (a bundle cannot be cancelled, so it was not made on
the shared pair), the third-version and skipped-minor refusals and
`--rollback` on the witness, which the unit tests cover.

### Tried on the test containers: the witness follows a join (2026-11-16)

The upgrade pair (two data nodes on one shard and a witness, from the
2026-11-15 run), the data nodes' engines restarted on a build with the
copy in Keeper, then a fresh container joined as an ingest node.

| step | what happened |
|------|---------------|
| the data nodes' engines started | each reconciler applied the membership at start and logged `cluster configuration rewritten changed="the copy in Keeper"`; `keeper-client get /logline/membership` on the witness showed it |
| `cluster witness-sync` on the witness, by hand | wrote the unit and the timer and started it ("rewritten: the sync timer"); the files matched, nothing else written; the timer's first run a minute later said "in step" |
| `cluster bundle --ingest` on A, `cluster join` on the fresh host | 24 seconds to an engine answering, doctor without a failure; the node in the membership as `engine, ingest` |
| `cluster status` on the witness, 20 seconds after the join | the note that `cluster.json` was behind the membership in Keeper (3 nodes against 4) and the four nodes listed from the copy in Keeper |
| the timer's next run, 57 seconds after the join | "rewritten: cluster.json"; the file names the four nodes, `keeper.xml` unchanged (the new node runs no Keeper); `cluster status` without the note |

### Tried on the test containers: 1.2.0 to 1.3.0 (2026-11-16)

The lab cluster (A and B on shard 1, C alone on shard 2 and leading, a
witness, an ingest node I), the data nodes and the witness on the 1.2.0
release and I on a 1.3.0-dev build from before the version records,
upgraded to the 1.3.0 release build in the order `upgrade --check`
gave, with one HEC event every two seconds into I and into A and a
search on every engine every six seconds throughout (the release
rehearsal of #314, docs/review/RELEASE-1.3.md).

| step | what happened |
|------|---------------|
| `upgrade --check` on A first | refused: "the witness witness has no version record ... the witness goes first" |
| `upgrade` on the witness | asked for the agreement once; logged "recorded at /logline/nodes/witness", but nothing was: no 1.2 engine had made `/logline`, the `touch` of `/logline/nodes` failed, and keeper-client says so on stderr with exit status 0. A's check still refused. *Fixed the same day: the record makes every missing parent and reads keeper-client's stderr; after `upgrade --rollback` on the witness and `upgrade` again, A's check read "1.3.0: witness" and passed the order* |
| A, then B | 14 and 10 seconds; A started the round and took shard 1's backup (1,385,295 rows), B backed up its files and named A's backup |
| C, the leader, alone on shard 2 | refused without `--force` ("shard 2 has no other replica"); with it, 15 seconds and shard 2's backup (4,024,637 rows); the lease stayed with C |
| I | 9 seconds; "every node is on 1.3.0; the round is closed"; doctor's `cluster versions` ok on every node |
| ingest | 320 events sent, 320 acknowledged (one 503 from A's HEC while its Vector restarted, taken on the retry a second later), 320 searchable afterwards; one event through I stored twice |
| searches | 5 of 212 failed with 502: B's own engine while it restarted, and every engine's for the one tick C restarted, since shard 2 has one replica |
| the witness's view | its 1.2.0 `cluster.json` listed two other Keepers of three; once the data nodes ran 1.3.0 its sync timer brought it to three |

### Tried on the test containers: the upgrade from the Cluster page (2026-11-17)

Three containers of its own (`a` and `b`, the two replicas of one
shard, `a` leading, and the witness `w`), built twice from the branch of
#305 as 1.4.0 and 1.4.1 with a throwaway release key (`release.BuildKey`),
1.4.1 staged on `b` from a shell and on `a` from its Settings, Upgrade
(an upload with its manifest), the page served by `a` through a plain
HTTP proxy.

| Step | What happened |
|---|---|
| Upgrade on `b` before the witness | refused on the page: "w comes first: the cluster is upgraded in order (w, b, a)" |
| the witness's row | the two shell commands; `./logline upgrade` there, and its 1.4.1 record reached the page within a minute |
| Upgrade on `a` before `b` | refused: "b comes first" |
| `b`: the check, then the upgrade | the check ran on `b` through its own helper (jobs `admin (from a)`, via `cluster`), every cluster line ok; the upgrade's steps marked one by one, `b` started the round and took the shard's backup, its version record said 1.4.1 |
| `a`, the node the page is on | the check, then the upgrade; the page reloaded five seconds in found it running, already answered by `a`'s new engine, and followed it to the end: "every node is on 1.4.1; the round is closed" |
| Roll back `a` | its check (two versions afterwards), the version typed, the rollback; `a` back on 1.4.0, doctor's `cluster versions` warning of the two versions |
| the lab cluster (ubuntu2 to 6) | the order table with each node's actions; *Check this node* refused `cluster order` because its witness records 1.3.0; nothing else run there |

## Decisions

- **Lookup tables stay per node.** Each engine builds its `lookup_<name>`
  tables from the CSV files in the shared store, as it does on one
  host, so a lookup replaced on one engine is rebuilt on the other
  from the same documents. Replicating them would make every `EXCHANGE`
  a Keeper transaction for a few thousand rows and bind the replica
  paths of tables that are dropped and recreated on every push. With
  shards a search's lookup joins on every shard against that node's
  copy, so before such a search the engine running it checks the table
  on every data node through the replicas it holds and pushes it where
  it is missing or stale; a node it cannot reach leaves that search's
  lookup to the engine. A lookup uploaded on one node is therefore
  usable at once in a search from it, whatever the other engines have
  done.
- **The threat intelligence tables are replicated, their dictionaries
  per node**, the GeoIP way below: a refresh writes a feed's batch on
  one node, a build waits for each data node's replica and makes the
  build's three dictionaries there, and the leader runs the feeds'
  schedules ([INTEL.md](INTEL.md)).
- **The GeoIP table is replicated, its dictionaries per node.** The
  GeoIP database `iplocation` reads ([LOOKUPS.md](LOOKUPS.md), "GeoIP")
  is millions of rows, too many for an engine to push to each node as
  it pushes a lookup, and its file stays on the host it was uploaded
  to. Its table is a `ReplicatedMergeTree` under the first shard's
  path on every data node, as the kept jobs are, so one load reaches
  every node, and a node that joins later or was down fetches it. Each
  node keeps its own `ip_trie` dictionaries over its copy, made by the
  load before searches switch to it and checked by a search that reads
  the shards (D319-3).
- **Conversion in place, not a copy.** The events of a host that becomes
  a node are not rewritten; `ATTACH ... AS REPLICATED` registers the
  parts that are there. A terabyte converts in seconds.
- **The restart is the one risky moment, so it rolls back.** A
  configuration ClickHouse will not start on is put back by the
  command itself rather than left for the operator to find.
- **ClickHouse gets its own certificate** from the tenant's CA rather
  than a share of the engine's: the ClickHouse user cannot read the
  engine's TLS directory, and the two have different lifetimes (ACME
  renews the engine's).
- **The join reuses the installer.** A second node is an ordinary
  install with the cluster's keys and passwords put in place first and
  three steps that differ, not a second installer: what `install`
  checks, writes and restarts, the join checks, writes and restarts.
- **One token per bundle, hashed in the membership.** The membership
  holds the token's hash, the address and Keeper id it reserves and
  when it expires; the token itself is only in the bundle file. A
  bundle used once cannot be used again, and a lost one stops working
  in a day.
- **A bundle is for one host, named by its address.** ClickHouse admits
  the engine's accounts from the nodes' addresses alone, and a joining
  host is not a node yet, so the bundle names the address and the data
  nodes admit it from the moment the bundle is made rather than open
  the accounts to every address.
- **The witness records itself through a data node.** It has no
  engine and no store of its own; it writes the membership through a
  data node's ClickHouse over TLS with the cluster's CA, as an engine
  would, so there is one membership and one place it is written.
- **A search binds to one replica; it does not scatter.** Searches
  read one replica from start to finish, the local one first, so a
  healthy node searches as one host does and the network carries no
  result sets; the other data node is for when the local replica is
  down, read-only or behind. With shards the bound replica is the
  initiator and reads one replica of every other shard ("Shards").
- **The singletons sit on the leader.** One lease decides who runs
  the retention `ALTER`s, the schedule, the mirror push and the
  nightly backup, rather than each taking a lock of its own: one thing
  to watch, one log line when it moves.
- **A restore on a replica moves partitions, not tables.** Exchanging
  the live table with the restored one would give the node a table
  whose Keeper path its twin does not share; replacing the live
  table's partitions from the restored one is an ordinary replicated
  mutation the twin follows, and what it replaced is kept on the one
  node that ran the restore.
- **Local writes, asynchronous replication.** Vector on a data node
  writes to its own replica; `ReplicatedMergeTree` makes either replica
  a writer and drops a block inserted twice. An event Vector has
  acknowledged is in its disk buffer or in the local replica's parts;
  the twin fetches those parts, usually within a second. A host that
  dies keeps its parts and replicates them when it returns; a host
  whose disk is destroyed loses the parts the twin had not fetched.
  `insert_quorum` would close that window at the cost of refusing
  inserts while a replica is down, and is not in step one.
- **A drain takes the work off a replica, it moves no data** (D318-2).
  A shard's replicas hold the same events, so the drained node stays a
  replica and keeps replicating while `cluster.xml` leaves it out; its
  twins are synced and counted before it goes. Moving a shard's events
  elsewhere would be removing the shard, which is refused.
- **A removed node's tables are detached, not dropped** (D318-3): its
  parts stay on its disk until `uninstall --purge`, and Keeper forgets
  its replicas. A node that does not answer has its records dropped
  from another; one that runs but cannot be reached is refused, since
  its replica is still active.
- **An address moves in two writes** (D318-4): first beside the old one,
  checked from the outside, then in place of it, so a node that does
  not answer at its new address costs nothing but a mark taken back.

## Not in step one

A shared address for clients (a node
whose own ClickHouse is down searches on the other node but cannot sign
anyone in: point clients at the other node); `insert_quorum`. The
cluster's ClickHouse plain HTTP (8123) and native (9000) ports on the
node's address are not closed by the TLS steps (ClickHouse has no
listen address per port outside `<protocols>`): they need the accounts'
passwords and are admitted from the nodes' addresses alone, and the
host's firewall should keep them to the nodes. The TLS steps are
started by the administrator; a new cluster is not made on TLS by
`cluster init` (enable it after the first join). The
decisions behind step one are in
[decisions/CLUSTER-STEP-ONE.md](decisions/CLUSTER-STEP-ONE.md).
