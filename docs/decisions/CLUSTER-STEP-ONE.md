# Cluster, step one (#128): decisions for review

Written for the owner with the pull requests of the scaling track's fourth
issue: a second data node with a replica of every table, a witness for
the quorum, two engines on one tenant, searches that follow the fittest
replica, the singletons on a leader, and backups that know about all
of it. Numbered D128-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[CLUSTER.md](../CLUSTER.md) and, for backups, [BACKUP.md](../BACKUP.md).

## 1. The membership is a document; cluster.json is a node's copy

**Built.** `internal/cluster`: a `Membership` (id, name, the nodes with
their roles, addresses and Keeper ids, the sealed interserver
credential, the bundles reserved and not yet used) lives in the state
store as `cluster/membership.json`, written with the store's version
check. Every node keeps a copy in `/etc/logline/cluster.json` with its
own name added (`Local`), which the installer, `doctor`, the engine and
the root helper read without a store. A **reconciler** in each engine
watches the document's version and, when it changes, asks the root
helper to rewrite the node's `cluster.json`, `cluster.xml` and
`users.xml` from it, then tells ClickHouse to reload.

**Why.** The store already replicates documents to every engine and
versions them; a membership that lives there is seen by every node
without a second channel, and the version check makes two nodes
joining at once a conflict rather than a lost update. The local copy
is what a host needs before its store is reachable (a join, a Keeper
only witness, `doctor` with ClickHouse down).

**Else.** A membership in Keeper directly (ClickHouse already depends
on it): a second client library and a second place to secure; the
store is the one the engine has. Or a configuration pushed from a
central node over SSH: a hand on every host, which the reconciler
exists to avoid.

## 2. Node roles in one binary

**Built.** A node's roles are `data`, `engine` and `ingest`, or
`witness` (a Keeper and nothing else); the first two nodes are the
first three. One binary, one installer; a role decides which units run
and which files are written.

**Why.** An operator installs the same package everywhere and the
cluster is a matter of `cluster init|bundle|join`; nothing new to
download or license. Step two's ingest nodes and engine-only nodes are
the same roles in other combinations.

**Else.** Separate packages per role: more to build, sign and
document for the same code.

## 3. Conversion in place; the restart rolls back

**Built.** `cluster init` turns a single host into node one by
`DETACH TABLE`, `ATTACH TABLE ... AS REPLICATED` and `SYSTEM RESTORE
REPLICA` for the events table and the state's documents table, with a
pre-cluster backup first. The parts stay where they are. The one
ClickHouse restart it needs, onto the new `cluster.xml`, is watched,
and a ClickHouse that does not come back gets its previous
configuration put back by the command itself.

**Why.** A terabyte converts in seconds and the host keeps serving
between the steps; a copy would take hours and twice the disk. The
restart is the one moment an operator cannot undo by hand without
knowing the files, so the command does.

**Else.** Create a new replicated table and `INSERT SELECT` the old
one into it: hours, double disk, and a window with two tables.

## 4. ClickHouse gets its own certificate and listens on the node's address

**Built.** On a cluster node ClickHouse listens on loopback and the
node's private address, with HTTPS (8443), the native protocol over TLS
(9440), the interserver port over HTTPS (9010) and the Keeper's client
and Raft ports (9181, 9234); its certificate is issued from the tenant's
CA at `cluster init` and `cluster join`, separate from the engine's.
The accounts are admitted from the nodes' addresses and the address of
each bundle not yet used, by `users.xml`, nowhere else.

**Why.** The ClickHouse user cannot read the engine's TLS directory,
and the two certificates have different lifetimes (ACME renews the
engine's). Admitting by address keeps the accounts closed to the rest
of the network without a second credential; ClickHouse's own
`AUTHENTICATION_FAILED` for a host outside the list was the first
thing the real join taught.

**Else.** Plain ports between nodes on a private network: parts and
passwords in the clear on a network the operator does not always own.
A VPN or mesh as a prerequisite: a thing to operate before the first
replica.

## 5. The join reuses the installer; one token per bundle; a bundle is for one host

**Built.** `cluster bundle --for IP --out FILE` on a data node reserves
a join in the membership (the token's hash, the address, a Keeper id,
a day's expiry), admits the address in `users.xml` at once and writes a
root-only file with the membership, the master key, the CA, the sealed
passwords, the license and the engine version (*superseded in 1.9.0: a
1.9 node writes the license empty and a 1.9 joiner ignores it*). `cluster join --bundle
FILE` on a fresh host puts the keys and the membership in place and
runs the ordinary installer with the cluster's passwords, `cluster.xml`
before ClickHouse starts and no admin or default inputs; its Keeper is
added to the quorum with `reconfig add`, its tables are created as
replicas from a data node's own `CREATE` statements, the state table is
waited for and the node records itself. A stopped join is run again
with the same bundle.

**Why.** What `install` checks, writes and restarts, the join checks,
writes and restarts; a second installer would be the first one with
three differences and twice the bugs. The address in the bundle is
what lets the data nodes admit the host before it is a node, and a
token used once and dead in a day is a secret an operator can carry
on a USB stick.

**Else.** A join over the API with the admin's password: the admin's
password on a host that has nothing yet, and a port to open before
the node exists.

## 6. The witness records itself through a data node

**Built.** `cluster join --witness` installs the ClickHouse binary and
a standalone Keeper under `logline-keeper.service`, nothing else, and
writes its membership entry through a data node's ClickHouse over TLS,
as an engine would.

**Why.** Three Keepers are the smallest quorum that survives one host,
and a witness is the smallest third host: no engine, no store, no
tables. One membership, one place it is written.

**Else.** Two Keepers with the engine deciding ties: a split-brain
design of its own. Three full nodes: a third host's disk for a vote.

## 7. Local writes, asynchronous replication

**Built.** Vector on a data node writes to its own replica;
`ReplicatedMergeTree` makes either replica a writer and drops a block
inserted twice. The twin fetches the parts, usually within a second.
`insert_quorum` is not set.

**Why.** An event Vector has acknowledged is in its disk buffer or in
the local replica's parts; a host that dies keeps its parts and
replicates them on return. `insert_quorum` would refuse inserts while
a replica is down, which is the moment a log platform must keep
taking data.

**Else.** Quorum writes: no data at risk on a destroyed disk, at the
cost of ingestion stopping whenever a node is down.

## 8. Lookup tables stay per node

**Built.** Each engine builds its `lookup_<name>` tables from the CSV
documents in the shared store, as on one host.

**Why.** Replicating them would make every `EXCHANGE` a Keeper
transaction for a few thousand rows and bind the replica paths of
tables that are dropped and recreated on every push.

## 9. A leader lease, and the singletons on the leader

**Built.** `cluster/leader.json` in the state store, renewed every ten
seconds and taken over after thirty; `Lease.Held` gates the retention
reconciler's `ALTER`s (applied at once when an engine takes the
lease), the saved-search scheduler's ticks, the push to the
configuration mirror and the nightly backup (`backup --scheduled` on
another node finds the leader and exits). Every engine still commits
the shared configuration into its own history.

**Why.** Four things must run once per tenant; one lease and one log
line when it moves is less to watch than four locks. A lease in the
store needs no new service.

**Else.** Leader election in Keeper: a second client of Keeper in the
engine for what the store already does.

## 10. A search binds to one replica, the local one first

**Built.** `cluster.Picker` probes every data node's replica every five
seconds (over HTTPS with the cluster's CA for the others) for whether
it answers, is read-only and how far behind it is. A search binds to
the engine's own replica while it is fit (answering, writable, no more
than thirty seconds behind), else to the fittest other data node,
round-robin among equals, and with none fit to its own, so the error
is ClickHouse's own; its subsearches, timeline, progress and kill
follow the binding.

**Why.** A healthy node searches as one host does and the network
carries no result sets; the other node is for when the local replica
is down, read-only or behind. Reading both at once would be a
`Distributed` table, which is step two's shape for shards, not a
replica's.

## 11. A restore on a replica moves partitions; the cluster's files are never restored

**Built.** On a data node the restored table is created as a replica
of its own and the live table takes its partitions with `REPLACE
PARTITION ... FROM`, which the twin follows; what was replaced is kept
on that node in a plain `events_pre_restore`. A cluster node's backup
restores onto a single host into a plain table
(`allow_different_table_def`). `cluster.json`, the join marker,
`cluster.xml` and ClickHouse's certificate stay the host's, and
`config.xml` and `users.xml` are rewritten for the host afterwards.

**Why.** Exchanging tables would give the node a table whose Keeper
path its twin does not share. A backup's cluster files describe the
node it was taken on, not the host it lands on.

## 12. The Cluster page reads what the node knows

**Built.** `GET /api/cluster` and the Cluster page beside Health: the
membership from `cluster.json`, each Keeper's `mntr` answer, the
replicas as the picker sees them, the replicated tables from
`system.replicas`, the lease holder and this node's last backup. The
page appears only on a cluster node (`/api/health` says so).

**Why.** Nothing is asked of the other engines, so the page works
with one node up; the Keepers and ClickHouse are what a cluster
already answers for. A single host never sees a page about a cluster
it is not in.

## 13. Vector follows the apply, node by node

**Built.** An apply on any engine records the versions of the inputs
and sourcetypes documents it rendered (`vector/applied.json` in the
store); every other engine checks the record every ten seconds and,
when it names the current documents and its own `vector.yaml` or
`secrets.json` differ from them, renders and applies the same documents
to its own Vector, validated as the apply was. Documents saved and not
applied stay pending everywhere.

**Why.** The inputs are shared, but Vector reads a file on each node,
and the HEC tokens in it are unsealed with the master key each node
holds; the first real join showed a node whose Vector ran the
installer's self-logging inputs alone. Following the apply rather than
the documents keeps the one-host rule, that saving is not applying, on
a cluster; a record in the store is the same channel the membership
uses.

**Else.** Apply on every node from the admin's request, over the
network: a second API between engines, and a node that is down misses
it. Follow the documents as they change: a saved, unapplied input would
go live on the nodes the admin was not looking at.

## Not in step one

Removing a node, changing a node's address, more than one shard
(#129), a shared address for clients (a node whose own ClickHouse is
down searches on the other node but cannot sign anyone in), and
`insert_quorum`.
