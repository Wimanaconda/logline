# Upgrading a cluster: decisions for review (#234, step 3)

Written for the owner before 1.2.0. [CLUSTER.md](../CLUSTER.md) did not
say how a cluster is upgraded; this is the design, and the section
"Upgrading a cluster" there is the procedure it leads to. Rows D234-n
are indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md).

**Nothing here has been run.** It is read from the code on `main` at
`9b6cb47` and reasoned from how the cluster is built. The lab cluster
(two shards and an ingest node) is where it is tried; the steps are in
[docs/review/TESTS.md](../review/TESTS.md) and the pull request.

No 1.1.0 host is a cluster, so 1.2.0 itself needs none of this. The
first cluster upgrade is 1.2.0 to 1.2.1, which is why the procedure has
to exist before 1.2.1.

## What the code does today

`logline upgrade` knows nothing of the cluster
(`internal/install/upgrade.go` has no mention of it). On each kind of
node it does this, as read from the code:

| Node | What `logline upgrade` does today |
|---|---|
| Data node | the single-host upgrade: the compatibility check, a pre-upgrade backup with this node's replica of the events table, the install steps with the node's recorded choices (the cluster's listen hosts and networks are kept, `install.go` reads `cluster.json`), the schema step, the restarts, doctor. It does not look at the other nodes |
| Ingest node | the same; the schema step finds a Distributed table and plans nothing |
| Witness | refuses: "no install found". A witness has no `install.json`, which is what `upgrade` takes for an install. There is no command that moves a witness |

Three more facts the design rests on:

- **The schema step replicates.** `ALTER TABLE ... ADD INDEX` and
  `MATERIALIZE INDEX` on a replicated table go through Keeper to every
  replica of the shard. The first data node of a shard to upgrade
  changes the table for its twin, which still runs the old engine. It is
  not `ON CLUSTER`, so each shard gets it from its own first node.
- **No node knows another's version.** The membership has no version in
  it, and `cluster status` shows none. The join bundle carries the
  engine version, and nothing reads it afterwards.
- **A stopping engine does not hand over the lease.** `Lease.Release`
  exists and nothing calls it; a leader that stops is replaced when its
  lease has gone thirty seconds without a renewal.

## Summary

| # | Decision | Proposed | Status |
|---|---|---|---|
| D234-1 | Rolling, one node at a time | never more than one Keeper vote down at once, never both replicas of a shard | proposed |
| D234-2 | The order | witness, then data nodes with the leader last, then ingest nodes | run on the lab 2026-11-15, held: a quorum of one 26.8 and two 26.3 Keepers carried both data nodes' upgrades (CLUSTER.md, "Tried on the test containers: an upgrade") |
| D234-3 | What must not change while versions are mixed | the configuration is frozen; searches and ingestion go on | proposed |
| D234-4 | How far apart versions may be | two versions at most in a cluster, one minor apart | agreed (owner, 2026-11-15); written into VERSIONING.md, "Upgrades" |
| D234-5 | The cluster records each node's version | a document per node in the state store, shown by `cluster status` and doctor | agreed (owner, 2026-11-15); built 2026-11-16 (#295) |
| D234-6 | What `upgrade` refuses on a cluster node | six refusals, each with the reason and the way round | agreed (owner, 2026-11-15); built 2026-11-16 (#295) |
| D234-7 | The witness | `upgrade` learns the witness: the Keeper's binary and unit, after checking the other votes | answered (owner, 2026-11-15): (a); built 2026-11-16 (#295) |
| D234-8 | The pre-upgrade backup | one per shard, taken by the first node of the shard to upgrade | agreed (owner, 2026-11-15); built 2026-11-16 (#295) |
| D234-9 | Rolling back | node by node in reverse order; the schema is not rolled back | proposed |
| D234-10 | 1.2.0 ships with the hand procedure | the CLUSTER.md section, with the refusals as checks the operator makes | answered (owner, 2026-11-15): the owner runs the lab steps before the tag; the section ships unmarked if the run follows it as written, marked "not yet run" otherwise |

## 1. Rolling, one node at a time

A cluster is there so that one host can be down. An upgrade takes each
node down for the seconds its services restart, so it is done one node
at a time, and the next node waits until the last one is whole again:
its replica answering, writable and not behind, every Keeper vote
present, doctor without a failure.

Two limits follow. With a majority of the Keeper votes down the rest
have no quorum and every replica is read-only. Both replicas of a shard down stops
that shard's events and fails every search. The procedure never does
either, and D234-6 has `upgrade` refuse to.

The alternative is to stop the cluster and upgrade every node together.
It needs no rule about mixed versions, and it is an outage of minutes
for every sender and user. It stays available as the way out of a
cluster that is in a bad state: stop every engine and Vector, upgrade
each node, start them.

## 2. The order

**The witness first.** It runs a Keeper and nothing else. When a release
moves the pinned ClickHouse, the Keeper on the witness moves with it,
and a coordination service is safer ahead of its clients than behind
them: a newer server may ask Keeper for something an older Keeper does
not have. The data nodes' own Keepers are in their ClickHouse and move
with it, so they cannot go first; the witness can. When the pin does not
move (1.2.0, and most patch releases) the witness's Keeper does not
change and this step is only the `logline` binary there.

This is the part that most **needs the lab**: Keepers of two ClickHouse
versions in one quorum for the length of an upgrade. ClickHouse upgrades
that way by design, one server at a time, but it has not been run here,
and cannot be until a pin moves. The test for it uses an older pinned
ClickHouse on purpose (TESTS.md).

**Data nodes next, the leader last.** Per shard, one replica at a time.
Among the data nodes, the one whose engine holds the leader lease goes
last, for two reasons:

- The things that run once per tenant (the retention `ALTER`s, the
  schedules and alerts, the mirror push, the nightly backup) then run on
  the old version until the last data node, and move to the new version
  once. With the leader first, the lease falls to an old engine while
  the leader restarts and can come back: old, new, old, new.
- Each restart of the leader is thirty seconds without a leader, and a
  schedule due in them runs late (once, when the next leader takes the
  lease). Last means that happens once.

With shards the order within "data nodes" is by replica, not by shard:
one replica of every shard, then the other of every shard, so that for
the whole upgrade each shard has one node of each version at most once.
The leader's node is in the last pass.

**Ingest nodes last.** They hold no events and their events table is the
Distributed table over the shards. If a release adds a column to the
events table, the shards have it first and an ingest node that does not
send it yet is filled with the default; the other way round, an ingest
node sending a column the shards lack fails every insert. Take each out
of the load balancer first: its Vector buffers nothing for senders that
cannot reach it.

## 3. What must not change while versions are mixed

Every engine reads and writes the same state store. A document written
by the new version can carry fields the old version does not know. The
old version reads it without them, and when it writes the document back
(any save of that object from a session on the old engine) the new
fields are gone. Two versions that both write are therefore not safe,
whatever the documents are.

So while the versions are mixed **the configuration is frozen**: no
changes to inputs, sourcetypes, users, roles, dashboards, saved
searches, lookups, retention, the settings, and no `cluster bundle`,
`join`, `add-shard`, `rebalance`, `storage` change or `restore`. What
goes on as before: ingestion on every node that is up, searches, the
schedules and alerts on the leader, the nightly backup.

The freeze is a rule for the operator in the procedure. D234-6 makes the
cluster's own commands refuse; making every engine refuse writes from
the UI and the API while an upgrade is recorded is possible with D234-5
and is left as a later step, since it needs a banner and an API answer
of its own.

Searches in a mixed cluster: each engine plans with its own version and
sends the SQL to a replica. When the pinned ClickHouse moved, a new
engine whose own replica is unfit binds a search to an old ClickHouse
(CLUSTER.md, "Searches"), and SQL that uses something only the new
server has fails there. That is a failed search with ClickHouse's own
error, in a window the procedure keeps short. Across shards the node
that starts a search sends each shard its part, and the same holds.

## 4. How far apart versions may be

A cluster holds at most two versions at once, the one it is leaving and
the one it is going to, and they are at most one minor release apart
(1.2.x to 1.3.x, any patch to any later patch within a minor). A host
alone may jump from any 1.x to any later 1.x (VERSIONING.md); a cluster
goes through each minor, because "works mixed" can only be tested
between neighbours. An upgrade to a third version waits until the
cluster is whole on the second.

This is a narrowing of what VERSIONING.md promises for one host, so it
is said there too, under "Upgrades", when this is agreed.

*Agreed by the owner (2026-11-15) and written into VERSIONING.md,
"Upgrades", in this pull request, so it is in the promise from the
first release that has clusters.*

## 5. The cluster records each node's version

To refuse the wrong order, a node has to know the others' versions. Each
engine, at start and every minute, writes `cluster/nodes/<name>.json` to
the state store: the engine, ClickHouse and Vector versions, and the
time. `logline upgrade` writes it for a witness, which has no engine
(through a data node's ClickHouse, as the witness records itself in the
membership). `cluster status`, the Cluster page and doctor show the
versions, and doctor warns while they differ (`cluster versions`: "two
versions: an upgrade is under way, or was left unfinished").

A second document, `cluster/upgrade.json`, is written by the first
`upgrade` of a round: the version the cluster is going to, who started
it and when, each node as it finishes, and for each shard the
pre-upgrade backup (D234-8). It is removed when every node is on the
target. It is what tells a later `upgrade` that a round to another
version is unfinished, and what the freeze of D234-3 would read.

A document per node rather than a field in the membership: the
membership's version is what every reconciler watches, and a minute
tick must not make every node render its configuration again.

## 6. What `upgrade` refuses on a cluster node

`upgrade --check` reports each of these and `upgrade` stops at the
first. Each names what to do instead; `--force` passes the ones marked,
as it passes a downgrade today.

| Refusal | Why | Way round |
|---|---|---|
| A data node is unfit (its replica does not answer, is read-only, or is behind), or a Keeper vote is missing | this node's restart would take the shard or the quorum below what survives a failure | wait, or fix that node; `cluster status` |
| This node's shard has no other fit replica | the shard would stop | the same |
| Another node is on a version that is neither this cluster's current one nor the target (a round to another version is unfinished) | D234-4 | finish that round first |
| The target is more than one minor past the oldest node | D234-4 | upgrade through the minor between |
| Out of order: a data node while the witness is older than the target; the leader while another data node is older; an ingest node while a data node is older | D234-2 | the node it names first; `--force` when that node is gone for good |
| A join is reserved and unused, a rebalance or `add-shard` is running | the membership is about to change under the upgrade | finish or cancel it (`cluster status` lists them) |

Not refused, only said: a skip-index build still running from the node
before (it replicates and resumes across a restart).

`upgrade --rollback` on a cluster node is refused when it would leave
three versions, and otherwise allowed in reverse order (D234-9).

## 7. Answered: the witness

Today a witness cannot be upgraded by any command. For 1.2.0 that does
not matter: no witness exists yet. From the first release that moves the
pinned ClickHouse it does: the witness's Keeper stays behind for ever.

- **Teach `upgrade` the witness** (proposed). It recognizes a witness by
  `/etc/logline/keeper/keeper.xml` and no `install.json`; checks that
  every other Keeper answers and is in the quorum (the probe
  `cluster status` already uses); keeps the previous binary; downloads
  and extracts the pinned ClickHouse; rewrites the Keeper's unit;
  restarts `logline-keeper.service`; waits for the Keeper to rejoin;
  records its version (D234-5). No backup: a witness holds nothing but
  the Raft log, which the other Keepers also hold.
- **Document the hand procedure**: stop the unit, replace the binary
  from the release's ClickHouse tarball, start it. Short, and it leaves
  the checksum check and the rollback copy to the operator.

Recommended: the first, before 1.2.1. It is small next to the rest of
D234-6, and a witness left behind is the kind of thing nobody notices
until a Keeper refuses a newer server.

*Answered by the owner (2026-11-15): (a). `upgrade` learns the witness
before 1.2.1, as its own pull request.*

## 8. The pre-upgrade backup

On one host the pre-upgrade backup is the way back from a bad upgrade,
events included. On a cluster every data node taking its own copy of
the events table is the table copied once per replica, for nothing: the
replicas hold the same parts. But a replica is not a backup of the
thing an upgrade can break: a schema change replicates, so a bad one is
on both.

So: one events backup per shard, taken by the first node of that shard
to upgrade and recorded in `cluster/upgrade.json`; the shard's other
node backs up its files (`/etc/logline`, the engine's directory) and
skips the table, saying whose backup covers it. The state store is one
replicated table at one path for the whole cluster; the first data node
of the round backs it up.

Until that is built, each node takes its own, which is correct and
costs disk; `--no-backup` on a shard's second node is the operator's
way to skip it, and the procedure says when that is safe.

## 9. Rolling back

`upgrade --rollback` is per node, as it is on one host: the previous
engine binary, the previous ClickHouse and Vector when they moved, that
binary's own install. On a cluster it runs in the reverse order of the
upgrade (ingest nodes, then data nodes starting with the last one
upgraded, the witness last), one node at a time under the same checks.

What it does not undo is what replicated: the events table's indexes
and codecs stay as the upgrade left them, on every replica, as on one
host. An older engine does not use an index it does not know and is not
harmed by it. Documents the new version wrote stay too; that is the
reason for the freeze. When the data of before is needed, the shard's
pre-upgrade backup is restored on one of its nodes
([BACKUP.md](../BACKUP.md), "On a cluster").

A rollback after the configuration was changed on the new version is
not promised to keep those changes.

## 10. Answered: what 1.2.0 ships with

The refusals and the version record (D234-5, 6, 7, 8) are code that
does not exist. The choice for 1.2.0:

- **Ship the procedure as a section of CLUSTER.md**, with every refusal
  written as a check the operator makes by hand (`cluster status`,
  `doctor`), and say in the notes that `upgrade` does not yet check a
  cluster and that a witness has no upgrade command. Build D234-5 to 8
  before 1.2.1. (Proposed; it is what this pull request holds.)
- **Hold the section back** until the lab has run it, and say in the
  notes only that upgrading a cluster is documented with 1.2.1.

The first is recommended once the lab run has gone through the section
as written; the section is marked as not yet run until then, since its
wording is public when the site syncs.

*Answered by the owner (2026-11-15): the owner's side runs the TESTS.md
steps on the lab before the tag, joining a witness first and using a
branch pinned to an older ClickHouse for step 4. If the run follows the
section as written, it ships with 1.2.0 without the "not yet run" mark;
if the run cannot happen in time, it ships with the mark. D234-5, 6 and 8
are agreed and are built before 1.2.1, each as its own pull request.*

*Run on 2026-11-15: the section held as written and ships unmarked. The
run added to it what a one-replica shard, a leader back within its
lease, an ingest node still receiving, and a mixed ClickHouse pin do;
and it found that a witness's `cluster.json` and `keeper.xml` are never
rewritten after later joins, which D234-7's `upgrade` for the witness
has to allow for (read the membership from a data node, not the file).*

*Fixed on 2026-11-16 (#271): the data nodes' reconcilers keep a copy of
the membership in Keeper and the witness's `cluster witness-sync`, run
by a timer, brings its two files to it, so a witness's file is current
to the minute; `upgrade` on a witness can read the membership from its
own Keeper the same way.*

*Built on 2026-11-16 (#295): D234-5 to D234-8, as CLUSTER.md's
"Upgrading a cluster" now describes them. What the building decided
beyond these pages: the witness's record goes into its own Keeper
(`/logline/nodes/<name>`, written by `upgrade` with keeper-client), the
data nodes' engines copy it into the state store every minute and the
upgrade's checks read both, so the first round after 1.2.0 sees the
witness's record before any engine runs 1.3.0; a node without a record
counts as behind, which puts an un-upgraded 1.2.0 cluster in the
procedure's order by itself; `--force` passes the order and a shard with
one replica (the alternative was no upgrade for such a shard short of
stopping the cluster), not the other refusals; the state store needs no
backup of its own, since every node's files backup already carries a
copy of it (`mirrorState`); the freeze of D234-3 on the engines' writes
is still a rule for the operator.*

*The ingest node's loss was traced on 2026-11-16 (#270) to the
installer's Vector render, which named `events` on a node where that is
the Distributed table, so the batches of the restart's window went to
the shards asynchronously and were refused; fixed by one rule for every
writer of the configuration (`install.EventsTable`), and the restart
under load loses nothing since (CLUSTER.md, "Tried on the test
containers: an ingest node's restart").*
