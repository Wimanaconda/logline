# Removing a shard, cancelling a bundle, the witness from the page: decisions for review (#327, #328, #330)

Written with the pull request that builds three follow-ups of the
cluster's node actions (#318, PR #329) and of the upgrade from the
Cluster page (#305, PR #331):
#327 (remove a whole
shard), #328 (cancel
a join bundle that was not used) and
#330 (upgrade the
witness from the Cluster page). The procedures for the operator are in
[CLUSTER.md](../CLUSTER.md), "Removing a shard", "Cancelling a join
bundle" and "Upgrading the witness from the page". Rows D327-n, D328-n
and D330-n are indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md).

All three follow the node actions' pattern (D318-5): a preview worked
out on the spot, refusals with what to do first, a confirm that names
what changes, then a job on the node the page is signed in to whose
numbered steps show as a bar, audited and committed to the configuration
history; the same plan from a shell with `--dry-run`, `--json` and
`--yes`.

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| D327-1 | A shard leaves in phases recorded in the membership | `retiring` in `cluster/membership.json`: out of the routing (weight 0), its events moved, then `emptied` (out of `cluster.xml`), then its nodes removed one by one; a run that stopped goes on from the phase it reached | built |
| D327-2 | Shard numbers are identities and a removed one leaves a gap | the `{shard}` macro and the replica path keep their numbers; `remote_servers` lists the shards in order, and `_shard_num` (a place) is mapped to the membership's number wherever it is read | built |
| D327-3 | No insert reaches the leaving shard while it is read | `<weight>0</weight>` on its `<shard>` while its events move; ClickHouse gives a shard as many hash slots as its weight, so the hash already picks among the shards that stay, as it will once the shard is gone | built |
| D327-4 | The events move as a rebalance moves them | host by host with the rebalance's journal: copied through `events_all`, counted on the new shard, deleted on the old; then the shard counted empty, in up to three passes | built |
| D327-5 | The preview says where every host goes and refuses what the others cannot hold | each host's rows, text and target from its `cityHash64`; per target shard the rows and an estimate on disk; per node the free space on the hot volume; refused when the estimate times 1.5 would leave under 10% free, warned under 20%; a time estimate | built |
| D328-1 | Cancelling a bundle is a change like the others | `cluster bundle --cancel ADDRESS` and Cancel beside each bundle: the join out of the membership (its Keeper id and shard free again, its token void), then every node checked until none admits the address | built |
| D328-2 | The node that made a bundle deletes it once its join is no longer waiting | `cluster bundle` records the file it wrote (`/var/lib/logline/cluster-bundles/`, root's) and the join names it (`file`); at the next membership that node applies once the bundle is used (a node has its address), cancelled (marked in the membership as such until it would have expired) or expired, `logline cluster bundle-sweep` deletes it in a unit of its own (the helper cannot see root's home), only while the file still holds that bundle's token | built |
| D328-3 | The bundles waiting are in the configuration history | `cluster.json` in the history lists them without their tokens' hashes, so a bundle made, used or cancelled is a commit | built |
| D330-1 | The witness's request travels through its Keeper | the page's node relays it (`logline cluster witness-upgrade` through its helper) to `/logline/witness/<name>/request`; the witness's minute timer takes it and runs it in a unit of its own, writing `/logline/witness/<name>/status` | built |
| D330-2 | The release comes from the node whose page asked | that node stages it (fetched with its own license, or uploaded) and offers it from its own ClickHouse: a table and a one-time, read-only account that only the witness's address may use, on that table alone, named in `/logline/witness/<name>/transfer`; dropped once the witness has it | built |
| D330-3 | The witness checks the release as every node does | the signed manifest's signature and the binary's SHA-256 with the keys its own binary trusts, then staged in `/var/lib/logline/upgrades/<version>/`; nothing depends on the transport | built |
| D330-4 | The witness's own gates are the node's | its upgrade follows a check of the same version and force that passed on it within the hour; its rollback runs after its own check; a request older than 15 minutes is marked expired; the page's order and one node at a time hold; the witness's timer keeps its version record in Keeper, so one that joined on 1.4.0 has one before its first upgrade | built |
| D330-5 | A witness before 1.4.0 keeps its shell steps | the page refuses a witness whose version record is older than 1.4.0 or missing, with the two commands; a mixed-architecture witness is refused by the relay with the same words | built |

## D327: removing a shard

**Why phases in the membership.** Moving a shard's events takes as long
as its size, and any step can stop: a node restarting, a disk filling,
an operator's Ctrl-C. Every node must agree on what the shard is meanwhile
(routed to or not, listed or not), so the state lives where every node's
reconciler reads it, the membership, as the drain's mark does (D318-2).
`retiring: [{shard, started, by, emptied}]` is written first; the removal
run again on any node reads it and goes on from where it stopped: the
weight, the moves (the journal tells it which host was half moved), the
count, the listing, the nodes. A removal record is dropped with the
shard's last node.

**Why a gap rather than renumbering (D327-2).** A shard's number is in
two places that cannot move together: the `{shard}` macro, which names
the events table's path in Keeper (`/clickhouse/tables/<shard>/logline/events`)
and so its replicas, and the Distributed table's routing, which numbers
shards by their place in `remote_servers`. Renumbering shard 3 to 2 would
mean re-creating shard 3's tables under another path, replicating every
part again. So the number stays an identity and a removed one leaves a
gap; `remote_servers` lists the shards in ascending order with no gap
(places 1, 2, ...), and the two readers of `_shard_num` (the rebalance and
the removal's counts) map a place to its number. `NextShard` stays one past
the highest in use, so the number of a removed highest shard can come back;
its Keeper path is gone with its last replica (`SYSTEM DROP REPLICA` of the
last one removes the table's path), and its last backup's record is removed
from the store, so a new shard of that number starts clean.

Also possible: renumbering by re-creating the higher shards' tables (a full
copy of every shard above the removed one); refusing any shard but the
highest (an operator retires the oldest hardware, which is usually shard 1).

**Why weight 0 (D327-3).** While the events move, the shard must take no
new insert, and searches must still read it, or they would miss what has
not moved yet. Dropping it from `remote_servers` stops both; draining all of
its nodes (D318-2) is refused for the last replica, and a shard whose nodes
are all drained keeps them listed anyway. A weight of 0 does exactly the
first: ClickHouse builds the Distributed table's slots shard by shard, as
many as its weight, so a weight-0 shard has none and the hash
(`cityHash64(host) % slots`) picks among the shards that stay. That is the
routing after the shard is gone, so a host's events land where they will
stay, and the hosts written during the move are where the hash wants them.
The wait after the membership write checks `system.clusters.shard_weight`
on every node that answers and the Distributed queue, and the count at the
end catches an insert that reached the shard before a node had the weight.

**Why the rebalance's move (D327-4).** The rebalance (D129-9) already moves
one host's events from a shard to the one the hash picks, safely: the bound
of `_indextime` it moves up to, the journal written before the copy so a
stopped run knows whether its copy landed, the count on the new shard, the
delete on the old with `mutations_sync = 2`. A shard's removal is that move
for every host on the shard, with the targets taken among the shards that
stay. Between a host's copy and its delete a search may count it twice for a
few seconds; that is the rebalance's too, and the preview says so.

**Why that preview (D327-5).** The issue asks for the hosts with their
events, where the hash puts them, and the time. The hash is ClickHouse's
CityHash64 of the host name, computed by ClickHouse in the preview's query,
so the preview and the move agree. What a target shard takes on disk is
estimated as the leaving shard's bytes on disk in proportion to the rows
(compression differs little between shards of one cluster); new parts land
on the hot volume, and merges write them again soon after, so the room asked
for is that estimate times 1.5, and the plan refuses when it would leave
less than a tenth of the volume free on any replica of a target shard
(every replica holds the whole shard). The time is the rows at 20,000
events a second, the copy, count and delete together, as the test
containers moved them; the preview says it is an estimate.

**Refused**, besides the refusals every change shares (an upgrade round, a
node moving, another shard being removed, a rebalance stopped part-way on
another shard): the only shard; a bundle reserving a place on the shard
(cancel it first, #328); the node the command runs on being on the shard
(its engine runs the move); no replica in step on the shard or on a target
shard; the Keepers' quorum after each of the shard's Keepers goes; the room.

## D328: cancelling a bundle

**What a reservation holds.** A bundle's join (`joins` in the membership)
holds the token's hash, the address the data nodes admit before the host
exists, the Keeper id and the shard it reserves, and the node that made it;
`upgrade` refuses while one waits (D234-6). The cancel removes it with the
membership's version check, as every change does, so a join that consumes
the same token at the same moment either lands first (and the cancel says
there is no bundle) or fails at its last step with "the bundle's token is
not in the membership" (the preview warns that such a host then needs
`logline uninstall` before a new join). Every node's reconciler rewrites
`users.xml` without the address within ten seconds; the cancel waits until
no node that answers still admits it (`system.users.host_ip`).

**Why the node that made it deletes the file (D328-2).** The bundle holds
the master key and the CA key, root's, in root's home on the node that made
it; the page's node may be another node, whose helper cannot reach that
file. That node's helper applies every membership change anyway
(`cluster-apply`), so at that moment it has the bundles it recorded deleted
once they are done with: cancelled (the cancel marks the bundle in the
membership until it would have expired), used (a node has its address), or
expired. Only these positive marks count: a membership that merely lacks the
join may be one the reconciler read before the join was written, which the
first run on the containers showed. The helper runs with `ProtectHome`, so
it cannot see root's home; it starts `logline cluster bundle-sweep` in a
transient unit, as its jobs run. The sweep checks that the file still holds
that bundle's token before it deletes it, so a file someone replaced at the
same path is left. A bundle
made before 1.4.0 has no record and its file is the operator's, as before.
Also possible: deleting the file only on a cancel from that node (a cancel
from the page on another node would leave it), or the cancel reaching the
other node's helper (no channel between helpers exists, by design).

**Why in the history (D328-3).** D318-6 kept the joins out of the history's
`cluster.json` for their tokens' hashes. The hashes stay out; the rest (the
address, what it makes, who made it, until when, the file) is what an
operator asks "who invited this address", so it is in.

## D330: the witness from the page

**Why Keeper (D330-1).** The witness runs a Keeper, `keeper-client` and a
minute timer (`logline-witness-sync`, #271) that reads the membership's copy
from its own Keeper; nothing else of the cluster reaches it, and it reaches
nothing but the Keepers and, at its join, a data node's ClickHouse. A znode
per witness for the request and one for its status are the smallest
transport both sides already use. The relay is the page's node, root through
its helper, because writing Keeper takes `keeper-client` and the release
staged under `/var/lib/logline/upgrades` is root's; the engine that serves
the page starts it as it starts the jobs of its own node's upgrade, and
writes its output to `cluster/upgrades/status/<witness>.json` as for any
node, so the page's flow is the same. The witness's timer takes a request
within a minute and starts `logline cluster witness-run` in a transient unit
of its own, which outlives the binary's swap and the Keeper's restart its
upgrade makes; its status writes go to its own Keeper first and to the
others while that one restarts.

**Why the release from a data node, through its ClickHouse (D330-2).** The
witness has no license, so logline.cloud gives it nothing; the node whose
page asked has the release staged (fetched with its own license, or
uploaded). The release is about 150 MB, which Keeper must not carry (Keeper
holds every znode in memory and in its Raft log, replicated to every
Keeper). So the relay offers it from its own ClickHouse, on the HTTPS port
every node already reaches (8443; the witness recorded itself through it at
its join): a table (`logline_meta.witness_release_<request>`, the manifest
and the binary in 1 MiB rows) and an account made for this request alone,
with a random password, admitted from the witness's address only, read-only,
granted `SELECT` on that table and nothing else. The account's name, its
password and the cluster's CA certificate go into a third znode, which only
the cluster's nodes can read (Keeper's port is firewalled to them, as the
membership's copy is). The witness reads both rows over TLS verified with
that CA, and the relay drops the account, the table and the znode once the
witness has said it has the release, or when the relay ends. The account
lives in ClickHouse's local access storage (the admin account has
`access_management`), on the relay node alone, not in `users.xml`.

Also possible, and why not: a small agent on the witness serving or fetching
files (a new daemon and a new port between nodes, for one file a release);
Keeper in chunks (150 MB through Raft and every Keeper's memory); the relay
asking logline.cloud for a one-minute link and the witness downloading it
(the witness would need the internet and the link's minute would race the
witness's timer); the witness presenting the cluster's license (it would
carry the license to a host that has none, and still need the internet).

*Superseded in 1.9.0 in part: no release download needs a license, so a node fetches the release without one; the relay through ClickHouse stays, since the witness need not reach the internet.*

**Why the same check (D330-3).** Nothing in the transport is trusted: the
witness's own binary verifies the manifest's signature with the keys it
trusts and the binary's SHA-256 against the manifest when it stages it, and
`upgrade --staged` verifies both again before it runs the new binary, as on
every node (D305-2).

**Why the same gates (D330-4).** The helper's rules (D305-7) live in the
helper, which the witness does not run, so the witness's run keeps them
itself: an upgrade refuses unless a check of the same version, with the same
force, passed on this witness within the hour (`witness-check.json` beside
the staged releases); the rollback runs its own check first; a request older
than 15 minutes is marked expired, not run. The page's order (the witness
first) and one node at a time apply unchanged.

**Why the shell steps stay (D330-5).** A witness on 1.3.x takes no request:
its timer does not look for one. The page tells them apart by the witness's
version record, which only `upgrade` used to write; since 1.4.0 the
witness's timer writes it too (when missing, when it names another engine,
and every five minutes), so a witness that joined on 1.4.0 has one. The page refuses it at once, from its
version record, with the two commands to run there with the new binary; a
witness upgraded once that way takes requests from then on. The relay also
refuses a witness of another architecture than the release staged on the
relay, with the same commands and the binary's name for that architecture.

## Tried

On containers of their own (`logline-327-a`, `-c`, `-w`: shard 1, shard 2,
the witness), see [CLUSTER.md](../CLUSTER.md), "Tried on the test
containers: a shard removed, a bundle cancelled, the witness from the page".
The unit tests run each change through the cluster harness (the fake
ClickHouse, Keepers and Raft configuration of the node actions' tests): a
shard's removal end to end and resumed, its refusals (the room among them),
a bundle cancelled from its own node and a file holding another bundle left;
the witness's request, transfer, check and upgrade through an in-memory
Keeper, and the order of the relay's jobs through the helper.
