# State writes as a compare-and-swap: decisions for review (#338)

Written with the pull request that builds
#338, the follow-up
of the alert inbox (#332). Rows D338-n are indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md); the store is
described in [STORE.md](../STORE.md) and the inbox in
[INBOX.md](../INBOX.md).

**The problem.** Items and cases are state-store documents written at the
version they were read (D332-1). The ClickHouse backend checked that
version with a `SELECT` and then inserted the new row: two statements,
with nothing between them. On a cluster each engine reads its own replica
of `logline_meta.documents`, which may not have another engine's write
yet, so an engine could find its stale version still "current" and write
on top of it; the newer row by clock then won and the other change was
gone. Tried on the lab cluster (2026-11-17): three changes to one item
from three nodes in the same instant kept one. The same window exists on
one server with two engines (`STATELESS-ENGINE.md`, "Limits, stated"),
narrower: the instant between the check and the insert.

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Every write of the ClickHouse backend is a compare-and-swap on the row it replaces, through ClickHouse's insert deduplication | the insert carries `insert_deduplication_token = <name>@v<version>` (`@d<version>` for a removed document, `@none` for a name never written), `async_insert = 0`, `insert_deduplicate = 1`; ClickHouse commits one block per token, in Keeper on a replicated table (every replica shares it) and in the table's own window on one server; the writer reads its row back (name, version and bytes) to know whether it landed; a write that did not is `ErrConflict` | built; the read-back replaced by the newest row's lineage in #420 (section 5): a merge could drop a landed row before it was read back |
| 2 | A write that lost waits for the winner before it answers | up to 3 s, until its replica holds a row newer than the one it tried to replace; the store's cached version and bytes for the name are dropped, so the caller's next read is the winner's; an unconditional write (`Any`) or a removal starts over on top of the winner (50 times at most) | built |
| 3 | The one-server table gets a deduplication window | `non_replicated_deduplication_window = 10000` in the plain table's DDL, and an `ALTER TABLE ... MODIFY SETTING` at start for a table made before; a replicated table keeps ClickHouse's (`replicated_deduplication_window`, 10,000 blocks and an hour on the pinned 26.8) | built |
| 4 | The inbox's changes start over after a short random pause | items, cases and the number sequence try 20 times, pausing a random part of 10 ms times the try (100 ms at most) between, so several engines' changes to one item land one after the other | built |

## 1. Why the deduplication token

The issue weighed three ways.

- **Quorum inserts and sequential-consistency reads** (`insert_quorum`,
  `select_sequential_consistency`) make the check read every write a
  quorum acknowledged, but the check and the insert stay two statements:
  two engines can still both pass in the same instant. Every write would
  also wait for a quorum of the table's replicas, which on the lab
  cluster (two shards of two, an ingest node: five replicas of the state
  table) is three of them, and a write would fail while two nodes are
  down.
- **Forwarding item and case changes to the leader**, which applies them
  one at a time, needs a forwarding path (an engine-to-engine API with
  its own authentication), a request in flight when the lease moves, and
  a leader that is reachable from the engine-only nodes; and the leader's
  own check would still read its replica, so two leaders in the handover
  could still lose one.
- **An append-only log of changes folded on read** never loses a change,
  but every reader of an item (the list, the metrics, the CLI, the
  backups, the configuration history's export) would fold, and the log
  would need compaction.

The token is a fourth way that the store already has under it: a
replicated `MergeTree` keeps each inserted block's id in Keeper and
commits a block whose id is there already as nothing, atomically, across
every replica; `insert_deduplication_token` makes the id ours. With the
row being replaced as the token, "write on top of version V" can happen
once, cluster-wide, whichever replica the writer is on and however far
behind it is. It is a real compare-and-swap, not a narrower window, and
it fixes every versioned collection at once: the inbox's items, cases and
sequence, the accounts and tokens, the membership and the leader lease.

**Cost on a two-shard cluster.** A write was two statements (the check,
the insert) and is three: the check, the insert, and a read of its own row
by primary key on the local replica, a few milliseconds (since #420 a read
of the name's newest row, as the check is). The Keeper round
trip was already part of every insert into a replicated table. Nothing
waits for other replicas, so a write works while any node but a Keeper
quorum is down, as before. A write that loses costs up to 3 s of polling
its replica (normally under a second, the replication delay), then the
caller's retry.

**Bounds.** Keeper remembers a token for the last 10,000 inserts into
the state table and for an hour. A replica more than an hour (or ten
thousand state writes) behind the write it missed could still write on
top of a version that was replaced; such a replica is already a warning
in `doctor`'s `cluster replica documents` check (over 60 s behind), and
the engine on it is serving state that old. Two writers that pick the same version
(clocks are coarse on some systems) were told apart by their bytes; since
#420 each write has a random id of its own.

## 2. Why wait for the winner

Before #338 a write that found the document changed answered
`ErrConflict` at once, and the caller's next read could come from the
store's cache, which the poll refreshes every two seconds: a retry loop
of eight tries could spend all eight on the same stale bytes. The lost
write now records what its replica holds and drops the cache, so the next
read asks the table, and it waits until the replica has the winning row
(the lab's replicas fetch within a second), so that read is not stale
too.

## 4. Why a pause in the inbox

Without one, several engines changing one item in the same instant each
retry at once, collide again, and a busy one runs out of tries ("the item
kept changing while this change was made; try again", `ErrBusy`). A
random pause that grows with each try spreads them out; with three
engines making four changes each to one item and one case at the same
instant, every change landed.

## Tested

- `internal/state/cas_integration_test.go`: three engines writing on top
  of one version in the same instant, twenty rounds, exactly one lands;
  three engines adding fifteen times each to one document, every addition
  kept; an engine on a replica whose fetches are stopped
  (`SYSTEM STOP FETCHES`) writes on top of a version another replica
  replaced, is refused, and its change lands once the replica catches up.
  Each runs on one server (three engines over `LOGLINE_CH_DSN`) and on a
  cluster of three ClickHouse replicas with a three-node Keeper
  (`LOGLINE_CH_REPLICAS`), and each failed on the code before #338
  (16 and 15 of 45 additions kept; the stale write accepted).
- `internal/inbox/cluster_integration_test.go`: one inbox per replica,
  four tag changes to one item and four notes on one case from each of
  the three at the same instant: before, 6 of 12 tags and 5 of 12 notes
  kept; after, all.

## 5. A write kept twice (#420)

#420: the test of
three engines adding fifteen times each kept 46 additions in a CI run,
one of them twice. Rows D420-n in
[docs/review/DECISIONS.md](../review/DECISIONS.md).

**The cause.** ClickHouse answers an insert it dropped for a repeated
token as done, the same answer as one it committed (`written_rows` is 1
for both on 26.8), so the writer read its own row back to know which.
The table is a `ReplacingMergeTree`: a merge keeps only the newest row of
a name. Between a write's insert and its read-back, another engine could
read the new row and write on top of it, and a background merge (every
write is a part, so merges are frequent) could drop the row before it
was read back. The write had been kept, the read-back found nothing, and
the answer was `ErrConflict`: the caller read the document again, which
already held its change, and made the change once more. Reproduced on
ClickHouse 26.8 by stepping in after a committed insert (another
engine's write on top, then `OPTIMIZE ... FINAL`): `a,a,b,a` where
`a,a,b` was made. A write without a version (`Any`) or a removal that
was told it lost started over on top of the winner, and its bytes
replaced the other engine's later change, which was gone. An insert
whose answer never arrived (a timeout, a cut connection) was an error
even when it had been committed.

**The answer: a lineage in every row.** Each write has a random id and a
mark, `<row it replaces>=<id>` (`v<version>`, `d<version>` for a removed
document, `none`), and its row carries its own mark first and then those
of the rows before it, 32 at most, in a new column `lineage`. Whatever
merges drop, the newest row names the write that replaced each of the
last 31 versions. After its insert a write reads the newest row: its own
mark after the row it replaced is "kept"; another write's mark there is
"lost" (`ErrConflict`, as before); no mark while the newest row is still
the one it replaced is "lost, the winner not on this replica yet" (an
insert that was answered is on the replica it was sent to).

**An insert without an answer** is sent again as it was, same token and
same mark, up to three times 200 ms apart: ClickHouse commits one insert
per token whichever arrives first, so a resend can never make a second
row, and the lineage then tells kept or lost. It is the resend ClickHouse
itself advises for an insert of unknown outcome.

**When it cannot be told.** More than 31 writes on top of this one
before it looked (milliseconds), or a row written by an engine from
before #420 on top (during a rolling upgrade): the write then looks for
its own row by version and mark, which tells while no merge has dropped
it, and otherwise answers an error saying that whether the write was
kept is not known. Never a conflict: the caller of a conflict makes its
change again.

**The column** is added at start to a table made before (`ALTER TABLE
... ADD COLUMN IF NOT EXISTS ... AFTER data`). On a cluster the ALTER
reaches every replica through Keeper; engines that start at once are
refused (`CANNOT_ASSIGN_ALTER`) while another's ALTER is under way, so
each waits, up to ten seconds, until its replica has the column. An
older engine names the columns it writes and reads, so it works on the
table after the ALTER (its rows have no lineage) and a downgrade needs
nothing. A row grows by up to about 1.2 KB of marks before compression;
once merged the table keeps only the newest row of a name.

**Tested.** `internal/state/cas_test.go`, on the in-memory table: a
write kept when another write and a merge come between its insert and
its look (a versioned one, and an `Any` one whose stale bytes replaced
the other write before); an insert committed whose answer is lost; an
insert dropped whose answer is lost (a conflict, and the change lands
once on top of the winner); a dropped insert is a conflict; forty writes
on top and a merge give an error, not a conflict. All but the dropped
insert failed on the code before. `internal/state/cas_integration_test.go`
adds the first two against ClickHouse through a proxy that acts after
the insert has committed, and a 1.5.0 table that gets the column; with
the tests above they ran on ClickHouse 26.8.34.13, on one server and on
two replicas with one Keeper, several times each, and two replicas
opening a 1.5.0 replicated table at once both started.
