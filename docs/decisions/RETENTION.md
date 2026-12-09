# Retention per index: decisions for review (#82)

Written for the owner with the pull request that builds retention. Each
decision says what was built, why, and what else was possible. Numbered
D82-n and indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md).
The behavior is in [RETENTION.md](../RETENTION.md).

The ClickHouse rules below were checked against 26.8.34.13 (the pinned
version) in a container before the code was written: several `DELETE
WHERE` clauses in one TTL, a `DateTime64` time through `toDateTime`,
the way `system.tables.engine_full` prints the TTL back, `REMOVE TTL`
refusing a table without one, and that re-issuing the same `MODIFY TTL`
counts a mutation each time.

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Where the policy lives | `retention.json` in the data directory: a default and days per index, 0 forever | proposed |
| 2 | How it is applied | one `ALTER TABLE events MODIFY TTL` with a `DELETE WHERE` clause per distinct number of days, the default over `NOT IN` the named indexes; `REMOVE TTL` when nothing expires | proposed |
| 3 | A materialized column or not | no `ttl_at` column (DESIGN.md's sketch): the TTL clauses carry the per-index rule, so a change is one `ALTER` and no column rewrite | proposed (differs from DESIGN.md) |
| 4 | When it is applied | by the engine alone: at start, when kicked by an API change or restore, within ten seconds of the policy file changing (the command line, a hand edit), and every fifteen minutes; nothing else waits for the ALTER, which takes minutes on a large table; `retention apply` is for a host without a running engine | proposed (changed after the host test) |
| 5 | What the state file holds | the policy's hash and ClickHouse's own text of the table's TTL; a table changed by hand is put back | proposed |
| 6 | `_metrics` | seeded at 30 days when no policy exists; everything else forever until set | proposed |
| 7 | Expired events are deleted | no archive, no cold tier yet | proposed |
| 8 | Where it is edited | the Indexes page (`settings.write`), `logline retention`, `PUT /api/retention`; audited as `retention.update`, in the configuration history as `retention.json` | proposed |
| 9 | The engine account alters the table | the engine's ClickHouse user already owns the schema; the search user cannot | proposed |

## 1. Where the policy lives

A JSON file in the data directory, like the inputs, the dashboards and
the accounts: `{"default_days": 90, "indexes": {"web": 30}}`. The
alternative was a ClickHouse table of settings, which would have put
the policy in the thing it governs and outside the configuration
history and the data-directory backups. 0 means forever because
"forever" has to be expressible per index under a finite default, and
a missing index means the default.

## 2. How it is applied

ClickHouse's table TTL allows several `expr DELETE WHERE cond` clauses,
checked against 26.8. One clause per distinct number of days (`index IN
(...)`), then the default's clause with `index NOT IN (every named
index)`, so an index set to forever is named and left out of the
default. `toDateTime(_time)` because the column is `DateTime64(3)`;
26.8 accepts the `DateTime64` directly too, but older servers did not,
and the cast costs nothing. The alternative, a TTL per partition or a
scheduled `ALTER TABLE DELETE`, would have made the engine the garbage
collector; ClickHouse's own TTL runs at merge time with no help.

## 3. No materialized column

DESIGN.md sketched a `ttl_at DateTime MATERIALIZED` column computed
from the index's retention, with `TTL ttl_at`. That form needs the
retention table inside ClickHouse (a dictionary or a join) and a column
rewrite whenever the policy changes. The `DELETE WHERE` form carries the
same rule in the TTL expression, so a change is one `ALTER` that
ClickHouse materializes itself. DESIGN.md section 4 now says so.

## 4. When it is applied

Reconciliation, not an event: the engine compares the policy with the
state file at start, when kicked (an API change, a restore), when the
policy file's size or time changes (the command line, a hand edit;
looked at every ten seconds) and every fifteen minutes regardless. That
way a hand edit of the file, a restore from the configuration history
and the command line all converge on the same table, and a failed apply
(ClickHouse down) is retried without anyone noticing except the
`retention` check.

The first version applied synchronously from the API handler and from
`retention set`, with a one-minute limit. On the test host, with twelve
million events, the first `ALTER` took longer than that (ClickHouse
waits for running merges and the previous mutation before a metadata
change, then materializes the TTL by rewriting parts), the handler and
the engine both timed out while ClickHouse carried on, and a second
change queued a second slow `ALTER`. So only the engine's loop waits
(up to an hour); the API, the page and the command line hand the change
to it and report "applying" until the state file says it is done.
`retention apply` keeps the synchronous form for a host whose engine is
not running, and says the wait may be long.

## 5. The state file

`retention-state.json` records the policy hash applied and the TTL as
`system.tables.engine_full` prints it back (ClickHouse drops the word
`DELETE` and the backticks, so the engine never compares its own text
with ClickHouse's; it compares ClickHouse's with ClickHouse's). An
`ALTER` runs only when the hash differs or the table's TTL no longer
matches the recorded text. Re-issuing an unchanged `MODIFY TTL` counts a
mutation every time, so this is what keeps a quiet host quiet.

## 6. `_metrics` at 30 days

The samples are about a hundred thousand events a day, a few megabytes;
HEALTH.md listed their unbounded growth as the open point. Seeded once,
when no policy file exists, so an operator who set it otherwise is not
overridden on restart.

## 7. Deleted, not archived

A cold tier (`TTL ... TO DISK` or `TO VOLUME`, S3-backed) is DESIGN.md
8's tiering and a storage-policy change; it comes with the S3 backup
target. Until then retention is deletion, and the page and the docs say
so in those words.

## 8. Where it is edited

The Indexes page already listed every index and said where retention
stands; it now edits the policy. `settings.write` is the capability
(it is the engine's configuration, not an index's data), the audit event
is `retention.update` with the policy before and after in words, and
`retention.json` joins the configuration history so a change is a
commit and a restore brings a policy back (applied at once from the
page, within fifteen minutes from the command line).

## 9. The engine account

`ALTER TABLE` needs more than `SELECT`; the engine's ClickHouse account
(`logline`) created the schema and is not restricted by grants, while
the search account has `GRANT SELECT` only. Nothing changes in the
users file.
