# Sharing a search job by link: decisions for review (#358)

Written with the pull request that builds
#358. The owner's
words (2026-11-18): once a search job has finished, share it as a link
that opens with the results already there, without running the search
again; making the link extends the job's lifetime to a week. The
behavior is in [JOBS.md](../JOBS.md), "Sharing a result", and
[SEARCH.md](../SEARCH.md), "Running a search". Rows D358-n are indexed
in [docs/review/DECISIONS.md](../review/DECISIONS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | A share is a mark on the job's kept record | `share` (by, at, until, the job's own expiry, rows, bytes) in the record's document; the view's `shared`, `shared_by`, `shared_at`, `shared_until`, and `expires` the share's end; the link is the search page's existing `job=` address | built |
| 2 | The rows are copied, not their expiry rewritten | `INSERT ... SELECT` of the job's rows into `job_rows_shared` (TTL on the share's end); the record table's TTL becomes the later of a week after the job ended and the record's expiry, moved on old tables without rewriting a part; replicated in `logline_meta` on a cluster | built |
| 3 | Who opens a shared job: every signed-in account that may search (changed by the owner, 2026-11-18, #362) | signed-in accounts (sessions and search-scoped API tokens) that may search read it, its results and slices, whatever their index access; Run again runs as the reader with the reader's access; not shared, 404 for anyone but its owner and the admins; nobody signed out | changed (owner, 2026-11-18); built 2026-11-18 (#362) |
| 4 | Bounds per sharer | 20 shared jobs and 512 MiB of their rows per account that shares; 409 `share_cap` with the counts | proposed |
| 5 | Sharing again renews; unsharing puts the job's own lifetime back | a second share copies again with a later expiry and the newest copy of a row wins; an unshare writes the record back, deletes its older versions and drops the copy, so a result past its own TTL is expired | proposed |
| 6 | Opening a shared job is audited | `job.share`, `job.unshare`, and `job.open_shared` when another account reads the job (once per page open; result pages are not) | proposed |
| 7 | Share lives on the search page and the Jobs page | Share in the status line (then Copy link and Unshare), a banner over a shared result with Run again; the Jobs page's badge, "kept until" column and buttons | built |

## 1. A share is a mark on the job's kept record

**Built.** The share is a field of the job's record in ClickHouse: who
shared it, when, until when, the job's own expiry (for the unshare) and
the copy's size. Any engine reads it with the record, so a share made
on one engine works on every other and after a restart, which the issue
asks for and which a share held in the engine's memory could not do.
A job the engine still holds in memory looks its share up in the
record when its view is asked for (one read by the primary key, only
for a done job) and when an account other than its owner reads it. The
link is the address the search page already wrote for a job
(`#q=...&earliest=...&latest=...&job=<id>`), which opens the job's rows
without running the search; nothing new is needed to open it, and a
link copied from the address bar works the same.

**Else.** A share token in the link (a secret the reader must hold, as
the dashboard embeds have) was considered: it would let the share reach
accounts the owner names and nobody else. The issue says who may open
it, by their access, so the job id is enough; a token would add a
secret to rotate and a second way to read a job.

## 2. The rows are copied, not their expiry rewritten

**Built.** A kept job's rows carry their expiry in a column, and the
`job_rows` TTL drops them then. Their expiry is fixed in the parts that
hold them: changing it is an `ALTER TABLE ... UPDATE`, a mutation that
rewrites the column (and, since a TTL depends on it, recomputes the
TTL) in every part that holds one of the job's rows, and those parts
are merged with other jobs' rows, so a share of a small job could
rewrite large parts. A share instead copies the job's rows, inside
ClickHouse, with one `INSERT ... SELECT` that reads them by the primary
key, into a third table, `job_rows_shared`, whose TTL is the share's
end; the copy is one new part, as big as the job, and no existing part
is touched. The engine then counts the copy and refuses the share (410)
when it came out short, which is what happens when the job's own rows
expired meanwhile. A shared job's rows are read from the copy. The cost
is the job's rows twice until its own expiry (an hour at most).

The record keeps a week of history after the job ended; a shared one
must live a week from the share. The record table's TTL becomes
`greatest(toDateTime(finished) + toIntervalDay(7), toDateTime(expires))`,
and a share writes the record with the share's end as its expiry. A
jobs table made before 1.4.0 is moved to that TTL when an engine starts
(`MODIFY TTL ... SETTINGS materialize_ttl_after_modify = 0`): no part is
rewritten, because every record written before had an expiry within the
hour after the job ended, so the TTL its part already carries is the
new one's. On a cluster the three tables are in `logline_meta`,
replicated at the first shard's path, as the other two were: the copy
is an insert, replicated as parts are, and the TTL change is a metadata
change replicated through Keeper; every engine looks at the table
before it alters, so the first to start does it.

**Else.** ClickHouse's lightweight updates (patch parts) avoid the
rewrite, but need table settings the existing `job_rows` tables were
not made with, and how a patch part interacts with a TTL on the patched
column is not something to build a retention promise on. Re-inserting
the rows under the same key with a later expiry would need a
deduplicating read of `job_rows` for every job, shared or not. A copy
in a table of its own costs only the shared jobs.

## 3. Who opens a shared job: every signed-in account that may search

**Changed by the owner on 2026-11-18
(#362).** The
owner's words: a shared job's results are shared regardless of the
recipient's permissions; if the recipient runs the search again, it
runs with their own access, so it denies or leaves out what they may
not read.

**Built so (#362).** A shared, done job is read, as its owner reads it
(the job, its results in every format, slices), by every signed-in
account that may search (`search`; sessions and search-scoped API
tokens alike), whatever its index access. Its owner reads it so too,
after their own access narrowed, as long as it is shared. A reader
cannot delete, share or unshare it, and it is not on the reader's Jobs
page. A job that is not shared, or no longer is (unshared, or its week
ended), reads 404 for anyone but its owner and the admins, as before,
and nobody signed out reads anything. Opening it is audited as before
(`job.open_shared`, decision 6).

A slice runs over the job's stored rows alone, in the engine: the
commands that would read anything else (subsearches, `join`, `append`,
`lookup`, `iplocation`, `ioc`, `baseline`) are refused there, so a
reader reaches no event outside the result. Run again on the search
page submits a new job as the reader, as any search does: it runs with
the reader's own index access, finds nothing in an index the reader
may not search, and may show fewer rows than the shared result, or
none. Share's confirm, its tooltips and the shared-result banner say
both plainly.

**Why.** The share is the sharer's choice to show those rows. Under the
first rule (below) a job an admin shared opened only for accounts that
held every index, so sharing a result with the people it was meant for
needed a search re-run by an account with their access; the owner
wanted the link to work for whoever it is sent to. The rows a share
exposes are bounded by what the sharer could read, by the caps of
decision 4 and by the week; every read by another account is audited.

**What it means.** Sharing is showing the rows to everyone signed in
who may search. A sharer who would not show a row to every such account
should not share the result; the confirm says so before the share.
API tokens narrowed to some indexes read shared results as the account
does: a narrowed token is index access, and the rule ignores it.

**First rule (proposed with #358, replaced).** A shared job opened
only for accounts whose index access covered the index list the job ran
with, the "within" check that guards an owner's own results (AUTH.md,
"Nobody grants more than they hold"); anyone else read 404. The index
list is the access its owner had when it ran, so an admin's job (`*`
and `_*`) opened only for accounts holding every index.

## 4. Bounds per sharer

**Built.** An account holds at most 20 shared jobs and 512 MiB of their
rows, measured as the JSON they are kept as when the share is made. The
caps count against the account that shares (an admin sharing someone's
job uses the admin's room), since that account chose to keep the rows
a week. A share over either answers 409, `kind` `share_cap`, saying
which cap, the counts, and to unshare a job on the Jobs page. One job
is already bounded by the result caps (a search's rows and bytes), so
there is no per-job cap. The count reads only the records whose expiry
is ahead (a shared job's is its share's end, every other one's is
within the hour after it ended), so it stays small however long the
history.

**Else.** Configurable caps per role, like the search limits, are a
small follow-up if 20 and 512 MiB turn out wrong for some hosts.

## 5. Sharing again renews; unsharing puts the job's own lifetime back

**Built.** Sharing a shared job again (the API's `POST` once more)
renews the week from then: the copy is copied again with the later
expiry, `job_rows_shared` is a `ReplacingMergeTree` on the expiry so a
merge keeps the newer copy of each row, and reads take each row once
(`LIMIT 1 BY seq`) until it has. The audit line says `renewed`.

An unshare writes the record back with the job's own expiry, then
deletes the record's older versions (a lightweight delete on the small
records table): the shared version's TTL is the share's end, and left
in place it would outlive the unshared one and read as shared again
once that one was dropped. Then it drops the copy. A job unshared after
its own TTL reads as expired (410), and its record stays its week of
history.

## 6. Opening a shared job is audited

**Built.** `job.share` (with the rows, bytes, the end and whether it
renewed; refusals with `ok=false` and the counts), `job.unshare`, and
`job.open_shared` when an account other than the owner and the admins
reads a shared job: once each time the search page opens it, since the
page reads the job before its rows. Result pages and slices are not
audited one by one, as an owner's are not.

## 7. Share lives on the search page and the Jobs page

**Built.** The status line under the query has Share for a done job
its owner or an admin sees; it shares, copies the link (or shows it to
copy by hand when the browser keeps the clipboard closed), and then
shows the badge, Copy link and Unshare. Whoever opens a shared job sees
a banner over the result: a shared result, whose search it was and who
shared it, when it ran (and how long ago), until when it is kept, and
that the rows are as they were then, with Run again to search afresh.
Since #362 Share asks first, saying that anyone signed in who may
search will read the rows, including people who cannot search the
indexes they came from, until it is unshared or the week ends (on the
Jobs page too), and the banner adds that Run again uses the reader's
own access and may show fewer results, or none.
The Jobs page marks shared jobs with a badge, adds a "kept until"
column, puts Share, Copy link and Unshare beside Delete, counts the
shared jobs and matches "shared" in its filter.
