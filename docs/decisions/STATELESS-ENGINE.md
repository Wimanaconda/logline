# A stateless engine (#125): decisions for review

Written for the owner with the pull requests of the scaling track's second
issue: the engine's tenant state behind one store with two backends, so
a second engine can serve the same tenant. Numbered D125-n and indexed
in [docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior, once
the stores are on it, is in [STORE.md](../STORE.md).

## 1. The documents are the files

**Built.** `internal/state`: a `Store` holds documents by name, and a
document's name is the path its file has in the data directory today:
`users.json`, `inputs.json`, `history/alice.json`, `lookups/hosts.csv`.
A document has a version; `Read` returns it, `Write` carries the one
read and is refused (`ErrConflict`) when the document changed in
between, `Absent` creates and `Any` overwrites. `List` names the
documents under a prefix. `ReadJSON` and `WriteJSON` lay the bytes out
exactly as the stores wrote the files (two-space indent, a final
newline), `Update` is the read-modify-write with a retry on conflict,
and `Migrate` copies one backend to the other byte for byte.

**Why.** The stores already read whole files, changed them in memory
and wrote them back atomically, with a mutex for their own goroutines
and the file's mtime and size to notice the CLI or a restore rewriting
a file behind them. A document with a version is that behavior named,
so a store moves onto the interface without changing what it keeps or
how, and a `files` directory written through the store is the directory
the previous release wrote: every backup, restore, configuration
history export and support bundle keeps working, and an upgrade needs
no migration. Keeping the file names as document names also keeps the
ClickHouse table readable by eye and makes `store migrate` a copy, not
a transformation.

**Else.** A relational schema per kind of state (a users table, a
dashboards table) in ClickHouse: a rewrite of every store and of what
every backup holds, for a few hundred rows that change a few times a
day. Or a key-value store the engine runs itself (an embedded raft): a
second consensus system beside Keeper, which the cluster steps bring
anyway.

## 2. The ClickHouse backend is a table, a poll and optimistic versions

**Built.** `logline_meta.documents (name, version UInt64, deleted UInt8,
data String CODEC(ZSTD(3)), written)`, `ReplacingMergeTree(version)
ORDER BY name`: one row per write, the newest row the document, a
`deleted = 1` row its removal. The engine polls the newest version of
every name every two seconds (`SELECT name, max(version), argMax(deleted,
version) ... GROUP BY name`, a few hundred rows), which is what `Stat`
answers and what tells the content cache a document changed; a name
the poll has not seen is looked up on the spot, with the miss remembered
until the next poll, so a session created on one engine is honoured on
the other at once and a missing one is not asked for on every request.
A write reads the current version first and refuses when it is not the
one expected; the new version is the writer's clock in nanoseconds,
raised past the current version when the clock is behind it. `List`
reads the table rather than the poll, so a listing after another
engine's write is complete. A failed poll keeps the last good state and
is reported through `OnError` (a health check, once the stores are on
it).

**Why.** The state is small and changes rarely, and a request must not
wait on ClickHouse for a session check: a poll plus a cache makes every
read local and every cross-engine change visible within two seconds,
which is what an operator who saves a dashboard on one engine and
reloads through the other will see. ReplacingMergeTree is the one table
engine where "newest row wins" is the storage's own rule, so a
long-unmerged table and a freshly merged one answer the same; the
queries take the maximum explicitly and never rely on `FINAL`. The
version check makes two engines editing one document notice each other
the way the file stamps did on one host.

**Limits, stated.** Two writes to the same document in the same instant
on two engines both pass the check and the higher clock wins; a table
without transactions cannot rule this out, and the state (a dashboard
saved on two engines in the same millisecond) does not need it to.
*Superseded 2026-11-17 by #338
([STATE-CAS.md](STATE-CAS.md)): the alert inbox's items made the window
matter on a cluster, where the check also read a replica that could be
behind, and a write is now a compare-and-swap through ClickHouse's
insert deduplication token, decided in Keeper.* A
poll is two seconds behind: an operator who saves on one engine and
reads through the other within that window may see the old document
once. A ClickHouse that is down takes every state write with it, as it
takes every search; reads continue from the cache.

**Else.** Keeper (ZooKeeper's protocol) for the state: watches instead
of a poll and true compare-and-swap, but a second client protocol, a
1 MB node limit that a large lookup exceeds, and a dependency the
one-host install does not have. Postgres or SQLite-over-a-share: a third
service, or a shared file system, which is what this is meant to end.

## 3. What stays on the host

**Built.** `List` (and so `Migrate`) leaves out `audit/` (the append-only
record of this host's actions), `config.git/` and
`config-git-status.json` (the configuration history's repository and
its last export), `vector/` (the collection agent's rendered
configuration), `acme/` (this host's certificate account), `jobs/` and
`install-summary.json`. Dotfiles, the temporary files of an atomic
write, are not documents either.

**Why.** These are a host's own record or a host's own rendering, not
the tenant's state: a second engine has its own audit log, renders its
own Vector configuration from the shared inputs, and holds its own
certificate. The configuration history exports the shared state and
commits on the host that ran the export, which the cluster step
decides how to share (one engine exports, or a remote both push to).

## 4. Sessions are documents of their own

**Built.** `sessions.json`, one file of every session, became
`sessions/<hash>.json`, one document per session, created with `Absent`
and removed on logout or expiry; the old file is converted once, on the
first start of the release that reads the directory. A session this
engine has not seen is read from the store on the spot, and a cached
one is checked against the store's version, so a login or a logout on
another engine is seen at once.

**Why.** Sessions are the state that changes most (every login, every
logout, a refresh of the last-seen time) and the one two engines write
most often; as one document, every login on either engine would
conflict with every other. One document per session makes a login a
create that cannot conflict and a logout a remove, and lets the second
engine look a session up by name on the spot (D125-2) instead of
waiting for the poll.

## 5. The collections are read per call and written whole

**Built.** The inputs, sourcetypes, dashboards, favorites, saved
searches, run states, lookups, history, retention policy, SSO and email
settings moved onto the store as they were: each store reads the whole
document when a request needs it and writes it back under its own lock,
with `Any` as the expected version. The accounts, tokens and roles are
the exception: the auth store writes them at the version it read and
refuses a changed document (`ErrChanged`), reloading so the next call
sees the current state.

**Why.** The collections change a few times a day and a conflict needs
two engines editing the same one in the same instant; what is lost is
one edit of a collection the next edit rewrites whole. Making every
store a retrying read-modify-write would touch forty methods for a case
that does not arise in practice, and dashboards already carry their own
version for the editor's "saved meanwhile" check. An account change lost
can lock someone out, so the auth store pays for the check.

**Else.** `Update` (the retrying read-modify-write in `internal/state`)
in every store: safe, and a rewrite of each store's methods; it stays
available for a store that turns out to need it.

## 6. The file layout and its permissions are the store's

**Built.** The `files` backend writes `users.json`, `tokens.json`,
`sso.json`, `inputs.json` and everything under `sessions/` readable by
the engine's user alone (0600) and every other document to the engine's
group (0640), creates directories as 0750, and validates names: letters,
digits, `._@-`, slash-separated, no segment starting with a dot, so a
name is a safe relative path and a safe SQL literal.

**Why.** The stores set these modes one by one; the store setting them
by name means a document migrated back from ClickHouse to files lands
with the mode the CLI and the support bundle expect, and a name that
could escape the directory or break a query is refused in one place.

## 7. The switch is a line in engine.env, moved by one command

**Built.** `LOGLINE_STORE=files|clickhouse` in `engine.env`, written by
the installer (`files` for a new install) and kept across re-runs
through `install.json`. `logline store migrate <backend>` copies every
document to the destination, removes there what the source does not
have (`state.Sync`), compares the two byte for byte (`Differences`) and
rewrites the line and `install.json` only when they match; it refuses a
running engine unless `--force`, and `--dry-run` only reports. The
engine's `serve --store` flag defaults to the variable, so the unit
needs no change. `logline store show` reports the backend and the count;
doctor's *state store* check does the same and fails when the
`clickhouse` backend does not answer.

**Why.** The choice has to survive upgrades and re-installs, which
rewrite `engine.env`, so it is recorded where the installer's other
choices are. Switching the line without moving the documents would start
the engine on an empty store, so the move and the switch are one command
that switches last. A running engine serves from the backend it opened
and would write to it during the copy; stopping it is a line in the
runbook, and the refusal makes the forgotten stop a message instead of a
lost write.

**Else.** Migrating at the engine's start when the variable changed:
convenient, but a second engine starting at the same time would race it,
and an operator would have no moment at which the copy is known good.

## 8. Backups carry the documents whatever the backend

**Built.** On the `clickhouse` backend `logline backup` first writes
every document into the data directory (`Sync` from ClickHouse to the
files backend, stale files removed, ownership to the engine's user) and
then archives the directory as before. `logline restore` puts the files
back as before and, when the restored `engine.env` names `clickhouse`,
loads them into ClickHouse before starting the engine; a failure there
is a warning that names `logline store migrate clickhouse` as the way to
finish.

**Why.** The archive format and the restore path are the ones already
tested and documented; mirroring the documents down keeps them so, makes
an archive restorable onto a host on either backend, and costs a few
kilobytes a night. Restoring onto `clickhouse` without the load would
start the engine on whatever the table held, which is what a restore is
meant to replace.

**Else.** A `BACKUP TABLE logline_meta.documents` beside the events
table: a second ClickHouse backup to chain and verify, and an archive a
`files` host could not use.
