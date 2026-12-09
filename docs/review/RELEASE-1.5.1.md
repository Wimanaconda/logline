# Release 1.5.1: a security and fix release

A patch release on `v1.5.0` (branch `release-1.5`), by
[VERSIONING.md](../VERSIONING.md): fixes only, nothing the promise
covers removed or renamed. It carries six commits picked from `main`
unchanged (`git cherry-pick -x`):

| Issue | Pull request on main | What |
|---|---|---|
| #410 U1 | #423 | `round()`'s places and every written number kept out of the SQL text |
| #410 U2 | #423 | HEC checks the token before reading a body; an unpacked `/raw` body is capped at 32 MiB |
| #410 U3 | #423 | a summary fills from its search as it was checked, never with today's macros |
| #410 U4 | #423 | the support bundle and the installer's directories never follow links |
| #420 | #421 | a ClickHouse state write told kept or lost by the newest row's lineage, and its decisions |

The decisions are D410-1 to D410-9 and D420-1 to D420-5 in
`docs/review/DECISIONS.md` on `main`; this branch carries the D420 rows
with the docs commit, and the D410 rows stay on `main`.

## The promise check

Nothing removed or renamed: `git diff v1.5.0..release-1.5` touches no
route, flag, `LOGLINE_*` name, store document name, backup format or
the events table. Three behaviours change, all listed under *Upgrading*
in the notes: an expired or unknown HEC token gets `403` where 1.5.0
accepted and dropped the events (D410-3); a summary made before 1.5.1
takes its macros' expansion once and is paused when that reads other
indexes (D410-6); and the state documents table gains a `lineage`
column with the `clickhouse` backend (D420-4), which a 1.5.0 engine
reads and writes as before, so a rollback needs nothing.

## The gate

On this branch, at the six picks: `gofmt -l .` empty, `go vet ./...`,
`go test -count=1 ./...`, and `go test -tags integration ./...` against
ClickHouse 26.8.34.13 (`logline-ch268`), the corpus included (363
passes; the three tests that restart ClickHouse skipped, as without
`LOGLINE_CH_CONTAINER`). CI runs on this pull request. The picks passed
CI on `main` in #421 and #423.

## Not verified here

No rehearsal (the owner's standing choice). The `replicas=true` state
cases ran on two throwaway replicas in #421, not on this branch; the
link and FIFO tests of the support bundle run on Linux only and ran in
a container in #423.

## The release notes

The text after the rule is `NOTES.md` for the upload and the GitHub
release.

---

Logline 1.5.1 is free to use and closed source. It fixes four security
problems found in a review of the engine's code, one of them critical,
and a state store bug that could keep a change twice on a cluster.
Upgrade every engine.

## Upgrading

`sudo logline upgrade` with the new binary, or Settings, Upgrade, moves a
1.x host to 1.5.1 with a backup first, as for 1.5.0; a cluster's nodes
upgrade from the Cluster page one at a time. Nothing in the events table,
the pinned ClickHouse and Vector, or the settings changes. Three things
behave differently:

- A HEC request with an expired or unknown token gets `403` at once; 1.5.0
  accepted it and dropped its events.
- A summary made before 1.5.1 keeps its search with the macros expanded
  once, at the first fill after the upgrade. One that would then read
  indexes its readers were not checked for is paused: the Summaries page
  and a `summaries` warning on the Health page name it, and a rebuild by
  its owner or an administrator starts it again.
- With the `clickhouse` state backend (several engines or a cluster), the
  documents table gains a `lineage` column when the first upgraded engine
  starts; on a cluster that start needs Keeper, and engines starting
  together wait for each other's change. The `files` backend, the
  default on one host, is not touched.

## Security

1.5.1 fixes four problems found in a review of the engine's code
(#410). None is known to have been used against a host. Upgrade every
engine; the fixes need nothing else from you.

- **Search: a function argument could add SQL of its own (critical).**
  `round(x, n)` put `n` into the generated SQL as written, so an account
  allowed to search could read events outside the indexes it may read.
  `n` is now a whole number from -15 to 15 (`2`, `-1`, or `"2"`); anything
  else is refused with "round(): the number of places is a whole number
  from -15 to 15". Every other place a search's values and field names
  reach SQL was checked, and a test now holds them inside quoted
  literals. In every release since at least 1.2.0.
- **HEC: a small compressed request could exhaust memory (high).** The
  HEC listener unpacked a gzip `/services/collector/raw` body with no
  limit before any token was checked. The token is now checked before
  the body is read (`401` without one, `403` with one the input does not
  have), and an unpacked body over 32 MiB is refused with `413`. One
  visible change: a request with an expired token now gets `403` instead
  of being accepted and dropped. In every release since at least 1.2.0.
- **Summaries: a macro change could fill a summary from other indexes
  (high).** A summary's fills expanded its macros again each time, so
  someone with `macros.write` and `summaries.write` could point a macro
  at an index the summary's readers were never checked for. A summary
  now keeps its search with the macros expanded when it was made and
  fills only from that. Summaries made before 1.5.1 take today's
  expansion once, after the upgrade; one that would then read other
  indexes is paused, named on the Summaries page and on the Health page,
  and needs a rebuild by its owner or an administrator, which checks the
  owner's access again. Since 1.4.0.
- **Support bundles: the root helper followed links (high, needs another
  bug first).** Building a support bundle, the root helper read files
  from the engine's data directory and chowned its output directory
  through symbolic links, so code already running as the engine's user
  could have read any file on the host. Every file is now read as a
  regular file that cannot lead outside its directory, and the
  installer's directories inside the engine's data are made the same
  way. In every release since at least 1.2.0.

If you run summaries, check the Health page after the upgrade: a
`summaries` warning names any summary that was paused, and its page
says how to rebuild it.

## Fixed

- **A change to a shared document could be kept twice, or undo another
  engine's change** (#420). With the `clickhouse` state backend, an
  engine decided whether its write was kept by reading its own row back,
  and a background merge could remove that row first. The engine then
  took a kept write for a conflict and made the change again: an inbox
  note or case change shown twice, a doubled log entry, or an older copy
  written over another engine's edit. A write is now told kept or lost by
  a mark in the newest row that merges cannot erase, and an insert whose
  reply was lost is sent again unchanged and committed once. Since
  1.4.0; the default `files` backend was never affected.
