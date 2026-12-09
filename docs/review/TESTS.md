# Tests for the owner

A running list of what the open pull requests could not test without
the Ubuntu test host, a browser on Windows, or real data, so the owner
can work through it before merging. Each pull request's own "For the
owner to test" section is the source; this list collects them in one place
and is updated as each piece of work lands, on the `review-notes`
branch. Tick a box here, or in the pull request, when it passes; note a
failure in the pull request.

Every pull request below already passed, at every commit: `gofmt -l .`
empty, `go vet ./...`, `go test -count=1 ./...`, and the SPL corpus
against ClickHouse 26.8.34.13 (`go test -tags integration ./...`).
Nothing below has run on a systemd host.

## Setup for all of them

On the test host, for a pull request's branch:

```bash
git fetch origin && git checkout <branch>
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/logline ./cmd/logline
sudo install -m 0755 bin/logline /usr/local/bin/logline   # where the installer puts it
sudo logline service restart engine
logline doctor
```

## #35 RBAC: PR #37, branch `claude/new-session-4rqvxd`

Step by step: [docs/decisions/RBAC.md, "For the owner to test"](https://github.com/Wimanaconda/logline/blob/claude/new-session-4rqvxd/docs/decisions/RBAC.md#for-the-owner-to-test).

- [ ] Upgrade an existing install: every account keeps its role and signs in; no `roles.json` until a role changes.
- [ ] As `readonly` or `user`, `index=_audit` and `index=_internal` find nothing and are not in the search panel's All data tab; as admin both show the self-logged data.
- [ ] The Roles page in your browser: create a custom role, assign it, sign in as it in a private window; navigation and searches follow; changing the role's indexes reaches the open session.
- [ ] An account's own index list: Edit on the Users page, search as it, `role` to go back.
- [ ] Narrowing a dashboard viewer's indexes: the refreshed panels follow the new list.
- [ ] Escalation: a role with `search`, `dashboards.read`, `users.write` cannot create an admin, reset the admin's password or set an index list; can create a `readonly`.
- [ ] `index=_audit event=role.*` and `event=user.update` show each change with what it was before.
- [ ] `logline roles add|set|rm` and `logline users indexes` on the host while the engine runs; the UI follows.
- [ ] The corpus under the search profile (`LOGLINE_CH_SEARCH_DSN`) with a restricted account.

## #29 Configuration in git: PR #39, branch `config-git` (design only)

Nothing to run yet; these settle D29-7 and D29-12.

- [ ] `git --version` and `ssh -V` on the Ubuntu test host and in the systemd container recipe, after `logline install`.
- [ ] `sudo -u logline env -i HOME=/var/lib/logline/engine git --version` runs.

## #31 Sourcetype library: PR #40, branch `sourcetype-library`

Step by step: [docs/decisions/LIBRARY.md, "For the owner to test"](https://github.com/Wimanaconda/logline/blob/sourcetype-library/docs/decisions/LIBRARY.md#for-the-owner-to-test).

- [ ] Inputs page: open an entry, Try its own samples, then Try these lines with real lines (the engine runs Vector under its sandbox).
- [ ] Import an entry matching a log on the host, point an input at it, `sudo logline vector apply`; events arrive with its fields.
- [ ] `logline sourcetypes test <entry> --library --file <real log>` for any format on hand.
- [ ] After apply: an access line without a referer has no `http_referrer`; `status` and `bytes` still numbers.
- [ ] Upgrade: set a copy's `library.version` to 0 in `sourcetypes.json`; `*` in `sourcetypes list`, Review, Keep mine, Take.
- [ ] On Windows with Docker Desktop: `go test -tags integration ./internal/ingest/library/`.

## #32 Dashboards page: PR #41, branch `dashboards-page`

Step by step: [docs/decisions/DASHBOARDS-PAGE.md, "For the owner to test"](https://github.com/Wimanaconda/logline/blob/dashboards-page/docs/decisions/DASHBOARDS-PAGE.md#for-the-owner-to-test).

- [ ] Each built-in on the test host: panels show data where there is some; numbers agree with the Health page and `audit/audit.jsonl`.
- [ ] A built-in has no Edit; Clone to edit makes "X (copy)"; changing the copy leaves the built-in alone.
- [ ] A built-in changed in a new build shows the change after install; its clone does not.
- [ ] `web-and-app-overview` and `service-drill-down` under Your dashboards with owner, last change, layout; tag and filter; export both for D32-8 if they should ship.
- [ ] Favorites with two accounts in two browsers; deleting one account removes its entry from `dashboard-favorites.json`.
- [ ] A readonly account sees both sections, can star, has no New, Import or Clone.
- [ ] Windows browser: thumbnails, ★/☆ and the Logline mark render.

## #34 Inputs page: PR #42, branch `inputs-page`

Step by step: [docs/decisions/INPUTS-PAGE.md, "For the owner to test"](https://github.com/Wimanaconda/logline/blob/inputs-page/docs/decisions/INPUTS-PAGE.md#for-the-owner-to-test).

- [ ] The page on the host: groups, cards, `self-*` under Logline's own, counts that agree with a search.
- [ ] A TCP input on a port in use: Vector's error on its card after apply.
- [ ] Add a syslog input with `linux_secure`, Try a sample, Review and apply; `logger -n` lines arrive.
- [ ] Apply under the sandbox: validates as the engine's user, writes `/var/lib/logline/engine/vector`, Vector reloads.
- [ ] Vector binary moved aside: Apply refuses and writes nothing.
- [ ] HEC: token shown once, works after apply, absent from the audit log.
- [ ] Vector stopped, then apply: Restart Vector offered and works.

## #30 Load and measurement: PR #43, branch `scale-bench`

Step by step: [docs/decisions/BENCH.md, "For the owner to test"](https://github.com/Wimanaconda/logline/blob/scale-bench/docs/decisions/BENCH.md#for-the-owner-to-test) and [docs/BENCH.md](https://github.com/Wimanaconda/logline/blob/scale-bench/docs/BENCH.md).

- [ ] `bench measure` as the `logline` user reads the system tables (a section error means a missing grant).
- [ ] `LOGLINE_VECTOR_METRICS=127.0.0.1:9598`, apply: the exporter answers; Vector's section shows.
- [ ] The 24-hour run; fill a row of INSTALL.md's sizing table.
- [ ] A burst above what the host takes: what breaks first.

## #28 Growing the disk: PR #44, branch `storage-disks`

Step by step, with the loop-volume recipe: [docs/decisions/STORAGE.md, "For the owner to test"](https://github.com/Wimanaconda/logline/blob/storage-disks/docs/decisions/STORAGE.md#for-the-owner-to-test).

- [ ] `add-disk /mnt/data2`: one restart, policy switched, parts move, doctor passes.
- [ ] Ingest continues through the restart; new parts on both disks.
- [ ] Refusals: same filesystem as the data; the same path twice.
- [ ] `remove-disk data2`: drained without a restart, retired; unmount and restart ClickHouse; nothing lands there.
- [ ] Forecast after three days; a filling loop disk warns, then fails.
- [ ] `rebalance` and `--max-gib 1`.
- [ ] Backup, fresh host, add the same disk, restore.
- [ ] `uninstall` removes the drop-in; `--purge` removes `/mnt/data2/clickhouse`, keeps `/mnt/data2`.

## Checked after the merge (2026-11-08)

The combined `main` (0dc937d, with PR #46) was built and put on the
systemd test container, and these were checked through the API with
the admin account and a throwaway `readonly` account (removed after):

- RBAC: as `readonly`, `index=_audit | stats count` is 0 and
  `index=_*` finds only `_metrics` (D35-15); the All data tab lists
  `_metrics`, `app`, `os`, `web` for it and adds `_audit` and
  `_internal` for the admin; `/api/roles`, `/api/users`, `/api/inputs`,
  `/api/library` and `POST /api/sourcetypes/try` answer 403.
- Library: `GET /api/library` lists the fifteen entries; Try with a
  `linux_secure` line runs the engine's Vector (`/opt/logline/bin/vector`)
  and returns the event with `action`, `app`, `src`, `src_port`, `user`.
- Dashboards: the admin's list has the four built-ins and the four
  tenant dashboards; the `readonly` list has Ingest only among the
  built-ins (the others read `_internal` and `_audit`).
- Inputs: `GET /api/inputs?state=1` returns the cards' counts, newest
  event and errors per input.
- Metrics: `index=_metrics | stats count by source` over five minutes
  shows `host`, `service`, `disk`, `net`, `clickhouse` and `engine`;
  per-service memory for clickhouse, engine and vector; disk figures
  for `default`, `data` and `backups`.
- `logline doctor`: 20 ok, 0 warnings, 0 failures.

The browser-side items above (the Roles page, the Inputs page forms and
Apply, the Health trend charts, dashboard thumbnails), `storage add-disk`
on a real second volume, a bench run at scale and the 24-hour run are
still open.

## #234 Upgrading a cluster: on the lab cluster

CLUSTER.md, "Upgrading a cluster", was run on 2026-11-15 ("Tried on
the test containers: an upgrade" there has the results): steps 1, 2, 3,
6 and 7 on the lab cluster, step 4 on a fresh cluster of two data nodes
and a witness built from a branch pinned to ClickHouse 26.3.60.2, step 5
not run (the two builds differed by a skip index only, nothing a
dashboard save could drop). Every expectation below held; the lease
moved zero times in both orders because the leader's restart is shorter
than the lease. On the lab (two shards and an ingest node), with a load
running against the ingest node and a search every few seconds against
each engine:

1. **The procedure as written, same pins.** Install the cluster from
   one build, then upgrade it to a build with a higher version and the
   same ClickHouse and Vector, in the section's order. Expect: no event
   lost (count the generator's sequence afterwards), searches failing
   only on the node that is restarting, the lease moving once when the
   leader's turn comes, doctor without a failure on every node at the
   end.
2. **The witness today.** If the lab has no witness, join one
   (`cluster join --witness`). `sudo ./logline upgrade --check` on it:
   expect "no install found" (D234-7).
3. **The schema step replicates.** Build the second version with one
   more skip index in `internal/schema` (a throwaway branch). Upgrade
   the first node of a shard: expect the index on its twin too
   (`system.data_skipping_indices` there), doctor's `events schema`
   showing the build on both, and the old engine on the twin searching
   as before.
4. **A moved ClickHouse pin.** Install the cluster from a build pinned
   to an older ClickHouse (a throwaway branch with the pin and its
   checksums), then upgrade to main's pin: the witness's Keeper by hand
   first, as the section says, then the data nodes. Expect the quorum to
   hold with Keepers of two versions, replication between the two
   servers both ways, and note any search that fails from a new engine
   on an old replica (D234-2, D234-3).
5. **What the freeze is for.** With one data node upgraded, save a
   dashboard on the old engine that the new engine saved first with
   something only it knows (a new panel type, if the two builds differ
   by one): expect the old engine's save to drop it. This is the case
   D234-3 forbids; it is here to see that the rule is needed, not that
   it holds.
6. **Out of order.** Upgrade the leader first on a fresh cluster:
   nothing refuses today; note how many times the lease moves.
7. **Going back.** `upgrade --rollback` in the reverse order: every
   node on the first build again, doctor without a failure, the extra
   index of step 3 still on the table and harmless.
