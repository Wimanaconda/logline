# RBAC: decisions for review (#35)

Written for the owner before the merge of the RBAC pull request. Each
decision says what was built, why, what else was possible and what a
change would cost. The ones marked **Needs an answer** are open; the
rest are built and need only a yes. Comment on a line in the pull
request to change one; once the answers are in, this file stays as the
record of why RBAC is the way it is.

The behavior itself is described in [AUTH.md](../AUTH.md) ("Roles and
capabilities", "Index access" and the endpoint table); this file is the
reasoning.

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Shape of a role | a name, a flat set of capabilities, an index list | yes? |
| 2 | Built-in roles | `readonly` < `user` < `power` < `admin`, each holding the one below | yes? |
| 3 | Which built-ins can be edited | `admin` never; the others' indexes and description, not their capabilities | yes? |
| 4 | Capability names | 24, beyond the issue's list; 12 reserved for features not built | yes? |
| 5 | What existing accounts keep | exactly today's behavior per role; no data migration | yes? |
| 6 | An account's own index list | **replaces** its role's, does not add to it | yes? |
| 7 | Index patterns | `*` ordinary, `_*` the platform's own; `*` never reaches `_` indexes | yes? |
| 8 | Where index access is enforced | the base `WHERE` of every query; no 403, just no rows | yes? |
| 9 | No escalation | grant only what you hold; conservative pattern check | yes? |
| 10 | When access is read | on every request; jobs at run time; held results close when narrowed | yes? |
| 11 | API tokens | `search` and `full` as before, both at the owner's current access | yes? |
| 12 | SSO mapping | stored and tested now, applied by #7; default `readonly` | yes? |
| 13 | Storage | `roles.json` beside `users.json` | yes? |
| 14 | The terminal | not bound by index access or the no-escalation rule | yes? |
| 15 | `_metrics` and the Health trends (#5, #33) | `readonly`, `user` and `power` hold `*` and `_metrics`; `_internal` and `_audit` stay admin-only | agreed (option a) |
| 16 | Built-in dashboards over `_internal`/`_audit` (#32) | proposed in #32 (D32-9): hide a built-in the viewer can read none of the indexes of | proposed |
| 17 | Index-list editor on the Users page | a browser prompt | yes, or ask for a form |
| 18 | `services.control` split (#412, D-SEC-3) | `operations.run` and `upgrades.run` beside it; roles and tokens that held it get both, once | agreed 2026-11-20 as built |
| 19 | Objects that run as their owner (#412, D-SEC-2) | a change by someone else needs access covering the owner's; an owner who may not stops it | agreed 2026-11-20 as built |

## 1. Shape of a role

A role is a name, a description, a set of capabilities and a list of
index patterns. Capabilities are flat strings (`search`,
`dashboards.write`, `users.write`) with no hierarchy and no implication
between them, so a custom role is exactly the set it lists and the
matrix in AUTH.md can be read row by row. The issue asked for this.

*Alternatives:* capabilities that imply others (`dashboards.admin`
implying `dashboards.write`). Rejected: implication is a second place to
look when reading what a role can do.

## 2. Built-in roles

`readonly`, `user`, `power`, `admin`, each holding everything the one
below holds (a test checks the nesting). The contents follow the issue:

- `readonly`: `search`, `dashboards.read`.
- `user`: plus `dashboards.write`, `searches.save`, `tokens.write`, and
  `inputs.read` and `health.read`, which `user` has today.
- `power`: plus `dashboards.share`, `searches.share`,
  `searches.schedule`, `alerts.write`, `lookups.write`, `macros.write`,
  `sourcetypes.workbench`. Every one of these is reserved (decision 4),
  so **today a `power` account can do exactly what a `user` can.**
- `admin`: every capability.

## 3. Which built-ins can be edited

`admin` cannot be changed at all, so there is always a role that can
administer everything and the last-admin rule (one active account with
the `admin` role must remain) keeps meaning what it says. The other
three take a new index list and description, so a site that wants
`user` to see only `web*` does not need a custom role; their
capabilities are fixed and come from the code, so they move with the
engine when a reserved capability's feature lands. Only the changed
fields are stored.

*Alternatives:* fully editable built-ins (a site could strip `search`
from `readonly`, and upgrades could no longer add capabilities to them),
or fully fixed ones (every index restriction needs a custom role).

## 4. Capability names

The issue's list plus what the existing endpoints needed to keep
today's behavior. Added: `dashboards.read`, `dashboards.admin` (change
anyone's dashboard), `searches.admin` (see and cancel everyone's
searches and jobs, and the per-admin concurrency cap), `tokens.write`,
`tokens.admin`, `inputs.read`, `health.read`, `settings.write`. The
issue's "macros", "scheduled searches" and "the sourcetype workbench"
became `macros.write`, `searches.schedule` and `sourcetypes.workbench`.

Reserved (named now, no feature behind them yet): `dashboards.share`,
`searches.save`, `searches.share`, `searches.schedule`, `alerts.write`,
`lookups.write`, `macros.write`, `sourcetypes.workbench`,
`inputs.write`, `sourcetypes.write`, `config.history`, `settings.write`.
They are in the roles now so a role keeps its meaning when the feature
arrives; the Roles page marks them "not built yet". *Since then every
one but `macros.write` has its feature; `dashboards.share` came last,
with private dashboards
(#103).*

Renaming one later means a step that rewrites custom roles in
`roles.json`; cheap now, worth settling before release.

## 5. What existing accounts keep

Nothing on disk changes: the role names `admin`, `user` and `readonly`
are kept, an account with no index list of its own searches its role's,
and every endpoint answers each existing role as before. One difference:
`readonly` and `user` accounts no longer reach `_internal` and `_audit`
(decision 7). A test loads a `users.json` written before roles existed.

## 6. An account's own index list replaces its role's

An account can have its own index list (Users page, `logline users
indexes`), and when it does, that list is used **instead of** its
role's.

*Alternatives:* add it to the role's (then an account can only be
widened, never narrowed, by its own list) or intersect them (then it can
only be narrowed). Replacing does both and is the easiest to read on
the Users page ("web" or "* (role)"). It is also why setting an
account's list needs `roles.write` and not just `users.write`.

## 7. Index patterns

A pattern is an index name, a name with `*` as a wildcard, `*` for
every ordinary index, or `_*` for the platform's own. A pattern that
does not start with an underscore never matches an underscore index, so
`*` and `*-prod` stay out of `_internal` and `_audit`, the same way
`index=*` in a search already does. An empty list reads nothing. The
built-ins other than `admin` have `*` and `_metrics` (decision 15);
`admin` has `*` and `_*`.

## 8. Where index access is enforced

The planner adds the account's patterns to the base `WHERE` of the one
query that reads the events table, next to the time range; every later
command can only narrow that, and `join`, `append` and subsearches are
refused by the planner, so no API path reads around it. A search over a
forbidden index returns no rows, exactly as one over an index that does
not exist, instead of a 403 that would confirm the index exists. The
data sources and the fields of an index on the search page leave such
indexes out the same way. An integration test checks against a real
ClickHouse that the SQL selects exactly the indexes the Go matcher
allows, including names whose underscores LIKE would treat as wildcards.

The planner fails closed: handed no index list at all it writes a
condition that selects nothing, the same as an empty list, and only the
explicit list `*`, `_*` lifts the condition. That list has one
constructor (`auth.EveryIndex`, the admin role; `chsql.EveryIndex`, the
terminal and the test corpus), and a role read from `roles.json` without
an `indexes` key gets an empty list, so a key lost from a file or a nil
slipping through a code path can only narrow a search, never widen it.

*Note:* when `join`, `append` or subsearches are built, each sub-search
must go through the same planner path with the same index list.
Building them is phase 1b work, so this goes on that work's checklist.

## 9. Nobody grants more than they hold

Creating or changing a role, assigning one, setting an account's index
list and mapping an SSO group are allowed only within the caller's own
capabilities and indexes, and `users.write` manages (changes, resets,
disables, deletes) only accounts whose access the caller holds. Nobody
can change their own role or index list, or disable or delete
themselves. Admins hold everything, so this never limits them; it is
what makes a custom "helpdesk" role with `users.write` safe.

The index check is conservative: a pattern counts as held when the
caller has it verbatim or the catch-all for its kind (`*` or `_*`). So a
holder of `web*` cannot grant `web-a`, although `web*` covers it.
Matching glob against glob exactly is possible but not worth it yet. The
same check decides whether a held job result stays readable after an
account's indexes change (decision 10, caveat).

## 10. When access is read

On every request, from the account's current role. A role change
reaches open sessions, API tokens and queued search jobs at once,
without anyone signing out. A search job uses its owner's indexes as
they are when it runs, not when it was submitted. A finished job keeps
the index list it ran with, and reading the job, its result, or slicing
it for a dashboard panel, answers 403 when that list is no longer within
the reader's indexes; widening keeps it readable.

*Caveat:* "within" is the conservative check of decision 9, so widening
counts only when the new list still holds each pattern the job ran with
verbatim, or the catch-all for its kind. An account moved from `web` to
`w*` has been widened in fact, but its held results close as if it had
been narrowed, until the search runs again. Pattern-against-pattern
coverage would lift this; it is not built because the cost is one rerun
of a search and the check stays easy to reason about.

## 11. API tokens

Unchanged in shape: a `search` token can only call the search
endpoints, and a `full` token acts with its owner's capabilities and
indexes **as they are at each use**, never as they were at creation. A
token limited to a subset of its owner's indexes is in AUTH.md "Not yet".

## 12. SSO group mapping

The mapping (directory groups to roles, a default role, deny unmapped)
is stored in `roles.json`, editable on the Roles page and through
`PUT /api/sso/mapping`, audited, and unit-tested, but nothing applies it
until OIDC and LDAP sign-in land (#7). Decisions inside it: group names
match without regard to case; an account whose groups map to several
roles gets all of them added together (local accounts keep one role);
with neither a default role nor deny unmapped, the default is
`readonly`.

## 13. Storage

`roles.json` in the data directory (mode 0600), beside `users.json`,
written atomically and reloaded when the CLI changes it, as the other
auth files are. Backups already take the whole data directory. A
corrupt `roles.json` stops the engine from starting, as a corrupt
`users.json` does. Everything moves to SQLite with the other auth files
when that store arrives, and into the configuration repository with
#29 (roles, never secrets).

## 14. The terminal

`logline users ...` and `logline roles ...` act as root on the host,
the break-glass path, so the no-escalation rule does not apply to them;
their changes are audited with the actor `cli`. `logline spl run` reads
ClickHouse directly and is not bound by index access.

## 15. `_metrics` and the Health trends (agreed: option a)

#5 puts host and component metrics in `index=_metrics`, and #33 draws
the Health page's trend charts as searches over it. With `*` alone,
`_metrics` starts with an underscore and so would be admin-only, but
`user` and `power` can see the Health page (`health.read`), so their
trend charts would come back empty. Options:

- a. Add `_metrics` to the built-in index lists by default.
- b. Let the Health page's own charts run as the engine, not as the
  viewer, and keep `_metrics` admin-only for ad hoc search.
- c. Name it without the underscore (`metrics`), so `*` reaches it.

**Answer: a.** `readonly`, `user` and `power` hold `*` and `_metrics`
(`readonly` too, so that each built-in still holds everything the one
below it holds); `admin` keeps `*` and `_*`; `_internal` and `_audit`
stay admin-only. The data is not sensitive the way `_audit` is, and the
charts stay ordinary searches anyone can rerun, which is what #33 asks
for. `_metrics` is a pattern without a wildcard, so it grants exactly
that index, and the `*` rule is unchanged: it never reaches an index
under `_`. An admin who wants it back to admin-only edits the three
roles' index lists on the Roles page or with `logline roles set`.

## 16. Built-in dashboards over `_internal` and `_audit` (proposed in #32)

#32 ships self-monitoring dashboards (ingest, search activity, health,
audit). Panels run as the viewer, so a non-admin opening the audit or
search-activity dashboard sees empty panels. Options: show those
dashboards only to accounts that can read the indexes they use (the
list can check the indexes named in the panels' searches); or mark them
"admin" in the list; or leave them empty. Recommended: hide what the
viewer cannot read, decided in #32.

*Update:* #32 (PR #41) gives each built-in the list of indexes it reads,
and its decision D32-9 proposes the list leaves out a built-in the
viewer can read none of the indexes of; Ingest stays, with the viewer's
own indexes. The `merge-preview` branch has it working with this pull
request.

## 17. The index-list editor on the Users page

Editing an account's own index list uses the browser's prompt box
(comma-separated patterns, empty for none, `role` to go back to the
role's). It works and matches the confirm and alert boxes the page
already uses, but it is plain. A small inline form is a short follow-up
if you want one.

## 18. `services.control` split (#412)

`services.control` was described as "restart services and read their
logs", but it also opened the steps the root helper runs (restore, the
backup target and passphrase, cluster removal), release uploads and
upgrades. A custom role given it to read logs was near-root. Two
capabilities now hold those: `operations.run` (the helper's steps but
the upgrade ones) and `upgrades.run` (fetch, upload and stage a release,
upgrade, roll back, the update check and banner); `services.control`
keeps restart, logs, the license, support cases and applying the proxy
to ClickHouse (which restarts it); *superseded in 1.9.0 for the license,
which is gone*. The split is additive: on the
upgrade, every custom role and every token with a capability list that
holds `services.control` gets both, once (`roles.json` records it under
`migrations`), with a `role.migrate` or `token.migrate` audit line and a
configuration-history commit. Taken away afterwards, they stay away.
The alternative, a new capability without migrating, would have cut
every custom operations role off from the Backups and Upgrade pages on
the day of the upgrade.

## 19. Objects that run as their owner (#412)

Saved searches, dashboard reports and embed links, summaries and
Unusual activity alerts act with their owner's indexes. `searches.admin`
and `dashboards.admin` let a delegated admin with a narrow index list
change those objects, and so read through them what the owner may: a
confused deputy. The rule now: a change of what such an object runs, or
where its results go, by someone other than the owner needs the
editor's indexes to cover the owner's of now (`auth.IndexesCover`, the
comparison the no-escalation rule uses) and the capabilities the
object's features need; otherwise `403 owner_access`. Built-in alerts
run with every index, so their search is read-only for everyone; a
copy is the editor's own. And an owner who is deleted, disabled, loses
`search` or reads no index stops the object acting as them, visibly
(the object's page, the run's error, the Health page's run-as owners
check), not silently with zero rows. Admins hold every index, so no
existing setup run by admins changes.

## Outside RBAC, in the same pull request

- The username field's `pattern` attribute was invalid under the
  regular-expression flags browsers now use, so the browser let any
  name through to the server (which still refused it). Fixed.
- This work is on the branch `claude/new-session-4rqvxd`, not one named
  after the issue: the session that built it could only push there.

## For the owner to test

What needs the real host, a browser on Windows, or real self-logged
data. Everything else ran in the pull request's checks (below).

1. **Upgrade an existing install.** Build from the branch, replace the
   binary on the test host, restart the engine. Every existing account
   keeps its role (`logline users list`); signing in as each works; no
   `roles.json` exists until something changes a role.
2. **The platform's own indexes.** As a `readonly` or `user` account,
   `index=_audit` and `index=_internal` find nothing, and they are not
   in Global Sources on the search page; as an admin both are there with
   data from the self-logging inputs.
3. **The Roles page** in your browser (on Windows): create a custom role
   with a few capabilities and `web*` style patterns, assign it on the
   Users page, sign in as that account in a private window and check the
   navigation shows only what it may use and its searches only reach its
   indexes. Change the role's indexes while that account is signed in:
   its next search follows without signing out.
4. **An account's own index list**: on the Users page, Edit the indexes
   of a `user` account, search as it, then type `role` to go back.
5. **Narrowing closes held results**: as a `user`, open a dashboard
   (its shared base runs as a job), then narrow that account's indexes
   as admin and refresh the dashboard: the panels rerun under the new
   list instead of showing the old rows.
6. **Escalation**: create a custom role with only `search`,
   `dashboards.read` and `users.write`; as an account holding it, try to
   create an admin, reset the admin's password and set an index list.
   All three are refused (403); creating a `readonly` account works.
7. **The audit trail**: after the above, `index=_audit event=role.*`
   and `event=user.update` show each change with what it was before.
8. **The terminal**: `logline roles list`, `logline roles add`,
   `logline roles set user --indexes 'web,os'`, `logline users indexes
   <name> web`, while the engine runs; the UI reflects each change on
   the next request.
9. **The search account's profile**: the corpus under the search
   profile (`LOGLINE_CH_SEARCH_DSN`) with a restricted account's
   searches, to confirm the index condition runs under the profile's
   constraints (it uses only `startsWith`, `LIKE`, `=` and `IN`).

### What already ran

- `gofmt -l .` empty, `go vet ./...`, `go test -count=1 ./...`, at every
  commit on the branch.
- `LOGLINE_CH_DSN=... go test -tags integration ./...` against
  ClickHouse 26.8.34.13 (the pinned version) in Docker: the whole SPL
  corpus, unchanged, and the new index access test.
- The Roles and Users pages driven in headless Chromium against a local
  `logline serve` with the fixture dataset and an `_internal` event: a
  custom role created and assigned, an account's own list set through
  the page, a `readonly` account limited to `web, app-*` seeing only
  `web` in searches and data sources while the admin saw all four
  indexes, no script errors.
- Not run: anything on a systemd host, the installer, OIDC or LDAP.
