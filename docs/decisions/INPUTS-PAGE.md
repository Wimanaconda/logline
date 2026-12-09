# Inputs page: decisions for review (#34)

Written for the owner before the merge of the Inputs page. Each decision says
what was built, why, and what else was possible; the ones marked
**needs answer** are open. Numbered D34-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[INGESTION.md](../INGESTION.md), "The Inputs page".

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Applying | write the validated config; Vector's `--watch-config` reloads it; the page reports what its health check knows; Restart Vector only when that fails | proposed |
| 2 | Counting an input's events | by the source its tagging gives events without one; no input column | **needs answer** |
| 3 | Vector's errors per input | `index=_internal sourcetype=vector`, by `span.component_id` (`in_<id>`, `tag_<id>`) | proposed |
| 4 | Two steps | a saved change waits for Apply; the page says so | proposed |
| 5 | HEC tokens | made by the server, shown once on creation or on the edit that makes an input HEC, never in the list or the audit | proposed |
| 6 | Who may | changes, trials and Apply: the `inputs.write` capability (admins); the list: `inputs.read` | done in the merge with main |
| 7 | No unvalidated apply | without Vector to validate, Apply refuses (the CLI keeps `--no-validate`) | proposed |
| 8 | The engine's own inputs | grouped as "Logline's own", editable like the rest | proposed |
| 9 | A library sourcetype in the form | imported on save; works once #40 merges, a no-op before | proposed |
| 10 | A UI helper fix | `el()` leaves out a null attribute instead of writing "null" | proposed |

## 1. Applying without a restart

The issue says Apply "restarts Vector through the helper". Vector already
runs with `--watch-config` (the installer's unit; `logline vector apply`
relies on it), so a validated configuration written in place is reloaded
by Vector within a second or two, with no gap in listening for the inputs
that did not change. A restart drops every listener for a moment. So
Apply writes, then checks Vector's health endpoint (`LOGLINE_VECTOR_API`,
127.0.0.1:8686) for up to five seconds; when Vector does not answer, the
page offers **Restart Vector**, which is the Health page's existing
restart through the helper (admin, audited).

The page says what that check knows: "configuration written; Vector is
healthy", not "Vector reloaded it". Health is 200 when Vector rolled the
reload back too: a port something else listens on passes `validate
--no-environment` and fails at start, and Vector keeps the configuration
it was running. The error it logs then reaches the input's card through
decision 3 within a minute or two, and the page says so.

## 2. Needs an answer: counting an input's events

The events table has no input column. The page counts an input's events
by the source its tagging gives an event that arrives without one
(`syslog:5514`, `tcp:5515`, the file path, the journal unit) and says on
the card what it counted by. That is exact for syslog, TCP, UDP, HTTP,
file and per-unit journal inputs, but misses events whose sender sets its
own source, which HEC clients often do. An input reading the whole
journal is counted by its index and sourcetype instead.

*Alternative:* the input's tagging adds the input id to every event as a
field (`input=syslog-main`). Counts become exact for every type, and
`input=` becomes searchable. It costs one short field per event, and only
events indexed after the change have it.

Recommended: add the field, in a small follow-up, and count by it when
it is there.

## 3. Vector's errors per input

Vector's own log, in `index=_internal` through the `vector` sourcetype,
names the component a message is about in `span.component_id`. That was
checked here against Vector 0.61's JSON log, with a transform failing on
purpose. The card shows the errors and warnings of the last hour for the
input's source (`in_<id>`) and tagging transform (`tag_<id>`), and the
latest message. An integration test runs the query on a real ClickHouse.

## 4. Two steps: save, then apply

A change is saved to `inputs.json` at once and reaches Vector at Apply.
That lets several changes go in one validated reload, with a diff to
review first. The page shows a banner while anything is pending:
inputs, sourcetypes, or a changed secret such as a new HEC token. When
the configuration cannot be rendered at all (something stored no longer
validates, say an `inputs.json` edited by hand), the banner shows that
error in place of the pending text and Review and apply stays, so the
page never looks as if nothing were wrong.

Two admins can be on the page at once. The store takes a mutex around
each read-modify-write of `inputs.json` and `sourcetypes.json`, so two
saves both land, and Apply takes one of its own, so two applies take
turns rather than sharing the staged files (the first's cleanup would
remove them from under the second's validation). The mutexes are
in-process: `logline vector apply` at a shell on the same host is not
serialized against the engine, as before.

## 5. HEC tokens

The server makes a HEC input's token (a client cannot choose one) and
answers it once, as API tokens are answered: on creation, or on the edit
that changes an existing input's type to HEC, since the previous type
had no token to keep and nobody would otherwise see the new one. The
page shows it the same way in both cases. It is never in the list, any
other update's answer, the diff (secrets are references there) or the
audit log. After that it is in `secrets.json` on the host, as before. An
edit away from HEC drops the token; changing back later makes a new one.

*Alternative:* refuse a type change to HEC with a 400 and have the admin
delete and re-add the input. Answering the token on that one edit is
the same code path as creation and keeps the form's type field usable.

## 6. Who may

Adding, changing, deleting, trying and applying are admin, as the CLI's
writes need the host. The list stays visible to `user` and up, as today.
With #35 (RBAC) these map to the reserved `inputs.write` capability,
which then stops being reserved; whichever pull request merges second
makes the change.

## 7. No unvalidated apply

When the engine cannot find Vector to validate (no installed binary, no
Docker), Apply answers 503 and writes nothing. The CLI keeps
`--no-validate` for a person at a shell who knows why.

A refused validation writes nothing either: `vector.yaml` and
`secrets.json` are both staged (`.staged.vector.yaml`,
`.staged.secrets.json`, in the directory Vector's validation sees), the
staged configuration names the staged secrets file so a token that is new
in this apply resolves, and the two are swapped in only after `vector
validate` accepts them. The first version of this branch wrote
`secrets.json` before validating; a unit test of the sequence
(`TestApplyStagesBothFiles`) now runs on every platform, stand-in Vector
or not.

## 8. The engine's own inputs

The installer's `self-*` inputs (the engine's, Vector's and ClickHouse's
logs, the audit log) sit in their own group, "Logline's own", and can be
edited like any other. Making them read-only would also stop their index
or sourcetype from being changed when someone needs to.

## 9. A library sourcetype in the form

The sourcetype field suggests the tenant's sourcetypes and, when #40 is
merged, the library's entries. Choosing a library entry imports it on
save. Before #40 merges, `GET /api/library` answers 404 and only the
tenant's sourcetypes are offered.

## 10. A fix to the UI helper

`el()` wrote an attribute whose value was `null` as the text "null". It
now leaves it out. Nothing relied on the old behavior, and the form's
optional attributes (a port's min and max) need the new one.

## For the owner to test

1. **The page on the host.** Inputs shows each group with cards; the
   installer's `self-*` inputs are under "Logline's own" with events in
   the last hour; a quiet input says so; the counts agree with
   `index=... source=... | stats count` over the last hour.
2. **Vector's errors.** Add a TCP input on a port something else already
   listens on, apply: its card shows Vector's error within a minute or
   two (through `index=_internal sourcetype=vector`).
3. **Add, try, apply.** Add a syslog input on a free port with
   `linux_secure`, paste an auth.log line in Try a sample, save, Review
   and apply: the diff shows the new source and transform; after apply,
   `logger -n 127.0.0.1 -P <port> -d "test"` (or `nc -u`) arrives in the
   index.
4. **Apply under the sandbox.** Apply validates with
   `/opt/logline/bin/vector` as the engine's user and writes into
   `/var/lib/logline/engine/vector`; Vector reloads (its log says so) and
   the page shows it healthy.
5. **No Vector to validate.** The store refuses bad inputs before
   Vector sees them, so the refusal to check is decision 7: move
   `/opt/logline/bin/vector` aside for a moment, make a change and
   Apply. It answers that Vector is not available, and
   `/var/lib/logline/engine/vector/vector.yaml` and `secrets.json` there
   are unchanged (compare their modification times). Put the binary
   back.
6. **HEC.** Add a HEC input: its token is shown once; `curl` with it
   works after apply; the token is in no audit line and no later answer.
7. **Restart Vector.** Stop Vector (`sudo systemctl stop
   logline-vector`), apply: the page offers Restart Vector, and it works.

### What already ran

- `gofmt -l .` empty, `go vet ./...`, `go test -count=1 ./...`: the API
  (create, validate, clash, HEC token once, edit keeps the token, delete,
  diff, a refused validation that writes nothing, apply, audit lines
  without secrets) with a stand-in `vector`.
- `go test -tags integration ./...` against ClickHouse 26.8.34.13 and the
  pinned Vector image: the state queries on a real ClickHouse (counts by
  source, a file glob, the one-hour and one-day windows, Vector errors by
  `span.component_id`), and a sample through an input and `linux_secure`
  in real Vector.
- The page in headless Chromium against a local `logline serve`: cards
  with receiving, quiet and error states, a new syslog input tried
  through Vector, saved, reviewed and applied (validated by the pinned
  Vector image), the banner clearing after.
- Not run: anything on a systemd host, Vector reloading on its own, the
  helper restart.
- After review, on Windows: `gofmt -l .` empty, `go vet ./...`,
  `go test -count=1 ./...`, `node --check` on `app.js`. The new tests
  run there without a Vector: the apply sequence (both files staged, a
  refusal writes nothing, success swaps both in), sixteen concurrent
  adds, four concurrent applies, the sourcetype defaults through the
  API, and the token answered once on a type change to HEC. The
  stand-in-Vector test (`TestInputsEditAndApply`), which now also checks
  that `secrets.json` stays unwritten after a refusal, is Unix-only and
  was not run.
