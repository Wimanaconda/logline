# Sourcetype library: decisions for review (#31)

Written for the owner before the merge of the sourcetype library. Each
decision says what was built, why, and what else was possible. The ones
marked **needs answer** are open. The decisions are numbered (D31-n) and
indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md). The
behavior is described in [INGESTION.md](../INGESTION.md), "The
sourcetype library".

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Library and built-ins | built-ins stay built in; their library entries add samples and tests; importing one overrides it | proposed |
| 2 | Entry names | widely used names (`aws:cloudtrail`, `nginx:error`) | answered (D31-2): keep them |
| 3 | Copies and upgrades | a whole copy tied to `{name, version}`; only the latest version ships; upgrade replaces, keep declines | proposed |
| 4 | Who may | import and upgrade: admin; try: user, bounded | proposed |
| 5 | Reaching Vector | not on import; `logline vector apply` (and Apply on the Inputs page with #34) | proposed |
| 6 | Compiler fix | an optional regex group that did not match is no field (was `null`); numbers skip empty fields (was `0`) | proposed (changes built-in output) |
| 7 | Container logs | `_raw` is the container's line, not the driver's JSON; JSON lines parsed into fields | proposed |
| 8 | Timestamps without a zone | read in Vector's time zone; set `timestamp.timezone` on the copy | proposed |
| 9 | PostgreSQL client address | authentication lines lack `src` unless `log_line_prefix` has `%h` | proposed |
| 10 | CloudTrail | one record per event; delivered files with `Records` are not split | proposed |
| 11 | Windows | NXLog's flat JSON only; Winlogbeat's nested shape later | proposed |
| 12 | Findings in the built-ins, not changed here | `syslog` drops RFC 5424 structured data; `linux_secure` sets `src` to the host on sudo lines | answered (D31-12): fix both in a follow-up; done as version 2 of both entries (2026-11-13) |
| 13 | Trying runs Vector inside the engine | only the configured binary (`$LOGLINE_VECTOR_BINARY`, else the installed path), under the engine's sandbox; no PATH lookup, no Docker | proposed (host test) |

## 1. The library and the built-ins

The five starter formats that already ship as built-in sourcetypes
(`syslog`, `journald`, `linux_secure`, `nginx:access`,
`apache:access`) stay built in: inputs and the self-logging setup use
them without an import. Their library entries take the definition from
the built-in (one source, checked by a test) and add what the library
has that the built-ins lacked: samples, a Vector test, documentation
links and field lists. Importing one makes a copy of the built-in that
replaces it under the same name, the way to change a built-in today.
The ten new formats exist only in the library until imported.

*Alternative:* move the built-ins into the library and import them on
install. That changes nothing a user sees, and it adds an import step
to every installation.

## 2. Needs an answer: entry names

The entries use the names these formats commonly go by
(`nginx:error`, `apache:error`, `haproxy:http`, `mysql:error`,
`docker:json`, `kubernetes:container`, `windows:event:json`,
`aws:cloudtrail`, `gcp:audit`, `postgresql`). Searches people bring
along use such names. Entry names follow common usage. Nothing here
contains a Splunk mark (CONTRIBUTING.md rule 4), and no add-on was
looked at (rule 5).

Options: keep these names; or use names of our own (for example
`cloudtrail`, `nginx-error`). Renaming before a release only means
renaming entry directories and names. After a release it means a
migration of imported copies. **Answered (D31-2):** keep these names.

## 3. Copies and upgrades

An import is a whole copy with `"library": {"name", "version"}`. The
library ships only each entry's latest version, with a note per version.
An upgrade replaces the copy with the latest version under the copy's
name, so the diff shows the tenant's own changes (the `-` lines) that
the upgrade drops. `--keep` (Keep mine on the page) records the version
as declined so it is not offered again; a later version is.

*Alternative:* a three-way merge of the tenant's changes onto the new
version. That needs every old version shipped and a merge that can
conflict. Changes to imported sourcetypes are expected to be small (a
time zone, an extra extraction), so they are easy to redo after an
upgrade, and the diff shows them.

## 4. Who may

Importing and upgrading change the configuration, so they need the
`admin` role, as the CLI's writes need root on the host. Trying an entry
or a sourcetype on pasted lines changes nothing, but it runs Vector, so
it is allowed to `user` and bounded: up to 50 lines of 16 KiB, one trial
at a time across the engine, 30 seconds.

With #35 (RBAC) merged first, import and upgrade are under `sourcetypes.write`
and trying under `sourcetypes.workbench` (the `power` role); both
capabilities stopped being reserved with this merge. Whichever
pull request merges second makes that change, a few lines in
`internal/server/server.go` and `app.js`.

## 5. Reaching Vector

An import or upgrade writes the tenant's sourcetype, and it reaches
Vector when the configuration is applied (`logline vector apply`, as for
any sourcetype change today). The page and the CLI say so after each
change. Apply from the Inputs page, with the diff of Vector's
configuration, is #34.

## 6. The compiler fix (changes built-in output)

The library's tests found a bug in the VRL compiler that the built-ins
share. A regex group that took no part in the match came out as a
`null` field, and the numeric conversion then turned an empty field into
`0` (VRL's `to_float(null)` is 0). An `apache:error` line without a
client had `src: null, src_port: 0`, and an `nginx:access` line without
the referer and user agent had `http_referrer: null`. Now such a group
is no field at all, and numbers skip fields without a value.

The fix is exactly that wide: a group that matched the empty string
(an nginx line with `"" ""` for the referer and user agent) stays a
field with an empty value, as it was before. The review caught the
first version dropping those too, because VRL's `compact` removes
empty strings by default; the compiler now calls it with
`string: false`, so it removes the nulls only.

After the next `vector apply`, events from the built-ins lose those
null fields. A search like `isnull(http_referrer)` still finds those
events, but the fields no longer show as present with a null value.
The golden `testdata/vector/vector.yaml` changed only in those lines.
It is its own commit, so it can be taken or left on its own.

## 7. Container logs

For `docker:json` and `kubernetes:container`, `_raw` becomes the
container's own line, not the logging driver's wrapper. The stream, the
container id, and the namespace, pod and container (from the file path)
become fields. A line that is itself a JSON object is parsed into
fields. Searching for terms then finds what the application wrote.

Lines pasted into these entries on the page (or sent to the trial
endpoint) run as a file input reading the entry's sample path, so the
fields the path gives appear, and the answer names the path; the page
says those fields are the sample path's, and a real input takes them
from its own files. The same holds for an imported copy of such an
entry tried by name.

*Alternative:* keep the wrapper in `_raw`. That is truer to the file,
but every search would match the driver's keys.

## 8. Timestamps without a zone

The nginx error log, HAProxy's accept date, PostgreSQL's default prefix
(whose zone is an abbreviation such as `CET`, which is ambiguous) and
NXLog's `EventTime` carry no usable offset. They are read in Vector's
time zone, the host's local zone, which is UTC on most servers. A tenant
whose sources log local time sets `timestamp.timezone` on the imported
copy. The library cannot know the zone of someone else's server.

## 9. PostgreSQL and the client address

With the default `log_line_prefix`, PostgreSQL logs the client address
on the "connection received" line, and the user on the "connection
authorized" and failure lines, so the authentication lines lack `src`
for the Authentication model. A server whose prefix includes `%h` would
need its own variant. Documented; a `postgresql` variant for a prefix
with `%h`, or joining the two lines at search time, is a follow-up if
wanted.

## 10. CloudTrail

The entry expects one record per event, as EventBridge and CloudWatch
Logs deliver them. A delivered S3 file holds `{"Records": [...]}`, and
splitting it into events is a job for the input (an S3 input is not
built yet), not for a sourcetype.

## 11. Windows events

The entry reads the flat JSON NXLog writes, with the event data's own
names at the top level. Winlogbeat's nested shape (`winlog.event_data.*`)
would be a second entry. Logons (4624, 4625) map to the Authentication
model; process creation (4688) sets `process`.

## 12. Needs an answer: two findings in the built-ins, not changed here

Writing samples for the built-ins showed two things this pull request
leaves as they are, because changing a built-in changes what existing
installations index:

- `syslog` keeps the app, pid, severity, facility and message, but drops
  RFC 5424 structured data (`[exampleSDID@32473 order="4211"]` is lost).
  Recommended: keep it as a `structured_data` object field.
- `linux_secure` sets `src` to the host itself on sudo lines (the
  Authentication model wants a source; sudo has none but the host).
  Recommended: leave `src` out for sudo, or keep it and document it.

Each would be a new version of the built-in's library entry and its own
small pull request.

*Answered (D31-12): fix both, in one follow-up pull request. Done as
version 2 of both entries: the structured data is kept as
`structured_data`, and a sudo line no longer has a `src`.*

## 13. Trying runs Vector inside the engine

`POST /api/sourcetypes/try` runs the same `vector vrl` the CLI's
`sourcetypes test` runs, but only with the binary the engine is
configured with: `$LOGLINE_VECTOR_BINARY` (the installer's unit sets
it), else `/opt/logline/bin/vector`, as the engine's user, inside the
engine's systemd sandbox, with temporary files under `PrivateTmp`. The
server never looks for a `vector` on its PATH and never starts Docker
for a request; those fallbacks belong to the command line, for
development on any machine. That needs the host to confirm (below).
Without the binary it answers 503 and the page says so.

## For the owner to test

1. **Trying on the host.** On the Inputs page, open an entry and press
   Try its own samples; then paste a few lines of a real log and Try
   these lines. Both answer within seconds. This is the engine running
   Vector under its sandbox.
2. **Import and apply.** Import an entry that matches a log on the host
   (`nginx:error` or `journald` if nothing else), point an input at it
   with that sourcetype, run `sudo logline vector apply`: Vector
   validates and restarts, and the events arrive with the entry's fields
   (`index=<it> sourcetype=<it> | stats count by level`).
3. **Real logs through the CLI.**
   `logline sourcetypes test <entry> --library --file <a real log>` for
   any format you have on hand: PostgreSQL, MySQL, HAProxy, Docker or
   Kubernetes logs, CloudTrail or GCP audit exports. Compare the fields
   with the log; anything missing or wrong is a new version of the entry.
4. **The compiler fix after apply.** After `vector apply`, an nginx or
   Apache access line without a referer has no `http_referrer` field
   (it was `null`), and `status` and `bytes` are still numbers.
5. **Upgrade.** In the data directory's `sourcetypes.json`, set an
   imported copy's `library.version` to 0 and change its description:
   `logline sourcetypes list` marks it `*`, the page's Review shows the
   diff, Keep mine keeps it, and Take replaces it.
6. **On Windows**, with Docker Desktop:
   `go test -tags integration ./internal/ingest/library/` runs every
   sample through the pinned Vector image. That checks the Docker
   fallback mounts temporary files correctly from Windows paths.

### What already ran

- `gofmt -l .` empty, `go vet ./...`, `go test -count=1 ./...`.
- `go test -tags integration ./internal/ingest/library/`: all 15
  entries, 46 samples, through `timberio/vector:0.61.0-alpine` in Docker.
  The expectations were written by `-update` and reviewed line by line
  against each format's documentation (PRI decoding, time zones,
  optional parts).
- The SPL corpus against ClickHouse 26.8.34.13; the golden Vector
  configuration regenerated (decision 6 is its only change).
- The library on the Inputs page in headless Chromium: filter, open, try
  an entry's samples through Vector, import under another name, the
  sourcetypes table showing the copy, the upgrade diff, and Take.
- Not run: anything on a systemd host, the engine running Vector under
  its sandbox, `vector apply` with an imported sourcetype.
