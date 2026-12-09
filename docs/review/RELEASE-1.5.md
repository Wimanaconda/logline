# Release 1.5.0: the promise check

The release checklist ([TODO.md](../../TODO.md), "Release 1.2.0") run
for 1.5.0: `v1.4.0..main` (at `6266899`, 2026-11-20: 53 commits, 41
changes and 12 merges, pull requests #381 to #397, then the release pull
request's) read against [VERSIONING.md](../VERSIONING.md), "What the
promise covers", and the packages built as the release builds them.
There was no rehearsal, as for 1.4.0: the owner ships releases without
one (2026-11-18). The four features of the round ran on the lab cluster
as they were built; the gate below ran on `6266899`. The draft of the
release notes is at the end.

## The result

Nothing the promise covers was removed or renamed. No file was deleted
or renamed. No existing corpus case's result changed but the two that
list the sample syslog lines' structured data, which gained a field on
purpose (D386-6). Five changes alter what a 1.4 search or alert gives,
each on purpose (B1 to B5), and one widens what a 1.4 role may do (B6),
taking back the consequence of 1.4's B1. All six are under *Upgrading*
in the notes. Nothing is deprecated.

| | What | Decided |
|---|---|---|
| **B1** | an event without a field matches no comparison on it in the search command (`f!=x`, `f=""`, `f<5`, `f IN (...)`), where a 1.4 search-time field the event lacked compared as empty text in the SQL, so `f!=x`, `f=""` and `f=*` matched the event; `f=*` now means "has the field" (an empty value counts); `NOT f=x` keeps the events without `f` for every kind of field, where 1.4 dropped them for the columns a sourcetype's extraction, a lookup or `eval` made (null there) (#394) | D386-1; D386-2, kept by the owner 2026-11-20. A fix: the in-process `search` already read it so, and the 1.4 corpus had no case on a missing field |
| **B2** | `where` and `eval` read a missing search-time field as null: `where f!="x"` and `where NOT f="x"` leave out the events without `f`, `if(f!="x", 1, 0)` gives 0 for them (1.4: kept, and 1); `LIKE`, `like()` and `match()` likewise (#394) | D386-3; what the in-process evaluator already did. `isnull(f)` asks for those events |
| **B3** | after `spath` without a path, `table` and `fields` give a field holding a JSON array or a repeated XML element as a multivalue (1.4: one text value, `['a','b']`), and `where`, `search` and `stats` BY read its values; `stats` BY a multivalue column (`split`, `rex max_match`, `makemv`, `tags{}`) counts the event in a group per value, where 1.4 grouped by the whole array (#384) | D345-1, D345-3, D345-4. Closes the #345 difference COMPATIBILITY.md listed, a fix by VERSIONING.md; COMPATIBILITY.md's `spath` row already said `stats count by tags{}` reads a multivalue. D345-1 to D345-5 are agreed as built (2026-11-20) |
| **B4** | a `$word$` in a saved search action written before 1.5.0 (an email's subject or address, a webhook URL's query) now reads as a token, and is empty when the result has no such field; `$$` is a dollar sign. A `$word$` in a webhook URL's scheme, host or path is refused on save, as is an unknown `$alert.<name>$`, and a stored URL whose scheme, host or path a token would change is not sent (#391) | D390-1, kept by the owner 2026-11-20, with this line under *Upgrading*; D390-9. None of the built-in alerts has one |
| **B5** | no action sends more than 1,000 messages in one run, whatever it says, alerts saved before 1.5.0 included (a once-per-combination action under `throttle_fields` could send one per combination in 1.4), and sends that render the same in a run are made once (#391) | D390-5 and D390-6. A 1.4 alert keeps its sends otherwise: it has no mode, tokens or limits |
| **B6** | an account may grant the built-in `readonly` role without holding `tokens.write` itself, so a helpdesk role of `search`, `dashboards.read` and `users.write` can assign `readonly` again, as it could before 1.4.0 (#397). This widens; it narrows nothing | D364-1 as changed by the owner 2026-11-20: `tokens.write` makes only the holder's own tokens within the holder's access, so it is left out of the grant check (`Access.Covers`); the built-in roles keep it |

## How it was checked

Both revisions were compared mechanically (`git grep` of the Go
source outside the tests, at `v1.4.0` and at `6266899`, each set sorted
and compared), then the removed lines outside the tests were read. The
counts are by this round's patterns, so they differ from 1.4's (the
flags count each name once, where 1.4 counted the definitions); what was
removed does not depend on them.

| Covered by the promise | Compared | 1.4.0 | main | Removed |
|---|---|---|---|---|
| The events table | `internal/schema`: the DDL, partition and ordering key | 8 columns | identical (`internal/schema` has no diff) | none |
| `_audit`, `_metrics` and other dotted names | string literals of the form `a.b` in the Go source | 359 | 359 | none, and none added: `alert.fired` gains fields (`sent`, `limited`), the alert events gain `suppressed`, `suppressed_runs`, `suppressed_since` and a correlation's `window_start`, `window_end`, `window`, `correlation`, `events_link` |
| HTTP API: paths and methods | routes registered (`HandleFunc`) | 342 paths, 346 registrations | 343, 348 | none; `POST /api/saved/preview` (`alerts.write` or `searches.admin`, licensed) and `GET /api/agent/v1/install.ps1` (an enrollment key, as the package download) added; no registration line changed, so no route's capability changed |
| HTTP API: shapes | JSON field names in the Go source, and the tag lines with their types | 1306 names, 2347 lines | 1331, 2398 | none: every 1.4 tag line is still there as it was. Added: the actions' `cc`, `body_fields` and `limits` (`max_per_run`, `max_per_hour`, `max_per_day`, `allowed_domains`), their outcomes and preview (`sends`, `duplicates`, `refused`, `would_send`, `run_limit`, `sent_last_hour`, `sent_last_day`, `held_matches`), the summaries' `look_back_minutes`, `indexed_to`, `indexed_from`, `refill`, `merged`, the detections' `correlation`, `timespan`, `generate`; and, outside struct tags, `install_windows` and `uninstall_windows` in `POST /api/agent-keys` |
| Capabilities and roles | `internal/auth/rbac.go` | | | none; no capability or role added; `Access.Covers` skips `tokens.write` (B6) |
| Command line | flag names and the subcommands (`case` labels) under `cmd/` | 254 names, 138 labels | 255, 138 | none; `summaries create --look-back-minutes` added |
| `engine.env` variables | `LOGLINE_*` names in the Go source | 56 | 56 | none, none added |
| Files | the state store's documents ([STORE.md](../STORE.md)), `internal/install/layout.go` | | | none, and no document added: the send counts and the suppression counts live in `saved-state.json`, the marks and look-backs in `summaries.json`, a correlation in `detections/<id>.json`, the actions' new settings in `searches.json`. `layout.go` has no diff: the layout, the units and the pinned ClickHouse 26.8.34.13 and Vector 0.61.0 are untouched |
| Backup archive | `FormatVersion` | 1 | 1 | none (`internal/backup` has no diff) |
| The generated Vector configuration | `testdata/vector` | | | unchanged |
| The sourcetype library | `internal/ingest/library` | | | unchanged |
| The SPL dialect | the corpus cases of 1.4.0, and COMPATIBILITY.md's removed lines | 246 | 272 | none; 26 added (7 `spath_mv_*`, 4 `correlation_*`, 15 `presence_*`). Two expected results changed: `table_json_wildcard` and `table_json_wildcard_hidden` gained the `policy@32473.rule` column the sample data gained (D386-6), every other row as it was. Seventeen cases' plans changed (the presence terms of #394, the multivalue columns of #384); their results did not |

COMPATIBILITY.md's removed lines are all rewritten with more: the
`field=value` row says how a missing field compares (B1), the `search`,
`stats`, `where` and `table` rows say how a field with several values
reads (B3), the `where` row says a missing field is null (B2), and the
#345 difference is narrowed to what is still open (a JSON array stored at
index time before a `spath`, and `chart`, `timechart`, `top`, `dedup`,
`eventstats`, the `stats` functions and the text functions over such a
field). No dependency, `go.mod` line or vendored UI library changed; the
toolchain is still Go 1.27.4.

## Changed behaviours, for the notes

Beyond B1 to B6:

- **Summaries take late events** (#385, D351-1, D351-2). Every summary
  has a look-back, an hour unless set (`look_back_minutes`, 0 to a week);
  one made before 1.5.0 gets the hour from its first step after the
  upgrade, which sets its index-time mark, and the buckets it filled
  before are not read again. A roll-up now also steps once a minute
  between its buckets, each step a small insert.
- **Searches read summaries more often** (#385, D351-3 to D351-5, D386-5):
  a `stats` by some of a summary's BY fields when every event read has
  them, `top`, `rare` and `chart` from a `stats` summary, a `timechart`
  without a split from a split one, and the next summary when the best
  one lacks a state. Where 1.4 read the events, 1.5 may read the summary:
  the answer's `summary` says so (`merged` when merged over fields) and
  the From summary badge's bypass reads the events.
- **Every throttled alert counts what its hold suppressed** (#387,
  D382-7): the next firing of a combination carries `suppressed`,
  `suppressed_runs` and `suppressed_since` (the index action's event, the
  webhook's body, a line in the email, the end of the message).
- **The audit of a firing** (`alert.fired`) gains `sent` (each action's
  type, target, the addresses and the counts) and `limited`; recipient
  addresses are now in `_audit`, webhook URLs still only by host
  (D390-12).
- **Mail**: a recipient with a line break is refused by the sender, and
  the To and Cc headers stay on one line (#391).
- **Sigma**: a correlation rule is imported instead of being refused as
  "not a rule"; the old aggregation condition (`| count() > N`) is still
  refused, now telling to write it as an `event_count` correlation;
  `exists: false` matches the events without the field for every kind of
  field (B1). Importing a correlation with enable leaves the rules it
  names off unless it says `generate: true` (D382-8).
- **On a cluster of shards**, the search page's data sources, the field
  list (`GET /api/fields`), the inputs' counts and Vector's errors, and
  the HEC tokens' counts read every shard; 1.4 read the node's own (#393,
  a fix: the figures grow to the whole cluster's).
- **The engine waits up to 10 seconds for its background work when it
  stops** (D380-1): inbox notices, followed item changes, agent status,
  check-in searches, intel builds, dashboard reports and kept jobs. 1.4's
  exit cut them off; a stop or restart can take that much longer.
- **An extraction's cost estimate is its fastest pass** (D380-2), so it
  reads a little lower than in 1.4 and a busy host no longer makes a
  cheap regex look costly.
- **An operations job is shown ended only once its secrets are removed
  and its audit line written** (D380-3); 1.4 marked it ended first.
- `POST /api/agent-keys` answers `install_windows` and
  `uninstall_windows` beside `install` (#388).
- On Windows (a development build; the engine runs on Linux) a read of a
  stored document while it is being replaced waits up to two seconds
  instead of failing (D380-5). Not in the notes.

## The build

On main at the merge to be tagged, as 1.4.0 was built (TODO.md, "The
build", with the SBOM steps of
#347):

```bash
go run ./cmd/mkagents --version 1.5.0
go run ./cmd/mkreach --version 1.5.0
for a in amd64 arm64; do
  GOOS=linux GOARCH=$a CGO_ENABLED=0 go build -tags agents,reach -trimpath -ldflags "-s -w -X main.version=1.5.0" -o dist/release/logline-linux-$a ./cmd/logline
  go run ./cmd/mkdeb --binary dist/release/logline-linux-$a --arch $a --version 1.5.0 --out dist/release/
done
dist/release/logline-linux-amd64 sbom -o dist/release/logline-sbom.cdx.json
dist/release/logline-linux-amd64 sbom --format spdx -o dist/release/logline-sbom.spdx.json
(cd dist/release && sha256sum logline_1.5.0_*.deb logline-linux-* logline-sbom.* > SHA256SUMS)
```

Seven files, as for 1.4.0: the two packages, the two binaries, the two
SBOMs and `SHA256SUMS`, with `NOTES.md` (the notes below, from
*Upgrading* down) beside them for `scripts/upload-release.mjs`. The
version strings in `cmd/logline/main.go` and `cmd/logline-agent/main.go`
stay `1.5.0-dev` until the tag; the build sets the version.

## The gate

- **CI on every pull request in the range passed.** `ci` (gofmt, both
  vets, the Windows and macOS builds, the unit tests, the integration
  tests and the corpus against ClickHouse 26.8.34.13, then the tests
  that restart it) and `security` (govulncheck, gosec, gitleaks) on
  #381, #384, #385, #387, #388, #389, #391, #393, #394, #395, #396 and
  #397, and on `main` at `6266899`. What failed on the way, each fixed:
  - #385: the unit tests failed once in `TestCollectionActions`
    (`internal/agentd`, "job1 has 2 results") and passed on the re-run;
    the race was the test's, fixed in #395 (D380-4).
  - #397: the integration job failed once in `internal/retention`
    `TestRun`; the next push (`33eb74a`) makes the test wait for the
    kick to clear, and passed.
  - gitleaks failed on the first pushes of #387 and #388 and on `main`
    at the merge of #385: it reads every branch, and found the fake
    agent key of #388's Windows install test; `e89af0a` added its
    fingerprint to `.gitleaksignore`, and every later run passed.
  - Three pushes to `main` (`2be935e`, `dce45e4`, `8c3f773`) had `ci`
    cancelled by the next push, as the workflow's concurrency does; the
    pushes after them passed.
- **Run here on `6266899`** (Windows 11, Go 1.27.4): `gofmt -l .`
  empty, `go vet ./...` and `go vet -tags integration ./...` clean,
  `go test -count=1 ./...` passed (62 packages with tests).
- **The integration tests and the corpus**, `LOGLINE_CH_DSN` at the
  `logline-ch268` container (ClickHouse 26.8.34.13):
  `go test -count=1 -tags integration ./...` passed (63 packages with
  tests), `internal/e2e`'s `TestCorpusResults` with all 272 cases, and
  no golden file was rewritten. Not set: `LOGLINE_CH_CONTAINER`, so
  `TestClusterConvertReplicated`, `TestStorageDisks` and
  `TestStorageTier` skipped (below).
- The four features of the round ran on the lab cluster (two shards and
  an ingest node) on 2026-11-19, and #393 on its node A; the lab runs
  `e774e39`, before #394, #395 and #397.

## Not verified here

- No rehearsal (the owner's standing choice, 2026-11-18): no upgrade of
  a 1.4.0 package host with data and back, no fresh install from the
  1.5.0 package, no node-by-node upgrade of the lab cluster with the
  release build.
- #394 (missing fields), #395 (the races) and #397 (the grant check, the
  Windows read) have not run on the lab; their tests and the corpus have.
- The corpus on two shards (`LOGLINE_CH_CLUSTER`): the local ClickHouse
  has no Keeper and the lab cluster is shared, so the new cases'
  `plan.cluster.txt` are golden plans only (#394 ran their SQL on one
  node through `remote()`).
- The tests that restart ClickHouse (`LOGLINE_CH_CONTAINER`) were not
  run here, since the container is shared; CI runs them on every pull
  request.
- A rollback to 1.4.0, read from the code rather than run: 1.4.0
  rewrites `summaries.json` and `searches.json` through its own types,
  so a summary loses its look-back and mark the next time 1.4 records a
  step, and an action its mode, message, copies, body fields and limits
  when 1.4 saves the searches; 1.4 sends a token as written. Back on
  1.5.0 a summary starts as one made before 1.5.0 would. The notes tell
  to turn off token and each-row actions before rolling back. The same
  holds for an edit made on a 1.4 node while a cluster upgrades.
- A correlation detection run by a 1.4.0 engine (a rolled-back host, or
  a 1.4 node during a cluster upgrade): its saved search uses commands
  1.4 has, but it was not tried.
- The Windows one-line install elevated, as a real service, and in
  PowerShell 7; the macOS run of the fleet (#315's open parts). The
  line and script were run unelevated against the lab engine and in
  Windows PowerShell 5.1 tests.
- Nothing lists the stored alerts whose subject, address or webhook URL
  holds a `$word$` (B4); an operator finds them by reading.

## The release notes (draft)

In the sections and the voice of the 1.4.0 notes. The text between the
two rules is the draft; links point at the `v1.5.0` tag, which does not
exist yet. The same text is `NOTES.md` for the upload.

---

Logline 1.5.0 is free to use and closed source. This release reads
fields with several values the way searches expect, counts late events
in summaries and serves more searches from them, runs Sigma correlation
rules, lets an alert's actions use its results' fields with limits on
what they send, and installs a Windows agent with one line. A comparison
on a field an event does not have no longer matches it, and a few other
answers change with it: *Upgrading* says which. Nothing a 1.4.0 host
does was removed.

## Upgrading

`sudo logline upgrade` with the new binary moves a 1.x host to this
release, with a backup first and `upgrade --rollback` as the way back
([docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.5.0/docs/INSTALL.md), "Upgrading"); a 1.4.0 host can also take it from
Settings, Upgrade, and a cluster's nodes from the Cluster page. The
pinned ClickHouse and Vector and the events table are the same as in
1.4.0, so only the engine moves and no index is built. What is
different this time:

- **A comparison on a field an event does not have no longer matches
  the event.** In a search, `status!=404`, `status=""`, `status<500` and
  `status IN (...)` leave out the events without `status`, and
  `status=*` means "has the field" (an empty value counts). Before, such
  an event read as an empty value and matched `!=`, `=""` and `=*`.
  `NOT status=404` matches the events without `status` for every kind of
  field; before, it dropped them for fields a sourcetype's extraction, a
  lookup or `eval` made. A saved search or alert that counted on the old
  reading should say what it means: `status!=404 OR NOT status=*`.
- **`where` and `eval` read a missing field as null.** `where
  status!=404` and `where NOT status=404` leave out the events without
  `status`, and `if(status!=404, 1, 0)` gives 0 for them; `isnull(status)`
  asks for them.
- **Fields with several values after `spath`.** After `spath` without a
  path, a field holding a JSON array or a repeated XML element comes out
  of `table` and `fields` as a multivalue rather than as one text
  (`['a','b']`), and `where`, `search` and `stats` BY read its values:
  `stats count by tags` counts an event once for each of its tags. A
  `stats` BY a multivalue column from `split`, `rex max_match`, `makemv`
  or `tags{}` groups by each value too, where it grouped by the whole
  list.
- **`$word$` in an alert's action is now a token.** A subject, address
  or webhook query written before 1.5.0 that holds `$something$` now
  reads the result's field of that name, and is empty when there is
  none. Write `$$` for a dollar sign; a `$` that does not start a
  `$name$` stays as it is (`costs $5`). None of the built-in alerts has
  one.
- **No action sends more than 1,000 messages in one run**, whatever it
  says, and sends that would be the same message in one run are sent
  once. Alerts saved before 1.5.0 otherwise send as they did.
- **Granting `readonly` no longer needs `tokens.write`.** 1.4.0 asked an
  account that gives others the `readonly` role to hold `tokens.write`;
  it no longer does, so a helpdesk role of `search`, `dashboards.read`
  and `users.write` can assign `readonly` again.
- **Summaries take late events.** Each summary now adds events that
  arrive late to buckets it already filled, up to its look-back: an hour
  unless you set it. A summary made before 1.5.0 takes them from its
  first step after the upgrade; what it filled before is not read again.
  Searches may read a summary where 1.4.0 read the events (below); the
  From summary badge says so and its bypass reads the events.
- **Before rolling back to 1.4.0**, turn off the actions that use result
  tokens or send for each row: 1.4.0 knows neither, and sends the text
  as written. Once back on 1.5.0, set again any summary's look-back you
  had changed.
- **Clusters** upgrade one node at a time in the order of
  [docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.5.0/docs/CLUSTER.md), "Upgrading a cluster": the witness first, the
  data nodes with the leader last, then the ingest nodes. A cluster on
  1.3 goes to 1.4.0 first.

## Added

**Search**

- **Fields with several values** after `spath` without a path: `table`,
  `fields`, `where`, `search` and `stats` BY read a JSON array or a
  repeated XML element as its values, a comparison being true when one
  value matches; the events' field list counts each value once per event
  and lists the keys of objects inside arrays as `items{}.id`
  ([docs/COMPATIBILITY.md](https://github.com/Wimanaconda/logline/blob/v1.5.0/docs/COMPATIBILITY.md)).
- **Summaries, round two**: late events added to the buckets already
  filled, up to a look-back set per summary (none to a week; Late events
  on New summary and Edit, `look_back_minutes`, `logline summaries create
  --look-back-minutes`), and never counted twice; a `stats` by some of a
  summary's BY fields reads it merged over the rest when every event has
  them; `top`, `rare` and `chart` read `stats` summaries, and a
  `timechart` without a split reads a split one; when the best summary
  lacks what a search needs, the next is tried
  ([docs/SUMMARIES.md](https://github.com/Wimanaconda/logline/blob/v1.5.0/docs/SUMMARIES.md)).

**Detection**

- **Sigma correlation rules** on the Detections page: `event_count`,
  `value_count` and `temporal` (every named rule in any order, or at
  least N of them) over a sliding window of up to a day, by group-by
  fields, with `aliases` and `generate`, over rules in the same file or
  already imported. Each runs as one search, in SQL on one host and on a
  cluster, and a window that spans two runs is reported once. A firing
  says the group, the count and the window, and links to the events;
  its inbox item's Search again searches them. `temporal_ordered`, the
  `value_sum` family and thresholds other than `gt` and `gte` are
  refused with the reason
  ([docs/DETECTIONS.md](https://github.com/Wimanaconda/logline/blob/v1.5.0/docs/DETECTIONS.md), "Correlation rules").
- **Suppression windows that count**: what an alert's hold kept back is
  counted per combination, across restarts, and the next firing reports
  it (`suppressed`, `suppressed_runs`, `suppressed_since`), for every
  saved alert with a throttle.

**Alerts**

- **Result fields in saved search actions**: `$result.<field>$` (or
  `$<field>$`), the alert's own `$alert.<name>$`, a fallback after a bar
  (`$result.user|someone$`) and `$$`, in an email's To, Cc, subject and
  message, a chat, Slack, Teams or PagerDuty action's message, and a
  webhook's query and added body fields. A field with several values is
  several recipients; a value is checked as one address and never
  splits a header.
- **Once or for each result row**: an action sends once per firing (as
  before) or once for each row, each send carrying its own row alone.
- **Limits**: the most sends a run (25 by default for each row, 1,000 at
  most), an hour and a day, and the mail domains an address from the
  results may be in. What a limit holds back is counted on the run, in
  the audit log and in one alert inbox item a run.
- **Preview what they send**, in the alert editor and as `POST
  /api/saved/preview`: the search run now as you, and what each action
  would send, to whom, and what the limits would hold back; nothing is
  sent or counted. Saving warns about a token that names a field the
  search cannot return
  ([docs/ALERTS.md](https://github.com/Wimanaconda/logline/blob/v1.5.0/docs/ALERTS.md), "Tokens, modes and limits").

**Agents**

- **A one-line install for Windows**: a new enrollment key comes with a
  line for an elevated Windows PowerShell beside the Linux and macOS
  one, and the line that removes the agent. When the engine's
  certificate is its own, the line checks its pin before it sends the
  key; it then fetches an install
  script made for that key (`GET /api/agent/v1/install.ps1`), which
  checks the package's digest and installs the service
  ([docs/AGENT.md](https://github.com/Wimanaconda/logline/blob/v1.5.0/docs/AGENT.md), "On Windows").
- The fleet features (restart, stop and start, configurations with event
  log inputs and their rollback, certificate rotation, the live tail,
  upgrade and rollback, decommission) were run on a Windows agent and
  needed no change.

## Fixed

- On a cluster of shards, the search page's data sources, the All fields
  list, the inputs' counts and the HEC tokens' counts read only the
  node's own shard; they read every shard.
- A search compared a field an event did not have as an empty value, so
  `field!=value`, `field=""` and `field=*` matched it, and `NOT` dropped
  the events without an extracted, looked-up or `eval` field; a Sigma
  rule's `exists: false` found nothing for a JSON field.
- `stats` BY a multivalue column grouped by the whole list.
- A recipient with a line break could break an email's headers; the
  sender refuses it, and To and Cc stay on one line.
- Stopping the engine cut off work it had started in the background
  (inbox notices to destinations, followed items, intel builds,
  dashboard reports, kept jobs); it waits up to 10 seconds for it.
- On a busy host a cheap extraction could look costly: the estimate is
  now the fastest of its passes.
- An operations job could show as ended before its secrets were removed
  and its audit line written.

## Changed

- `where` and `eval` read a missing field as null (see *Upgrading*).
- A Sigma rule with the old aggregation condition (`| count() > 5`) is
  refused with a pointer to the correlation rule that does it, and a
  correlation rule is imported rather than refused. Importing one with
  enable leaves the rules it names off unless it says `generate: true`.
- The audit line of a firing (`alert.fired`) says what each action sent
  and to whom (webhooks by host) and what the limits held back.
- An email action may have its own message in place of the usual body
  (`$alert.details$` puts the body back), and Cc.
- `POST /api/agent-keys` also answers `install_windows` and
  `uninstall_windows`.
- Stopping or restarting the engine may take up to 10 seconds longer
  while background work ends.

## Deprecated

Nothing.

---
