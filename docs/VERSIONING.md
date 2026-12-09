# Versioning and compatibility

Logline is versioned `MAJOR.MINOR.PATCH` from 1.0.0 on, and the number is
a promise about what an upgrade may change. `logline --version` and the
Settings page show it; a build from source that is not a release reports
the next version with `-dev` after it (`1.1.0-dev`).

- **PATCH** (1.0.1): fixes only. Nothing listed under "What the promise
  covers" changes. Upgrade without reading the notes.
- **MINOR** (1.1.0): new commands, fields, settings, inputs, endpoints and
  pages, and deprecations announced for the next major. Everything that
  worked keeps working, and the notes say what was added and what is
  deprecated.
- **MAJOR** (2.0.0): something covered by the promise changes or goes
  away. The notes say what, and `logline upgrade` says it again before it
  touches the host. Only what a minor release deprecated goes away.

Releases are tags `vMAJOR.MINOR.PATCH` on `main` of
[github.com/Wimanaconda/logline](https://github.com/Wimanaconda/logline)
with notes; the Debian packages and the bare binaries are downloaded
from [logline.cloud](https://logline.cloud/install), by anyone and
without an account ([INSTALL.md](INSTALL.md)). Each release's notes list
what changed under *Added*, *Changed*, *Fixed* and *Deprecated*. Logline
is open source under the Apache License 2.0 ([LICENSE](../LICENSE),
[LICENSING.md](LICENSING.md)) since 1.9.0; upgrading asks no question
about a license or an agreement.

## What the promise covers

A search, a dashboard, an alert, a lookup, a client or a script written
against one 1.x release works unchanged on every later 1.x release.
Concretely:

- **The events table** `logline.events`: its columns, their types and
  meaning, and the indexes `_internal`, `_audit`, `_metrics` and `_alerts`
  with their fields. New columns and fields may be added; none is removed
  or changes type.
- **The SPL dialect**: every command, function and option
  [COMPATIBILITY.md](COMPATIBILITY.md) lists as supported keeps its
  meaning. A documented difference from Splunk's behaviour may be closed
  (that counts as a fix); a supported behaviour is not changed.
- **The HTTP API** under `/api` and `/api/v1`: paths, methods, request and
  response shapes and status codes, including the jobs endpoints in
  [JOBS.md](JOBS.md) and HEC. Fields may be added to responses; none is
  removed or renamed. The `X-Logline-Client` header requirement stays.
- **Roles and capabilities** ([AUTH.md](AUTH.md)): a capability keeps its
  meaning. Capabilities may be added. One may be split, as
  `services.control` was into it, `operations.run` and `upgrades.run` in
  1.6.0: every custom role and every API token that held it is given the
  parts on the upgrade, once and audited, so no account loses what it
  could do. The built-in roles hold what each release ships.
- **The command line**: `logline` subcommands, their flags and their
  output where the docs show it as something to parse (`--json` where it
  exists). Flags may be added.
- **The files**: the documents under the data directory
  ([STORE.md](STORE.md)), `engine.env` and `engine.local.env` variables,
  `install.json`, the Vector configuration the engine generates, the
  library's sourcetype format, dashboard JSON export and import, and the
  backup archive format ([BACKUP.md](BACKUP.md)). A backup from any 1.x
  release restores on any later 1.x release, and the restore brings what
  it put back to the running version: the events table's schema and the
  configuration the installer derives (the search profile and limits).
- **Upgrades**: `logline upgrade` moves a host from any 1.x release to
  any later one, with a backup first and a rollback
  ([INSTALL.md](INSTALL.md), "Upgrading"). The pinned ClickHouse and
  Vector versions may move within a minor release when the engine
  handles the change; a move that needs the operator to do something is
  a major release. A cluster ([CLUSTER.md](CLUSTER.md)) is upgraded one
  node at a time and holds at most two versions while it does, one minor
  release apart, so it goes through each minor release in turn (1.2 to
  1.3 to 1.4) where a single host may jump from any 1.x to any later one;
  any patch moves to any later patch of the same or the next minor.
- **The storage layout** under `/etc/logline`, `/var/lib/logline` and
  `/opt/logline`, and the service names, users and groups the installer
  creates.

## What it does not cover

- The web UI's layout, wording, CSS and JavaScript, and the shape of the
  endpoints only the UI calls (those under `/api` that
  [JOBS.md](JOBS.md), [AUTH.md](AUTH.md), [SETTINGS.md](SETTINGS.md) and
  the other docs do not describe as an interface).
- Go packages under `internal/`: the repository is a program, not a
  library.
- The built-in dashboards, alerts and library entries: they are starting
  points and may change in a minor release. Copies made of them are
  documents of the operator's own and are covered.
- Exact log lines, metric names in `_metrics` samples that the docs mark
  as internal, and the text of error messages.
- Behaviour the docs call a limit or a known gap (the "Not yet" lists);
  filling one in is an addition.
- The ClickHouse SQL the planner produces.

## Deprecation

A minor release that deprecates something says so in its notes, in the
doc that describes the thing, and where it can at run time (a `doctor`
warning, a line in the engine's log, a `Deprecation` header on an
endpoint). It keeps working through the rest of the major. The next major
release removes it and `logline upgrade` refuses to run while a host
still uses it, naming what to change.

### Deprecated in 1.9.0

Logline needs no license since 1.9.0 ([LICENSING.md](LICENSING.md)). The
license system's interfaces stay so that scripts written against 1.8
keep working, but they do nothing, and they are removed in 2.0:

- the `logline license` commands (`show`, `install`, `check-in`,
  `beacon`, `lease install`, `agreement`, `fingerprint`, `keygen`,
  `sign`, `sign-lease`): each prints the note "Logline is open source
  under the Apache License 2.0 since 1.9.0 and needs no license;
  `logline license` does nothing and goes away in 2.0." on stderr,
  changes nothing and exits 0;
- `--accept-license` on `install`, `upgrade`, `cluster join` and
  `add-shard`, accepted and ignored;
- `logline install --license FILE`, which says the file is not needed
  and does not copy it;
- `logline serve --license` and `--license-server`, accepted and
  ignored;
- the `/api/license*` endpoints (`GET` and `POST /api/license/agreement`,
  `GET /api/license/beacon`, `PUT /api/license`, `PUT
  /api/license/lease`, `POST /api/license/check-in`): each answers 200
  with `Deprecation: true` and `Link:
  <https://logline.cloud/docs/licensing>; rel="deprecation"`, changes
  nothing and writes no audit line;
- the `license` object in `GET /api/health` and `engine.license` in `GET
  /api/settings`, which always say `"mode": "licensed"`, `"required":
  false` and `"license": "Apache-2.0"`;
- `LOGLINE_LICENSE` in `engine.env` and `license-acceptance.json` in the
  engine's data directory, both ignored (left on disk for a rollback to
  1.8).

The shapes changed where nothing could be kept: the license status lost
its other fields (`reason`, `fix`, `until`, `expires`, `id`, `licensee`,
`lease`, `cases`, `last_checkin`, `fingerprint`, `now`, `file`), and the
agreement view's `accepted` is `true` where it was an object. No route
answers 403 with `kind: "unlicensed"` any more.

## The release key

Whoever can sign a release can run code as root on every engine that
upgrades to it, and an engine runs code on every agent it upgrades. So a
release is vouched for by a key of its own (D-SEC-6, D-SEC-5): an Ed25519
**release key**, made once and held offline by the owner, apart from the
issuer key that logline.cloud holds online to sign library apps (and,
before 1.9.0, licenses and leases). Its public half is compiled into the engine and the agents
from `internal/releasekey/release.pub` (`logline release key` prints
every key a build carries, one a line). The file holds one key a line,
64 hex digits each; lines starting with `#` and anything after a `#` on
a key's line are comments. A build takes a manifest, `SHA256SUMS` or an
agent build signed by **any** key it lists: more than one is how the key
is rotated ("Rotating the release key" below).

- **A release's manifest** (what the Upgrade page and `logline upgrade
  fetch` verify before staging a binary) must carry the release key's
  signature. A manifest signed by the issuer key alone is accepted for
  releases up to and including **1.6.0, the transition release**
  (`release.TransitionVersion`), so a host on 1.4 or 1.5 reaches 1.6.0
  through logline.cloud's signature as before, and refused after it.
- **`SHA256SUMS`** carries a detached signature, `SHA256SUMS.sig` (the
  Ed25519 signature over the file's bytes, base64, one line). The SBOMs
  and the packages are listed in it, so they are covered by it.
- **The agent builds** each carry the key's signature, which an agent
  checks before it takes a build ([AGENT.md](AGENT.md), "Upgrades").
- A manifest signed with the release key says **`min_version`**, the
  oldest version that may upgrade straight to it, and **`not_after`**,
  when its signature stops holding (a year after signing). Both are
  signed: such a manifest is signed as `logline-release-v2`, its text the
  prefix, the version, the release day, the time of signing, the minimum
  version, the expiry (RFC 3339 in UTC, empty when none), the notes'
  SHA-256 and the files, one a line. A manifest past `not_after` is
  refused: "this release's signature has expired; download a newer one".

While `release.pub` is empty (until the owner makes the key), none of
this is enforced: a manifest verifies against the issuer key and an
agent takes a build by its SHA-256, exactly as before 1.6. The transition
only works if 1.6.0 itself carries the key, so the key is made and
committed before 1.6.0 is built.

### Downgrades and the minimum version

`logline upgrade --staged`, `upgrade fetch` and `upgrade stage` judge a
release's manifest against the version that runs:

- A release whose `min_version` is newer than the host is refused, with
  the release to take first: a host on 1.5 reaches 1.7 through 1.6.0
  (`sudo logline upgrade fetch --version 1.6.0`, then `sudo logline
  upgrade --staged 1.6.0`).
- An older release is a **downgrade**. From a shell on the host, as root,
  it is staged and runs with `--force` (`sudo logline upgrade --staged
  1.5.1 --force`), or with the older binary's own `sudo ./logline upgrade
  --force`. From the Upgrade page, the Cluster page and the operations
  jobs it is refused whatever force says, and the message says what to
  run from a shell. The page's "out of order" keeps passing the
  cluster's order refusals, which is all its force does now. `logline
  upgrade --rollback` (the last upgrade, undone) is not a downgrade in
  this sense and is unchanged.

### Building and signing a release

On the build machine, at the merge to be tagged, from a clean checkout
of the tag (the build records the commit, `-buildvcs=true`, and a
modified tree records that too):

```bash
V=1.7.0
git checkout v$V && git status --short   # nothing
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct v$V) CGO_ENABLED=0 GOFLAGS= GOAMD64=v1 GOARM64=v8.0
export GOTOOLCHAIN=$(sed -n 's/^toolchain //p' go.mod)
KEY=/path/to/release.key                          # wherever the owner keeps it
LOGLINE_RELEASE_KEY=$KEY go run ./cmd/mkagents --version $V   # signs each agent build
ls internal/agentbuilds/dist/*.sig                # one per build: no warning above, no build unsigned
go run ./cmd/mkreach --version $V
for a in amd64 arm64; do
  GOOS=linux GOARCH=$a go build -tags agents,reach -trimpath -buildvcs=true -ldflags "-s -w -X main.version=$V" -o dist/release/logline-linux-$a ./cmd/logline
  go run ./cmd/mkdeb --binary dist/release/logline-linux-$a --arch $a --version $V --out dist/release/
done
dist/release/logline-linux-amd64 sbom -o dist/release/logline-sbom.cdx.json            # Linux: on the build machine, or copy
dist/release/logline-linux-amd64 sbom --format spdx -o dist/release/logline-sbom.spdx.json  # the binary over and the SBOMs back first
(cd dist/release && sha256sum logline_${V}_*.deb logline-linux-* logline-sbom.* > SHA256SUMS)
mkdir -p dist/agent-sigs && cp internal/agentbuilds/dist/*.sig dist/agent-sigs/
cp /path/to/notes.md dist/release/NOTES.md        # the release notes from "Upgrading" down: signed into the manifest
LOGLINE_RELEASE_KEY=$KEY go run ./cmd/logline release sign --dir dist/release --version $V --min-version 1.6.0
go run ./cmd/logline release verify --dir dist/release
```

The key's path goes on the two commands that sign and nowhere else, so
no other step of the build (the generators, the builds, the SBOMs) runs
with it in its environment.

`release sign` reads each engine program's build information first and
refuses to sign one that was not built as `V` (`-X main.version=V`), was
built from a modified tree or without its commit (`-buildvcs=true` from
the tag), or comes from another commit than the other architecture's
(D417-19). Go records no `-ldflags` for a `-trimpath` build, as the
recipe's are: such a program is taken when it was built from the commit
the tag `vV` names in the checkout `release sign` runs in (#446), and
`release-check.sh`'s rebuild with `-X main.version=V` (below) is what
proves its version, so that check is never skipped. It checks every
file against `SHA256SUMS`, writes `SHA256SUMS.sig` and, for a release
after the transition, `manifest.json` with `NOTES.md` from the same
directory as its notes: the notes are signed, and logline.cloud serves
the manifest as signed, so they cannot be added later, and a release
after the transition without `NOTES.md` is refused. It refuses a key
that is not the one the build carries. Upload `SHA256SUMS.sig` and
`manifest.json` beside the release's files; logline.cloud serves the
stored manifest byte for byte. For 1.6.0 itself it writes no manifest:
logline.cloud signs 1.6.0's with the issuer key, so 1.4 and 1.5 hosts
verify it.

Then, **before anything is uploaded**, on a second machine,
`scripts/release-check.sh $V --against dist/release --sigs
dist/agent-sigs` rebuilds the tag in a clean clone and compares the
engine binaries and the packages with `SHA256SUMS`; the result goes into
the release review, and a difference stops the release. The SBOMs are
not compared: they are read from the binary, and each carries its own
serial number and time.

**After the upload**, check what is served rather than what was built:
download the release's files, `SHA256SUMS`, `SHA256SUMS.sig` and
`manifest.json` from logline.cloud into an empty directory and run
`logline release verify --dir` there, then on a lab host on the previous
release `sudo logline upgrade fetch --version $V` (which verifies the
manifest and stages the binary) and `sudo logline upgrade --staged $V
--check`. Either failing means the site serves something other than what
was signed: take the release down before any host takes it.

### Rotating the release key

`release.pub` may list more than one key, and a build accepts what any
of them signed (F-417-9, D417-29). A key is replaced over three
releases, so that a host can always verify the next release with a key
it already carries:

1. **Add the new key.** Make it offline (`logline release keygen --out
   FILE`, on the machine that holds the release key, never on a build
   machine), and add its public half to `release.pub` as a second line,
   with a comment saying when (`<64 hex digits>  # added in 1.N.0`).
   Release **N** carries both keys and is **still signed with the old
   one**, so every host on an earlier release verifies it as before.
2. **Sign with the new key.** From release **N+1** on, `release sign`
   and `mkagents` take the new key (both refuse a key the build does not
   list). Hosts on N or later verify it; a host still before N cannot,
   since it carries the old key alone, and its Upgrade page says the
   signature does not verify: it upgrades to N first, then to N+1. Give
   N+1 `--min-version` N or later, keep N downloadable on logline.cloud
   for as long as such hosts may exist, and say so in N+1's notes.
3. **Remove the old key.** Once no supported release before N is in use
   (at the earliest the release after N+1), delete the old key's line;
   from that release on nothing signed by the old key is accepted.

`logline release key` prints the keys a build carries, so a release
review can check that step 1's release lists both and step 3's the new
one alone; `logline release verify --dir DIR` names the key that signed
(`--pub FILE` takes a file of several keys too). The agents follow the
same three steps: an agent build signed by the new key is taken by
agents of release N or later. An engine reaches N+1 only through N, and
while it runs N it offers its agents N's builds, signed by the old key,
so they reach N with it; an agent that was away for all of that time
refuses N+1's builds ("the build is not signed by the release key" on
the Collectors page) and is re-installed, or upgraded once by hand. Keep the
engine on N until the Collectors page shows them on N. Keep the old private
key, offline, until step 3's release is out: it may be needed for a fix
to N.

**If the key is lost or exposed.** A planned rotation is the three steps
above. A **lost** key cannot sign the release that adds a new one, so
no release after it can be verified by the hosts that carry only that
key: every host needs a new binary installed by hand, and every agent a
re-install or an edited `agent.json`. Adding the next key to
`release.pub` early (step 1 with a second key kept offline apart from
the first, signing nothing until it is needed) means losing one key is
a rotation rather than a reinstall. An **exposed** key lets whoever also
controls what a host downloads (logline.cloud, or a release server set
with `LOGLINE_RELEASE_SERVER`) run code as root on engines and agents
that carry it: rotate at once (steps 1 to 3 in as few releases as hosts
allow, the release that removes the exposed key as soon as possible),
and know that a host still carrying the exposed key accepts what it
signs until then; `not_after` limits how long one signed manifest holds,
not the key. There is no revocation list a host checks: dropping the key
from `release.pub` in a release is the revocation, for the hosts that
install it.

## Before 1.0

Versions 0.0.x were development builds with no promise; 1.0.0 is the
first release. Hosts installed from them upgrade with `logline upgrade`
like any other.
