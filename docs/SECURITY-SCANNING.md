# Security scanning

The engine's repository is scanned on every pull request, on main after
each merge, and every Monday (`.github/workflows/security.yml`), since a
new advisory can land on code that did not change. Every tool is free,
needs no account and runs pinned from the Go module proxy. A failing
scan fails the pull request like a failing test.

This is about Logline's own source. What a running engine checks about
the software it is made of, for its operators, is the Vulnerabilities
page ([VULNERABILITIES.md](VULNERABILITIES.md)).

Three more run on a schedule, by hand, or on a pull request given their
label, rather than on every push, since Actions minutes cost money:
this code base's own semgrep rules (weekly), Go's fuzzing of every
fuzz target (weekly, about twenty minutes), and, by hand before a
release, a dynamic scan of a running engine. They are below, after the
jobs of `security.yml`. What Logline protects and the rules these
checks keep are in [SECURITY.md](SECURITY.md).

## What runs

| Job | Tool | Finds | A finding |
|---|---|---|---|
| `govulncheck` | [govulncheck](https://go.dev/doc/security/vuln/) 1.10.0, Go's vulnerability database | advisories on the modules and the standard library that the code **calls**, for Linux (engine, agent, tools) and the agent on Windows and macOS | bump the module, or the `toolchain` line in `go.mod` for the standard library |
| `gosec` | [gosec](https://github.com/securego/gosec) 2.30.0 | weak crypto, TLS settings, cookies, decompression, path and URL taint, command injection, hardcoded credentials and more | fix it, or, when it was read and is safe, end the line with `// #nosec Gxxx -- why` |
| `gitleaks` | [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 | secrets in any commit of the history, redacted in the log | rotate the secret first, then remove it; a finding that is not a secret goes in `.gitleaksignore` by fingerprint |
| Dependabot | GitHub (`.github/dependabot.yml`) | newer Go modules and Actions | a weekly pull request per ecosystem, minor and patch grouped |
| `internal/lint` | `go test ./internal/lint` (in `ci`) | an action not pinned by its full commit SHA with its tag in a comment, a workflow without a top-level `permissions:`, a vendored UI file whose SHA-256 is not the one `internal/server/ui/vendor/README.md` lists | pin the action (`uses: owner/repo@<sha> # vX.Y.Z`, the SHA of the tag's commit), or update the README's row with the file |

Every workflow runs with `permissions: contents: read` and checks out
with `persist-credentials: false`, so no step holds a token that can
write to the repository.

Run them on a workstation the same way:

```bash
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0 -quiet -exclude=G104,G301,G302,G306,G103,G115,G404 -exclude-dir=ssotest -exclude-dir=s3test -exclude-dir=sftptest -exclude-dir=statetest -exclude-dir=e2e ./...
go run github.com/zricethezav/gitleaks/v8@v8.30.1 git --redact --no-banner .
```

## semgrep: this code base's own rules

`.semgrep/` holds rules that know this code base's dangerous patterns,
each with a test file of what it must find (`// ruleid:`) and what it
must leave (`// ok:`). They keep the rules of the threat model
([SECURITY.md](SECURITY.md), "Rules contributors keep"):

| Rule | Finds |
|---|---|
| `logline-sql-raw-text` | text the search wrote (a string literal's value, a number's text, any field of a parsed search node, `constString`) reaching SQL text by `+`, `fmt.Sprintf` or a builder without `q`, `lit`, `numberSQL`, `likeEscape` or strconv, in `chsql`, `plan`, `summary`, `lookup`, `geoip`, `intel` and `baseline` (taint analysis inside each function) |
| `logline-sql-hand-quoted` | quoting by hand in the same packages: `'%s'`, `` `%s` ``, `"'" + s + "'"` |
| `logline-root-follows-engine-path` | `os.ReadFile`, `os.Open`, `os.OpenFile`, `os.Create`, `os.WriteFile`, `os.Chown`, `os.Chmod`, `os.Mkdir(All)`, `os.ReadDir` on a path inside the engine's data directory, Vector's configuration, the audit log or ClickHouse's directories, in `install`, `support`, `ops` and `backup` (but `system_inside.go`) |
| `logline-http-outside-egress` | `http.DefaultClient`, `http.Get` and the like, an `http.Transport` or an `http.Client` whose transport is not from `internal/egress`; the agent, which has its own proxy setting, is left out |
| `logline-no-shell` | `exec.Command("sh", ...)` and the like, `bash`, `cmd` and PowerShell included |
| `logline-unbounded-decompression` | a gzip, zlib, flate, zip, lzw or bzip2 reader not read through `io.LimitReader`, `io.CopyN` or `io.ReadFull` in the same function |
| `logline-unbounded-request-body` | `io.ReadAll(r.Body)` or `json.NewDecoder(r.Body)` in a handler without `http.MaxBytesReader` |
| `logline-route-without-guard`, `logline-route-open-handler-reviewed` | a route in `internal/server` registered without `s.require(guard, handler)`, unless it is one of the reviewed open endpoints listed in the rule (sign-in, the SSO flows, the agent API, embeds, healthz, static files) |

A match that was read and is safe carries the reason and
`// nosemgrep: <rule>` on the line above; the reason is the review.
The workflow (`.github/workflows/semgrep.yml`) runs every Monday, by
hand, and on a pull request given the `semgrep` label, from the image
pinned by version and digest, with no account and `--metrics=off`.
On a workstation with Docker:

```bash
IMG=semgrep/semgrep:1.185.0
docker run --rm -v "$PWD/.semgrep:/src" -w /src $IMG semgrep --test --metrics=off .
docker run --rm -v "$PWD:/src" -w /src $IMG semgrep scan --config .semgrep --metrics=off --error
```

The second needs a checkout whose `.git` is a directory (semgrep lists
the files with git); in a worktree, mount `internal`, `cmd`,
`.semgrep` and `.semgrepignore` instead of the root.

## Fuzzing

Go's own fuzzing, no dependency (D-SEC-9). `scripts/fuzz-ci.sh` finds
every `Fuzz*` target in the module afresh (a file with `func Fuzz`,
then `go test -list`), so a new target is fuzzed from the next run
without a list to update, and gives each an equal share of
`FUZZ_BUDGET` seconds (1,200 by default), at least 20 and at most 60
each. The workflow (`.github/workflows/fuzz.yml`) runs it every Sunday,
by hand (with a budget and a filter of target names), and on a pull
request given the `fuzz` label. A target that fails fails the run, and
the input that made it fail is kept as the run's artifact at the path
Go wrote it, `internal/<package>/testdata/fuzz/<target>/<hash>`.

Every target also runs its seeds, and anything under its
`testdata/fuzz/`, with plain `go test`, so a fixed crasher stays fixed;
CONTRIBUTING.md says how to add one. To fuzz one target on a
workstation:

```bash
go test -run '^$' -fuzz '^FuzzCarryFree$' -fuzztime 60s ./internal/hec
FUZZ_ONLY='^FuzzSAML' FUZZ_MAX=120 scripts/fuzz-ci.sh
```

The targets besides the search language's (#411):

| Target | Reads | Checks besides not panicking |
|---|---|---|
| `FuzzCarryFree` (`internal/hec`) | HEC `/event` bodies, as the front rewrites them | a rewritten body is a stream of as many JSON objects as it was given |
| `FuzzAgentBatch` (`internal/deploy`) | an agent's `POST /events` body, plain, gzip or not quite gzip | a batch's limits; the host and agent id forced; the index held to the agent's list |
| `FuzzFirewallDocument`, `FuzzFirewallEntry`, `FuzzSubtract` (`internal/firewall`) | `firewall.json` as the store holds it; one allow or deny entry; the network arithmetic behind Vector's rules | a document survives a write and a read unchanged and compiles; a normalized entry reads as itself; what is left of a network covers exactly what it should |
| `FuzzSAMLResponse`, `FuzzSAMLXML`, `FuzzIdPMetadata` (`internal/sso`) | changed copies of a real identity provider's signed response; XML for the canonicalizer; IdP metadata | a response that verifies says exactly what the signed one said (signature wrapping); canonical XML read and canonicalized again is unchanged |
| `FuzzConnectorSpec`, `FuzzConnectorURL` (`internal/connector`) | a connector's definition; the values an administrator types into its settings | whatever a host setting holds, the request URL is https to one of the connector's hosts |
| `FuzzLookupCSV`, `FuzzLookupJSON` (`internal/lookup`) | lookup files, uploaded or fetched | every row has the header's width; a table written back reads with the same fields |
| `FuzzAppParse`, `FuzzAppEnvelope` (`internal/apps`) | app documents; library envelopes, against a test key | an envelope that opens holds the app and the terms that were signed |
| `FuzzEngineEnv` (`internal/install`) | an `engine.env` edited by hand, carried over a rewrite as root | the rendered file first, and a second rewrite changes nothing |

## Dynamic scan (DAST)

`scripts/dast/run.sh` runs by hand before a release, and its report
goes into the release's review in `docs/review/`. It starts a
throwaway systemd container (the installer recipe of TODO.md), installs
the build, seeds three accounts through the API (`dast-admin`,
`dast-power` limited to the index `web`, and `dast-readonly`) with a
full API token for the first two (`readonly` may not make tokens) and a
session for the third, then runs:

- OWASP ZAP's API scan of `/api/v1/openapi.json` as each account
  (`zaproxy/zap-stable:2.17.0`, pinned by digest). The document gives
  an example for every value a client must make up (a test holds it to
  that), so the scan's jobs are searches the engine runs, with the
  scan's payloads in them; the job paths' `{id}` becomes a job of the
  account's own, and that job's DELETE is left out of the scan, which
  would otherwise delete it before the rest of the scan reaches it;
- its baseline scan of the UI, signed in as `dast-admin` in the
  recipe's own container and as `dast-readonly` on any other engine:
  the AJAX spider clicks what it finds and fills in forms, which as an
  administrator would change a shared engine's settings;
- nuclei's templates tagged headers, ssl, tls and misconfig
  (`projectdiscovery/nuclei:v3.11.1`, pinned by digest; it fetches the
  current templates when it starts).

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/logline-linux-amd64 ./cmd/logline
DAST_CACHE=/path/to/tarballs scripts/dast/run.sh            # reports in dast-out/
DAST_TARGET=logline-ubuntu DAST_ADMIN_USER=admin DAST_ADMIN_PASSWORD=... scripts/dast/run.sh
```

`DAST_CACHE` is a directory with the ClickHouse and Vector tarballs
(`logline install --artifacts` names them), to skip the downloads. The
scanners run in the target container's network namespace, so the
engine is `https://127.0.0.1:443` to them and nothing is published on
the machine. With `DAST_TARGET` the recipe scans an engine already
running instead, in a lab container of this machine's Docker (a name
starting `logline-` or `r17-`, which must be running here) or on
`127.0.0.1:PORT`; it refuses anything else, so it can never be pointed
at a customer's host or the website. On a lab container the three
accounts and the few hundred search jobs each scan submits stay until
removed: `DAST_CLEAN=1` deletes the jobs (reading each account's list
again until none of its own is left, since a list holds 200 kept jobs),
then the accounts with their tokens and sessions, and signs the
administrator out; in its own container they go with it. `DAST_SPEC`
scans from another OpenAPI document than the one the target serves,
such as the branch's `internal/server/openapi.json` against a lab
engine that runs an older build. The API scans write nothing but those
jobs, their share links and the scanning account's own tokens: the
document describes the job and token endpoints and nothing else, so the
rest of the API is reached only by the baseline's passive scan of the
UI. The run on the lab of 2026-11-21 is in
[review/SECURITY-2026-11.md](review/SECURITY-2026-11.md).

## Fuzz tests

The code that reads text an account or a sender controls has Go's own
fuzz tests (no dependency). Each `Fuzz*` function's seeds, the corpus
searches in `testdata/corpus/*/query.spl` and the inputs that once
crashed it (under the package's `testdata/fuzz/<name>/`), run with
every `go test`; fuzzing itself is run by hand or by a scheduled job.

| Target | Package | Reads | Holds |
|---|---|---|---|
| `FuzzParse` | `internal/spl` | any search text | parses or fails with a `*ParseError`, never panics or runs out of stack, nests no deeper than 128 levels, formats |
| `FuzzTimeModifier` | `internal/spl` | `earliest=`, `latest=` and `relative_time` modifiers | a time or an error, in UTC and in a zone |
| `FuzzExpand` | `internal/macro` | a query and macro definitions | expands to at most the length a search may be, or an error |
| `FuzzCompile` | `internal/plan` | any search, parsed, planned and compiled for an account limited to one index, on one host and on a cluster of shards | `chsql.CheckShape`: quotes closed, no comment, second statement, NUL or `$` outside them, the index condition at the top of every read of the events table, and the search's strings (marked) only inside quotes |
| `FuzzSigma` | `internal/sigma` | a Sigma rule file | rules convert to searches that parse and compile to a statement `CheckShape` passes |
| `FuzzExplain` | `internal/extract` | a regular expression | the extraction page's explanation, whose tokens spell the regex |

```bash
go test ./internal/plan -run '^$' -fuzz '^FuzzCompile$' -fuzztime 60s
```

A crasher is written to the package's `testdata/fuzz/<name>/`; fix the
cause and commit the file, which keeps it as a seed. The first runs
(2026-11-20, one to five minutes each) found two: `foreach` read a
field's name through the lexer, which panics on a lone quote, and the
regex explainer read past the end of a trailing `\P`.

## The gosec rules left out

Each was read across the code base and is noise here; the rest stay on,
so new code meets them.

| Rule | Why it is off |
|---|---|
| G104 unhandled errors | 260 of them, nearly all `defer f.Close()` and writes to a response; `internal/lint` refuses an error assigned to `_` without a comment saying why (`// best effort: ...`, `// cannot fail: ...`), which covers the deliberate drops |
| G301, G302, G306 permissions above 0600/0750 | files and directories are group-readable on purpose: the `logline` group reads `engine.env`, Vector's group reads its configuration and the audit log (INSTALL.md, the file table) |
| G103 `unsafe` | the Windows event log and service calls of the agent |
| G115 integer conversions | sizes bounded before the conversion, and wire formats (SFTP, ClickHouse) with fixed widths |
| G404 `math/rand` | jitter, test data and the SPL `random()` function; secrets come from `crypto/rand` |

G204 (a subprocess with variable arguments) and G304 (a file path from a
variable) were off for the whole tree until #415, which is what hid the
helper's two `sh -c` calls and the support bundle's reads (above). They
are on again: each of the 155 sites was read and carries `// #nosec
G204 -- why` or `// #nosec G304 -- why` naming where its program or path
comes from (a fixed table, the install's own files, a name an
administrator gives on the command line, a fixed name in a directory the
program owns). A new site fails the job until someone reads it the same
way. Run the scan for Linux, which is what CI checks; `GOOS=darwin` and
`GOOS=windows` reach the agent's files for those systems.

The test fakes (`ssotest`, `s3test`, `sftptest`, `statetest`) and the
end-to-end tests are not scanned: they stand in for other products,
weakly on purpose.

## What the first scans found (2026-11-18)

- **Go 1.27.3 had GO-2026-6859**, a crash in `net/http`'s HTTP/1
  server reachable from the engine, fixed in 1.27.4. CI built with 1.26.0
  (the `go` line's minimum). `go.mod` now says `toolchain go1.27.4`, so
  every build, CI and the release recipe included, uses it.
- **Root followed links where the engine writes.** Every install,
  upgrade and tune chowned the engine's data directory with `os.Chown`,
  which follows a symbolic link: a link the engine's user planted, or a
  directory swapped for one mid-walk, would have handed any file on the
  host (`/etc/shadow`) to that user. The walk now goes through `os.Root`
  and `Lchown`, the files chowned there stay inside it, and a file the
  installer writes is chowned through a descriptor opened without
  following a link (`internal/install/system_inside.go`).
- **The same class, found by reading the code (2026-11-20, 1.5.1).**
  The root helper's support bundle read three parts from where the
  engine's user writes (the Vector configuration and the configuration
  history's two status files) with `os.ReadFile`, and made and chowned
  its bundle directory with `os.MkdirAll` and `os.Chown`; the installer
  made the Vector configuration and audit directories the same way. Each
  follows a link, so code running as the engine could have had root read
  any file into a bundle the engine then reads, or chown a directory of
  its choosing. The bundle now reads every part as a regular file inside
  an `os.Root` (a link, a FIFO or a device is a miss), creates and
  chowns its directory and archive inside the engine's data directory,
  and the installer makes those directories with `DirInside`. No scanner
  flags this class: gosec's G304 is about the path, not the link at its
  end.
- gosec's other findings were read and are annotated with `#nosec` and
  the reason; gitleaks found only test fixtures and the log-format
  library's synthetic sample logs.

## Not here

- **Snyk, or GitHub's own code scanning and secret scanning.** Each
  needs an account or a paid plan for a private repository (GitHub
  Advanced Security), and mostly adds a dashboard over what the jobs
  above check. Snyk can be added later with a `SNYK_TOKEN` secret and
  its Action, if a dashboard is wanted.
- **Dependabot alerts** (as opposed to its update pull requests) are a
  repository setting the owner turns on: Settings, Code security,
  Dependabot alerts.
