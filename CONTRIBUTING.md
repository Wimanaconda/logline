# Contributing

Logline is open source under the [Apache License 2.0](LICENSE), developed in
the open at [github.com/Wimanaconda/logline](https://github.com/Wimanaconda/logline),
and contributions are welcome: bug reports and ideas as issues, changes as
pull requests.

Logline is an independent, SPL-compatible log platform. It is not affiliated
with, endorsed by or sponsored by Splunk. The rules below keep it independent.
They apply to code, comments, tests and test data, docs, commit messages,
issues and pull requests.

The engineering conventions (Go version, tests, golden files, commit style)
are in [TODO.md](TODO.md), "Working on it". [DESIGN.md](DESIGN.md) section 5.5
says how the engine is tested without Splunk software.

## Rules for SPL compatibility work

1. **Don't use Splunk software or accounts for this project.** Don't install,
   run or inspect Splunk Enterprise, Splunk Free, a developer or trial
   license, Splunk Cloud, a forwarder, or an app or add-on (the CIM add-on
   included) to build, test, troubleshoot or check anything here. Don't use a
   Splunk account, your employer's included, to see how a query behaves for
   this project. Knowing SPL from your
   day job is fine; running something on a Splunk instance to settle a
   question here is not.

2. **Expected results come from public documentation and reasoning.** Read
   Splunk's public documentation, reason out what the query must return over
   the fixture data, and review the corpus `expected.json` from a real
   ClickHouse run against that. If the documentation leaves a behavior open,
   write down your reading: in the code comment, and under "Uncertain
   semantics" in the pull request, with a link to the page you read. Once a
   difference from Splunk is known, add it to `docs/COMPATIBILITY.md` as a
   known deviation.

3. **Don't copy Splunk documentation text** into code, comments, docs, test
   data, commit messages, issues or pull requests. Write it in your own words
   and link the page instead. The names that compatibility depends on are
   fine: commands, options, functions, fields and time modifiers. Descriptions,
   option tables, examples and sample data are not; write your own.

4. **No Splunk marks or logos in names, the UI, domains or branding.** This
   covers product, binary, package, repository, organization and domain names,
   sourcetype and index prefixes, and anything in the UI. Don't use Splunk
   logos or a look-alike of them, anything confusingly similar to a Splunk
   mark, or anything that suggests endorsement. Descriptive references are
   fine, in plain text, where a reader needs them: "SPL-compatible", "accepts
   the Splunk HEC protocol", "as in Splunk" in a behavior note, "not
   affiliated with Splunk".

5. **Don't decompile or reverse-engineer Splunk software.** No decompiling,
   disassembling or reading Splunk binaries, no capturing traffic from a
   Splunk instance, and no reading or vendoring the configuration or other
   files shipped in Splunk products, apps or add-ons.

6. **Leave existing Splunk-named identifiers alone, and don't add new ones.**
   Some identifiers are functional and kept for compatibility: the HEC paths
   under `/services/collector`, the `Authorization: Splunk` header, Vector's
   `splunk_hec` source type and the `splunk_*` HEC metadata keys. Don't
   rename them, and don't add another.

## Security rules

[docs/SECURITY.md](docs/SECURITY.md) is the threat model: what Logline
protects, from whom, and the boundaries the code keeps. Every change
keeps its rules, and the checks in
[docs/SECURITY-SCANNING.md](docs/SECURITY-SCANNING.md) fail when one is
broken:

1. Search text reaches SQL only through `q()`, `lit()` and
   `numberSQL()`; nothing is quoted by hand.
2. Code that runs as root never follows a path the engine (or
   ClickHouse, or Vector) can write: it goes through an `os.Root` or
   `internal/install/system_inside.go`.
3. Nothing runs as another account unless the editor's access covers
   the owner's.
4. Outbound HTTP only through `internal/egress`.
5. Every route goes through the guard (`s.require`), and every change
   of state writes an audit event.
6. Bodies and decompression are bounded before they are read; no
   shell; no secret on a command line or in a log.

A semgrep match that was read and is safe gets the reason and
`// nosemgrep: <rule>` on the line above it. A vulnerability found
outside a pull request is reported privately ([SECURITY.md](SECURITY.md)),
not in an issue.

**A fuzz crasher becomes a regression seed.** When a fuzz target fails
(on a workstation, or in the weekly run's artifact), Go has written
the input to `internal/<package>/testdata/fuzz/<target>/<hash>`. Fix
the code, check that `go test -run '<target>/<hash>' ./internal/<package>`
passes, and commit the file where Go wrote it, in the fix's commit:
plain `go test` runs it from then on.

## Running the tests

Go 1.26 or later; nothing else is needed for the unit tests.

```bash
go build ./...
go vet ./...
gofmt -l .                # prints nothing
go test ./...
```

With a ClickHouse reachable over HTTP, the integration tests run the SPL
corpus against it ([README.md](README.md), "Build from source", starts one in
Docker):

```bash
LOGLINE_CH_DSN=http://default:logline@127.0.0.1:8123 go test -tags integration ./...
```

Golden files (`testdata/corpus/*/plan.txt`, `testdata/vector/vector.yaml`)
are regenerated with `-update` and reviewed like code. The `ci` workflow runs
the same checks on every pull request.

## Pull requests

- Work on a branch of your fork and open a pull request against `main`; the
  owner reviews every one (see [TODO.md](TODO.md), "Repository rules"), and
  `ci` must pass.
- One piece of work per pull request, with commit messages that say what and
  why in full sentences. Docs move with the code: a change of behavior updates
  the page that describes it.
- Every new Go file starts with the two header lines the other files have,
  the second being `// SPDX-License-Identifier: Apache-2.0`.
- If the change implements or alters SPL behavior, the description links the
  documentation pages you worked from and lists any uncertain semantics.
- A vulnerability goes to [SECURITY.md](SECURITY.md)'s private channel, not
  to an issue or a pull request.
- Opening a pull request confirms that the work in it follows these rules and
  is your own work, or work you have the right to submit.

## License of contributions

Logline takes contributions under the license it is distributed under. As
section 5 of the [Apache License 2.0](LICENSE) says, anything you submit for
inclusion is under the Apache License 2.0, with no additional terms or
conditions, unless you state otherwise. There is no separate contributor
agreement to sign, and you keep the copyright in your contribution.
