# Merging the roadmap pull requests

The open roadmap pull requests each started from `main`, so they do not
know about each other. This page gives the order to merge them in, the
conflicts between them, and how to resolve each. The `merge-preview`
branch has all of them merged with the conflicts resolved, and it
passed every test. It is a reference to copy from, not a branch to
merge.

## Order

1. **#37 RBAC** (`claude/new-session-4rqvxd`). The others adapt to it.
2. **#39 configuration in git** (`config-git`). Documentation only; it
   merges cleanly at any point.
3. **#40 sourcetype library** (`sourcetype-library`).
4. **#41 Dashboards page** (`dashboards-page`).

#40 and #41 merge with each other cleanly in either order. Both
conflict with #37, because all three change the route table in
`internal/server/server.go`, and #41 also changes `dashboards.go`,
`dashboards.js` and `DASHBOARDS.md`. Once #37 is in, rebase each of #40
and #41 onto `main` and apply the resolution below. Then the RBAC
mappings their decisions describe (D31-4, D32-9) take effect.

## The resolutions

`git show --remerge-diff <commit>` on the `merge-preview` merges shows
exactly what was resolved:

| Merge on `merge-preview` | What was resolved |
|---|---|
| "Merge config-git onto RBAC (preview)" | nothing: clean |
| "Merge sourcetype-library onto RBAC (preview)" | routes: keep #37's guard style and add the library's with `inputs.read` (read), `sourcetypes.write` (import, upgrade) and `sourcetypes.workbench` (try); `app.css`: keep both additions; `app.js`: the library's admin check becomes `can("sourcetypes.write")`, and the Try buttons show only with `can("sourcetypes.workbench")`; `library_test.go`: try as a `power` account and check that a `user` is refused |
| "Merge dashboards-page onto RBAC and the sourcetype library (preview)" | `canEdit`: the built-in check first, then #37's capabilities; routes: #37's, plus the favorite route under `dashboards.read`; `dashboards.js`: #41's list, with #37's capability wording; `DASHBOARDS.md`: both texts, the API table with a capability column; `handleDashboards` leaves out a built-in the viewer can read none of the indexes of (`readsAny`, D32-9); `dashboards_test.go`: a readonly viewer sees only Ingest and stars that |

## The second round (#42, #43, #44 and after)

- **#42 Inputs page and #43 bench:** the page's Apply renders from the
  environment. Whichever merges second adds
  `MetricsAddress: os.Getenv("LOGLINE_VECTOR_METRICS")` to `serve`'s
  `vectorSettings` (`cmd/logline/serve_cmd.go`), or an Apply from the page
  drops Vector's metrics exporter.
- **#42 and #37 RBAC:** the page's changes, trials and Apply go from
  `admin` to the `inputs.write` capability, and the UI checks `can("inputs.write")`.
- **#42 and #40 library:** both add a bounded trial (`trySlot`,
  `tryMaxLines`) to `internal/server`; keep one set. Both append rules to
  `app.css` (`pre.diff`, `textarea.try-lines`); keeping both is harmless,
  or drop the duplicates.

## After each merge

The usual checks: `gofmt -l .` empty, `go vet ./...`,
`go test -count=1 ./...`, and with ClickHouse
`go test -tags integration ./...`. Then the "For the owner to test" items of
that pull request in [TESTS.md](TESTS.md).
