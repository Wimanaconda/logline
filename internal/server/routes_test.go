// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/detections"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vuln"
)

// The route table's tests (#412): every route is guarded or public on
// purpose, the public ones and the signed-in-only writes are reviewed
// lists here, no GET changes anything, the matrix in docs/AUTH.md is the
// table, every route refuses an anonymous caller and a readonly account
// unless the table says otherwise, and every write is audited.

var updateMatrix = flag.Bool("update", false, "rewrite the endpoint matrix in docs/AUTH.md from the route table")

// publicRoutes is the allow-list of routes that answer without a
// sign-in: the sign-in itself and SSO, the agents' own API, embed links,
// the liveness probe and the UI's files. A route added here is a review.
var publicRoutes = []string{
	"POST /api/auth/login",
	"GET /api/auth/providers",
	"GET /api/auth/oidc/{id}/start",
	"GET /api/auth/oidc/{id}/callback",
	"GET /api/auth/saml/{id}/start",
	"POST /api/auth/saml/{id}/acs",
	"GET /api/auth/saml/{id}/acs",
	"GET /api/auth/saml/{id}/slo",
	"POST /api/auth/saml/{id}/slo",
	"GET /api/auth/saml/{id}/metadata",
	"POST /api/agent/v1/enroll",
	"POST /api/agent/v1/checkin",
	"POST /api/agent/v1/events",
	"GET /api/agent/v1/builds/{os}/{arch}",
	"GET /api/agent/v1/package/{os}/{arch}",
	"GET /api/agent/v1/install.ps1",
	"GET /embed/{token}",
	"GET /healthz",
	"GET /static/",
	"GET /{$}",
	"/api/",
	"/",
}

// signedInWrites are the routes that change something and ask only for
// a sign-in, with why that is enough: each acts on the caller's own
// things.
var signedInWrites = map[string]string{
	"POST /api/auth/logout":             "ends the caller's own session",
	"POST /api/auth/password":           "changes the caller's own password, with the current one",
	"POST /api/auth/link/{id}":          "links an identity to the caller's own account",
	"DELETE /api/auth/link/{id}":        "unlinks one of the caller's own identities",
	"POST /api/notifications/read":      "marks the caller's own notifications read",
	"POST /api/inbox/views":             "saves a view of the caller's own; sharing one needs inbox.triage in the handler",
	"PUT /api/inbox/views/{id}":         "changes the caller's own view (inbox.admin: anyone's, checked in the handler)",
	"DELETE /api/inbox/views/{id}":      "deletes the caller's own view (inbox.admin: anyone's, checked in the handler)",
	"PUT /api/dashboard-home":           "the caller's own home dashboard",
	"PUT /api/dashboards/{id}/favorite": "the caller's own favorites",
}

// noAuditWrites are the non-GET routes with no audit line, with why:
// none of them changes the configuration or anyone's data.
var noAuditWrites = map[string]string{
	"POST /api/license/agreement":         "deprecated since 1.9.0, no license needed; changes nothing",
	"PUT /api/license":                    "deprecated since 1.9.0, no license needed; changes nothing",
	"PUT /api/license/lease":              "deprecated since 1.9.0, no license needed; changes nothing",
	"POST /api/license/check-in":          "deprecated since 1.9.0, no license needed; changes nothing",
	"POST /api/parse":                     "parses a search; changes nothing",
	"POST /api/macros/expand":             "expands a search's macros; changes nothing",
	"POST /api/summaries/check":           "says what a search would make as a summary; changes nothing",
	"POST /api/extractions/detect":        "proposes fields from sample events; changes nothing",
	"POST /api/extractions/generate":      "proposes an expression; changes nothing",
	"POST /api/extractions/preview":       "tries an expression on sample events; changes nothing",
	"POST /api/extractions/explain":       "explains an expression; changes nothing",
	"POST /api/sourcetypes/try":           "tries a sourcetype on sample lines; changes nothing",
	"POST /api/sourcetypes/guess":         "guesses a sourcetype from sample lines; changes nothing",
	"POST /api/inputs/try":                "tries an input on sample lines; changes nothing",
	"POST /api/retention/preview":         "says what a retention policy would remove; changes nothing",
	"POST /api/guard/preview":             "says what a roll-off would take; changes nothing",
	"POST /api/saved/preview":             "runs an alert's draft as a search, without its actions; the search itself is audited",
	"POST /api/notifications/read":        "marks the caller's own notifications read",
	"PUT /api/dashboard-home":             "the caller's own home dashboard, a preference",
	"PUT /api/dashboards/{id}/favorite":   "the caller's own favorites, a preference",
	"DELETE /api/history":                 "clears the caller's own search history",
	"DELETE /api/history/{id}":            "removes one of the caller's own history entries",
	"DELETE /api/searches/{id}":           "cancels a running search, whose audit line records the cancel",
	"POST /api/baselines/preview":         "runs a rule's draft as a search; changes nothing",
	"POST /api/baselines/suggest":         "proposes a rule from a search; changes nothing",
	"POST /api/firewall/preview":          "says what a firewall change would do; changes nothing",
	"POST /api/firewall/check":            "checks an address against the rules; changes nothing",
	"POST /api/agent-configs/check":       "checks an agent configuration's draft; changes nothing",
	"POST /api/agent-configs/{name}/diff": "compares an agent configuration's draft with the stored one; changes nothing",
	"POST /api/destinations/preview":      "draws a destination's message from a draft; sends nothing",
	"POST /api/intel/check":               "looks values up in the indicators; changes nothing",
	"POST /api/intel/allowlist/preview":   "says what an allow-list draft would hide; changes nothing",
	"POST /api/geoip/uploads":             "stages a database for review; loading it is audited as geoip.load",
	"DELETE /api/geoip/uploads/{id}":      "drops a staged upload that was never loaded",
	"POST /api/upgrade/notice/dismiss":    "the caller's own dismissal of the update banner, a preference",
}

// auditedByStore are handlers whose events a store writes through the
// server's audit hook (cfg.Baselines.Audit), which the source scan
// cannot follow.
var auditedByStore = map[string][]string{
	"handleDeleteBaseline": {"baseline.delete"},
	"handleBuildBaseline":  {"baseline.build"},
}

// routeServer is a server with every optional route registered.
func routeServer(t *testing.T, configure ...func(*Config)) *testEnv {
	t.Helper()
	return newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, append([]func(*Config){func(c *Config) {
		st, err := state.OpenFiles(filepath.Join(c.Root, "vulns"))
		if err != nil {
			t.Fatal(err)
		}
		c.Vulns = &vuln.Manager{State: st}
		// Nothing listens here: the Upgrade page's ask for the newest
		// release fails at once instead of reaching logline.cloud, whose
		// answer (and the cache it writes) would make these tests depend
		// on the network and the site's latest release.
		c.ReleaseServer = "http://127.0.0.1:1/api/releases"
		// The same for the support cases: a check for replies fails at
		// once rather than asking logline.cloud.
		c.SupportServer = "http://127.0.0.1:1/api/support/cases"
	}}, configure...)...)
}

func TestRouteTable(t *testing.T) {
	env := routeServer(t)
	table := env.server.mux.table()
	if len(table) < 300 {
		t.Fatalf("the route table has %d routes; expected every one the server registers", len(table))
	}
	seen := map[string]bool{}
	var public []string
	for _, rt := range table {
		if seen[rt.Pattern] {
			t.Errorf("%s is registered twice", rt.Pattern)
		}
		seen[rt.Pattern] = true
		switch {
		case rt.Guard == nil && rt.Public == "":
			t.Errorf("%s has neither a guard nor a reason to be public", rt.Pattern)
		case rt.Guard == nil:
			public = append(public, rt.Pattern)
		case rt.Method() == "":
			t.Errorf("%s is guarded but answers every method", rt.Pattern)
		}
		if rt.Guard != nil && len(rt.Guard.any) == 0 && rt.Method() != http.MethodGet && signedInWrites[rt.Pattern] == "" {
			t.Errorf("%s changes something and asks only for a sign-in; give it a capability, or add it to signedInWrites with the reason", rt.Pattern)
		}
		if rt.Guard != nil && !strings.HasPrefix(rt.Path(), "/api/") {
			t.Errorf("%s: a guarded route outside /api/", rt.Pattern)
		}
	}
	want := append([]string(nil), publicRoutes...)
	sort.Strings(want)
	sort.Strings(public)
	if strings.Join(public, "\n") != strings.Join(want, "\n") {
		t.Errorf("the public routes are not the reviewed list:\ngot  %q\nwant %q", public, want)
	}
	for p := range signedInWrites {
		if !seen[p] {
			t.Errorf("signedInWrites names %s, which is not a route", p)
		}
	}
}

// TestRoutesOnlyThroughTheTable: nothing in the package registers a
// handler around the table: no other ServeMux, no HandleFunc or Handle
// on anything but the server's routeMux.
func TestRoutesOnlyThroughTheTable(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	mux := regexp.MustCompile(`http\.NewServeMux\(|\.(HandleFunc|Handle)\(`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "routes.go" {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if !mux.MatchString(line) || strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if strings.Contains(line, "s.mux.HandleFunc(") && strings.Contains(line, "s.require(") {
				continue
			}
			t.Errorf("%s:%d registers a handler outside the route table: %s", f, i+1, strings.TrimSpace(line))
		}
	}
}

// fillPath turns a pattern's path into one a request can take.
func fillPath(path string, ids map[string]string) string {
	path = strings.ReplaceAll(path, "{$}", "")
	for prefix, id := range ids {
		if strings.HasPrefix(path, prefix+"{") {
			rest := path[len(prefix):]
			if i := strings.Index(rest, "}"); i >= 0 {
				path = prefix + id + rest[i+1:]
			}
		}
	}
	return regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "x")
}

// TestRoutesRefuseAnonymousAndReadonly calls every guarded route as
// nobody and as a readonly account: the first is always 401, the second
// 403 unless the route's guard is one readonly holds.
func TestRoutesRefuseAnonymousAndReadonly(t *testing.T) {
	env := routeServer(t)
	anon := &http.Client{Timeout: 20 * time.Second}
	viewer := env.login(t, "viewer", testPassword)
	viewer.Timeout = 20 * time.Second
	ro, err := env.auth.Access("viewer")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, rt := range env.server.mux.table() {
		if rt.Guard == nil {
			continue
		}
		path := fillPath(rt.Path(), nil)
		if code, body := call(t, anon, env.srv, rt.Method(), path, `{}`); code != http.StatusUnauthorized || body["kind"] != "auth" {
			t.Errorf("%s as nobody: %d %v", rt.Pattern, code, body)
		}
		if rt.Guard.allows(principal{Access: ro}) {
			continue
		}
		code, body := call(t, viewer, env.srv, rt.Method(), path, `{}`)
		if code != http.StatusForbidden || body["kind"] != "forbidden" {
			t.Errorf("%s as readonly: %d %v", rt.Pattern, code, body)
		}
		checked++
	}
	if checked < 150 {
		t.Errorf("only %d routes refused readonly; the table has more", checked)
	}
	// The refusals are audited, one line per account and route a minute.
	call(t, viewer, env.srv, "GET", "/api/users", "")
	n := 0
	for _, ev := range auditLines(t, env.dir, "auth.forbidden") {
		if ev.Actor == "viewer" && ev.Target == "GET /api/users" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("auth.forbidden lines for viewer and GET /api/users: %d, want 1", n)
	}
}

// ---- the endpoint matrix in docs/AUTH.md ---------------------------------------------

const matrixBegin, matrixEnd = "<!-- route-matrix:begin -->", "<!-- route-matrix:end -->"

func guardText(rt route) (needs, notes string) {
	if rt.Guard == nil {
		return "none", rt.Public
	}
	g := *rt.Guard
	if len(g.any) == 0 {
		needs = "signed in"
	} else {
		var caps []string
		for _, c := range g.any {
			caps = append(caps, "`"+string(c)+"`")
		}
		needs = strings.Join(caps, " or ")
	}
	var n []string
	if g.searchScope {
		n = append(n, "search tokens too")
	}
	if g.savedResults {
		n = append(n, "a token of that saved search too")
	}
	if g.allowMustChange {
		n = append(n, "open while a password change is pending")
	}
	return needs, strings.Join(n, "; ")
}

func matrix(table []route, events map[string][]string) string {
	rows := append([]route(nil), table...)
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Path() != rows[j].Path() {
			return rows[i].Path() < rows[j].Path()
		}
		return rows[i].Method() < rows[j].Method()
	})
	var b strings.Builder
	b.WriteString(matrixBegin + "\n")
	b.WriteString("| Method | Path | Needs | Notes | Audited as |\n|---|---|---|---|---|\n")
	for _, rt := range rows {
		needs, notes := guardText(rt)
		m := rt.Method()
		if m == "" {
			m = "any"
		}
		audit := ""
		if rt.Guard != nil && rt.Method() != http.MethodGet {
			if ev := events[rt.Pattern]; len(ev) > 0 {
				audit = "`" + strings.Join(ev, "`, `") + "`"
			} else {
				audit = "no line: " + noAuditWrites[rt.Pattern]
			}
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s |\n", m, rt.Path(), needs, strings.ReplaceAll(notes, "|", "\\|"), audit)
	}
	b.WriteString(matrixEnd)
	return b.String()
}

func TestEndpointMatrix(t *testing.T) {
	env := routeServer(t)
	table := env.server.mux.table()
	got := matrix(table, routeAuditEvents(t, table))
	path := filepath.Join("..", "..", "docs", "AUTH.md")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	i, j := strings.Index(doc, matrixBegin), strings.Index(doc, matrixEnd)
	if i < 0 || j < i {
		t.Fatalf("%s has no %s ... %s section", path, matrixBegin, matrixEnd)
	}
	current := doc[i : j+len(matrixEnd)]
	if current == got {
		return
	}
	if *updateMatrix {
		if err := os.WriteFile(path, []byte(doc[:i]+got+doc[j+len(matrixEnd):]), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Errorf("the endpoint matrix in docs/AUTH.md is not the route table; run go test ./internal/server -run TestEndpointMatrix -update and read the diff")
}

// ---- audit: which events each route's handler can write ----------------------------

var (
	auditOnce   sync.Once
	auditFuncs  map[string]*funcAudit
	auditErr    error
	closureRe   = regexp.MustCompile(`(\.func\d+)+$`)
	auditCallee = map[string]int{"audit": 1, "auditAs": 1, "Audit": 1, "baselineAudit": 1}
)

// funcAudit is what one function of the package audits itself and
// which functions it calls.
type funcAudit struct {
	events []string // literal events, "prefix.*" for "prefix."+x, "?" for a variable
	calls  []string
}

// parseAudits reads the package's source for every function's audit
// calls.
func parseAudits() (map[string]*funcAudit, error) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		return nil, err
	}
	out := map[string]*funcAudit{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			return nil, err
		}
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fa := out[fd.Name.Name]
			if fa == nil {
				fa = &funcAudit{}
				out[fd.Name.Name] = fa
			}
			// The string values a variable of the function is given
			// (event := "x.create"; event = "x.update"), for an audit
			// call that passes the variable.
			assigned := map[string][]string{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				as, ok := n.(*ast.AssignStmt)
				if !ok || len(as.Lhs) != len(as.Rhs) {
					return true
				}
				for i, l := range as.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						if e := eventOf(as.Rhs[i]); e != "?" {
							assigned[id.Name] = append(assigned[id.Name], e)
						}
					}
				}
				return true
			})
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				// The calls followed are the server's own methods (s.x)
				// and the package's functions; a method of another type
				// with a common name would bring in events that are not
				// this route's.
				var name string
				switch fn := c.Fun.(type) {
				case *ast.SelectorExpr:
					name = fn.Sel.Name
					if x, ok := fn.X.(*ast.Ident); ok && x.Name == "s" {
						fa.calls = append(fa.calls, name)
					}
				case *ast.Ident:
					name = fn.Name
					fa.calls = append(fa.calls, name)
				default:
					return true
				}
				if at, ok := auditCallee[name]; ok && len(c.Args) > at {
					if id, isVar := c.Args[at].(*ast.Ident); isVar && len(assigned[id.Name]) > 0 {
						fa.events = append(fa.events, assigned[id.Name]...)
					} else {
						fa.events = append(fa.events, eventOf(c.Args[at]))
					}
				}
				return true
			})
		}
	}
	return out, nil
}

func eventOf(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		if v, err := strconv.Unquote(x.Value); err == nil {
			return v
		}
	case *ast.BinaryExpr:
		if lit, ok := x.X.(*ast.BasicLit); ok {
			if v, err := strconv.Unquote(lit.Value); err == nil {
				return v + "*"
			}
		}
	}
	return "?"
}

// handlerName is the package function behind a route's handler.
func handlerName(h any) string {
	if h == nil {
		return ""
	}
	full := runtime.FuncForPC(reflect.ValueOf(h).Pointer()).Name()
	full = strings.TrimSuffix(full, "-fm")
	full = closureRe.ReplaceAllString(full, "")
	return full[strings.LastIndex(full, ".")+1:]
}

// eventsFrom are the events a function audits, itself or through the
// package's functions it calls, a few calls deep.
func eventsFrom(funcs map[string]*funcAudit, name string) []string {
	set := map[string]bool{}
	seen := map[string]bool{}
	var walk func(n string, depth int)
	walk = func(n string, depth int) {
		fa := funcs[n]
		if fa == nil || seen[n] || depth > 4 {
			return
		}
		seen[n] = true
		for _, e := range fa.events {
			if e != "?" {
				set[e] = true
			}
		}
		for _, c := range fa.calls {
			walk(c, depth+1)
		}
	}
	walk(name, 0)
	delete(set, "?")
	out := make([]string, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

// routeAuditEvents maps every guarded non-GET route to the events its
// handler audits.
func routeAuditEvents(t *testing.T, table []route) map[string][]string {
	t.Helper()
	auditOnce.Do(func() { auditFuncs, auditErr = parseAudits() })
	if auditErr != nil {
		t.Fatal(auditErr)
	}
	out := map[string][]string{}
	for _, rt := range table {
		if rt.Guard == nil || rt.Method() == http.MethodGet {
			continue
		}
		name := handlerName(rt.handler)
		out[rt.Pattern] = append(eventsFrom(auditFuncs, name), auditedByStore[name]...)
	}
	return out
}

func TestEveryWriteDeclaresItsAudit(t *testing.T) {
	env := routeServer(t)
	table := env.server.mux.table()
	events := routeAuditEvents(t, table)
	for _, rt := range table {
		if rt.Guard == nil || rt.Method() == http.MethodGet {
			continue
		}
		if len(events[rt.Pattern]) == 0 && noAuditWrites[rt.Pattern] == "" {
			t.Errorf("%s (%s) writes no audit line; audit the change, or add it to noAuditWrites with the reason", rt.Pattern, handlerName(rt.handler))
		}
		if len(events[rt.Pattern]) > 0 && noAuditWrites[rt.Pattern] != "" && rt.Pattern != "POST /api/saved/preview" && rt.Pattern != "DELETE /api/searches/{id}" {
			t.Errorf("%s audits %v and is on noAuditWrites; take it off the list", rt.Pattern, events[rt.Pattern])
		}
	}
	for p := range noAuditWrites {
		found := false
		for _, rt := range table {
			found = found || rt.Pattern == p
		}
		if !found {
			t.Errorf("noAuditWrites names %s, which is not a route", p)
		}
	}
}

// ---- a recording state store: what a request wrote ----------------------------------

type recStore struct {
	state.Store
	mu     sync.Mutex
	writes []string
}

func (r *recStore) Write(name string, data []byte, expect string) (string, error) {
	r.mu.Lock()
	r.writes = append(r.writes, name)
	r.mu.Unlock()
	return r.Store.Write(name, data, expect)
}

func (r *recStore) Remove(name string) error {
	r.mu.Lock()
	r.writes = append(r.writes, "-"+name)
	r.mu.Unlock()
	return r.Store.Remove(name)
}

// take answers the writes since the last take, without the sessions'
// own bookkeeping (a session's last-seen time).
func (r *recStore) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, w := range r.writes {
		if !strings.HasPrefix(strings.TrimPrefix(w, "-"), "sessions/") {
			out = append(out, w)
		}
	}
	r.writes = nil
	return out
}

// recordingServer is a route server whose stores, the accounts' too,
// write through one recording state store.
func recordingServer(t *testing.T) (*testEnv, *recStore) {
	t.Helper()
	rec := &recStore{}
	env := routeServer(t, func(c *Config) {
		st, err := state.OpenFiles(filepath.Join(c.Root, "state"))
		if err != nil {
			t.Fatal(err)
		}
		rec.Store = st
		c.State = rec
		a, err := auth.OpenStore(rec)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range []struct {
			name string
			role auth.Role
		}{{"admin", auth.RoleAdmin}, {"viewer", auth.RoleReadOnly}} {
			if _, err := a.CreateUser(u.name, "", u.role, testPassword, false); err != nil {
				t.Fatal(err)
			}
		}
		c.Auth = a
		if c.Saved, err = saved.OpenStore(rec, nil); err != nil {
			t.Fatal(err)
		}
		c.Dashboards = dashboard.OpenStore(rec)
		if c.Lookups, err = lookup.OpenStore(rec); err != nil {
			t.Fatal(err)
		}
		c.Macros = macro.OpenStore(rec)
		c.Extractions = extract.Open(rec)
		c.Inbox = inbox.Open(rec)
		c.Destinations = destinations.Open(rec, nil)
		c.Detections = detections.Open(rec, c.Saved)
		if c.Mail, err = notify.OpenMailStore(rec, nil); err != nil {
			t.Fatal(err)
		}
	})
	return env, rec
}

// seedObjects makes one of each object the GET routes read, and
// answers their ids by path prefix.
func seedObjects(t *testing.T, env *testEnv) map[string]string {
	t.Helper()
	ids := map[string]string{}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved", `{"title":"seed","query":"index=web","earliest":"-1h","latest":"now"}`); code == 201 {
		ids["/api/saved/"] = body["search"].(map[string]any)["id"].(string)
	} else {
		t.Fatalf("seed saved search: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/dashboards", `{"title":"seed","earliest":"-1h","latest":"now","searches":[],"panels":[{"id":"p1","title":"p","type":"table","query":"index=web | stats count","layout":{"x":0,"y":0,"w":4,"h":3}}]}`); code == 201 {
		ids["/api/dashboards/"] = body["dashboard"].(map[string]any)["id"].(string)
	} else {
		t.Fatalf("seed dashboard: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/macros/seed", `{"name":"seed","definition":"index=web"}`); code >= 300 {
		t.Fatalf("seed macro: %d %v", code, body)
	}
	ids["/api/macros/"] = "seed"
	ids["/api/users/"], ids["/api/roles/"], ids["/api/lookups/"] = "zed", "seeded", "seeded.csv"
	return ids
}

// writeBodies are request bodies that get a write past validation, so
// the audit test reaches the change; the rest are sent {}.
var writeBodies = map[string]string{
	"POST /api/saved":             `{"title":"second","query":"index=web","earliest":"-1h","latest":"now"}`,
	"PUT /api/saved/{id}":         `{"title":"seed again","query":"index=web","earliest":"-1h","latest":"now"}`,
	"POST /api/dashboards":        `{"title":"second","earliest":"-1h","latest":"now","searches":[],"panels":[]}`,
	"PUT /api/dashboards/{id}":    `{"title":"seed again","earliest":"-1h","latest":"now","searches":[],"panels":[]}`,
	"PUT /api/macros/{id}":        `{"name":"seed","definition":"index=os"}`,
	"POST /api/users":             `{"name":"zed","role":"user"}`,
	"PATCH /api/users/{name}":     `{"display_name":"Zed"}`,
	"POST /api/roles":             `{"name":"seeded","capabilities":["search"],"indexes":["web"]}`,
	"PATCH /api/roles/{name}":     `{"description":"a seeded role"}`,
	"POST /api/tokens":            `{"name":"seeded"}`,
	"PUT /api/sso/mapping":        `{"groups":{}}`,
	"PUT /api/lookups/{name}":     `{"csv":"a,b\n1,2\n"}`,
	"PUT /api/inbox/settings":     `{}`,
	"POST /api/saved/builtins":    `{}`,
	"PUT /api/dashboard-home":     `{"dashboard":""}`,
	"POST /api/extractions":       `{"sourcetype":"seeded","field":"user","regex":"user=(?<user>\\w+)"}`,
	"PUT /api/sourcetypes/{name}": `{}`,
}

// TestGETRoutesChangeNothing calls every guarded GET route twice as an
// admin over seeded objects: nothing is written to the stores and no
// configuration event is audited. The CSRF check skips GET (auth.go),
// which is safe only while this holds.
func TestGETRoutesChangeNothing(t *testing.T) {
	env, rec := recordingServer(t)
	ids := seedObjects(t, env)
	rec.take()
	env.admin.Timeout = 20 * time.Second
	before := len(readAudit(t, env.dir))
	for _, rt := range env.server.mux.table() {
		if rt.Guard == nil || rt.Method() != http.MethodGet {
			continue
		}
		path := fillPath(rt.Path(), ids)
		for range 2 {
			req, _ := http.NewRequest("GET", env.srv.URL+path, nil)
			resp, err := env.admin.Do(req)
			if err != nil {
				t.Errorf("%s: %v", rt.Pattern, err)
				continue
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		if w := rec.take(); len(w) > 0 {
			t.Errorf("GET %s wrote %v", path, w)
		}
	}
	for _, ev := range readAudit(t, env.dir)[before:] {
		if confgit.IsConfigEvent(ev.Event) {
			t.Errorf("a GET audited a configuration change: %s %s", ev.Event, ev.Target)
		}
	}
}

// TestWritesAreAudited drives every guarded non-GET route once as an
// admin: when the request wrote to the stores, an audit line with one
// of the route's events, the actor and how they came in was written for
// it.
func TestWritesAreAudited(t *testing.T) {
	env, rec := recordingServer(t)
	ids := seedObjects(t, env)
	rec.take()
	env.admin.Timeout = 20 * time.Second
	table := env.server.mux.table()
	events := routeAuditEvents(t, table)
	wrote := 0
	for _, rt := range table {
		if rt.Guard == nil || rt.Method() == http.MethodGet || rt.Pattern == "POST /api/auth/logout" || rt.Pattern == "POST /api/auth/password" {
			continue
		}
		path := fillPath(rt.Path(), ids)
		before := len(readAudit(t, env.dir))
		body := writeBodies[rt.Pattern]
		if body == "" {
			body = `{}`
		}
		call(t, env.admin, env.srv, rt.Method(), path, body)
		w := rec.take()
		if len(w) == 0 {
			continue
		}
		wrote++
		if noAuditWrites[rt.Pattern] != "" {
			continue
		}
		var lines []auth.AuditEvent
		for _, ev := range readAudit(t, env.dir)[before:] {
			if ev.Event != "search" && !strings.HasPrefix(ev.Event, "auth.") {
				lines = append(lines, ev)
			}
		}
		ok := false
		for _, ev := range lines {
			if ev.Actor == "admin" && ev.Via == "session" && eventDeclared(events[rt.Pattern], ev.Event) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("%s wrote %v with no audit line of its events %v by admin over a session: %v", rt.Pattern, w, events[rt.Pattern], lines)
		}
	}
	if wrote < 15 {
		t.Errorf("only %d routes wrote anything with an empty body; the test is not reaching the handlers", wrote)
	}
}

func eventDeclared(declared []string, ev string) bool {
	for _, d := range declared {
		if d == ev || (strings.HasSuffix(d, "*") && strings.HasPrefix(ev, strings.TrimSuffix(d, "*"))) {
			return true
		}
	}
	return false
}

func readAudit(t *testing.T, dir string) []auth.AuditEvent {
	t.Helper()
	raw, err := os.ReadFile(auth.AuditPath(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []auth.AuditEvent
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev auth.AuditEvent
		if json.Unmarshal([]byte(line), &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}
