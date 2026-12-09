// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
)

// sqlLog is a ClickHouse stub that answers every query with one count and
// remembers the SQL it was sent.
type sqlLog struct {
	mu   sync.Mutex
	sqls []string
}

func (l *sqlLog) handler(w http.ResponseWriter, r *http.Request) {
	q, _ := io.ReadAll(r.Body)
	l.mu.Lock()
	l.sqls = append(l.sqls, string(q))
	l.mu.Unlock()
	io.WriteString(w, "[\"count\"]\n[\"UInt64\"]\n[\"1\"]\n")
}

func (l *sqlLog) last() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.sqls) == 0 {
		return ""
	}
	return l.sqls[len(l.sqls)-1]
}

func (e *testEnv) account(t *testing.T, name string, role auth.Role) *http.Client {
	t.Helper()
	if _, err := e.auth.CreateUser(name, "", role, testPassword, false); err != nil {
		t.Fatal(err)
	}
	return e.login(t, name, testPassword)
}

// The planner puts the caller's indexes in every query: a search for an
// index the caller may not read gets no rows, as one that does not exist,
// and a role change reaches an open session on its next search.
func TestIndexAccessInSearch(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	viewer := env.login(t, "viewer", testPassword)
	ann := env.account(t, "ann", auth.RoleUser)
	if _, err := env.auth.SetUserIndexes("ann", []string{"web"}); err != nil {
		t.Fatal(err)
	}
	search := func(c *http.Client, q string) string {
		t.Helper()
		if code, body := call(t, c, env.srv, "POST", "/api/search", `{"query":"`+q+` | stats count"}`); code != 200 {
			t.Fatalf("%s: %d %v", q, code, body)
		}
		return log.last()
	}
	if sql := search(env.admin, "index=_audit"); strings.Contains(sql, "startsWith") || strings.Contains(sql, "`index` = 'web'") {
		t.Errorf("admin search restricted:\n%s", sql)
	}
	if sql := search(viewer, "index=_audit"); !strings.Contains(sql, "(NOT startsWith(`index`, '_') OR `index` = '_metrics')") {
		t.Errorf("readonly reaches internal indexes:\n%s", sql)
	}
	if sql := search(ann, "index=_audit OR index=os"); !strings.Contains(sql, "(`index` = 'web')") {
		t.Errorf("own index list not applied:\n%s", sql)
	}
	// A search job runs with its owner's indexes too.
	code, body := call(t, ann, env.srv, "POST", "/api/v1/jobs", `{"query":"index=os | stats count","wait_s":5}`)
	if code != 200 {
		t.Fatalf("job: %d %v", code, body)
	}
	if sql := log.last(); !strings.Contains(sql, "(`index` = 'web')") {
		t.Errorf("job not restricted:\n%s", sql)
	}
	job := "/api/v1/jobs/" + body["job"].(map[string]any)["id"].(string)
	if code, body := call(t, ann, env.srv, "GET", job+"/results", ""); code != 200 {
		t.Errorf("results: %d %v", code, body)
	}
	// Widening keeps the result readable; narrowing closes it, and the
	// slices a dashboard takes of it, until the search runs again.
	if _, err := env.auth.SetUserIndexes("ann", []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, ann, env.srv, "GET", job+"/results", ""); code != 200 {
		t.Errorf("results after widening: %d %v", code, body)
	}
	if code, body := call(t, ann, env.srv, "GET", job, ""); code != 200 || body["job"].(map[string]any)["result"] == nil {
		t.Errorf("status after widening: %d %v", code, body)
	}
	if _, err := env.auth.SetUserIndexes("ann", []string{"os"}); err != nil {
		t.Fatal(err)
	}
	if code, body := call(t, ann, env.srv, "GET", job+"/results", ""); code != 403 {
		t.Errorf("results after narrowing: %d %v", code, body)
	}
	if code, body := call(t, ann, env.srv, "POST", job+"/search", `{"query":"| stats count"}`); code != 403 {
		t.Errorf("slice after narrowing: %d %v", code, body)
	}
	// The status carries the result's count and columns, so it is closed
	// too; the list keeps the job but drops the summary.
	if code, body := call(t, ann, env.srv, "GET", job, ""); code != 403 {
		t.Errorf("status after narrowing: %d %v", code, body)
	}
	if code, body := call(t, ann, env.srv, "GET", "/api/v1/jobs", ""); code != 200 || len(body["jobs"].([]any)) != 1 || body["jobs"].([]any)[0].(map[string]any)["result"] != nil {
		t.Errorf("list after narrowing: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "GET", job+"/results", ""); code != 200 {
		t.Errorf("admin reads it: %d %v", code, body)
	}
	if _, err := env.auth.SetUserIndexes("ann", []string{"web"}); err != nil {
		t.Fatal(err)
	}
	// The fields of an index, too.
	if code, body := call(t, ann, env.srv, "GET", "/api/fields?index=os", ""); code != 200 {
		t.Fatalf("fields: %d %v", code, body)
	}
	if sql := log.last(); !strings.Contains(sql, "(`index` = 'web')") {
		t.Errorf("fields not restricted:\n%s", sql)
	}
	// Narrowing the role reaches the viewer's open session.
	none := []string{}
	if _, err := env.auth.UpdateRole(auth.RoleReadOnly, auth.RoleUpdate{Indexes: &none}, "admin"); err != nil {
		t.Fatal(err)
	}
	if sql := search(viewer, "index=web"); !strings.Contains(sql, "AND 0\n") {
		t.Errorf("empty index list still reads:\n%s", sql)
	}
}

// A role whose roles.json entry has no index list reads nothing: the
// planner is handed an empty list, never none, and the Roles API shows
// [] rather than null.
func TestRoleWithoutIndexListInSearch(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	stored := `{"roles": [{"name": "blind", "capabilities": ["search"]}]}` + "\n"
	if err := os.WriteFile(filepath.Join(env.dir, "roles.json"), []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Second) // the store reloads on a changed stamp
	_ = os.Chtimes(filepath.Join(env.dir, "roles.json"), future, future)
	blind := env.account(t, "bea", "blind")
	if code, body := call(t, blind, env.srv, "POST", "/api/search", `{"query":"index=web | stats count"}`); code != 200 {
		t.Fatalf("search: %d %v", code, body)
	}
	if sql := log.last(); !strings.Contains(sql, "AND 0\n") {
		t.Errorf("a role without an index list reads:\n%s", sql)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/roles", "")
	if code != 200 {
		t.Fatalf("roles: %d %v", code, body)
	}
	for _, r := range body["roles"].([]any) {
		role := r.(map[string]any)
		if role["name"] != "blind" {
			continue
		}
		if list, ok := role["indexes"].([]any); !ok || len(list) != 0 {
			t.Errorf("indexes = %v, want []", role["indexes"])
		}
	}
}

// An index the caller may not search is not in the data sources at all,
// and the total counts only what is left.
func TestDataSourcesVisible(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		sql := string(q)
		switch {
		case strings.Contains(sql, "`sourcetype`"):
			io.WriteString(w, "[\"index\",\"sourcetype\",\"c\",\"last\"]\n[\"String\",\"String\",\"UInt64\",\"DateTime64(3, 'UTC')\"]\n"+
				"[\"web\",\"nginx:access\",\"900\",\"2026-11-07 12:00:05.000\"]\n[\"os\",\"linux_secure\",\"60\",\"2026-11-07 12:00:05.000\"]\n[\"_audit\",\"logline:audit\",\"40\",\"2026-11-07 11:59:00.000\"]\n")
		case strings.Contains(sql, "intDiv"):
			io.WriteString(w, "[\"index\",\"b\",\"c\"]\n[\"String\",\"Int64\",\"UInt64\"]\n")
		default:
			io.WriteString(w, "[\"index\",\"x\",\"c\"]\n[\"String\",\"String\",\"UInt64\"]\n")
		}
	})
	names := func(c *http.Client) ([]string, float64) {
		t.Helper()
		code, body := call(t, c, env.srv, "GET", "/api/datasources", "")
		if code != 200 {
			t.Fatalf("datasources: %d %v", code, body)
		}
		var out []string
		for _, x := range body["indexes"].([]any) {
			out = append(out, x.(map[string]any)["name"].(string))
		}
		return out, body["events"].(float64)
	}
	if got, n := names(env.admin); strings.Join(got, ",") != "web,os,_audit" || n != 1000 {
		t.Errorf("admin: %v %v", got, n)
	}
	if got, n := names(env.login(t, "viewer", testPassword)); strings.Join(got, ",") != "web,os" || n != 960 {
		t.Errorf("readonly: %v %v", got, n)
	}
	ann := env.account(t, "ann", auth.RoleUser)
	if _, err := env.auth.SetUserIndexes("ann", []string{"os"}); err != nil {
		t.Fatal(err)
	}
	// The cached answer is shared; filtering one caller's view must not
	// change the next caller's.
	if got, n := names(ann); strings.Join(got, ",") != "os" || n != 60 {
		t.Errorf("own list: %v %v", got, n)
	}
	if got, _ := names(env.admin); len(got) != 3 {
		t.Errorf("admin after: %v", got)
	}
}

// Each endpoint asks for a capability; the answer says which.
func TestCapabilityGuards(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	viewer := env.login(t, "viewer", testPassword)
	for _, c := range []struct{ method, path, cap string }{
		{"POST", "/api/dashboards", "dashboards.write"},
		{"POST", "/api/saved", "searches.save"},
		{"GET", "/api/inputs", "inputs.read"},
		{"GET", "/api/health/report", "health.read"},
		{"GET", "/api/backups", "health.read"},
		{"GET", "/api/cluster", "health.read"},
		{"GET", "/api/users", "users.write"},
		{"GET", "/api/roles", "users.write"},
		{"POST", "/api/roles", "roles.write"},
		{"GET", "/api/sso/mapping", "roles.write"},
		{"POST", "/api/services/engine/restart", "services.control"},
	} {
		code, body := call(t, viewer, env.srv, c.method, c.path, `{}`)
		if code != 403 || body["kind"] != "forbidden" || !strings.Contains(body["error"].(string), c.cap) {
			t.Errorf("%s %s as readonly: %d %v", c.method, c.path, code, body)
		}
	}
	if code, body := call(t, viewer, env.srv, "GET", "/api/dashboards", ""); code == 403 {
		t.Errorf("readonly dashboards: %d %v", code, body)
	}
	// Every built-in role makes its own tokens, readonly too (#364).
	if code, body := call(t, viewer, env.srv, "GET", "/api/tokens", ""); code != 200 {
		t.Errorf("readonly tokens: %d %v", code, body)
	}
	// A role without search cannot search.
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "dash", Capabilities: []auth.Capability{auth.CapDashboardsRead}, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	dash := env.account(t, "dee", "dash")
	if code, _ := call(t, dash, env.srv, "POST", "/api/search", `{"query":"index=web"}`); code != 403 {
		t.Errorf("search without the capability: %d", code)
	}
	if code, _ := call(t, dash, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web"}`); code != 403 {
		t.Errorf("job without the capability: %d", code)
	}
	// /api/auth/me says what the account may do, for the UI.
	code, body := call(t, viewer, env.srv, "GET", "/api/auth/me", "")
	access, _ := body["access"].(map[string]any)
	if code != 200 || access["role"] != "readonly" || len(access["capabilities"].([]any)) != 3 {
		t.Errorf("me: %d %v", code, body)
	}
}

// Nobody hands out more than they hold: an account with users.write but
// not every capability can manage only accounts it covers and grant only
// roles it covers; index lists need roles.write.
func TestNoEscalation(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	desk := []auth.Capability{auth.CapSearch, auth.CapDashboardsRead, auth.CapTokensWrite, auth.CapUsersWrite}
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "helpdesk", Capabilities: desk, Indexes: []string{"*", "_metrics"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	hd := env.account(t, "hal", "helpdesk")
	steps := []struct {
		name, method, path, body string
		want                     int
	}{
		{"create an admin", "POST", "/api/users", `{"name":"evil","role":"admin"}`, 403},
		{"create a user (has dashboards.write)", "POST", "/api/users", `{"name":"u1","role":"user"}`, 403},
		{"create a readonly", "POST", "/api/users", `{"name":"r1","role":"readonly"}`, 201},
		{"promote readonly to user", "PATCH", "/api/users/r1", `{"role":"user"}`, 403},
		{"reset the admin's password", "POST", "/api/users/admin/password", `{}`, 403},
		{"delete the admin", "DELETE", "/api/users/admin", ``, 403},
		{"give an index list", "PATCH", "/api/users/r1", `{"indexes":["web"]}`, 403},
		{"promote self", "PATCH", "/api/users/hal", `{"role":"admin"}`, 400},
		{"reset a readonly's password", "POST", "/api/users/r1/password", `{}`, 200},
	}
	for _, s := range steps {
		if code, body := call(t, hd, env.srv, s.method, s.path, s.body); code != s.want {
			t.Errorf("%s: %d %v, want %d", s.name, code, body, s.want)
		}
	}
	// An account without tokens.write may still grant readonly, which
	// holds it: a token acts within its owner's access (D364-1).
	plain := []auth.Capability{auth.CapSearch, auth.CapDashboardsRead, auth.CapUsersWrite}
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "plaindesk", Capabilities: plain, Indexes: []string{"*", "_metrics"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	pd := env.account(t, "pat", "plaindesk")
	if code, body := call(t, pd, env.srv, "POST", "/api/users", `{"name":"r2","role":"readonly"}`); code != 201 {
		t.Errorf("a desk without tokens.write creating a readonly: %d %v, want 201", code, body)
	}
	if code, body := call(t, pd, env.srv, "POST", "/api/users", `{"name":"u2","role":"user"}`); code != 403 {
		t.Errorf("a desk without tokens.write creating a user: %d %v, want 403", code, body)
	}
	// A role writer may only make roles within what it holds.
	keeper := []auth.Capability{auth.CapSearch, auth.CapRolesWrite}
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "keeper", Capabilities: keeper, Indexes: []string{"web"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	kp := env.account(t, "kim", "keeper")
	for _, s := range []struct {
		name, method, path, body string
		want                     int
	}{
		{"role with users.write", "POST", "/api/roles", `{"name":"x1","capabilities":["search","users.write"],"indexes":["web"]}`, 403},
		{"role with more indexes", "POST", "/api/roles", `{"name":"x2","capabilities":["search"],"indexes":["*"]}`, 403},
		{"role within", "POST", "/api/roles", `{"name":"x3","capabilities":["search"],"indexes":["web"]}`, 201},
		{"widen own role", "PATCH", "/api/roles/keeper", `{"indexes":["web","os"]}`, 403},
		{"change helpdesk (more than kim holds)", "PATCH", "/api/roles/helpdesk", `{"indexes":["web"]}`, 403},
		{"change the readonly role", "PATCH", "/api/roles/readonly", `{"indexes":["web"]}`, 403},
		{"map a group to admin", "PUT", "/api/sso/mapping", `{"groups":{"g":["admin"]}}`, 403},
		{"map a group to x3", "PUT", "/api/sso/mapping", `{"groups":{"g":["x3"]},"deny_unmapped":true}`, 200},
	} {
		if code, body := call(t, kp, env.srv, s.method, s.path, s.body); code != s.want {
			t.Errorf("%s: %d %v, want %d", s.name, code, body, s.want)
		}
	}
}

// The guard against changing, disabling or deleting oneself matches the
// account name as the store does, so a path spelled in another case does
// not step around it.
func TestSelfChangeGuardIgnoresCase(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	desk := []auth.Capability{auth.CapSearch, auth.CapUsersWrite}
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "desk", Capabilities: desk, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	alice := env.account(t, "alice", "desk")
	if code, body := call(t, alice, env.srv, "PATCH", "/api/users/ALICE", `{"disabled":true}`); code != 400 {
		t.Errorf("disable self by another spelling: %d %v", code, body)
	}
	if code, body := call(t, alice, env.srv, "DELETE", "/api/users/Alice", ""); code != 400 {
		t.Errorf("delete self by another spelling: %d %v", code, body)
	}
	if u, err := env.auth.User("alice"); err != nil || u.Disabled {
		t.Errorf("alice afterwards: %+v %v", u, err)
	}
}

// A full token acts with its owner's capabilities and indexes as they
// are at each use, never as they were when it was made: an index list
// given later reaches its searches, a role change gives and takes
// endpoints, and nothing requires the token to be reissued.
func TestFullTokenFollowsAccess(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	ann := env.account(t, "ann", auth.RoleUser)
	code, body := call(t, ann, env.srv, "POST", "/api/tokens", `{"name":"ci","scope":"full"}`)
	if code != 201 || body["secret"] == nil {
		t.Fatalf("create token: %d %v", code, body)
	}
	secret := body["secret"].(string)
	search := func() string { // over os, so that "web" in the SQL can only be the access condition
		t.Helper()
		if code, body, _ := jobCall(t, env.srv.URL, secret, "POST", "/api/search", `{"query":"index=os | stats count"}`); code != 200 {
			t.Fatalf("token search: %d %v", code, body)
		}
		return log.last()
	}
	if sql := search(); !strings.Contains(sql, "NOT startsWith(`index`, '_')") || strings.Contains(sql, "`index` = 'web'") {
		t.Errorf("token search with the role's indexes:\n%s", sql)
	}
	if code, body, _ := jobCall(t, env.srv.URL, secret, "GET", "/api/users", ""); code != 403 {
		t.Errorf("users as a user: %d %v", code, body)
	}
	// An index list of ann's own, given after the token was made.
	if _, err := env.auth.SetUserIndexes("ann", []string{"web"}); err != nil {
		t.Fatal(err)
	}
	if sql := search(); !strings.Contains(sql, "(`index` = 'web')") {
		t.Errorf("token search after the index change:\n%s", sql)
	}
	code, body, _ = jobCall(t, env.srv.URL, secret, "GET", "/api/auth/me", "")
	access, _ := body["access"].(map[string]any)
	if code != 200 || access["own_indexes"] != true || len(access["indexes"].([]any)) != 1 {
		t.Errorf("me through the token: %d %v", code, body)
	}
	// A role change widens, then narrows, what the token may call.
	admin := auth.RoleAdmin
	if _, err := env.auth.Update("ann", auth.UserUpdate{Role: &admin}); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := jobCall(t, env.srv.URL, secret, "GET", "/api/users", ""); code != 200 {
		t.Errorf("users after promotion: %d %v", code, body)
	}
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "dash", Capabilities: []auth.Capability{auth.CapDashboardsRead}, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	dash := auth.Role("dash")
	if _, err := env.auth.Update("ann", auth.UserUpdate{Role: &dash}); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := jobCall(t, env.srv.URL, secret, "POST", "/api/search", `{"query":"index=web"}`); code != 403 || !strings.Contains(body["error"].(string), "search") {
		t.Errorf("search after losing the capability: %d %v", code, body)
	}
	if code, body, _ := jobCall(t, env.srv.URL, secret, "GET", "/api/users", ""); code != 403 {
		t.Errorf("users after demotion: %d %v", code, body)
	}
}

// The Roles API as an admin uses it, every change audited.
func TestRolesAPI(t *testing.T) {
	var log sqlLog
	env := newTest(t, log.handler)
	code, body := call(t, env.admin, env.srv, "GET", "/api/roles", "")
	if code != 200 || len(body["roles"].([]any)) != 4 || len(body["capabilities"].([]any)) != len(auth.Capabilities) {
		t.Fatalf("list: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/roles", `{"name":"analyst","capabilities":["search","dashboards.read"],"indexes":["web","app-*"]}`); code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/users", `{"name":"ann","role":"analyst","password":"`+testPassword+`"}`); code != 201 {
		t.Fatalf("assign: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/roles/admin", `{"indexes":["web"]}`); code != 403 {
		t.Errorf("change admin: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/roles/user", `{"capabilities":["search"]}`); code != 403 {
		t.Errorf("change user capabilities: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/roles/analyst", `{"indexes":["web"]}`); code != 200 {
		t.Errorf("update: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/roles/analyst", ""); code != 409 {
		t.Errorf("delete in use: %d %v", code, body)
	}
	// A user's own index list, and back to the role's with null.
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/ann", `{"indexes":["os"]}`); code != 200 || body["user"].(map[string]any)["indexes"] == nil {
		t.Errorf("own indexes: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/ann", `{"indexes":null}`); code != 200 || body["user"].(map[string]any)["indexes"] != nil {
		t.Errorf("back to role's: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/ann", `{"role":"readonly"}`); code != 200 {
		t.Errorf("reassign: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/roles/analyst", ""); code != 200 {
		t.Errorf("delete: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/sso/mapping", `{"groups":{"Ops":["power"]},"default_role":"readonly"}`); code != 200 {
		t.Errorf("sso: %d %v", code, body)
	}
	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	for _, want := range []string{`"event":"role.create"`, `"event":"role.update"`, `"event":"role.delete"`, `"event":"sso.mapping.update"`, `"indexes_before"`, `"role_before":"analyst"`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}
