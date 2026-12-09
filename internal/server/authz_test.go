// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/baseline"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// Authorization integrity (#412): the run-as rules, the object checks
// and the capability split, through the API.

// objectsEnv is a test server with saved searches and dashboards.
func objectsEnv(t *testing.T, ch http.HandlerFunc) *testEnv {
	t.Helper()
	return newTest(t, ch, func(c *Config) {
		ss, err := saved.Open(c.Root, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Saved = ss
		ds, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards = ds
		st, err := state.OpenFiles(filepath.Join(c.Root, "inbox"))
		if err != nil {
			t.Fatal(err)
		}
		c.Inbox = inbox.Open(st)
	})
}

func countRows(w http.ResponseWriter, r *http.Request) {
	io.ReadAll(r.Body)
	io.WriteString(w, "[\"count\"]\n[\"UInt64\"]\n[\"1\"]\n")
}

// deputy is a delegated admin: searches.admin and dashboards.admin, with
// the web index only.
func deputy(t *testing.T, env *testEnv) *http.Client {
	t.Helper()
	caps := []auth.Capability{auth.CapSearch, auth.CapDashboardsRead, auth.CapDashboardsWrite, auth.CapDashboardsShare, auth.CapDashboardsAdmin,
		auth.CapSearchesSave, auth.CapSearchesAdmin, auth.CapSearchesSchedule, auth.CapAlertsWrite}
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "deputy", Capabilities: caps, Indexes: []string{"web"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	return env.account(t, "dee", "deputy")
}

func TestDelegatedAdminCannotWidenTheOwner(t *testing.T) {
	env := objectsEnv(t, countRows)
	dee := deputy(t, env)

	// The admin's scheduled search over _audit.
	code, body := call(t, env.admin, env.srv, "POST", "/api/saved", `{"title":"audit watch","query":"index=_audit | stats count","earliest":"-1h","latest":"now","schedule":{"cron":"0 * * * *","enabled":true}}`)
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	sv := body["search"].(map[string]any)
	id := sv["id"].(string)
	put := func(c *http.Client, path string, v map[string]any) (int, map[string]any) {
		raw, _ := json.Marshal(v)
		return call(t, c, env.srv, "PUT", path, string(raw))
	}
	changed := map[string]any{}
	for k, v := range sv {
		changed[k] = v
	}
	changed["query"] = "index=_audit | table user action"
	if code, body := put(dee, "/api/saved/"+id, changed); code != 403 || body["kind"] != "owner_access" || body["owner"] != "admin" {
		t.Errorf("the deputy changed the admin's query: %d %v", code, body)
	}
	changed["query"] = sv["query"]
	changed["schedule"] = map[string]any{"cron": "*/5 * * * *", "enabled": true}
	if code, body := put(dee, "/api/saved/"+id, changed); code != 403 || body["kind"] != "owner_access" {
		t.Errorf("the deputy changed the admin's schedule: %d %v", code, body)
	}
	// What the search is called is not what it runs.
	_, fresh := call(t, env.admin, env.srv, "GET", "/api/saved/"+id, "")
	renamed := fresh["search"].(map[string]any)
	renamed["title"] = "audit watch, renamed"
	if code, body := put(dee, "/api/saved/"+id, renamed); code != 200 {
		t.Errorf("the deputy renamed the search: %d %v", code, body)
	}
	if code, body := call(t, dee, env.srv, "POST", "/api/saved/"+id+"/run", ""); code != 403 || body["kind"] != "owner_access" {
		t.Errorf("the deputy ran the admin's search: %d %v", code, body)
	}
	refused := false
	for _, ev := range auditLines(t, env.dir, "savedsearch.update") {
		if ev.Actor == "dee" && !ev.OK && ev.Details["owner"] == "admin" {
			refused = true
		}
	}
	if !refused {
		t.Error("the refusal was not audited with the owner")
	}

	// A built-in's search is read-only, for an admin too; the rest of
	// it is not.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved/builtins", "{}"); code != 200 {
		t.Fatalf("builtins: %d %v", code, body)
	}
	_, b := call(t, env.admin, env.srv, "GET", "/api/saved/auth-brute-force", "")
	bi := b["search"].(map[string]any)
	bi["query"] = "index=* | head 10"
	if code, body := put(env.admin, "/api/saved/auth-brute-force", bi); code != 403 || body["kind"] != "builtin" {
		t.Errorf("a built-in's query changed: %d %v", code, body)
	}
	_, b = call(t, env.admin, env.srv, "GET", "/api/saved/auth-brute-force", "")
	bi = b["search"].(map[string]any)
	bi["schedule"] = map[string]any{"cron": "*/10 * * * *", "enabled": false}
	if code, body := put(dee, "/api/saved/auth-brute-force", bi); code != 200 {
		t.Errorf("searches.admin turning a built-in off: %d %v", code, body)
	}

	// The admin's dashboard with an embed link draws as the admin.
	code, body = call(t, env.admin, env.srv, "POST", "/api/dashboards", `{"title":"ops","earliest":"-1h","latest":"now","searches":[],"panels":[{"id":"p1","title":"logins","type":"table","query":"index=_audit | stats count","layout":{"x":0,"y":0,"w":4,"h":3}}]}`)
	if code != 201 {
		t.Fatalf("dashboard: %d %v", code, body)
	}
	did := body["dashboard"].(map[string]any)["id"].(string)
	if code, body := call(t, env.admin, env.srv, "POST", "/api/dashboards/"+did+"/embeds", `{"panel":"p1"}`); code != 201 {
		t.Fatalf("embed: %d %v", code, body)
	}
	_, got := call(t, dee, env.srv, "GET", "/api/dashboards/"+did, "")
	d := got["dashboard"].(map[string]any)
	d["panels"].([]any)[0].(map[string]any)["query"] = "index=_audit | table user"
	if code, body := put(dee, "/api/dashboards/"+did, d); code != 403 || body["kind"] != "owner_access" {
		t.Errorf("the deputy changed the panels of a dashboard with an embed: %d %v", code, body)
	}
	_, got = call(t, dee, env.srv, "GET", "/api/dashboards/"+did, "")
	d = got["dashboard"].(map[string]any)
	d["title"] = "ops, renamed"
	if code, body := put(dee, "/api/dashboards/"+did, d); code != 200 {
		t.Errorf("the deputy renamed the dashboard: %d %v", code, body)
	}
	if code, body := call(t, dee, env.srv, "POST", "/api/dashboards/"+did+"/embeds", `{"panel":"p1"}`); code != 403 || body["kind"] != "owner_access" {
		t.Errorf("the deputy made an embed link drawing as the admin: %d %v", code, body)
	}
	// A deputy's own dashboard is the deputy's to change.
	code, body = call(t, dee, env.srv, "POST", "/api/dashboards", `{"title":"mine","earliest":"-1h","latest":"now","searches":[],"panels":[]}`)
	if code != 201 {
		t.Fatalf("own dashboard: %d %v", code, body)
	}
}

// TestOwnerGoneStopsTheRun: a scheduled search whose owner is disabled
// does not run as them, says so on its page, fails its run with the
// reason, and the Health page counts it.
func TestOwnerGoneStopsTheRun(t *testing.T) {
	env := objectsEnv(t, countRows)
	ann := env.account(t, "ann", auth.RolePower)
	code, body := call(t, ann, env.srv, "POST", "/api/saved", `{"title":"web errors","query":"index=web status>=500","earliest":"-1h","latest":"now","schedule":{"cron":"0 * * * *","enabled":true}}`)
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	id := body["search"].(map[string]any)["id"].(string)
	if _, b := call(t, env.admin, env.srv, "GET", "/api/saved/"+id, ""); b["search"].(map[string]any)["owner_problem"] != nil {
		t.Fatalf("an owner problem while the owner is fine: %v", b["search"])
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/ann", `{"disabled":true}`); code != 200 {
		t.Fatalf("disable: %d %v", code, body)
	}
	_, b := call(t, env.admin, env.srv, "GET", "/api/saved/"+id, "")
	prob, _ := b["search"].(map[string]any)["owner_problem"].(map[string]any)
	if prob["kind"] != "disabled" || prob["owner"] != "ann" {
		t.Errorf("owner_problem = %v", prob)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/saved/"+id+"/run", "")
	run, _ := body["run"].(map[string]any)
	if code != 200 || !strings.Contains(run["error"].(string), "disabled") {
		t.Errorf("the run as a disabled owner: %d %v", code, body)
	}
	if c, ok := env.server.runAsCheck(); !ok || c.Status != "warn" || !strings.Contains(c.Message, "web errors") {
		t.Errorf("run-as check = %+v %v", c, ok)
	}
}

// TestTokenIndexesOnDashboardExport: a token with its own index list
// draws a dashboard over those indexes only, not its owner's whole
// access.
func TestTokenIndexesOnDashboardExport(t *testing.T) {
	var log sqlLog
	env := objectsEnv(t, log.handler)
	code, body := call(t, env.admin, env.srv, "POST", "/api/dashboards", `{"title":"all","earliest":"-1h","latest":"now","searches":[],"panels":[{"id":"p1","title":"count","type":"single","query":"index=* | stats count","layout":{"x":0,"y":0,"w":4,"h":3}}]}`)
	if code != 201 {
		t.Fatalf("dashboard: %d %v", code, body)
	}
	did := body["dashboard"].(map[string]any)["id"].(string)
	code, body = call(t, env.admin, env.srv, "POST", "/api/tokens", `{"name":"web only","scope":"full","indexes":["web"]}`)
	if code != 201 {
		t.Fatalf("token: %d %v", code, body)
	}
	secret := body["secret"].(string)
	req, _ := http.NewRequest("GET", env.srv.URL+"/api/dashboards/"+did+"/export?format=svg", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("export: %d", resp.StatusCode)
	}
	found := false
	log.mu.Lock()
	for _, q := range log.sqls {
		if strings.Contains(q, "FROM") && strings.Contains(q, "count") {
			found = true
			if !strings.Contains(q, "'web'") {
				t.Errorf("the export's search is not cut to the token's indexes: %s", q)
			}
		}
	}
	log.mu.Unlock()
	if !found {
		t.Error("the export ran no search")
	}
}

// TestObjectsOfAnotherAccount: two accounts with disjoint index lists;
// the second cannot read, change, run or share the first's private
// saved search, dashboard, job or token.
func TestObjectsOfAnotherAccount(t *testing.T) {
	env := objectsEnv(t, countRows)
	a := env.account(t, "amy", auth.RolePower)
	b := env.account(t, "bob", auth.RolePower)
	env.auth.SetUserIndexes("amy", []string{"web"})
	env.auth.SetUserIndexes("bob", []string{"os"})
	code, body := call(t, a, env.srv, "POST", "/api/saved", `{"title":"amy's","query":"index=web","earliest":"-1h","latest":"now"}`)
	if code != 201 {
		t.Fatalf("saved: %d %v", code, body)
	}
	sid := body["search"].(map[string]any)["id"].(string)
	code, body = call(t, a, env.srv, "POST", "/api/dashboards", `{"title":"amy's","private":true,"earliest":"-1h","latest":"now","searches":[],"panels":[]}`)
	if code != 201 {
		t.Fatalf("dashboard: %d %v", code, body)
	}
	did := body["dashboard"].(map[string]any)["id"].(string)
	code, body = call(t, a, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count","earliest":"-1h","latest":"now"}`)
	if code != 201 && code != 202 {
		t.Fatalf("job: %d %v", code, body)
	}
	jid := body["job"].(map[string]any)["id"].(string)
	code, body = call(t, a, env.srv, "POST", "/api/tokens", `{"name":"amy's"}`)
	if code != 201 {
		t.Fatalf("token: %d %v", code, body)
	}
	tid := body["token"].(map[string]any)["id"].(string)
	code, body = call(t, a, env.srv, "POST", "/api/inbox/views", `{"name":"amy's","filter":"assignee=me"}`)
	if code != 200 {
		t.Fatalf("view: %d %v", code, body)
	}
	vid := body["id"].(string)
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/api/saved/" + sid, ""},
		{"PUT", "/api/saved/" + sid, `{"title":"bob's now","query":"index=os"}`},
		{"DELETE", "/api/saved/" + sid, ""},
		{"POST", "/api/saved/" + sid + "/run", ""},
		{"GET", "/api/saved/" + sid + "/results", ""},
		{"GET", "/api/dashboards/" + did, ""},
		{"PUT", "/api/dashboards/" + did, `{"title":"bob's now","searches":[],"panels":[]}`},
		{"DELETE", "/api/dashboards/" + did, ""},
		{"GET", "/api/dashboards/" + did + "/export", ""},
		{"POST", "/api/dashboards/" + did + "/embeds", `{"panel":"p1"}`},
		{"GET", "/api/v1/jobs/" + jid, ""},
		{"GET", "/api/v1/jobs/" + jid + "/results", ""},
		{"POST", "/api/v1/jobs/" + jid + "/share", ""},
		{"DELETE", "/api/v1/jobs/" + jid, ""},
		{"DELETE", "/api/tokens/" + tid, ""},
		{"PUT", "/api/inbox/views/" + vid, `{"name":"bob's now","filter":"assignee=bob"}`},
		{"DELETE", "/api/inbox/views/" + vid, ""},
	} {
		if code, body := call(t, b, env.srv, c.method, c.path, c.body); code != 404 && code != 403 {
			t.Errorf("bob %s %s: %d %v", c.method, c.path, code, body)
		}
	}
	if code, _ := call(t, a, env.srv, "GET", "/api/saved/"+sid, ""); code != 200 {
		t.Errorf("amy lost her own search: %d", code)
	}
	if _, body := call(t, b, env.srv, "GET", "/api/inbox/views", ""); strings.Contains(toJSON(body), "amy's") {
		t.Errorf("bob lists amy's private view: %v", body)
	}
}

// TestBaselineReaders: a rule's data is for readers whose indexes reach
// the indexes its search names, or its owner's when it names none.
func TestBaselineReaders(t *testing.T) {
	env := newTest(t, countRows)
	env.account(t, "amy", auth.RoleUser)
	env.auth.SetUserIndexes("amy", []string{"web"})
	s := env.server
	named := baseline.Rule{Owner: "amy", Query: "index=web action=failure"}
	if s.baselineReadableBy("bob", []string{"os"}, named) || !s.baselineReadableBy("bob", []string{"web", "os"}, named) || !s.baselineReadableBy("bob", []string{"we*"}, named) {
		t.Error("a rule that names its index")
	}
	open := baseline.Rule{Owner: "amy", Query: "action=failure"}
	if s.baselineReadableBy("bob", []string{"os"}, open) || !s.baselineReadableBy("bob", []string{"*"}, open) || !s.baselineReadableBy("amy", []string{}, open) {
		t.Error("a rule that names no index reads as its owner")
	}
	builtin := baseline.Rule{Owner: saved.SystemOwner, Query: "action=failure"}
	if s.baselineReadableBy("bob", []string{"*"}, builtin) || !s.baselineReadableBy("root", auth.EveryIndex(), builtin) {
		t.Error("a platform rule that names no index is for every index")
	}
}

// TestAgentTailIndexes: the live tail shows a reader the events of the
// indexes they may search and counts the rest.
func TestAgentTailIndexes(t *testing.T) {
	env := newTest(t, countRows, func(c *Config) {
		st, err := state.OpenFiles(filepath.Join(c.Root, "deploy"))
		if err != nil {
			t.Fatal(err)
		}
		c.Deploy = deploy.New(st)
	})
	reg := env.server.cfg.Deploy
	_, key, err := reg.CreateKey("k", nil, time.Hour, 0, "admin")
	if err != nil {
		t.Fatal(err)
	}
	ag, _, err := reg.Enroll(key, agent.EnrollRequest{Key: key, Name: "web01"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "watch", Capabilities: []auth.Capability{auth.CapSearch, auth.CapAgentsRead}, Indexes: []string{"web"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	w := env.account(t, "wes", "watch")
	if code, body := call(t, w, env.srv, "GET", "/api/agents/"+ag.ID+"/tail", ""); code != 200 {
		t.Fatalf("tail: %d %v", code, body)
	}
	env.server.tailEvents(ag.ID, []deploy.HECEvent{{Event: "GET /", Index: "web"}, {Event: "sudo su", Index: "secret"}, {Event: "login", Index: "_audit"}})
	_, body := call(t, w, env.srv, "GET", "/api/agents/"+ag.ID+"/tail?after=0", "")
	evs := body["events"].([]any)
	if len(evs) != 1 || evs[0].(map[string]any)["text"] != "GET /" || body["hidden"] != float64(2) {
		t.Errorf("tail as web only: %v hidden %v", evs, body["hidden"])
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/agents/"+ag.ID+"/tail?after=0", "")
	if len(body["events"].([]any)) != 3 || body["hidden"] != float64(0) {
		t.Errorf("tail as admin: %v", body)
	}
}

// TestServicesControlSplit: the steps through the helper and the
// upgrades need their own capabilities; a 1.4 role that held
// services.control holds both after the upgrade, recorded once.
func TestServicesControlSplit(t *testing.T) {
	dir := t.TempDir()
	roles := `{"roles":[{"name":"ops","capabilities":["health.read","services.control"],"indexes":["*"]},{"name":"logs","capabilities":["health.read"],"indexes":["*"]}],"sso":{"groups":{}}}`
	if err := os.WriteFile(filepath.Join(dir, "roles.json"), []byte(roles), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := auth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{Database: "logline", Auth: st, Audit: auth.NewAudit(dir), Version: "test", Logger: logx.Discard(), Root: t.TempDir()})
	defer s.Close()
	a, err := st.AccessOf("ops", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Can(auth.CapOperationsRun) || !a.Can(auth.CapUpgradesRun) || !a.Can(auth.CapServicesControl) {
		t.Errorf("ops after the upgrade: %v", a.Capabilities)
	}
	if b, _ := st.AccessOf("logs", nil); b.Can(auth.CapOperationsRun) {
		t.Errorf("logs gained operations.run: %v", b.Capabilities)
	}
	lines := auditLines(t, dir, "role.migrate")
	if len(lines) != 1 || lines[0].Target != "ops" || lines[0].Actor != "logline" {
		t.Errorf("role.migrate lines: %+v", lines)
	}
	// Once: a capability taken away afterwards stays away.
	caps := []auth.Capability{auth.CapHealthRead, auth.CapServicesControl, auth.CapUpgradesRun}
	if _, err := st.UpdateRole("ops", auth.RoleUpdate{Capabilities: &caps}, "admin"); err != nil {
		t.Fatal(err)
	}
	s2 := New(Config{Database: "logline", Auth: st, Audit: auth.NewAudit(dir), Version: "test", Logger: logx.Discard(), Root: t.TempDir()})
	defer s2.Close()
	if a, _ := st.AccessOf("ops", nil); a.Can(auth.CapOperationsRun) {
		t.Errorf("the migration ran twice: %v", a.Capabilities)
	}

	// The routes: a role with services.control alone restarts services
	// but runs no step and no upgrade.
	env := newTest(t, countRows)
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "svc", Capabilities: []auth.Capability{auth.CapServicesControl}, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	svc := env.account(t, "sam", "svc")
	for _, c := range []struct{ method, path, cap string }{
		{"POST", "/api/ops", "operations.run"},
		{"GET", "/api/upgrade", "upgrades.run"},
		{"POST", "/api/upgrade/uploads", "upgrades.run"},
		{"POST", "/api/cluster/upgrades/n1", "upgrades.run"},
	} {
		code, body := call(t, svc, env.srv, c.method, c.path, `{"op":"backup"}`)
		if code != 403 || !strings.Contains(body["error"].(string), c.cap) {
			t.Errorf("%s %s with services.control alone: %d %v", c.method, c.path, code, body)
		}
	}
	// operations.run alone starts no upgrade step.
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "opr", Capabilities: []auth.Capability{auth.CapOperationsRun}, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	opr := env.account(t, "olga", "opr")
	if code, body := call(t, opr, env.srv, "POST", "/api/ops", `{"op":"upgrade-fetch","params":{}}`); code != 403 || !strings.Contains(body["error"].(string), "upgrades.run") {
		t.Errorf("an upgrade step with operations.run: %d %v", code, body)
	}
}

// TestServicesControlOnInput: a script written for 1.5 that makes a role
// or a token with services.control still gives backups and upgrades: the
// list gets operations.run and upgrades.run (those the caller holds),
// the answer says so and reads back with the new names; a list that
// names either, or says exact_capabilities, is taken as written
// (D412-15, D412-16).
func TestServicesControlOnInput(t *testing.T) {
	env := newTest(t, countRows)
	has := func(list []any, c auth.Capability) bool {
		for _, x := range list {
			if x == string(c) {
				return true
			}
		}
		return false
	}
	code, body := call(t, env.admin, env.srv, "POST", "/api/roles", `{"name":"ops15","capabilities":["services.control","health.read"],"indexes":["*"]}`)
	if code != 201 || !strings.Contains(fmt.Sprint(body["deprecation"]), "deprecated") {
		t.Fatalf("a 1.5 role: %d %v", code, body)
	}
	caps := body["role"].(map[string]any)["capabilities"].([]any)
	if !has(caps, auth.CapOperationsRun) || !has(caps, auth.CapUpgradesRun) || !has(caps, auth.CapServicesControl) {
		t.Fatalf("the role holds %v", caps)
	}
	if d, _ := env.auth.RoleDef("ops15"); !slices.Contains(d.Capabilities, auth.CapUpgradesRun) {
		t.Fatalf("stored: %v", d.Capabilities)
	}
	// PATCH with a 1.5 list widens; one that names a new capability, or
	// exact, is taken as written.
	code, body = call(t, env.admin, env.srv, "PATCH", "/api/roles/ops15", `{"capabilities":["services.control"]}`)
	if code != 200 || body["deprecation"] == nil || !has(body["role"].(map[string]any)["capabilities"].([]any), auth.CapOperationsRun) {
		t.Fatalf("a 1.5 update: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "PATCH", "/api/roles/ops15", `{"capabilities":["services.control","operations.run"]}`)
	if c := body["role"].(map[string]any)["capabilities"].([]any); code != 200 || body["deprecation"] != nil || has(c, auth.CapUpgradesRun) {
		t.Fatalf("a 1.6 update: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "PATCH", "/api/roles/ops15", `{"capabilities":["services.control"],"exact_capabilities":true}`)
	if c := body["role"].(map[string]any)["capabilities"].([]any); code != 200 || body["deprecation"] != nil || len(c) != 1 {
		t.Fatalf("exact: %d %v", code, body)
	}
	if lines := auditLines(t, env.dir, "role.create"); len(lines) == 0 || lines[len(lines)-1].Details["deprecation"] == nil {
		t.Errorf("role.create audit: %+v", lines)
	}

	// A token: within its owner's access, so only what the owner holds.
	code, body = call(t, env.admin, env.srv, "POST", "/api/tokens", `{"name":"backup script","scope":"full","capabilities":["services.control"]}`)
	if code != 201 || body["deprecation"] == nil {
		t.Fatalf("a 1.5 token: %d %v", code, body)
	}
	if c := body["token"].(map[string]any)["capabilities"].([]any); !has(c, auth.CapOperationsRun) || !has(c, auth.CapUpgradesRun) {
		t.Fatalf("the token holds %v", c)
	}
	// An owner holding services.control and operations.run only gets a
	// token without upgrades.run, and is told.
	if _, err := env.auth.CreateRole(auth.RoleDef{Name: "bk", Capabilities: []auth.Capability{auth.CapServicesControl, auth.CapOperationsRun, auth.CapTokensWrite}, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	bk := env.account(t, "bea", "bk")
	code, body = call(t, bk, env.srv, "POST", "/api/tokens", `{"name":"nightly","scope":"full","capabilities":["services.control"]}`)
	if code != 201 || !strings.Contains(fmt.Sprint(body["deprecation"]), "upgrades.run left out") {
		t.Fatalf("a narrower owner's token: %d %v", code, body)
	}
	if c := body["token"].(map[string]any)["capabilities"].([]any); !has(c, auth.CapOperationsRun) || has(c, auth.CapUpgradesRun) {
		t.Fatalf("the narrower token holds %v", c)
	}
}

func toJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
