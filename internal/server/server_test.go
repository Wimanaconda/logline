// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/sso"
)

const testPassword = "a-long-enough-password"

type testEnv struct {
	srv    *httptest.Server
	auth   *auth.Store
	dir    string
	admin  *http.Client // signed in as admin
	server *Server
}

// newTest returns a server whose ClickHouse is a stub that answers every
// query with the given handler, with an admin and a readonly user.
func newTest(t *testing.T, chHandler http.HandlerFunc, configure ...func(*Config)) *testEnv {
	t.Helper()
	chSrv := httptest.NewServer(chHandler)
	t.Cleanup(chSrv.Close)
	client, err := ch.Open(chSrv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := auth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("admin", "", auth.RoleAdmin, testPassword, false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("viewer", "", auth.RoleReadOnly, testPassword, false); err != nil {
		t.Fatal(err)
	}
	// Root keeps the Health page away from the host: on an installed
	// machine it would otherwise report the real services and checks.
	ssoStore, err := sso.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Client: client, Database: "logline", Auth: st, Audit: auth.NewAudit(dir), SSO: ssoStore, Version: "test", Logger: logx.Discard(), Root: t.TempDir()}
	for _, f := range configure {
		f(&cfg)
	}
	s := New(cfg)
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	t.Cleanup(s.Close) // first: a running job holds a stub connection open
	env := &testEnv{srv: srv, auth: st, dir: dir, server: s}
	env.admin = env.login(t, "admin", testPassword)
	return env
}

func (e *testEnv) login(t *testing.T, user, password string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	code, body := call(t, c, e.srv, "POST", "/api/auth/login", `{"username":"`+user+`","password":"`+password+`"}`)
	if code != 200 {
		t.Fatalf("login %s: %d %v", user, code, body)
	}
	return c
}

func call(t *testing.T, c *http.Client, srv *httptest.Server, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ClientHeader, "web")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestIndexAndStatic(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	})
	resp, err := http.Get(env.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "<title>Logline</title>") {
		t.Fatalf("index: %d %q", resp.StatusCode, body[:min(80, len(body))])
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("CSP = %q", csp)
	}
	for _, p := range []string{"/static/app.js", "/static/app.css", "/static/dashboards.js", "/static/dashboards.css", "/static/saved.js", "/static/jobs.js", "/static/tokens.js", "/static/upgradenotice.js",
		"/static/firewall.js", "/static/firewall.css", "/static/kit.js", "/static/kit.css", "/static/search.css", "/static/backups.js", "/static/backups.css", "/static/page-storage.js", "/static/page-storage.css", "/static/page-limits.js", "/static/page-limits.css", "/static/page-mail.js", "/static/page-mail.css", "/static/page-macros.js", "/static/page-macros.css", "/static/page-service.js", "/static/page-service.css", "/static/page-config.js", "/static/page-config.css", "/static/page-about.js", "/static/page-about.css", "/static/page-lookups.js", "/static/page-indexes.js", "/static/page-health.js", "/static/page-sourcetypes.js", "/static/page-inputs.js", "/static/ops.css", "/static/upgrade.css", "/static/agents.css", "/static/agentenroll.js", "/static/page-lookups.css", "/static/page-inputs.css", "/static/vendor/echarts.min.js", "/static/vendor/gridstack-all.js", "/static/vendor/gridstack.min.css", "/healthz"} {
		r2, err := http.Get(env.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		if r2.StatusCode != 200 {
			t.Errorf("%s: %d", p, r2.StatusCode)
		}
	}
	// The logo: the tab icon and the bar's mark, and the sign-in card's.
	for _, p := range []string{"/static/icon.svg", "/static/logo.svg"} {
		r2, err := http.Get(env.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		if ct := r2.Header.Get("Content-Type"); r2.StatusCode != 200 || ct != "image/svg+xml" {
			t.Errorf("%s: %d %q", p, r2.StatusCode, ct)
		}
	}
	r3, _ := http.Get(env.srv.URL + "/nope")
	if r3.StatusCode != 404 {
		t.Errorf("/nope: %d", r3.StatusCode)
	}
}

func TestAuthRequired(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	})
	anon := &http.Client{}
	for _, p := range []string{"/api/search", "/api/health", "/api/users", "/api/tokens", "/api/auth/me"} {
		method := "GET"
		if p == "/api/search" {
			method = "POST"
		}
		code, body := call(t, anon, env.srv, method, p, `{"query":"index=web"}`)
		if code != 401 || body["kind"] != "auth" {
			t.Errorf("%s anonymous: %d %v", p, code, body)
		}
	}
	// The viewer may search but not administer.
	viewer := env.login(t, "viewer", testPassword)
	// Wrong password, then lockout after enough tries (by address too).
	for i := 0; i < 6; i++ {
		code, body := call(t, anon, env.srv, "POST", "/api/auth/login", `{"username":"admin","password":"nope"}`)
		want := 401
		if i >= 5 {
			want = 429
		}
		if code != want {
			t.Errorf("attempt %d: %d %v", i, code, body)
		}
	}
	if code, body := call(t, viewer, env.srv, "GET", "/api/users", ""); code != 403 || body["kind"] != "forbidden" {
		t.Errorf("viewer /api/users: %d %v", code, body)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/inputs", ""); code != 403 {
		t.Errorf("viewer /api/inputs: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/health", ""); code != 200 {
		t.Errorf("viewer /api/health: %d", code)
	}
	// A cookie session without the client header is refused on writes.
	req, _ := http.NewRequest("POST", env.srv.URL+"/api/search", strings.NewReader(`{"query":"index=web"}`))
	resp, _ := env.admin.Do(req)
	if resp.StatusCode != 403 {
		t.Errorf("csrf: %d", resp.StatusCode)
	}
	resp.Body.Close()
	// Logout ends the session.
	call(t, viewer, env.srv, "POST", "/api/auth/logout", `{}`)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/auth/me", ""); code != 401 {
		t.Errorf("after logout: %d", code)
	}
}

func TestUsersAndTokens(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"count\"]\n[\"UInt64\"]\n[\"1\"]\n")
	})
	code, body := call(t, env.admin, env.srv, "POST", "/api/users", `{"name":"carol","role":"user"}`)
	if code != 201 || body["password"] == nil {
		t.Fatalf("create user: %d %v", code, body)
	}
	temp := body["password"].(string)
	carol := env.login(t, "carol", temp)
	// Carol must change her password before doing anything else.
	if code, body := call(t, carol, env.srv, "POST", "/api/search", `{"query":"index=web"}`); code != 403 || body["kind"] != "must_change_password" {
		t.Errorf("must change: %d %v", code, body)
	}
	if code, body := call(t, carol, env.srv, "POST", "/api/auth/password", `{"current":"`+temp+`","new":"short"}`); code != 400 {
		t.Errorf("weak password: %d %v", code, body)
	}
	if code, body := call(t, carol, env.srv, "POST", "/api/auth/password", `{"current":"`+temp+`","new":"carol-new-long-password"}`); code != 200 {
		t.Fatalf("change password: %d %v", code, body)
	}
	if code, _ := call(t, carol, env.srv, "POST", "/api/search", `{"query":"index=web | stats count"}`); code != 200 {
		t.Errorf("search after change: %d", code)
	}
	// Tokens: search scope cannot reach admin or token endpoints.
	code, body = call(t, carol, env.srv, "POST", "/api/tokens", `{"name":"ci","scope":"search"}`)
	if code != 201 || body["secret"] == nil {
		t.Fatalf("create token: %d %v", code, body)
	}
	secret := body["secret"].(string)
	bearer := func(method, path, payload string) (int, map[string]any) {
		req, _ := http.NewRequest(method, env.srv.URL+path, strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	if code, _ := bearer("POST", "/api/search", `{"query":"index=web | stats count"}`); code != 200 {
		t.Errorf("token search: %d", code)
	}
	if code, body := bearer("GET", "/api/tokens", ""); code != 403 {
		t.Errorf("search token listing tokens: %d %v", code, body)
	}
	if code, _ := bearer("GET", "/api/auth/me", ""); code != 200 {
		t.Errorf("token me: %d", code)
	}
	// Admin sees everyone's tokens and can revoke; viewer cannot delete the last admin etc.
	if code, body := call(t, env.admin, env.srv, "GET", "/api/tokens?all=1", ""); code != 200 || len(body["tokens"].([]any)) != 1 {
		t.Errorf("all tokens: %d %v", code, body)
	}
	id := body["token"].(map[string]any)["id"].(string)
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/tokens/"+id, ""); code != 200 {
		t.Errorf("revoke: %d", code)
	}
	if code, _ := bearer("POST", "/api/search", `{"query":"index=web"}`); code != 401 {
		t.Errorf("revoked token: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/admin", `{"role":"user"}`); code != 400 {
		t.Errorf("self demote: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "PATCH", "/api/users/carol", `{"disabled":true}`); code != 200 {
		t.Errorf("disable: %d", code)
	}
	if code, _ := call(t, carol, env.srv, "GET", "/api/auth/me", ""); code != 401 {
		t.Errorf("disabled user still signed in: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/users/carol", ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	// The audit log recorded it all without secrets.
	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	for _, want := range []string{`"event":"login"`, `"event":"user.create"`, `"event":"password.change"`, `"event":"token.create"`, `"event":"token.revoke"`, `"event":"search"`, `"event":"user.delete"`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
	if strings.Contains(string(audit), temp) || strings.Contains(string(audit), secret) || strings.Contains(string(audit), testPassword) {
		t.Error("audit log contains a secret")
	}
}

func TestSearchErrors(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Code: 62. DB::Exception: Syntax error", 400)
	})
	code, out := call(t, env.admin, env.srv, "POST", "/api/search", `{"query":""}`)
	if code != 400 || out["error"] == nil {
		t.Errorf("empty query: %d %v", code, out)
	}
	code, out = call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=web | stats count by"}`)
	if code != 400 || out["kind"] != "parse" {
		t.Errorf("parse error: %d %v", code, out)
	}
	code, out = call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=web"}`)
	if code != 502 || out["kind"] != "query" || out["sql"] == nil {
		t.Errorf("query error: %d %v", code, out)
	}
	code, out = call(t, env.admin, env.srv, "POST", "/api/search", `not json`)
	if code != 400 {
		t.Errorf("bad body: %d %v", code, out)
	}
	code, out = call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=web","tz":"Mars/Olympus"}`)
	if code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "unknown time zone") {
		t.Errorf("bad tz: %d %v", code, out)
	}
	// earliest= and latest= are read in the request's zone: midnight on
	// 2 November in New York is 05:00 UTC.
	code, out = call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=web earliest=11/02/2026:00:00:00 latest=11/03/2026:00:00:00","tz":"America/New_York"}`)
	if code != 502 || !strings.Contains(fmt.Sprint(out["sql"]), "fromUnixTimestamp64Milli(1793595600000, 'UTC')") {
		t.Errorf("tz range: %d %v", code, out)
	}
}

func TestSearchEvents(t *testing.T) {
	events := `["_time","_raw","host","source","sourcetype","index","_indextime","fields"]
["DateTime64(3)","String","String","String","String","String","DateTime64(3)","JSON"]
["2026-11-05 14:22:01.000","Failed password","web-01","syslog:5514","linux_secure","os","2026-11-05 14:22:02.000",{"action":"failure","src":"203.0.113.9"}]
["2026-11-05 14:22:09.000","Accepted password","web-01","syslog:5514","linux_secure","os","2026-11-05 14:22:10.000",{"action":"success","src":"10.0.0.5"}]
`
	timeline := `["_time","count"]
["DateTime64(3)","UInt64"]
["2026-11-05 14:00:00.000","2"]
["2026-11-05 15:00:00.000","0"]
`
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if strings.Contains(string(q), "count()") {
			io.WriteString(w, timeline)
			return
		}
		io.WriteString(w, events)
	})
	code, out := call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=os","earliest":"-7d","timeline":true,"fields":true}`)
	if code != 200 {
		t.Fatalf("search: %d %v", code, out)
	}
	if out["events"] != true || out["count"] != float64(2) {
		t.Errorf("events/count = %v %v", out["events"], out["count"])
	}
	rows := out["rows"].([]any)
	first := rows[0].(map[string]any)
	if first["_time"] != "2026-11-05T14:22:01.000Z" || first["action"] != "failure" {
		t.Errorf("row = %v", first)
	}
	names := map[string]bool{}
	for _, f := range out["fields"].([]any) {
		names[f.(map[string]any)["name"].(string)] = true
	}
	if !names["action"] || !names["host"] || names["_raw"] || names["_time"] {
		t.Errorf("field names = %v", names)
	}
	if tl := out["timeline"].([]any); len(tl) != 2 {
		t.Errorf("timeline = %v", tl)
	}
}

func TestHealthDegraded(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", 500)
	})
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/health", ""); code != 503 {
		t.Errorf("health = %d", code)
	}
	resp, _ := http.Get(env.srv.URL + "/healthz")
	if resp.StatusCode != 503 {
		t.Errorf("healthz = %d", resp.StatusCode)
	}
}

func TestHealthReportAndServices(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	})
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/health/report", ""); code != 403 {
		t.Errorf("viewer report = %d", code)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/health/report", "")
	if code != 200 || body["installed"] != false || body["checks"] == nil || body["versions"] == nil {
		t.Fatalf("report = %d %v", code, body)
	}
	checks := body["checks"].([]any)
	if first := checks[0].(map[string]any); first["name"] != "install" || first["status"] != "skip" {
		t.Errorf("first check = %v", first)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/services/vector/restart", "{}"); code != 503 {
		t.Errorf("restart without helper = %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/services/bogus/restart", "{}"); code != 404 {
		t.Errorf("restart bogus = %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/services/engine/logs", ""); code != 403 {
		t.Errorf("viewer logs = %d", code)
	}
	audit, _ := os.ReadFile(auth.AuditPath(env.dir))
	if !strings.Contains(string(audit), `"event":"service.restart"`) {
		t.Errorf("restart attempt not audited")
	}
}

func TestRequestLogAndPanic(t *testing.T) {
	var logBuf bytes.Buffer
	logger := logx.New(&logBuf, "json")
	dir := t.TempDir()
	st, err := auth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("admin", "", auth.RoleAdmin, testPassword, false); err != nil {
		t.Fatal(err)
	}
	s := New(Config{Database: "logline", Auth: st, Audit: auth.NewAudit(dir), Version: "test", Logger: logger})
	s.public("GET /boom", "a test route that panics", func(w http.ResponseWriter, r *http.Request) { panic("kaboom") })
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	id := resp.Header.Get("X-Request-Id")
	if len(id) != 16 {
		t.Fatalf("X-Request-Id = %q", id)
	}
	line := lastLog(t, &logBuf)
	if line["msg"] != "request" || line["request_id"] != id || line["path"] != "/api/health" || line["method"] != "GET" || line["level"] != "INFO" {
		t.Errorf("request log = %v", line)
	}
	if _, ok := line["duration_ms"].(float64); !ok {
		t.Errorf("duration_ms missing: %v", line)
	}

	resp, err = http.Get(srv.URL + "/boom")
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if resp.StatusCode != 500 || body["kind"] != "panic" || body["request_id"] != resp.Header.Get("X-Request-Id") {
		t.Fatalf("panic response: %d %v", resp.StatusCode, body)
	}
	lines := logLines(t, &logBuf)
	var sawPanic, sawRequest bool
	for _, l := range lines {
		switch l["msg"] {
		case "panic":
			sawPanic = l["level"] == "ERROR" && l["panic"] == "kaboom" && strings.Contains(l["stack"].(string), "server_test.go") && l["request_id"] == body["request_id"]
		case "request":
			if l["path"] == "/boom" {
				sawRequest = l["status"] == float64(500) && l["level"] == "ERROR"
			}
		}
	}
	if !sawPanic || !sawRequest {
		t.Errorf("panic=%v request=%v in\n%s", sawPanic, sawRequest, logBuf.String())
	}

	// A signed-in caller is named in the request line and the audit line
	// carries the request id.
	logBuf.Reset()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	srvT := &testEnv{srv: srv}
	code, _ := call(t, c, srvT.srv, "POST", "/api/auth/login", `{"username":"admin","password":"`+testPassword+`"}`)
	if code != 200 {
		t.Fatalf("login: %d", code)
	}
	logBuf.Reset()
	code, _ = call(t, c, srv, "GET", "/api/auth/me", "")
	if code != 200 {
		t.Fatalf("me: %d", code)
	}
	line = lastLog(t, &logBuf)
	if line["user"] != "admin" || line["via"] != "session" {
		t.Errorf("request log lacks the user: %v", line)
	}
	logBuf.Reset()
	code, _ = call(t, c, srv, "POST", "/api/auth/logout", "")
	if code != 200 {
		t.Fatalf("logout: %d", code)
	}
	line = lastLog(t, &logBuf)
	audit, _ := os.ReadFile(auth.AuditPath(dir))
	if !strings.Contains(string(audit), `"event":"logout"`) || !strings.Contains(string(audit), `"request_id":"`+line["request_id"].(string)+`"`) {
		t.Errorf("audit line lacks the request id %v:\n%s", line["request_id"], audit)
	}
}

func logLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line is not JSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func lastLog(t *testing.T, buf *bytes.Buffer) map[string]any {
	t.Helper()
	lines := logLines(t, buf)
	if len(lines) == 0 {
		t.Fatal("no log lines")
	}
	return lines[len(lines)-1]
}
