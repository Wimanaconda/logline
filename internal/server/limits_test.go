// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"fmt"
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

// slowClickHouse holds every search's SELECT (one with a query_id) open
// until its request goes away and records KILL QUERY, as fakeClickHouse in
// the search package does; other queries fail at once.
type slowClickHouse struct {
	mu       sync.Mutex
	queryIDs []string
	kills    []string
	running  map[string]bool
	started  chan string
}

func newSlow() *slowClickHouse {
	return &slowClickHouse{running: map[string]bool{}, started: make(chan string, 16)}
}

func (f *slowClickHouse) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	sql := string(body)
	if strings.HasPrefix(sql, "KILL QUERY") {
		f.mu.Lock()
		f.kills = append(f.kills, sql)
		var rows []string
		for id := range f.running {
			if strings.Contains(sql, "'"+id+"'") {
				rows = append(rows, `["finished","`+id+`","logline_search","SELECT"]`)
				delete(f.running, id)
			}
		}
		f.mu.Unlock()
		io.WriteString(w, "[\"kill_status\",\"query_id\",\"user\",\"query\"]\n[\"String\",\"String\",\"String\",\"String\"]\n"+strings.Join(rows, "\n"))
		return
	}
	id := r.URL.Query().Get("query_id")
	if id == "" {
		// Not a search (health, the Health report): answer at once.
		http.Error(w, "Code: 60. DB::Exception: Unknown table. (UNKNOWN_TABLE)", http.StatusNotFound)
		return
	}
	f.mu.Lock()
	f.queryIDs = append(f.queryIDs, id)
	f.running[id] = true
	f.mu.Unlock()
	f.started <- id
	<-r.Context().Done()
}

func (f *slowClickHouse) killed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.kills...)
}

// auditLines reads the audit log's search lines.
func auditLines(t *testing.T, dir, event string) []auth.AuditEvent {
	t.Helper()
	raw, err := os.ReadFile(auth.AuditPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var out []auth.AuditEvent
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev auth.AuditEvent
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Event == event {
			out = append(out, ev)
		}
	}
	return out
}

func TestSearchTimeoutKillsQuery(t *testing.T) {
	f := newSlow()
	env := newTest(t, f.handler, func(c *Config) { c.Timeout = 200 * time.Millisecond })
	req, _ := http.NewRequest("POST", env.srv.URL+"/api/search", strings.NewReader(`{"query":"index=web | stats count"}`))
	req.Header.Set(ClientHeader, "web")
	resp, err := env.admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	id := resp.Header.Get("X-Request-Id")
	if resp.StatusCode != http.StatusGatewayTimeout || out["kind"] != "timeout" {
		t.Fatalf("timeout: %d %v", resp.StatusCode, out)
	}
	// The query ran under the request id, and the engine killed that id.
	if f.queryIDs[0] != id {
		t.Errorf("query_id %q, request id %q", f.queryIDs[0], id)
	}
	if k := f.killed(); len(k) != 1 || k[0] != "KILL QUERY WHERE query_id IN ('"+id+"') SYNC" {
		t.Errorf("kills = %q", k)
	}
	lines := auditLines(t, env.dir, "search")
	last := lines[len(lines)-1]
	if last.OK || last.Details["stopped"] != "timeout" || last.Details["killed"] != true || last.Details["query_id"] != id || last.RequestID != id {
		t.Errorf("audit: %+v", last)
	}
}

func TestSearchClientGoneKillsQuery(t *testing.T) {
	f := newSlow()
	env := newTest(t, f.handler)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", env.srv.URL+"/api/search", strings.NewReader(`{"query":"index=web"}`))
	req.Header.Set(ClientHeader, "web")
	errc := make(chan error, 1)
	go func() {
		_, err := env.admin.Do(req)
		errc <- err
	}()
	id := <-f.started // the query is running in "ClickHouse"
	cancel()          // and the browser goes away
	<-errc
	deadline := time.Now().Add(5 * time.Second)
	for len(f.killed()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if k := f.killed(); len(k) != 1 || !strings.Contains(k[0], "'"+id+"'") {
		t.Fatalf("kills = %q, want one for %s", k, id)
	}
	// The audit line is written after the kill; wait for it too.
	for time.Now().Before(deadline) {
		if lines := auditLines(t, env.dir, "search"); len(lines) > 0 && lines[len(lines)-1].Details["stopped"] == "client_closed" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("no audit line for the abandoned search; audit dir %s", filepath.Join(env.dir, "audit"))
}

func TestSearchLimitErrors(t *testing.T) {
	cases := []struct {
		body   string
		status int
		limit  string
	}{
		{"Code: 241. DB::Exception: Query memory limit exceeded. (MEMORY_LIMIT_EXCEEDED)", 422, "memory"},
		{"Code: 159. DB::Exception: Timeout exceeded. (TIMEOUT_EXCEEDED)", 504, "time"},
		{"Code: 307. DB::Exception: Limit for rows or bytes to read exceeded. (TOO_MANY_BYTES)", 422, "scan"},
	}
	for _, c := range cases {
		env := newTest(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, c.body, 500) })
		code, out := call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=web | stats count"}`)
		if code != c.status || out["kind"] != "limit" || out["limit"] != c.limit {
			t.Errorf("%s: %d %v", c.limit, code, out)
		}
		lines := auditLines(t, env.dir, "search")
		if last := lines[len(lines)-1]; last.Details["clickhouse_limit"] != c.limit || last.Details["limit"] == c.limit {
			t.Errorf("%s: audit %+v", c.limit, last)
		}
	}
}

// startSearch begins a search that the slow ClickHouse holds open and
// returns once its query is running, with a channel for its response.
type started struct {
	id   string
	done chan *http.Response
}

func startSearch(t *testing.T, f *slowClickHouse, do func(*http.Request) (*http.Response, error), url string) started {
	t.Helper()
	req, _ := http.NewRequest("POST", url+"/api/search", strings.NewReader(`{"query":"index=web | stats count"}`))
	req.Header.Set(ClientHeader, "web")
	done := make(chan *http.Response, 1)
	go func() {
		resp, err := do(req)
		if err != nil {
			done <- nil
			return
		}
		done <- resp
	}()
	select {
	case id := <-f.started:
		return started{id: id, done: done}
	case resp := <-done:
		t.Fatalf("search did not start: %v", resp)
	case <-time.After(5 * time.Second):
		t.Fatal("search did not start")
	}
	return started{}
}

func busy(t *testing.T, c *http.Client, url string) (int, string, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", url+"/api/search", strings.NewReader(`{"query":"index=web"}`))
	req.Header.Set(ClientHeader, "web")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, resp.Header.Get("Retry-After"), out
}

func TestSearchConcurrencyCaps(t *testing.T) {
	f := newSlow()
	env := newTest(t, f.handler, func(c *Config) {
		c.Limits.Concurrency, c.Limits.PerUser, c.Limits.PerAdmin = 3, 1, 2
		c.Timeout = 10 * time.Second // a failing test must not hang for minutes
	})
	viewer := env.login(t, "viewer", testPassword)
	if _, err := env.auth.CreateUser("carol", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	carol := env.login(t, "carol", testPassword)

	// The viewer may run one; the second is refused with 429 and the cap.
	v1 := startSearch(t, f, viewer.Do, env.srv.URL)
	code, retry, out := busy(t, viewer, env.srv.URL)
	if code != 429 || retry != "5" || out["kind"] != "busy" || out["scope"] != "user" || out["cap"] != float64(1) || out["retry_after_s"] != float64(5) ||
		!strings.Contains(fmt.Sprint(out["error"]), "too many searches running for viewer: 1 of 1") {
		t.Fatalf("viewer's second: %d %q %v", code, retry, out)
	}

	// An admin may run two, and an API token counts against its owner.
	code, tok := call(t, env.admin, env.srv, "POST", "/api/tokens", `{"name":"ci","scope":"search"}`)
	if code != 201 {
		t.Fatalf("token: %d %v", code, tok)
	}
	bearer := func(req *http.Request) (*http.Response, error) {
		req.Header.Del(ClientHeader)
		req.Header.Set("Authorization", "Bearer "+tok["secret"].(string))
		return http.DefaultClient.Do(req)
	}
	a1 := startSearch(t, f, env.admin.Do, env.srv.URL)
	a2 := startSearch(t, f, bearer, env.srv.URL) // the admin's token
	// The admin is at their own cap of two, session and token together.
	code, _, out = busy(t, env.admin, env.srv.URL)
	if code != 429 || out["scope"] != "user" || out["running"] != float64(2) || out["cap"] != float64(2) {
		t.Fatalf("admin's third, two by session and token: %d %v", code, out)
	}
	// Three run in all, the host's cap: carol has none running, and the
	// global cap refuses her.
	code, _, out = busy(t, carol, env.srv.URL)
	if code != 429 || out["scope"] != "global" || out["running"] != float64(3) || out["cap"] != float64(3) ||
		!strings.Contains(fmt.Sprint(out["error"]), "too many searches running on this server: 3 of 3") {
		t.Fatalf("over the global cap: %d %v", code, out)
	}

	// The running list: the admin sees all three, the viewer only theirs.
	code, list := call(t, env.admin, env.srv, "GET", "/api/searches", "")
	if code != 200 || len(list["searches"].([]any)) != 3 || list["concurrency"] != float64(3) {
		t.Fatalf("admin's list: %d %v", code, list)
	}
	code, list = call(t, viewer, env.srv, "GET", "/api/searches", "")
	if mine := list["searches"].([]any); code != 200 || len(mine) != 1 || mine[0].(map[string]any)["id"] != v1.id {
		t.Fatalf("viewer's list: %d %v", code, list)
	}

	// Once the viewer cancels theirs, a slot is free, but the admin is
	// still at their own cap.
	if code, out := call(t, viewer, env.srv, "DELETE", "/api/searches/"+v1.id, ""); code != 200 {
		t.Fatalf("cancel own: %d %v", code, out)
	}
	if resp := <-v1.done; resp == nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("cancelled search answered %v", resp)
	}
	code, _, out = busy(t, env.admin, env.srv.URL)
	if code != 429 || out["scope"] != "user" || out["running"] != float64(2) {
		t.Fatalf("admin's third after a slot freed: %d %v", code, out)
	}

	// The viewer cannot cancel the admin's searches, and cannot tell
	// whether such an id exists.
	if code, out := call(t, viewer, env.srv, "DELETE", "/api/searches/"+a1.id, ""); code != 404 {
		t.Errorf("viewer cancelling the admin's search: %d %v", code, out)
	}
	if code, out := call(t, viewer, env.srv, "DELETE", "/api/searches/nosuch", ""); code != 404 {
		t.Errorf("cancelling nothing: %d %v", code, out)
	}
	// An admin can cancel anyone's.
	for _, x := range []started{a1, a2} {
		if code, out := call(t, env.admin, env.srv, "DELETE", "/api/searches/"+x.id, ""); code != 200 {
			t.Fatalf("admin cancel: %d %v", code, out)
		}
		if resp := <-x.done; resp == nil || resp.StatusCode != http.StatusConflict {
			t.Fatalf("cancelled search answered %v", resp)
		}
	}
	// Every cancelled search was killed in ClickHouse by its id.
	kills := strings.Join(f.killed(), "\n")
	for _, x := range []started{v1, a1, a2} {
		if !strings.Contains(kills, "'"+x.id+"'") {
			t.Errorf("no KILL QUERY for %s in %q", x.id, kills)
		}
	}
	// All slots are free again.
	if st := env.srvStatus(t); st["running"] != float64(0) {
		t.Errorf("after cancelling everything: %v", st)
	}
	// The audit has the refusals, the cancellations and the stop reasons.
	if rej := auditLines(t, env.dir, "search.rejected"); len(rej) != 4 || rej[0].Details["scope"] != "user" || rej[0].Actor != "viewer" || rej[0].OK ||
		rej[2].Details["scope"] != "global" || rej[2].Actor != "carol" {
		t.Errorf("search.rejected: %+v", rej)
	}
	if can := auditLines(t, env.dir, "search.cancel"); len(can) != 3 || can[1].Details["owner"] != "admin" || can[0].Actor != "viewer" {
		t.Errorf("search.cancel: %+v", can)
	}
	stopped := 0
	for _, l := range auditLines(t, env.dir, "search") {
		if l.Details["stopped"] == "cancelled" && l.Details["killed"] == true {
			stopped++
		}
	}
	if stopped != 3 {
		t.Errorf("%d search lines say cancelled and killed, want 3", stopped)
	}
}

func (e *testEnv) srvStatus(t *testing.T) map[string]any {
	t.Helper()
	_, out := call(t, e.admin, e.srv, "GET", "/api/searches", "")
	return out
}

func TestSearchTableCap(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"host\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"web-01\",1]\n[\"web-02\",2]\n[\"web-03\",3]\n")
	}, func(c *Config) { c.Limits.TableRows = 2 })
	code, out := call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=web | stats count by host"}`)
	if code != 200 || out["limited"] != true || out["limited_by"] != "rows" || out["count"] != float64(2) {
		t.Fatalf("table cap: %d %v", code, out)
	}
	lines := auditLines(t, env.dir, "search")
	if last := lines[len(lines)-1]; last.Details["limited_by"] != "rows" || last.Details["count"] != float64(2) {
		t.Errorf("audit: %+v", last.Details)
	}
}

func TestHealthReportSearches(t *testing.T) {
	f := newSlow()
	env := newTest(t, f.handler, func(c *Config) {
		c.Limits.Concurrency, c.Limits.PerUser, c.Limits.PerAdmin = 4, 1, 2
		c.Timeout = 10 * time.Second
	})
	if _, err := env.auth.CreateUser("carol", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	carol := env.login(t, "carol", testPassword)
	a := startSearch(t, f, env.admin.Do, env.srv.URL)
	defer func() {
		call(t, env.admin, env.srv, "DELETE", "/api/searches/"+a.id, "")
		<-a.done
	}()
	searches := func(c *http.Client) map[string]any {
		code, out := call(t, c, env.srv, "GET", "/api/health/report", "")
		if code != 200 {
			t.Fatalf("report: %d %v", code, out)
		}
		return out["searches"].(map[string]any)
	}
	// The admin sees the running search against the caps.
	sa := searches(env.admin)
	list := sa["searches"].([]any)
	if sa["running"] != float64(1) || sa["concurrency"] != float64(4) || sa["per_user"] != float64(1) || sa["per_admin"] != float64(2) ||
		len(list) != 1 || list[0].(map[string]any)["id"] != a.id || list[0].(map[string]any)["user"] != "admin" {
		t.Errorf("admin's view: %v", sa)
	}
	// Carol sees the count, but not the admin's search or its query.
	sc := searches(carol)
	if sc["running"] != float64(1) || len(sc["searches"].([]any)) != 0 || len(sc["by_user"].(map[string]any)) != 1 {
		t.Errorf("carol's view: %v", sc)
	}
	// The dev Health page shows the limits check too.
	_, out := call(t, env.admin, env.srv, "GET", "/api/health/report", "")
	found := false
	for _, c := range out["checks"].([]any) {
		if c.(map[string]any)["name"] == "search limits" {
			found = true
		}
	}
	if !found {
		t.Errorf("no search limits check in %v", out["checks"])
	}
}
