// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/deploy"
	rguard "github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vector"
)

// pctProber is one filesystem at a share the test sets.
type pctProber struct {
	mu  sync.Mutex
	pct float64
}

func (p *pctProber) set(pct float64) { p.mu.Lock(); p.pct = pct; p.mu.Unlock() }

func (p *pctProber) Sample(ctx context.Context) rguard.Sample {
	p.mu.Lock()
	defer p.mu.Unlock()
	total := int64(100 << 30)
	used := int64(float64(total) * p.pct / 100)
	return rguard.Sample{FS: []rguard.FS{{Key: "dev:7:2", Mount: "/var/lib/logline", Uses: []rguard.Use{{Path: "/var/lib/logline/vector", What: "Vector's buffer"}}, Total: total, Used: used, Avail: total - used}}}
}

func guardEnv(t *testing.T) (*testEnv, *rguard.Guard, *pctProber) {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &pctProber{pct: 50}
	g := rguard.New(rguard.Options{State: st, Prober: p, Logger: logx.Discard()})
	env := newTest(t, chStub, func(c *Config) { c.Guard, c.State = g, st })
	g.Tick(context.Background())
	return env, g, p
}

func TestGuardNoticeAndActions(t *testing.T) {
	env, g, p := guardEnv(t)
	viewer := env.login(t, "viewer", testPassword)
	if code, body := call(t, viewer, env.srv, "GET", "/api/guard/notice", ""); code != 200 || body["active"] != false {
		t.Fatalf("notice at 50%%: %d %v", code, body)
	}
	p.set(92)
	g.Tick(context.Background())
	code, body := call(t, viewer, env.srv, "GET", "/api/guard/notice", "")
	nodes, _ := body["nodes"].([]any)
	if code != 200 || body["active"] != true || len(nodes) != 1 || body["admin"] != false || body["disk_action"] != nil {
		t.Fatalf("a user's notice while halted: %d %v", code, body)
	}
	n := nodes[0].(map[string]any)
	if n["halted"] != true || !strings.Contains(n["reason"].(string), "92.0% full") || n["since"] == nil || n["resources"] != nil {
		t.Errorf("a user's node: %v", n)
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/guard/notice", "")
	n = body["nodes"].([]any)[0].(map[string]any)
	if body["admin"] != true || body["disk_action"] != "halt" || n["room"] != false || n["resources"] == nil {
		t.Errorf("an administrator's notice: %v", body)
	}
	// The page is an administrator's.
	if code, _ := call(t, viewer, env.srv, "GET", "/api/guard", ""); code != http.StatusForbidden {
		t.Errorf("a viewer on the page: %d", code)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/guard", "")
	if code != 200 || body["status"].(map[string]any)["halted"] != true {
		t.Fatalf("the page: %d %v", code, body)
	}
	// No room: resume is refused.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/guard/resume", ""); code != http.StatusConflict || body["kind"] != "no_room" {
		t.Errorf("resume at 92%%: %d %v", code, body)
	}
	// A preview needs a filesystem with events; this one holds none.
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/guard/preview", `{}`); code != http.StatusUnprocessableEntity {
		t.Errorf("preview without events: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/guard/preview", `{"target_pct": 150}`); code != http.StatusBadRequest {
		t.Errorf("preview at 150%%: %d", code)
	}
	// The health check fails, and the built-in alert rides on it.
	c, ok := env.server.guardCheck()
	if !ok || c.Status != health.Fail || !strings.Contains(c.Message, "ingestion halted") {
		t.Errorf("health check: %+v", c)
	}
	// Room again (below critical, above the resume point): resume works.
	p.set(87)
	g.Tick(context.Background())
	if code, body := call(t, env.admin, env.srv, "POST", "/api/guard/resume", ""); code != 200 {
		t.Fatalf("resume at 87%%: %d %v", code, body)
	}
	g.Tick(context.Background())
	if halted, _ := g.Halted(); halted {
		t.Error("still halted after resume")
	}
	if c, _ := env.server.guardCheck(); c.Status != health.Warn {
		t.Errorf("health at 87%%: %+v", c)
	}
}

// TestGuardGraceNotice: after an upgrade onto a disk already past
// critical, nothing is halted; every account's banner and the health
// check say the disk is watched only, and an administrator's save of
// the settings ends the watch (D448-21).
func TestGuardGraceNotice(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &pctProber{pct: 93}
	g := rguard.New(rguard.Options{State: st, Prober: p, Logger: logx.Discard(), GraceOnStart: true})
	env := newTest(t, chStub, func(c *Config) { c.Guard, c.State = g, st })
	g.Tick(context.Background())
	if halted, _ := g.Halted(); halted {
		t.Fatal("halted on the first start")
	}
	viewer := env.login(t, "viewer", testPassword)
	code, body := call(t, viewer, env.srv, "GET", "/api/guard/notice", "")
	nodes, _ := body["nodes"].([]any)
	if code != 200 || body["active"] != true || len(nodes) != 1 {
		t.Fatalf("a user's notice in the grace: %d %v", code, body)
	}
	n := nodes[0].(map[string]any)
	grace, _ := n["grace"].([]any)
	if n["halted"] != false || len(grace) != 1 || !strings.Contains(grace[0].(string), "watched only") || !strings.Contains(grace[0].(string), "93.0% full") {
		t.Errorf("a user's node: %v", n)
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/guard/notice", "")
	if n := body["nodes"].([]any)[0].(map[string]any); n["room"] != true {
		t.Errorf("a disk in its grace holds nothing back: %v", n)
	}
	c, _ := env.server.guardCheck()
	if c.Status != health.Fail || !strings.Contains(c.Message, "watched only") {
		t.Errorf("health check in the grace: %+v", c)
	}
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/guard/settings", `{"disk_action":"halt"}`); code != 200 {
		t.Fatalf("save: %d", code)
	}
	g.Tick(context.Background())
	if halted, _ := g.Halted(); !halted {
		t.Fatal("a save of the settings did not end the grace")
	}
}

func TestGuardSettingsAPI(t *testing.T) {
	env, g, _ := guardEnv(t)
	code, body := call(t, env.admin, env.srv, "PUT", "/api/guard/settings", `{"disk":{"warn":80,"critical":90,"resume":89.5},"disk_action":"rolloff"}`)
	if code != http.StatusBadRequest || !strings.Contains(body["error"].(string), "2 points") {
		t.Errorf("a flapping resume point: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "PUT", "/api/guard/settings", `{"disk_action":"rolloff","min_days":3,"protected":["_audit","web"]}`)
	if code != 200 {
		t.Fatalf("save: %d %v", code, body)
	}
	g.Tick(context.Background())
	s := g.Settings()
	if s.DiskAction != rguard.ActionRollOff || s.MinDays != 3 || !s.IsProtected("web") || s.Disk.Critical != 90 || s.UpdatedBy != "admin" {
		t.Errorf("the guard's settings after the save: %+v", s)
	}
	if code, _ := call(t, env.login(t, "viewer", testPassword), env.srv, "PUT", "/api/guard/settings", `{}`); code != http.StatusForbidden {
		t.Errorf("a viewer saving: %d", code)
	}
	hist, _ := rguard.History(env.server.cfg.State, 0)
	if len(hist) == 0 || hist[0].Event != "settings" || hist[0].By != "admin" {
		t.Errorf("history: %+v", hist)
	}
	// Asking another node goes through the store.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/guard/resume", `{"node":"node-b"}`); code != http.StatusAccepted || body["asked"] != "node-b" {
		t.Errorf("asking node-b: %d %v", code, body)
	}
	if v, _ := env.server.cfg.State.Stat("guard/requests/node-b.json"); v == "" {
		t.Error("no request for node-b in the store")
	}
}

// TestGuardShed: while memory sheds load, the running search holding the
// most of ClickHouse's memory (its query and subsearches) is stopped; a
// search younger than three seconds is left.
func TestGuardShed(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body) // cannot fail: the test client's body
		if strings.Contains(string(b)+r.URL.RawQuery, "system.processes") {
			io.WriteString(w, "[\"query_id\",\"memory_usage\"]\n[\"String\",\"Int64\"]\n[\"heavy\",900000000]\n[\"heavy-sub1\",100000000]\n[\"light\",5000]\n[\"young\",999999999]\n")
			return
		}
		io.WriteString(w, "[]\n")
	})
	var cancelled []string
	for _, x := range []struct {
		id  string
		age time.Duration
	}{{"heavy", time.Minute}, {"light", time.Minute}, {"young", time.Second}} {
		id := x.id
		if _, err := env.server.searches.TryAcquire(limits.Search{ID: id, User: "pat", Cap: 5, Query: "index=" + id, Started: time.Now().Add(-x.age)}, func(error) { cancelled = append(cancelled, id) }); err != nil {
			t.Fatal(err)
		}
	}
	did := env.server.GuardShed(context.Background())
	if !strings.Contains(did, "pat's search holding 953.7 MiB") || len(cancelled) != 1 || cancelled[0] != "heavy" {
		t.Fatalf("shed %q, cancelled %v", did, cancelled)
	}
}

func TestGuardOffServer(t *testing.T) {
	env := newTest(t, chStub)
	if code, body := call(t, env.admin, env.srv, "GET", "/api/guard/notice", ""); code != 200 || body["active"] != false {
		t.Errorf("notice without a guard: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/guard", ""); code != http.StatusNotFound {
		t.Errorf("the page without a guard: %d", code)
	}
	if halted, _ := env.server.ingestHalted(); halted {
		t.Error("halted without a guard")
	}
}

// TestGuardAgentPause: a halted engine answers an agent's check-in with
// a pause and its events with 503 busy and Retry-After, and nothing
// reaches Vector; once the halt lifts the same batch is taken.
func TestGuardAgentPause(t *testing.T) {
	hec := &fakeHEC{}
	hsrv := httptest.NewServer(hec)
	defer hsrv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(hsrv.URL, "http://"))
	upPort, _ := strconv.Atoi(port)
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddInput(ingest.Input{ID: deploy.InputID, Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: upPort - 20000,
		Tokens: []ingest.HECToken{{Name: deploy.AgentsToken, Enabled: true, Secret: "tok", Created: time.Now()}}}); err != nil {
		t.Fatal(err)
	}
	gst, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := &pctProber{pct: 95}
	g := rguard.New(rguard.Options{State: gst, Prober: p, Logger: logx.Discard()})
	g.Tick(context.Background())
	env := newTest(t, lookupCH, func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{OutDir: filepath.Join(store.Dir, "vector"), Find: func() (*vector.Runner, error) { return nil, errors.New("no vector here") }}
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Deploy = deploy.New(st)
		c.Guard = g
	})
	code, body := call(t, env.admin, env.srv, "POST", "/api/agent-keys", `{"name":"fleet","days":1}`)
	if code != 201 {
		t.Fatalf("key: %d %v", code, body)
	}
	eb, _ := json.Marshal(agent.EnrollRequest{Key: body["value"].(string), Facts: agent.Facts{Hostname: "web-01", OS: "linux", Version: "1.7.0-dev"}})
	code, body = agentCall(t, env.srv, "/enroll", "", eb, false)
	if code != 200 {
		t.Fatalf("enroll: %d %v", code, body)
	}
	bearer := body["id"].(string) + "." + body["secret"].(string)
	cb, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: "web-01", OS: "linux", Version: "1.7.0-dev"}})
	code, body = agentCall(t, env.srv, "/checkin", bearer, cb, false)
	pause, _ := body["pause"].(map[string]any)
	if code != 200 || pause == nil || pause["retry_s"] != float64(rguard.RetryAfter) || !strings.Contains(pause["reason"].(string), "95.0% full") {
		t.Fatalf("checkin while halted: %d %v", code, body)
	}
	ev, _ := json.Marshal(agent.Event{Time: float64(time.Now().Unix()), Raw: "held line", Input: "x", Sourcetype: "syslog"})
	req, _ := http.NewRequest("POST", env.srv.URL+agent.PathPrefix+"/events", bytes.NewReader(ev))
	req.Header.Set("Authorization", "Bearer "+bearer)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") != "30" {
		t.Errorf("events while halted: %d Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	// What reaches Vector while halted is the engine's own record of the
	// check-in (index _internal, sourcetype logline:agent), which the
	// check-in writes in the background: waited for, so the check below
	// sees it every time; never an event of the agent's. Each one is
	// checked, none let through by count.
	waitUntil(t, func() bool { return len(hec.list()) >= 1 })
	for _, e := range hec.list() {
		if e["index"] != "_internal" || e["sourcetype"] != "logline:agent" || e["source"] != "logline-agent" || strings.Contains(fmt.Sprint(e["event"]), "held line") {
			t.Errorf("an event other than the engine's check-in record reached Vector while halted: %v", e)
		}
	}
	p.set(50)
	g.Tick(context.Background())
	if code, body := agentCall(t, env.srv, "/events", bearer, ev, false); code != 200 || body["accepted"] != float64(1) {
		t.Errorf("events after the halt: %d %v", code, body)
	}
	if code, body := agentCall(t, env.srv, "/checkin", bearer, cb, false); code != 200 || body["pause"] != nil {
		t.Errorf("checkin after the halt: %d %v", code, body)
	}
}
