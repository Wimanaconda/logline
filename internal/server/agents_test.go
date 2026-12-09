// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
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
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vector"
)

// fakeHEC is Vector's HEC source for the agents: it keeps the events and
// acknowledges every one at once.
type fakeHEC struct {
	mu     sync.Mutex
	events []map[string]any
}

func (f *fakeHEC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/services/collector/event":
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dec := json.NewDecoder(zr)
		f.mu.Lock()
		for {
			var ev map[string]any
			if err := dec.Decode(&ev); err != nil {
				break
			}
			f.events = append(f.events, ev)
		}
		f.mu.Unlock()
		io.WriteString(w, `{"text":"Success","code":0,"ackId":1}`)
	case "/services/collector/ack":
		io.WriteString(w, `{"acks":{"1":true}}`)
	}
}

func (f *fakeHEC) list() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.events...)
}

// agentCall is a request as an agent makes it: no session, its own
// credential.
func agentCall(t *testing.T, srv *httptest.Server, path, bearer string, body []byte, gz bool) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+agent.PathPrefix+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestAgentsFlow(t *testing.T) {
	hec := &fakeHEC{}
	hsrv := httptest.NewServer(hec)
	defer hsrv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(hsrv.URL, "http://"))
	upPort, _ := strconv.Atoi(port)
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The agents' input, as the setup makes it, pointed at the fake.
	if err := store.AddInput(ingest.Input{ID: deploy.InputID, Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: upPort - 20000,
		Tokens: []ingest.HECToken{{Name: deploy.AgentsToken, Enabled: true, Secret: "tok", Created: time.Now()}}}); err != nil {
		t.Fatal(err)
	}
	env := newTest(t, lookupCH, func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{OutDir: filepath.Join(store.Dir, "vector"), Find: func() (*vector.Runner, error) { return nil, errors.New("no vector here") }}
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Deploy = deploy.New(st)
	})
	viewer := env.login(t, "viewer", testPassword)
	pat := env.account(t, "pat", auth.RolePower)

	// Setup imports the Windows event sourcetype from the library (the
	// input is there already; Vector is not, so the apply fails after).
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/agents/setup", ""); code != 503 {
		t.Errorf("setup without Vector: %d", code)
	}
	if _, err := store.Sourcetype("windows:event:json"); err != nil {
		t.Errorf("setup did not import windows:event:json: %v", err)
	}

	// Keys and groups are an administrator's; power users read.
	if code, _ := call(t, pat, env.srv, "POST", "/api/agent-keys", `{"name":"fleet"}`); code != 403 {
		t.Errorf("power user made a key: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/agents", ""); code != 403 {
		t.Errorf("viewer read the agents: %d", code)
	}
	code, body := call(t, env.admin, env.srv, "POST", "/api/agent-keys", `{"name":"fleet","tags":["prod"],"days":1}`)
	if code != 201 {
		t.Fatalf("key: %d %v", code, body)
	}
	key := body["value"].(string)
	code, body = call(t, env.admin, env.srv, "PUT", "/api/agent-groups/linux", `{"match":{"os":["linux"]},"inputs":[{"id":"syslog","type":"file","paths":["/var/log/syslog"],"sourcetype":"syslog"}],"settings":{"indexes":["os"],"default_index":"os"}}`)
	if code != 200 {
		t.Fatalf("group: %d %v", code, body)
	}

	// Enroll, as the agent.
	eb, _ := json.Marshal(agent.EnrollRequest{Key: key, Facts: agent.Facts{Hostname: "web-01", OS: "linux", Version: "1.1.0-dev"}})
	code, body = agentCall(t, env.srv, "/enroll", "", eb, false)
	if code != 200 {
		t.Fatalf("enroll: %d %v", code, body)
	}
	bearer := body["id"].(string) + "." + body["secret"].(string)
	if code, _ := agentCall(t, env.srv, "/enroll", "", []byte(`{"key":"lle_wrong"}`), false); code != 403 {
		t.Errorf("a wrong key: %d", code)
	}
	// Check in: the configuration comes, with the group's input.
	cb, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: "web-01", OS: "linux", Version: "1.1.0-dev"}})
	code, body = agentCall(t, env.srv, "/checkin", bearer, cb, false)
	if code != 200 || body["config"] == nil || body["name"] != "web-01" {
		t.Fatalf("checkin: %d %v", code, body)
	}
	cfgIn := body["config"].(map[string]any)["inputs"].([]any)[0].(map[string]any)
	if cfgIn["id"] != "linux/syslog" {
		t.Errorf("input: %v", cfgIn)
	}
	// A second check-in with the hash gets no configuration.
	hash := body["config_hash"].(string)
	cb, _ = json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: "web-01", OS: "linux"}, ConfigHash: hash})
	if code, body := agentCall(t, env.srv, "/checkin", bearer, cb, false); code != 200 || body["config"] != nil {
		t.Errorf("unchanged: %d %v", code, body)
	}
	// Events: the host is the agent's, the index held to the group's.
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	json.NewEncoder(zw).Encode(agent.Event{Time: float64(time.Now().Unix()), Raw: "line one", Input: "linux/syslog", Sourcetype: "syslog", Index: "secret"})
	zw.Close()
	if code, body := agentCall(t, env.srv, "/events", bearer, b.Bytes(), true); code != 200 || body["accepted"] != float64(1) {
		t.Fatalf("events: %d %v", code, body)
	}
	waitUntil(t, func() bool { return len(hec.list()) >= 2 }) // the event and the check-in's status
	var ev, status map[string]any
	for _, e := range hec.list() {
		if e["sourcetype"] == "logline:agent" {
			status = e
		} else {
			ev = e
		}
	}
	fields, _ := ev["fields"].(map[string]any)
	if ev["host"] != "web-01" || ev["index"] != "os" || fields["index_denied"] != "secret" || fields["agent_id"] == nil {
		t.Errorf("event: %v", ev)
	}
	if status == nil || status["index"] != "_internal" {
		t.Errorf("status: %v", status)
	}
	// The page lists the agent with its group and last check-in.
	code, body = call(t, pat, env.srv, "GET", "/api/agents", "")
	if code != 200 || body["ready"] != true {
		t.Fatalf("list: %d %v", code, body)
	}
	ag := body["agents"].([]any)[0].(map[string]any)
	if ag["name"] != "web-01" || ag["last_seen"] == nil || len(ag["groups"].([]any)) != 1 || ag["secret_hash"] != nil {
		t.Errorf("listed: %v", ag)
	}
	// Removed: refused, with the kind the agent stops on.
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/agents/"+ag["id"].(string), ""); code != 204 {
		t.Errorf("remove: %d", code)
	}
	if code, body := agentCall(t, env.srv, "/checkin", bearer, cb, false); code != 401 || body["kind"] != "revoked" {
		t.Errorf("after removal: %d %v", code, body)
	}
}

func waitUntil(t *testing.T, cond func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out")
}
