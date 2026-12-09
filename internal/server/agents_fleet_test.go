// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/state"
)

// genFleet writes n agents into the registry's store and their last
// check-ins into the engine's memory: a mix of systems, versions, tags,
// statuses and groups, as a fleet of that size would be.
func genFleet(t testing.TB, e *agentsEnv, n int) []deploy.Agent {
	t.Helper()
	st, err := state.OpenFiles(e.server.cfg.Root)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []deploy.Group{
		{Name: "linux", Match: deploy.Match{OS: []string{"linux"}}},
		{Name: "web", Match: deploy.Match{Names: []string{"web-*"}}},
		{Name: "db", Match: deploy.Match{Names: []string{"db-*"}}, Settings: agent.Settings{CheckinSeconds: 30}},
		{Name: "windows", Match: deploy.Match{OS: []string{"windows"}}},
	} {
		if _, err := e.server.cfg.Deploy.PutGroup(g, "t"); err != nil {
			t.Fatal(err)
		}
	}
	oses := []string{"linux", "linux", "linux", "windows", "darwin"}
	versions := []string{"1.2.0", "1.3.0", "1.3.0", "1.3.0-dev"}
	roles := []string{"web", "db", "cache", "batch"}
	now := time.Now().UTC()
	all := make([]deploy.Agent, n)
	seen := map[string]agentSeen{}
	for i := 0; i < n; i++ {
		os := oses[i%len(oses)]
		v := versions[(i/3)%len(versions)]
		name := fmt.Sprintf("%s-%04d", roles[i%len(roles)], i)
		a := deploy.Agent{ID: fmt.Sprintf("%016x", 0xa000+i), Name: name, SecretHash: strings.Repeat("0", 64), Enrolled: now.Add(-time.Duration(i) * time.Minute),
			Facts: agent.Facts{Hostname: name + ".corp", OS: os, Arch: "amd64", Version: v, Addresses: []string{fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256)}},
			Tags:  []string{[]string{"prod", "staging"}[i%2], "dc" + strconv.Itoa(i%3)}}
		if v != "1.2.0" {
			a.Facts.Capabilities = []string{agent.CapActions, agent.CapCollection, agent.CapRestart, agent.CapRollback, agent.CapRotateKey, agent.CapDecommission, agent.CapConfigTrial}
		}
		all[i] = a
		sum := fleetStatus{EventsSent: int64(i * 1000), EPS: float64(i % 50), CPU: float64(i%40) / 10, MemoryMB: 20 + float64(i%30), Inputs: 2, Version: v}
		at := now.Add(-time.Duration(i%60) * time.Second)
		switch {
		case i%97 == 0:
			continue // never seen
		case i%53 == 0:
			at = now.Add(-2 * time.Hour) // silent
		case i%31 == 0:
			sum.InputsFailed = 1
		case i%41 == 0:
			sum.ConfigError = "input 3: bad"
		}
		seen[a.ID] = agentSeen{At: at, Sum: sum, Status: json.RawMessage(`{}`)}
	}
	if err := state.Put(st, "agents.json", all); err != nil {
		t.Fatal(err)
	}
	s := e.server.agents()
	s.mu.Lock()
	for id, x := range seen {
		s.seen[id] = x
	}
	// The status events' search has run: nothing more than memory.
	s.searched, s.searchedAt = map[string]agentSeen{}, time.Now()
	s.mu.Unlock()
	return all
}

func fleetPage(t testing.TB, e *agentsEnv, params url.Values) (map[string]any, time.Duration) {
	t.Helper()
	start := time.Now()
	code, body := call(t.(*testing.T), e.admin, e.srv, "GET", "/api/agent-fleet?"+params.Encode(), "")
	took := time.Since(start)
	if code != 200 {
		t.Fatalf("fleet %s: %d %v", params.Encode(), code, body)
	}
	return body, took
}

// TestFleetThousands pages, filters and sorts a fleet of 1,500 agents on
// the engine, and times it: every page of the view is a request of its
// own, a fraction of the fleet's size.
func TestFleetThousands(t *testing.T) {
	e := newAgentsEnv(t)
	const n = 1500
	genFleet(t, e, n)
	cases := []struct {
		name   string
		params url.Values
		check  func(body map[string]any) error
	}{
		{"first page", url.Values{}, func(b map[string]any) error {
			if b["total"] != float64(n) || len(b["agents"].([]any)) != 50 || b["fleet"] != float64(n) {
				return fmt.Errorf("total %v, %d rows", b["total"], len(b["agents"].([]any)))
			}
			c := b["counts"].(map[string]any)["status"].(map[string]any)
			if c["new"] != float64(16) || c["silent"] == nil || c["error"] == nil || c["degraded"] == nil {
				return fmt.Errorf("status counts %v", c)
			}
			return nil
		}},
		{"page 20 of 200 a page", url.Values{"offset": {"1400"}, "limit": {"200"}}, func(b map[string]any) error {
			if len(b["agents"].([]any)) != 100 {
				return fmt.Errorf("%d rows", len(b["agents"].([]any)))
			}
			return nil
		}},
		{"linux web, by events", url.Values{"q": {"name:web-* os:linux"}, "sort": {"events"}, "dir": {"desc"}}, func(b map[string]any) error {
			rows := b["agents"].([]any)
			if len(rows) == 0 || b["total"].(float64) >= n/4 {
				return fmt.Errorf("total %v", b["total"])
			}
			first, second := rows[0].(map[string]any), rows[1].(map[string]any)
			if !strings.HasPrefix(first["name"].(string), "web-") || first["os"] != "linux" || first["events_sent"].(float64) < second["events_sent"].(float64) {
				return fmt.Errorf("rows %v %v", first, second)
			}
			return nil
		}},
		{"silent or error, staging", url.Values{"status": {"silent,error"}, "tag": {"staging"}}, func(b map[string]any) error {
			for _, x := range b["agents"].([]any) {
				r := x.(map[string]any)
				if (r["status"] != "silent" && r["status"] != "error") || !strings.Contains(fmt.Sprint(r["tags"]), "staging") {
					return fmt.Errorf("row %v", r)
				}
			}
			return nil
		}},
		{"older than 1.3, not prod", url.Values{"q": {"version:<1.3.0 -tag:prod"}, "sort": {"last_seen"}}, func(b map[string]any) error {
			for _, x := range b["agents"].([]any) {
				r := x.(map[string]any)
				if r["version"] == "1.3.0" || strings.Contains(fmt.Sprint(r["tags"]), "prod") {
					return fmt.Errorf("row %v", r)
				}
			}
			return nil
		}},
		{"a free word", url.Values{"q": {"10.0.3."}}, func(b map[string]any) error {
			if b["total"] != float64(256) {
				return fmt.Errorf("total %v", b["total"])
			}
			return nil
		}},
	}
	for _, c := range cases {
		var best time.Duration
		var body map[string]any
		for i := 0; i < 3; i++ {
			b, took := fleetPage(t, e, c.params)
			if i == 0 || took < best {
				best, body = took, b
			}
		}
		if err := c.check(body); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		t.Logf("%-28s %4v matching, %4v on the engine, %v the request", c.name, body["total"], fmt.Sprint(body["took_ms"])+" ms", best.Round(time.Millisecond))
		if best > 2*time.Second {
			t.Errorf("%s took %v", c.name, best)
		}
	}
	if code, body := call(t, e.admin, e.srv, "GET", "/api/agent-fleet?q=bogus:x", ""); code != 400 || !strings.Contains(body["error"].(string), "bogus") {
		t.Errorf("a bad term: %d %v", code, body)
	}

	// Every agent matching a filter, across pages, less one: the preview
	// says what each would come to, and the job takes them all.
	sel := `{"action":"restart","filter":{"q":"name:db-*"},"except":["` + fmt.Sprintf("%016x", 0xa000+1) + `"]`
	code, body := call(t, e.admin, e.srv, "POST", "/api/agent-actions", sel+`,"preview":true}`)
	if code != 200 {
		t.Fatalf("preview: %d %v", code, body)
	}
	pv := body["preview"].(map[string]any)
	if pv["agents"] != float64(n/4-1) || pv["counts"].(map[string]any)["unsupported"] == nil {
		t.Errorf("preview: %v", pv)
	}
	start := time.Now()
	code, body = call(t, e.admin, e.srv, "POST", "/api/agent-actions", sel+`}`)
	if code != 201 {
		t.Fatalf("job: %d %v", code, body)
	}
	t.Logf("a restart of %v agents took %v", pv["agents"], time.Since(start).Round(time.Millisecond))
	j := body["job"].(map[string]any)
	if j["total"] != float64(n/4-1) || !strings.Contains(j["selection"].(string), "q=name:db-*") {
		t.Errorf("job: %v", j)
	}
}

// TestAgentActionsOverCheckins: an action reaches an agent that can do it
// at its check-in, its result settles the job and shows in its history;
// an agent before 1.3 is marked unsupported; a revoked agent is refused.
func TestAgentActionsOverCheckins(t *testing.T) {
	e := newAgentsEnv(t)
	enroll := func(host string) string {
		_, key, _ := e.server.cfg.Deploy.CreateKey("k-"+host, nil, 0, 0, "t")
		eb, _ := json.Marshal(agent.EnrollRequest{Key: key, Facts: agent.Facts{Hostname: host, OS: "linux"}})
		_, body := agentCall(t, e.srv, "/enroll", "", eb, false)
		return body["id"].(string) + "." + body["secret"].(string)
	}
	caps := []string{agent.CapActions, agent.CapCollection, agent.CapRestart}
	checkin := func(bearer, host, version string, caps []string, results ...agent.ActionResult) (int, map[string]any) {
		cb, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: host, OS: "linux", Arch: "amd64", Version: version, Capabilities: caps}, Results: results})
		return agentCall(t, e.srv, "/checkin", bearer, cb, false)
	}
	newOne, oldOne := enroll("new-01"), enroll("old-01")
	checkin(newOne, "new-01", "1.3.0", caps)
	checkin(oldOne, "old-01", "1.2.0", nil)
	newID, _, _ := strings.Cut(newOne, ".")
	oldID, _, _ := strings.Cut(oldOne, ".")

	code, body := call(t, e.admin, e.srv, "POST", "/api/agent-actions", `{"action":"stop","ids":["`+newID+`","`+oldID+`"]}`)
	if code != 201 {
		t.Fatalf("stop: %d %v", code, body)
	}
	job := body["job"].(map[string]any)
	jid := job["id"].(string)
	states := map[string]string{}
	for _, x := range job["agents"].([]any) {
		a := x.(map[string]any)
		states[a["name"].(string)] = a["state"].(string) + ": " + fmt.Sprint(a["message"])
	}
	if !strings.HasPrefix(states["new-01"], "queued") || !strings.HasPrefix(states["old-01"], "unsupported: needs agent 1.3") {
		t.Errorf("plan: %v", states)
	}
	_, body = checkin(newOne, "new-01", "1.3.0", caps)
	acts, _ := body["actions"].([]any)
	if len(acts) != 1 || acts[0].(map[string]any)["kind"] != agent.ActionStopCollection || acts[0].(map[string]any)["id"] != jid {
		t.Fatalf("not sent: %v", body)
	}
	if _, body := checkin(oldOne, "old-01", "1.2.0", nil); body["actions"] != nil {
		t.Errorf("sent to the old agent: %v", body)
	}
	checkin(newOne, "new-01", "1.3.0", caps, agent.ActionResult{ID: jid, Kind: agent.ActionStopCollection, State: agent.ResultDone, Message: "reading stopped (1 inputs)", At: time.Now()})
	_, body = call(t, e.admin, e.srv, "GET", "/api/agent-actions/"+jid, "")
	j := body["job"].(map[string]any)
	if j["state"] != "done" || j["counts"].(map[string]any)["done"] != float64(1) {
		t.Errorf("job: %v", j)
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents/"+newID+"/history", "")
	if entries := body["entries"].([]any); len(entries) == 0 || entries[0].(map[string]any)["what"] != "stop" || entries[0].(map[string]any)["state"] != "done" {
		t.Errorf("history: %v", body)
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents/"+newID, "")
	sup := body["supports"].(map[string]any)
	if sup["restart"].(map[string]any)["state"] != "queued" || sup["rollback"].(map[string]any)["state"] != "unsupported" {
		t.Errorf("supports: %v", sup)
	}
	if body["agent"].(map[string]any)["name"] != "new-01" {
		t.Errorf("detail: %v", body["agent"])
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents/"+oldID, "")
	if body["supports"].(map[string]any)["restart"].(map[string]any)["state"] != "unsupported" {
		t.Errorf("old supports: %v", body["supports"])
	}

	// Revoked: refused at once, back after a reinstate.
	call(t, e.admin, e.srv, "POST", "/api/agent-actions", `{"action":"revoke","ids":["`+oldID+`"]}`)
	if code, body := checkin(oldOne, "old-01", "1.2.0", nil); code != 401 || body["kind"] != "revoked" {
		t.Errorf("revoked: %d %v", code, body)
	}
	call(t, e.admin, e.srv, "POST", "/api/agent-actions", `{"action":"reinstate","ids":["`+oldID+`"]}`)
	if code, _ := checkin(oldOne, "old-01", "1.2.0", nil); code != 200 {
		t.Errorf("reinstated: %d", code)
	}
	// Saved filters.
	if code, _ := call(t, e.admin, e.srv, "PUT", "/api/agent-filters/old%20ones", `{"params":{"q":"version:<1.3.0","status":"ok"}}`); code != 200 {
		t.Errorf("save filter: %d", code)
	}
	if code, _ := call(t, e.admin, e.srv, "PUT", "/api/agent-filters/bad", `{"params":{"q":"nope:x"}}`); code != 400 {
		t.Errorf("a bad filter saved: %d", code)
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agent-filters", "")
	if f := body["filters"].([]any); len(f) != 1 || f[0].(map[string]any)["name"] != "old ones" {
		t.Errorf("filters: %v", body)
	}
}

// TestAgentConfigsAPI: the builder's check names problems by input and
// field; a configuration saved and deployed to a group goes to a canary
// first, with a trial; the canary going back from it halts the rollout
// and the canary is given the version the group ran.
func TestAgentConfigsAPI(t *testing.T) {
	e := newAgentsEnv(t)
	// The page's first read after a start, without the agents.
	if code, body := call(t, e.admin, e.srv, "GET", "/api/agents?agents=false", ""); code != 200 || body["ready"] != true {
		t.Fatalf("agents=false: %d %v", code, body)
	}
	code, body := call(t, e.admin, e.srv, "POST", "/api/agent-configs/check", `{"name":"app","inputs":[{"id":"a","type":"file","paths":["/x["]},{"id":"b","type":"file","paths":["/y"],"encoding":"utf-16le"}]}`)
	if code != 200 || body["ok"] != false {
		t.Fatalf("check: %d %v", code, body)
	}
	p := body["problems"].([]any)[0].(map[string]any)
	if p["input"] != float64(0) || p["field"] != "paths" || !strings.Contains(body["rendered"].(string), `"id": "app/b"`) || len(body["notes"].([]any)) != 1 {
		t.Errorf("check: %v", body)
	}
	v1 := `[{"id":"app","type":"file","paths":["/var/log/app.log"]}]`
	v2 := `[{"id":"app","type":"file","paths":["/var/log/app.log"],"multiline":"^\\d"}]`
	if code, body := call(t, e.admin, e.srv, "PUT", "/api/agent-configs/app", `{"inputs":`+v1+`,"note":"first"}`); code != 200 {
		t.Fatalf("save: %d %v", code, body)
	}
	if code, _ := call(t, e.admin, e.srv, "PUT", "/api/agent-configs/app", `{"inputs":`+v2+`,"base":0}`); code != 409 {
		t.Errorf("a stale save: %d", code)
	}
	call(t, e.admin, e.srv, "PUT", "/api/agent-configs/app", `{"inputs":`+v2+`,"base":1}`)
	call(t, e.admin, e.srv, "PUT", "/api/agent-groups/web", `{"match":{"names":["web-*"]},"settings":{"checkin_s":10}}`)
	// Deployed with nobody checking in: at once.
	if code, body := call(t, e.admin, e.srv, "POST", "/api/agent-groups/web/configs/app", `{"version":1}`); code != 201 || body["rollout"].(map[string]any)["state"] != "done" {
		t.Fatalf("deploy 1: %d %v", code, body)
	}
	enroll := func(host string) string {
		_, key, _ := e.server.cfg.Deploy.CreateKey("k-"+host, nil, 0, 0, "t")
		eb, _ := json.Marshal(agent.EnrollRequest{Key: key, Facts: agent.Facts{Hostname: host, OS: "linux"}})
		_, body := agentCall(t, e.srv, "/enroll", "", eb, false)
		return body["id"].(string) + "." + body["secret"].(string)
	}
	checkin := func(bearer, host, hash string, st agent.Status) map[string]any {
		cb, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: host, OS: "linux", Version: "1.3.0", Capabilities: []string{agent.CapConfigTrial}}, ConfigHash: hash, Status: st})
		code, body := agentCall(t, e.srv, "/checkin", bearer, cb, false)
		if code != 200 {
			t.Fatalf("checkin: %d %v", code, body)
		}
		return body
	}
	bearers := []string{enroll("web-01"), enroll("web-02"), enroll("web-03")}
	hashes := make([]string, 3)
	for i, b := range bearers {
		body := checkin(b, fmt.Sprintf("web-%02d", i+1), "", agent.Status{})
		cfg := body["config"].(map[string]any)
		if body["config_trial_s"] != float64(agent.DefaultConfigTrialS) || cfg["inputs"].([]any)[0].(map[string]any)["id"] != "app/app" {
			t.Fatalf("version 1: %v", body)
		}
		hashes[i] = body["config_hash"].(string)
		checkin(b, fmt.Sprintf("web-%02d", i+1), hashes[i], agent.Status{})
	}
	// The diff of version 2 against what the group runs.
	_, body = call(t, e.admin, e.srv, "POST", "/api/agent-configs/app/diff", `{"group":"web","to":2}`)
	added := false
	for _, x := range body["lines"].([]any) {
		l := x.(map[string]any)
		added = added || (l["op"] == "+" && strings.Contains(l["text"].(string), `"multiline"`))
	}
	if body["changed"] != true || !added || body["from"] != "version 1, deployed to web" {
		t.Errorf("diff: %v", body)
	}
	code, body = call(t, e.admin, e.srv, "POST", "/api/agent-groups/web/configs/app", `{"version":2,"canary_percent":30,"health_s":10}`)
	if code != 201 {
		t.Fatalf("deploy 2: %d %v", code, body)
	}
	ro := body["rollout"].(map[string]any)
	if ro["state"] != "running" || ro["agents"].([]any)[0].(map[string]any)["state"] != "offered" {
		t.Fatalf("rollout: %v", ro)
	}
	// The canary is web-01: its next check-in carries version 2; the
	// others' do not.
	body = checkin(bearers[0], "web-01", hashes[0], agent.Status{})
	newHash, _ := body["config_hash"].(string)
	if body["config"] == nil || newHash == hashes[0] {
		t.Fatalf("the canary's version 2: %v", body)
	}
	if body := checkin(bearers[1], "web-02", hashes[1], agent.Status{}); body["config"] != nil {
		t.Errorf("web-02 got version 2 early: %v", body)
	}
	// It went back from it on its own: the rollout halts, and the canary
	// is given version 1 again.
	body = checkin(bearers[0], "web-01", hashes[0], agent.Status{ConfigRolledBack: newHash, ConfigError: "went back to the configuration before: input app/app failed: boom"})
	if body["config_hash"] != hashes[0] {
		t.Errorf("not rolled back: %v", body)
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agent-config-rollouts", "")
	got := body["rollouts"].([]any)[0].(map[string]any)
	if got["state"] != "halted" || !strings.Contains(got["why"].(string), "web-01") {
		t.Errorf("halt: %v", got)
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agent-configs", "")
	cs := body["configs"].([]any)[0].(map[string]any)
	if cs["latest"] != float64(2) || cs["groups"].([]any)[0].(map[string]any)["version"] != float64(1) {
		t.Errorf("configs: %v", cs)
	}
	id, _, _ := strings.Cut(bearers[0], ".")
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents/"+id+"/history", "")
	if !strings.Contains(fmt.Sprint(body["entries"]), "configuration rolled back") {
		t.Errorf("history: %v", body)
	}
	if code, _ := call(t, e.admin, e.srv, "DELETE", "/api/agent-configs/app", ""); code != 400 {
		t.Errorf("deleted while a group runs it: %d", code)
	}
}
