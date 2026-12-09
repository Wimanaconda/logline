// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
)

// TestRoleSearchLimits: a role's own caps replace the engine's for its
// accounts: searches at once, jobs held and raw events per search.
func TestRoleSearchLimits(t *testing.T) {
	f := newSlow()
	env := newTest(t, f.handler, func(c *Config) {
		c.Limits.Concurrency, c.Limits.PerUser, c.Limits.PerAdmin = 6, 1, 2
		c.MaxEvents = 5000
		c.Timeout = 10 * time.Second
	})
	// A role with limits, created over the API and read back.
	code, body := call(t, env.admin, env.srv, "POST", "/api/roles", `{"name":"analyst","capabilities":["search"],"indexes":["*"],"search_limits":{"concurrent":2,"jobs":1,"max_events":3,"subsearch_rows":500}}`)
	if code != 201 || fmt.Sprint(body["role"].(map[string]any)["search_limits"]) != "map[concurrent:2 jobs:1 max_events:3 subsearch_rows:500]" {
		t.Fatalf("create: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/roles", `{"name":"bad","capabilities":["search"],"indexes":["*"],"search_limits":{"concurrent":-2}}`); code != 400 || !strings.Contains(body["error"].(string), "search_limits.concurrent") {
		t.Errorf("bad limits: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/roles", `{"name":"bad","capabilities":["search"],"indexes":["*"],"search_limits":{"subsearch_seconds":7200}}`); code != 400 || !strings.Contains(body["error"].(string), "search_limits.subsearch_seconds") {
		t.Errorf("bad subsearch limit: %d %v", code, body)
	}
	if _, err := env.auth.CreateUser("dana", "", auth.Role("analyst"), testPassword, false); err != nil {
		t.Fatal(err)
	}
	dana := env.login(t, "dana", testPassword)

	// Her caps as they resolve.
	code, body = call(t, dana, env.srv, "GET", "/api/searches", "")
	if code != 200 || fmt.Sprint(body["mine"]) != "map[concurrent:2 jobs:1 max_events:3 subsearch_rows:500 subsearch_seconds:60]" || body["subsearch_rows"] != float64(10000) {
		t.Errorf("mine: %d %v", code, body["mine"])
	}
	// Two searches at once, where a user gets one; the third is refused with her cap.
	d1 := startSearch(t, f, dana.Do, env.srv.URL)
	d2 := startSearch(t, f, dana.Do, env.srv.URL)
	code, _, out := busy(t, dana, env.srv.URL)
	if code != 429 || out["scope"] != "user" || out["cap"] != float64(2) || out["running"] != float64(2) {
		t.Errorf("dana's third: %d %v", code, out)
	}
	// Raw events per search: a request for more is cut to the role's cap.
	code, body = call(t, dana, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web","limit":1000}`)
	if code != 202 || job(body)["limit"] != float64(3) {
		t.Errorf("job limit: %d %v", code, body)
	}
	// Jobs held: the role allows one; the second is refused with that cap.
	code, body = call(t, dana, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count"}`)
	if code != 429 || body["scope"] != "queue" || body["cap"] != float64(1) || body["queue_scope"] != "user" {
		t.Errorf("second job: %d %v", code, body)
	}
	for _, d := range []started{d1, d2} {
		if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/searches/"+d.id, ""); code != 200 {
			t.Fatalf("cancel %s: %d", d.id, code)
		}
	}

	// The admin keeps the engine's caps, since the admin role has none.
	code, body = call(t, env.admin, env.srv, "GET", "/api/searches", "")
	if code != 200 || fmt.Sprint(body["mine"]) != "map[concurrent:2 jobs:50 max_events:5000 subsearch_rows:10000 subsearch_seconds:60]" {
		t.Errorf("admin's mine: %d %v", code, body["mine"])
	}
	// Clearing the role's limits puts her back on the engine's.
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/roles/analyst", `{"search_limits":{}}`); code != 200 || body["role"].(map[string]any)["search_limits"] != nil {
		t.Errorf("clear: %d %v", code, body)
	}
	code, body = call(t, dana, env.srv, "GET", "/api/searches", "")
	if code != 200 || fmt.Sprint(body["mine"]) != "map[concurrent:1 jobs:50 max_events:5000 subsearch_rows:10000 subsearch_seconds:60]" {
		t.Errorf("mine after clearing: %d %v", code, body["mine"])
	}
	// A built-in role takes limits; the audit line carries them.
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/roles/user", `{"search_limits":{"concurrent":3}}`); code != 200 || fmt.Sprint(body["role"].(map[string]any)["search_limits"]) != "map[concurrent:3]" {
		t.Errorf("built-in: %d %v", code, body)
	}
	ups := auditLines(t, env.dir, "role.update")
	if len(ups) == 0 || fmt.Sprint(ups[len(ups)-1].Details["search_limits"]) != "map[concurrent:3]" {
		t.Errorf("audit: %+v", ups)
	}
}
