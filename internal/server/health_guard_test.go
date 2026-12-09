// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
)

// The Health page reads resource protection's marks and this node's
// resources from its own report, for anyone with health.read: the
// defaults where no guard runs, the guard's settings and levels where
// one does. The report's other fields stay where they were.
func TestHealthReportGuard(t *testing.T) {
	env := newTest(t, chStub)
	code, body := call(t, env.admin, env.srv, "GET", "/api/health/report", "")
	if code != 200 || body["checks"] == nil || body["system"] == nil || body["ingest"] == nil {
		t.Fatalf("report = %d %v", code, body)
	}
	g, _ := body["guard"].(map[string]any)
	if g == nil || g["running"] != false || g["disk_action"] != "halt" {
		t.Fatalf("guard without one running = %v", g)
	}
	disk, _ := g["disk"].(map[string]any)
	mem, _ := g["memory"].(map[string]any)
	if disk["warn"] != 80.0 || disk["critical"] != 90.0 || mem["warn"] != 85.0 || mem["critical"] != 95.0 {
		t.Errorf("default marks = disk %v, memory %v", disk, mem)
	}
	if res, ok := g["resources"].([]any); !ok || len(res) != 0 {
		t.Errorf("resources without a guard = %v", g["resources"])
	}

	env, gd, p := guardEnv(t)
	if _, err := env.auth.CreateUser("ann", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	user := env.login(t, "ann", testPassword)
	p.set(83)
	gd.Tick(context.Background())
	code, body = call(t, user, env.srv, "GET", "/api/health/report", "")
	if code != 200 {
		t.Fatalf("a user's report = %d %v", code, body)
	}
	g = body["guard"].(map[string]any)
	res, _ := g["resources"].([]any)
	if g["running"] != true || len(res) != 1 {
		t.Fatalf("guard = %v", g)
	}
	r := res[0].(map[string]any)
	if r["kind"] != "disk" || r["name"] != "/var/lib/logline" || r["level"] != "warning" || r["pct"].(float64) < 82.9 || r["pct"].(float64) > 83.1 {
		t.Errorf("resource = %v", r)
	}
	if uses, _ := r["uses"].([]any); len(uses) != 1 || uses[0] != "Vector's buffer" {
		t.Errorf("uses = %v", r["uses"])
	}
	if m := r["thresholds"].(map[string]any); m["warn"] != 80.0 || m["resume"] != 85.0 {
		t.Errorf("marks = %v", m)
	}
	if g["halted"] != nil {
		t.Errorf("halted at 83%%: %v", g)
	}
	p.set(92)
	gd.Tick(context.Background())
	_, body = call(t, user, env.srv, "GET", "/api/health/report", "")
	g = body["guard"].(map[string]any)
	if g["halted"] != true || g["reason"] == "" || g["resources"].([]any)[0].(map[string]any)["level"] != "critical" {
		t.Errorf("guard at 92%% = %v", g)
	}
}
