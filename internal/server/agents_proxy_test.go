// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/agent"
)

// TestAgentGroupProxy: a group's proxy setting refuses credentials, goes
// to the agents that take it in the check-in's answer (and not to older
// ones), a save that changes it says how many agents it reaches, and the
// agents' reports show on the fleet view, with the fallback filter.
func TestAgentGroupProxy(t *testing.T) {
	e := newAgentsEnv(t)
	put := func(proxy string) (int, map[string]any) {
		return call(t, e.admin, e.srv, "PUT", "/api/agent-groups/branch", `{"match":{},"inputs":[],"settings":{"proxy":`+proxy+`}}`)
	}
	if code, body := put(`{"mode":"manual","url":"http://user:pw@proxy.example:3128"}`); code != 400 || !strings.Contains(fmt.Sprint(body["error"]), "never sends credentials") {
		t.Fatalf("credentials in a group: %d %v", code, body)
	}
	if code, body := put(`{"mode":"manual","url":"http://proxy.example:3128"}`); code != 200 || body["proxy_agents"] != float64(0) {
		t.Fatalf("a new proxy: %d %v", code, body)
	}
	newer, older := enrollRaw(t, e), enrollRaw(t, e)
	checkin := func(bearer string, f agent.Facts) map[string]any {
		t.Helper()
		f.Hostname, f.OS = "host", "linux"
		b, _ := json.Marshal(agent.CheckinRequest{Facts: f})
		code, body := agentCall(t, e.srv, "/checkin", bearer, b, false)
		if code != 200 {
			t.Fatalf("check-in: %d %v", code, body)
		}
		return body
	}
	falling := agent.ProxyReport{Using: agent.ProxyUse{Mode: agent.ProxyEnvironment, From: "local"},
		Wanted: agent.ProxyUse{Mode: agent.ProxyManual, From: "group", Via: "proxy.example:3128"}, Error: "proxyconnect tcp: connection refused"}
	res := checkin(newer, agent.Facts{Version: "1.6.0", Capabilities: []string{agent.CapProxy}, Proxy: falling})
	settings := res["config"].(map[string]any)["settings"].(map[string]any)
	if px, _ := settings["proxy"].(map[string]any); px["mode"] != "manual" || px["url"] != "http://proxy.example:3128" {
		t.Errorf("the answer's proxy: %v", settings)
	}
	// The released 1.5.0 agent reports no proxy capability.
	res = checkin(older, agent.Facts{Version: "1.5.0", Capabilities: []string{agent.CapActions, agent.CapEncoding}})
	if _, has := res["config"].(map[string]any)["settings"].(map[string]any)["proxy"]; has {
		t.Errorf("a 1.5.0 agent is sent the proxy: %v", res["config"])
	}
	if code, body := put(`{"mode":"manual","url":"http://proxy.example:3128"}`); code != 200 || body["proxy_agents"] != nil {
		t.Errorf("an unchanged proxy: %d %v", code, body)
	}
	if code, body := put(`{"mode":"system"}`); code != 200 || body["proxy_agents"] != float64(2) {
		t.Errorf("a changed proxy: %d %v", code, body)
	}
	code, body := call(t, e.admin, e.srv, "GET", "/api/agent-fleet?proxy=fallback", "")
	if code != 200 || body["total"] != float64(1) || body["counts"].(map[string]any)["proxy"].(map[string]any)["fallback"] != float64(1) {
		t.Fatalf("the fallback filter: %d %v", code, body)
	}
	row := body["agents"].([]any)[0].(map[string]any)
	if row["proxy_fallback"] != true || row["proxy"] != "environment, direct" || row["status"] != "degraded" || !strings.Contains(fmt.Sprint(row["status_text"]), "proxy falling back: proxyconnect") {
		t.Errorf("the row: %v", row)
	}
	if code, body := call(t, e.admin, e.srv, "GET", "/api/agent-fleet?q=proxy:environment", ""); code != 200 || body["total"] != float64(1) {
		t.Errorf("proxy:environment: %d %v", code, body["total"])
	}
	if code, _ := call(t, e.admin, e.srv, "GET", "/api/agent-fleet?proxy=sideways", ""); code != 400 {
		t.Errorf("a bad proxy filter: %d", code)
	}
}
