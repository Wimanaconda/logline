// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// TestFirewallPageAnswers: what the Firewall page reads beyond #401's
// answers: a syslog input's protocol among the scopes (a connection
// limit is offered only where the listener takes connections), a
// preview narrowed to some scopes, and the trial's remaining seconds in
// /api/health for every page's banner.
func TestFirewallPageAnswers(t *testing.T) {
	fe := newFirewallEnv(t)
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveInputs([]ingest.Input{
		{ID: "sys-tcp", Type: ingest.InputSyslog, Protocol: "tcp", Port: 5514, Enabled: true},
		{ID: "sys-udp", Type: ingest.InputSyslog, Port: 5515, Enabled: true},
	}); err != nil {
		t.Fatal(err)
	}
	fe.server.cfg.Store = store

	code, body := call(t, fe.admin, fe.srv, "GET", "/api/firewall", "")
	scopes := mustJSON(body["scopes"])
	if code != 200 || !strings.Contains(scopes, `"port":5514,"protocol":"tcp","scope":"input:sys-tcp"`) || !strings.Contains(scopes, `"port":5515,"scope":"input:sys-udp"`) {
		t.Errorf("scopes: %d %s", code, scopes)
	}

	// Two scopes with peers; the preview narrowed to one answers for it
	// alone, judged by the whole of the proposed rules.
	fe.rules(t, map[string]firewall.Scope{"agents": {Mode: firewall.Monitor, Allow: []firewall.Entry{{Match: "10.20.0.0/16"}}}})
	fe.direct(t, "POST", "/api/agent/v1/checkin", "203.0.113.7:5000", "{}", false, nil)
	fe.direct(t, "GET", "/", "203.0.113.8:5000", "", false, nil)
	proposed := `"scopes":{"all":{"mode":"enforce","deny":[{"match":"203.0.113.7"}]},"agents":{"mode":"monitor","allow":[{"match":"10.20.0.0/16"}]}}`
	code, body = call(t, fe.admin, fe.srv, "POST", "/api/firewall/preview", `{`+proposed+`}`)
	if all := mustJSON(body["scopes"]); code != 200 || !strings.Contains(all, `"agents"`) || !strings.Contains(all, `"ui"`) {
		t.Fatalf("preview of every scope: %d %s", code, all)
	}
	code, body = call(t, fe.admin, fe.srv, "POST", "/api/firewall/preview", `{`+proposed+`,"only":["agents"]}`)
	got := mustJSON(body["scopes"])
	if code != 200 || strings.Contains(got, `"ui"`) || !strings.Contains(got, `"agents"`) || !strings.Contains(got, `"scope":"all"`) {
		t.Errorf("preview of agents only: %d %s", code, got)
	}
	if code, body = call(t, fe.admin, fe.srv, "POST", "/api/firewall/preview", `{`+proposed+`,"only":["nope"]}`); code != 400 || !strings.Contains(body["error"].(string), "only:") {
		t.Errorf("an unknown scope in only: %d %v", code, body)
	}

	// No trial: /api/health says nothing about the firewall. A change
	// that tightens ui runs as one, and every page reads its end.
	if _, body = call(t, fe.admin, fe.srv, "GET", "/api/health", ""); body["firewall"] != nil {
		t.Errorf("health without a trial: %v", body["firewall"])
	}
	code, body = fe.adminVia(t, "PUT", "/api/firewall", `{"version":1,"scopes":{"ui":{"mode":"enforce","allow":[{"match":"10.0.0.0/8"}]}}}`, nil)
	if code != 200 {
		t.Fatalf("tighten: %d %v", code, body)
	}
	_, body = call(t, fe.admin, fe.srv, "GET", "/api/health", "")
	fw, _ := body["firewall"].(map[string]any)
	trial, _ := fw["trial"].(map[string]any)
	if left, _ := trial["remaining_s"].(float64); left < 170 || left > 180 || trial["by"] != "admin" || trial["until"] == nil {
		t.Errorf("health trial: %v", fw)
	}
}

// TestFirewallAlwaysAllowed: Everything (all) takes an allow list, the
// addresses always allowed on every listener with an allow list of its
// own. The API saves it, judges by it, warns that a name in it holds on
// the engine's listeners only, and a change that takes an entry out of
// it while ui's allow list is enforced runs as a trial.
func TestFirewallAlwaysAllowed(t *testing.T) {
	fe := newFirewallEnv(t)
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fe.server.cfg.Store = store
	code, body := fe.adminVia(t, "PUT", "/api/firewall", `{"version":0,"scopes":{"all":{"allow":[{"match":"198.51.100.7","note":"monitoring"},{"match":"vpn.example.com"}]},"ui":{"mode":"enforce","allow":[{"match":"10.0.0.0/8"}]}}}`, nil)
	if code != 200 {
		t.Fatalf("save: %d %v", code, body)
	}
	doc := body["document"].(map[string]any)
	all := doc["scopes"].(map[string]any)["all"].(map[string]any)
	if all["mode"] != "monitor" {
		t.Errorf("a first allow list on all starts in monitor: %v", all)
	}
	if w := mustJSON(body["warnings"]); !strings.Contains(w, "vpn.example.com holds on the engine's listeners only") || !strings.Contains(w, "all's allow list") {
		t.Errorf("warnings: %s", w)
	}
	if code, body = fe.adminVia(t, "POST", "/api/firewall/confirm", `{}`, nil); code != 200 {
		t.Fatalf("confirm: %d %v", code, body)
	}
	_, body = call(t, fe.admin, fe.srv, "POST", "/api/firewall/check", `{"address":"198.51.100.7","scope":"ui"}`)
	if v := body["verdict"].(map[string]any); v["action"] != "allow" || v["scope"] != "all" {
		t.Errorf("check: %v", v)
	}
	if rec := fe.direct(t, "GET", "/api/health", "198.51.100.7:5000", "", false, nil); rec.Code == 403 {
		t.Errorf("an always-allowed address refused: %d %s", rec.Code, rec.Body.String())
	}
	if rec := fe.direct(t, "GET", "/api/health", "198.51.100.8:5000", "", false, nil); rec.Code != 403 {
		t.Errorf("an address on neither list: %d", rec.Code)
	}
	// Taking it out narrows ui: a trial.
	_, cur := call(t, fe.admin, fe.srv, "GET", "/api/firewall", "")
	ver := cur["document"].(map[string]any)["version"].(float64)
	code, body = fe.adminVia(t, "PUT", "/api/firewall", fmt.Sprintf(`{"version":%d,"scopes":{"all":{"mode":"monitor"},"ui":{"mode":"enforce","allow":[{"match":"10.0.0.0/8"}]}}}`, int(ver)), nil)
	if tr, _ := body["trial"].(map[string]any); code != 200 || tr["state"] != "running" {
		t.Errorf("taking an always-allowed entry out: %d %v", code, body)
	}
}
