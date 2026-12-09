// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestEgressPolicyAPI: the address policy is saved with the setting,
// kept by a save without it, refused when it does not read; the
// destinations list answers the policy's verdict per destination.
func TestEgressPolicyAPI(t *testing.T) {
	m := &egress.Manager{Getenv: func(string) string { return "" }}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		store := egress.OpenStore(st, secrets.Generate())
		if err := m.Use(store); err != nil {
			t.Fatal(err)
		}
		// The release server on the cloud metadata address: refused for
		// every purpose.
		c.Egress, c.EgressManager, c.ReleaseServer = store, m, "https://169.254.169.254/api/releases"
	})
	put := func(body map[string]any) (int, map[string]any) {
		b, _ := json.Marshal(body) // cannot fail: plain values
		return call(t, env.admin, env.srv, "PUT", "/api/egress", string(b))
	}
	code, body := put(map[string]any{"mode": "off", "version": "", "policy": map[string]any{"private": "enforce", "internal": []map[string]string{{"match": "chat.corp.example", "note": "Mattermost"}}}})
	if code != 200 {
		t.Fatalf("save: %d %v", code, body)
	}
	pol := body["egress"].(map[string]any)["policy"].(map[string]any)
	if pol["private"] != egress.PrivateEnforce || len(pol["internal"].([]any)) != 1 || body["private_modes"] == nil {
		t.Fatalf("policy: %v", body)
	}
	v := body["egress"].(map[string]any)["version"].(string)
	if code, body := put(map[string]any{"mode": "off", "version": v}); code != 200 || body["egress"].(map[string]any)["policy"].(map[string]any)["private"] != egress.PrivateEnforce {
		t.Fatalf("a save without the policy keeps it: %d %v", code, body)
	} else {
		v = body["egress"].(map[string]any)["version"].(string)
	}
	if code, body := put(map[string]any{"mode": "off", "version": v, "policy": map[string]any{"private": "deny"}}); code != 400 {
		t.Fatalf("a bad mode: %d %v", code, body)
	}
	if m.Settings().Policy.PrivateMode() != egress.PrivateEnforce {
		t.Fatalf("the manager did not take the policy: %+v", m.Settings().Policy)
	}

	code, body = call(t, env.admin, env.srv, "GET", "/api/egress/destinations", "")
	if code != 200 || body["private_mode"] != egress.PrivateEnforce {
		t.Fatalf("destinations: %d %v", code, body)
	}
	found := false
	for _, d := range body["destinations"].([]any) {
		dm := d.(map[string]any)
		if dm["feature"] != "Upgrade" {
			continue
		}
		found = true
		p, _ := dm["policy"].(map[string]any)
		if p == nil || p["result"] != "refused" || p["rule"] != egress.RuleMetadata || !strings.Contains(p["reason"].(string), "cloud metadata") {
			t.Fatalf("the release server's verdict: %v", dm)
		}
	}
	if !found {
		t.Fatalf("no release row: %v", body["destinations"])
	}
	audit := readAll(t, env.dir, "audit")
	if !strings.Contains(audit, `"policy"`) || !strings.Contains(audit, "chat.corp.example") {
		t.Fatalf("audit: %s", audit)
	}
}
