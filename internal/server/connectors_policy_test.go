// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestAppAddressHostsNeedAcknowledgement: an app whose connector names
// an address rather than a host name installs only with its internal
// endpoints acknowledged (#416), which the installed app keeps.
func TestAppAddressHostsNeedAcknowledgement(t *testing.T) {
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Store = ingest.NewStoreOn(st)
		sv, err := saved.OpenStore(st, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Apps = &apps.Manager{St: st, Sourcetypes: c.Store, Dashboards: dashboard.OpenStore(st), Searches: sv, Version: "1.1.0"}
		c.Vector = &VectorSettings{OutDir: t.TempDir()}
	})
	app := strings.Replace(testConnectorApp, `"hosts": ["example.com"]`, `"hosts": ["example.com", "10.20.0.5"]`, 1)
	doc := map[string]any{"document": json.RawMessage(app), "unsigned": true, "dry_run": true}
	b, _ := json.Marshal(doc) // cannot fail: plain values
	code, body := call(t, env.admin, env.srv, "POST", "/api/apps/install", string(b))
	if code != 200 || len(body["address_hosts"].([]any)) != 1 {
		t.Fatalf("dry run: %d %v", code, body)
	}
	delete(doc, "dry_run")
	b, _ = json.Marshal(doc) // cannot fail: plain values
	code, body = call(t, env.admin, env.srv, "POST", "/api/apps/install", string(b))
	if code != 400 || body["kind"] != "internal_endpoints" || !strings.Contains(body["error"].(string), "10.20.0.5") {
		t.Fatalf("without the acknowledgement: %d %v", code, body)
	}
	doc["internal_endpoints"] = true
	b, _ = json.Marshal(doc) // cannot fail: plain values
	if code, body := call(t, env.admin, env.srv, "POST", "/api/apps/install", string(b)); code != 200 {
		t.Fatalf("acknowledged: %d %v", code, body)
	}
	inst, _, err := env.server.cfg.Apps.Get("acme")
	if err != nil || !inst.Source.InternalEndpoints {
		t.Fatalf("the installed app does not keep it: %+v %v", inst.Source, err)
	}
	// An app of host names alone needs nothing.
	b, _ = json.Marshal(map[string]any{"document": json.RawMessage(testConnectorApp), "unsigned": true}) // cannot fail: plain values
	if code, body := call(t, env.admin, env.srv, "POST", "/api/apps/install", string(b)); code != 200 {
		t.Fatalf("host names: %d %v", code, body)
	}
	if inst, _, _ := env.server.cfg.Apps.Get("acme"); inst.Source.InternalEndpoints {
		t.Fatal("an upgrade without the acknowledgement keeps it")
	}
}
