// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/connector"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

const testConnectorApp = `{
  "format": 1, "name": "acme", "version": "1.0.0", "title": "Acme", "description": "Acme's audit log.", "publisher": "Tests",
  "connectors": [{
    "name": "audit", "title": "Audit log", "hosts": ["example.com"],
    "settings": [
      {"name": "domain", "title": "Domain", "type": "host", "required": true},
      {"name": "token", "title": "Token", "type": "secret", "required": true}
    ],
    "auth": {"type": "header", "name": "Authorization", "value": "Bearer {{token}}"},
    "request": {"url": "https://{{domain}}/audit", "query": {"since": "{{window.start}}", "until": "{{window.end}}"}},
    "records": {"path": "items", "time": "ts", "id": "id"},
    "event": {"sourcetype": "acme:audit", "host": "{{domain}}"}
  }]
}`

func TestConnectorInput(t *testing.T) {
	// The API: two records for the right token.
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		now := time.Now().UTC()
		io.WriteString(w, `{"items":[{"id":"a1","ts":"`+now.Add(-20*time.Minute).Format(time.RFC3339)+`","action":"login"},{"id":"a2","ts":"`+now.Add(-10*time.Minute).Format(time.RFC3339)+`","action":"logout"}]}`)
	}))
	defer api.Close()
	// Vector's HEC source for the connectors' input.
	hec := &fakeHEC{}
	hsrv := httptest.NewServer(hec)
	defer hsrv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(hsrv.URL, "http://"))
	upPort, _ := strconv.Atoi(port)

	var st state.Store
	env := newTest(t, lookupCH, func(c *Config) {
		var err error
		if st, err = state.OpenFiles(c.Root); err != nil {
			t.Fatal(err)
		}
		c.Store = ingest.NewStoreOn(st)
		if err := c.Store.AddInput(ingest.Input{ID: ConnectorsInput, Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: upPort - 20000,
			Tokens: []ingest.HECToken{{Name: connectorsToken, Enabled: true, Secret: "tok", Created: time.Now()}}}); err != nil {
			t.Fatal(err)
		}
		sv, err := saved.OpenStore(st, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Apps = &apps.Manager{St: st, Sourcetypes: c.Store, Dashboards: dashboard.OpenStore(st), Searches: sv, Version: "1.1.0"}
		c.Vector = &VectorSettings{OutDir: t.TempDir()}
	})
	// The connector reaches the API whatever host it names (example.com
	// is in httptest's certificate).
	tr := api.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, api.Listener.Addr().String())
	}
	env.server.connectorTestOptions = &connector.Options{Transport: tr}
	env.server.cfg.Apps.InUse = env.server.appInputs

	// Unsigned refused, then installed as said.
	doc := map[string]any{"document": json.RawMessage(testConnectorApp)}
	b, _ := json.Marshal(doc)
	if code, body := call(t, env.admin, env.srv, "POST", "/api/apps/install", string(b)); code != 400 || !strings.Contains(body["error"].(string), "unsigned") {
		t.Fatalf("unsigned: %d %v", code, body)
	}
	doc["unsigned"] = true
	b, _ = json.Marshal(doc)
	if code, body := call(t, env.admin, env.srv, "POST", "/api/apps/install", string(b)); code != 200 {
		t.Fatalf("install: %d %v", code, body)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/apps", "")
	if code != 200 || len(body["installed"].([]any)) != 1 {
		t.Fatalf("apps: %d %v", code, body)
	}
	// A connector input: bad settings refused, then made.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"acme-prod","type":"connector","enabled":true,"connector":"acme/audit","settings":{"domain":"evil.example.net"},"secrets":{"token":"s3cret"}}`); code != 400 {
		t.Errorf("a host outside the connector's: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/inputs", `{"id":"acme-prod","type":"connector","enabled":true,"index":"audit","connector":"acme/audit","settings":{"domain":"example.com"},"secrets":{"token":"s3cret"}}`); code != 201 {
		t.Fatalf("connector input: %d %v", code, body)
	}
	// The secret is never answered; an edit that leaves it empty keeps it.
	_, body = call(t, env.admin, env.srv, "GET", "/api/inputs", "")
	var got map[string]any
	for _, x := range body["inputs"].([]any) {
		if m := x.(map[string]any); m["id"] == "acme-prod" {
			got = m
		}
	}
	if got == nil || got["secrets"].(map[string]any)["token"] != "" || got["settings"].(map[string]any)["domain"] != "example.com" || got["sourcetype"] != "acme:audit" {
		t.Fatalf("listed: %v", got)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/inputs/acme-prod", `{"type":"connector","enabled":true,"index":"audit","connector":"acme/audit","settings":{"domain":"example.com"},"secrets":{"token":""}}`); code != 200 {
		t.Fatalf("edit: %d %v", code, body)
	}
	in, _ := env.server.cfg.Store.Input("acme-prod")
	if in.Secrets["token"] != "s3cret" {
		t.Errorf("the edit lost the secret")
	}

	// Run it.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env.server.reconcileConnectors(ctx)
	waitUntil(t, func() bool { return len(hec.list()) >= 2 })
	ev := hec.list()[0]
	fields, _ := ev["fields"].(map[string]any)
	if ev["sourcetype"] != "acme:audit" || ev["index"] != "audit" || ev["host"] != "example.com" || fields["connector"] != "acme-prod" || !strings.Contains(ev["event"].(string), `"action":"login"`) {
		t.Errorf("event: %v", ev)
	}
	waitUntil(t, func() bool {
		x, ok := env.server.ConnectorStatuses()["acme-prod"]
		return ok && x.State == "waiting" && x.Events == 2
	})
	var cp connector.Checkpoint
	if err := state.Get(st, checkpointDoc("acme-prod"), &cp); err != nil || cp.Committed.IsZero() {
		t.Errorf("checkpoint: %+v %v", cp, err)
	}
	// The app cannot go while the input uses it.
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/apps/acme", ""); code != 409 {
		t.Errorf("remove in use: %d", code)
	}
	// Disabled: the runner stops.
	in.Enabled = false
	env.server.cfg.Store.UpdateInput(*in)
	env.server.reconcileConnectors(ctx)
	if n := len(env.server.connectors().runs); n != 0 {
		t.Errorf("%d runners after disabling", n)
	}
}
