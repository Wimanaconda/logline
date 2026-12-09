// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/install"
)

// TestNoLicenseNeeded: Logline is open source since 1.9.0. With no
// license file anywhere, the endpoints that were refused in limited
// mode answer, the license status every answer carried says no license
// is needed, and the Health report has no license check.
func TestNoLicenseNeeded(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"count\"]\n[\"UInt64\"]\n[3]\n")
	})
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/search", `{"query":"index=web | stats count"}`},
		{"POST", "/api/v1/jobs", `{"query":"index=web | stats count"}`},
		{"GET", "/api/fields?query=index%3Dweb", ""},
		{"GET", "/api/datasources", ""},
		{"GET", "/api/dashboards", ""},
	} {
		if code, out := call(t, env.admin, env.srv, c.method, c.path, c.body); code == http.StatusForbidden || out["kind"] == "unlicensed" {
			t.Errorf("%s %s: %d %v", c.method, c.path, code, out)
		}
	}
	code, health := call(t, env.admin, env.srv, "GET", "/api/health", "")
	if lic, _ := health["license"].(map[string]any); code != 200 || lic["mode"] != "licensed" || lic["required"] != false || lic["license"] != "Apache-2.0" || lic["summary"] == "" {
		t.Fatalf("health: %d %v", code, health)
	}
	_, settings := call(t, env.admin, env.srv, "GET", "/api/settings", "")
	engine, _ := settings["engine"].(map[string]any)
	if st, _ := engine["license"].(map[string]any); st["mode"] != "licensed" || st["required"] != false {
		t.Fatalf("settings: %v", engine["license"])
	}
	_, report := call(t, env.admin, env.srv, "GET", "/api/health/report", "")
	for _, c := range report["checks"].([]any) {
		if name := c.(map[string]any)["name"]; name == "license" || name == "license agreement" {
			t.Errorf("the report still has a %v check: %v", name, c)
		}
	}
}

// deprecatedCall is call, also returning the deprecation headers.
func deprecatedCall(t *testing.T, c *http.Client, srv string, method, path, body string) (int, map[string]any, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, srv+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ClientHeader, "web")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header
}

// TestLicenseEndpointShims: the License page's and the agreement page's
// endpoints stay until 2.0 with the capability they had. Each answers
// 200 with its old top-level fields holding "nothing to do", marks itself
// deprecated, and changes nothing: no license file, no lease, no
// acceptance record is written, whatever is sent.
func TestLicenseEndpointShims(t *testing.T) {
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, nil, func(c *Config) { c.Store = store })
	viewer := env.login(t, "viewer", testPassword)
	license := "-----BEGIN LOGLINE LICENSE-----\nx.y\n-----END LOGLINE LICENSE-----\n"
	for _, c := range []struct {
		method, path, body string
		fields             []string
		viewerOK           bool
	}{
		{"GET", "/api/license/agreement", "", []string{"title", "version", "url", "accepted", "current", "recordable"}, true},
		{"POST", "/api/license/agreement", `{"version":"3.0","accept":true}`, []string{"title", "version", "accepted", "current"}, false},
		{"GET", "/api/license/beacon", "", []string{"license", "host", "version", "mode", "events_24h", "bytes_24h"}, false},
		{"PUT", "/api/license", mustJSON(map[string]string{"license": license}), []string{"ok", "message", "status"}, false},
		{"PUT", "/api/license/lease", mustJSON(map[string]string{"lease": "garbage"}), []string{"ok", "message", "status"}, false},
		{"POST", "/api/license/check-in", "{}", []string{"ok", "message", "checkin", "status"}, false},
	} {
		code, out, h := deprecatedCall(t, env.admin, env.srv.URL, c.method, c.path, c.body)
		if code != 200 || out["required"] != false {
			t.Errorf("%s %s: %d %v", c.method, c.path, code, out)
		}
		if h.Get("Deprecation") != "true" || h.Get("Link") != `<https://logline.cloud/docs/licensing>; rel="deprecation"` {
			t.Errorf("%s %s: headers %v", c.method, c.path, h)
		}
		for _, f := range c.fields {
			if _, ok := out[f]; !ok {
				t.Errorf("%s %s lacks %q: %v", c.method, c.path, f, out)
			}
		}
		if msg, ok := out["message"].(string); ok && msg != install.NoLicenseNote {
			t.Errorf("%s %s: message %q", c.method, c.path, msg)
		}
		if st, ok := out["status"].(map[string]any); ok && (st["mode"] != "licensed" || st["required"] != false) {
			t.Errorf("%s %s: status %v", c.method, c.path, st)
		}
		if vc, _, _ := deprecatedCall(t, viewer, env.srv.URL, c.method, c.path, c.body); (vc == 200) != c.viewerOK {
			t.Errorf("%s %s as a viewer: %d", c.method, c.path, vc)
		}
	}
	_, ag, _ := deprecatedCall(t, env.admin, env.srv.URL, "GET", "/api/license/agreement?text=1", "")
	if ag["accepted"] != true || ag["current"] != true || ag["text"] != logline.License || !strings.Contains(logline.License, "Apache License") {
		t.Fatalf("agreement with the text: accepted %v current %v, %d characters", ag["accepted"], ag["current"], len(ag["text"].(string)))
	}
	_, beacon, _ := deprecatedCall(t, env.admin, env.srv.URL, "GET", "/api/license/beacon", "")
	if beacon["mode"] != "licensed" || beacon["license"] != "" || beacon["host"] != "" || beacon["beacon"] != nil {
		t.Fatalf("beacon: %v", beacon)
	}
	for _, f := range []string{env.server.paths().License(), filepath.Join(store.Dir, "license-acceptance.json"), filepath.Join(store.Dir, "logline.license")} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("a shim wrote %s", f)
		}
	}
	for _, e := range []string{"license.install", "license.lease", "license.checkin", "license.accept"} {
		if lines := auditLines(t, env.dir, e); len(lines) != 0 {
			t.Errorf("%s audited: %v", e, lines)
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v) // cannot fail: the tests pass maps of strings
	return string(b)
}
