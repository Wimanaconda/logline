// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"testing"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// The Settings pages read the engine's running configuration; only an
// account with settings.write sees it.
func TestSettingsReadByAdminOnly(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		c.Vector = &VectorSettings{OutDir: "/tmp/v", Render: ingest.RenderOptions{ConfigDir: "/etc/vector", APIAddress: "127.0.0.1:8686"}}
	})
	code, body := call(t, env.admin, env.srv, "GET", "/api/settings", "")
	if code != 200 {
		t.Fatalf("admin: %d %v", code, body)
	}
	a, _ := body["auth"].(map[string]any)
	if a["max_failures"] != float64(5) || a["min_password_length"] != float64(12) || a["session_ttl_s"] != float64(12*3600) {
		t.Errorf("auth policy: %v", a)
	}
	l, _ := body["limits"].(map[string]any)
	if l["max_events"] != float64(10000) || l["jobs_per_user"] == nil || l["search"] == nil {
		t.Errorf("limits: %v", l)
	}
	v, _ := body["vector"].(map[string]any)
	if v["config_dir"] != "/etc/vector" || v["metrics"] != ingest.DefaultMetricsAddress || v["api"] != "127.0.0.1:8686" {
		t.Errorf("vector: %v", v)
	}
	e, _ := body["engine"].(map[string]any)
	if e["version"] != "test" {
		t.Errorf("engine: %v", e)
	}

	viewer := env.login(t, "viewer", testPassword)
	if code, body := call(t, viewer, env.srv, "GET", "/api/settings", ""); code != 403 {
		t.Errorf("viewer: %d %v", code, body)
	}
}

// TestPutLimits: the overrides are checked before the helper is asked;
// with no helper the answer says so (D135-2). The helper's own write and
// the tune it runs are TestRehearsalTune's and the lab's.
func TestPutLimits(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) { c.Root = t.TempDir() })
	code, body := call(t, env.admin, env.srv, "GET", "/api/settings", "")
	l, _ := body["limits"].(map[string]any)
	if vars, _ := l["variables"].([]any); code != 200 || len(vars) != 16 || l["overrides"] == nil {
		t.Fatalf("settings: %d %v", code, l)
	}
	for _, bad := range []string{`{}`, `{"overrides":{"LOGLINE_CH_PASSWORD":"x"}}`, `{"overrides":{"LOGLINE_SEARCH_CONCURRENCY":"0"}}`, `{"overrides":{"LOGLINE_SEARCH_CONCURRENCY":"many"}}`} {
		if code, body := call(t, env.admin, env.srv, "PUT", "/api/settings/limits", bad); code != 400 {
			t.Errorf("%s: %d %v", bad, code, body)
		}
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/settings/limits", `{"overrides":{"LOGLINE_SEARCH_CONCURRENCY":"5"}}`); code != 503 {
		t.Errorf("no helper: %d %v", code, body)
	}
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "PUT", "/api/settings/limits", `{"overrides":{"LOGLINE_SEARCH_CONCURRENCY":"5"}}`); code != 403 {
		t.Errorf("viewer: %d", code)
	}
}
