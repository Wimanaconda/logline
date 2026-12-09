// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/vector"
)

// The Files page previews what a glob matches on the host; the Journal
// page lists the units to pick from. Both need inputs.write.
func TestInputHostLookups(t *testing.T) {
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{OutDir: filepath.Join(c.Store.Dir, "vector"), Find: func() (*vector.Runner, error) { return nil, errors.New("no vector here") }}
	})
	dir := t.TempDir()
	for _, n := range []string{"a.log", "b.log", "c.txt"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	q := url.QueryEscape(filepath.Join(dir, "*.log"))
	code, body := call(t, env.admin, env.srv, "GET", "/api/inputs/glob?path="+q, "")
	if code != 200 {
		t.Fatalf("glob: %d %v", code, body)
	}
	if m, _ := body["matches"].([]any); len(m) != 2 || body["count"] != float64(2) || body["truncated"] != false {
		t.Errorf("glob matches: %v", body)
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/inputs/glob?path=relative/*.log", ""); code != 400 {
		t.Errorf("relative glob: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/inputs/glob", ""); code != 400 {
		t.Errorf("no path: %d", code)
	}

	old := listUnits
	t.Cleanup(func() { listUnits = old })
	listUnits = func(context.Context) ([]string, error) { return []string{"nginx.service", "sshd.service"}, nil }
	code, body = call(t, env.admin, env.srv, "GET", "/api/inputs/units", "")
	if u, _ := body["units"].([]any); code != 200 || len(u) != 2 || u[0] != "nginx.service" {
		t.Errorf("units: %d %v", code, body)
	}
	listUnits = func(context.Context) ([]string, error) { return nil, errors.New("no systemd") }
	code, body = call(t, env.admin, env.srv, "GET", "/api/inputs/units", "")
	if u, _ := body["units"].([]any); code != 200 || len(u) != 0 || body["error"] == nil {
		t.Errorf("units without systemd: %d %v", code, body)
	}

	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/inputs/units", ""); code != 403 {
		t.Errorf("viewer units: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/inputs/glob?path="+q, ""); code != 403 {
		t.Errorf("viewer glob: %d", code)
	}
}
