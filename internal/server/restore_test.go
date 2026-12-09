// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/dashboard"
)

// TestConfigRestore: a deleted dashboard comes back through
// POST /api/config/restore, after a dry run, and the restore is itself
// audited and committed with what it restored.
func TestConfigRestore(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	var repo *confgit.Repo
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		st, err := dashboard.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Dashboards = st
		repo, err = confgit.Open(context.Background(), confgit.Options{DataDir: c.Root, Hostname: "test"})
		if err != nil {
			t.Fatal(err)
		}
		c.ConfGit = repo
	})
	code, created := call(t, env.admin, env.srv, "POST", "/api/dashboards", sampleDashboard)
	if code != 201 {
		t.Fatalf("create: %d %v", code, created)
	}
	id := created["dashboard"].(map[string]any)["id"].(string)
	repo.Flush(context.Background())
	code, body := call(t, env.admin, env.srv, "GET", "/api/config/log?n=1", "")
	withDash := body["commits"].([]any)[0].(map[string]any)["sha"].(string)
	if code, body = call(t, env.admin, env.srv, "DELETE", "/api/dashboards/"+id, ""); code != 200 {
		t.Fatalf("delete: %d %v", code, body)
	}
	repo.Flush(context.Background())

	code, body = call(t, env.admin, env.srv, "POST", "/api/config/restore", `{"ref":"`+withDash+`","paths":["dashboards/"],"dry_run":true}`)
	if code != 200 || body["applied"] != false {
		t.Fatalf("dry run: %d %v", code, body)
	}
	changes := body["changes"].([]any)
	if len(changes) != 1 || changes[0].(map[string]any)["status"] != "A" || changes[0].(map[string]any)["path"] != "dashboards/"+id+".json" {
		t.Errorf("dry run changes: %v", changes)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/dashboards/"+id, ""); code != 404 {
		t.Errorf("the dry run restored the dashboard: %d", code)
	}

	code, body = call(t, env.admin, env.srv, "POST", "/api/config/restore", `{"ref":"`+withDash+`","paths":["dashboards/"]}`)
	if code != 200 || body["applied"] != true || body["apply_needed"] != false {
		t.Fatalf("restore: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/dashboards/"+id, ""); code != 200 || body["dashboard"].(map[string]any)["title"] != "Web traffic" {
		t.Errorf("dashboard after restore: %d %v", code, body)
	}
	repo.Flush(context.Background())
	code, body = call(t, env.admin, env.srv, "GET", "/api/config/log?n=1", "")
	top := body["commits"].([]any)[0].(map[string]any)
	if top["subject"] != "config.restore "+withDash[:7] || top["author"] != "admin" || top["request_id"] == "" || !strings.Contains(top["body"].(string), "Restored: A dashboards/"+id+".json") {
		t.Errorf("restore commit: %v", top)
	}

	if code, body = call(t, env.admin, env.srv, "POST", "/api/config/restore", `{"paths":["dashboards/"]}`); code != 400 {
		t.Errorf("restore without ref: %d %v", code, body)
	}
	if code, body = call(t, env.admin, env.srv, "POST", "/api/config/restore", `{"ref":"nope"}`); code != 400 {
		t.Errorf("restore of an unknown ref: %d %v", code, body)
	}
	viewer := env.login(t, "viewer", testPassword)
	if code, body = call(t, viewer, env.srv, "POST", "/api/config/restore", `{"ref":"`+withDash+`","dry_run":true}`); code != 403 {
		t.Errorf("viewer restores: %d %v", code, body)
	}
}
