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

// TestConfigHistory: a dashboard created through the API is committed
// with the account as author and the request id in the message, the
// log and diff endpoints show it, and they are for config.history only.
func TestConfigHistory(t *testing.T) {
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
	code, body := call(t, env.admin, env.srv, "GET", "/api/config/log", "")
	if code != 200 || len(body["commits"].([]any)) != 1 {
		t.Fatalf("log before any change: %d %v", code, body)
	}
	code, created := call(t, env.admin, env.srv, "POST", "/api/dashboards", sampleDashboard)
	if code != 201 {
		t.Fatalf("create dashboard: %d %v", code, created)
	}
	id := created["dashboard"].(map[string]any)["id"].(string)
	// The commit is the worker's; the test flushes in its place.
	if err := repo.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/config/log?path=dashboards/", "")
	commits := body["commits"].([]any)
	if code != 200 || len(commits) != 1 {
		t.Fatalf("log: %d %v", code, body)
	}
	top := commits[0].(map[string]any)
	if top["subject"] != "dashboard.create "+id || top["author"] != "admin" || top["via"] != "session" || top["request_id"] == "" {
		t.Errorf("commit: %v", top)
	}
	files := top["files"].([]any)
	if len(files) != 1 || files[0].(map[string]any)["path"] != "dashboards/"+id+".json" || files[0].(map[string]any)["status"] != "A" {
		t.Errorf("files: %v", files)
	}
	if st := body["status"].(map[string]any); st["ok"] != true {
		t.Errorf("status: %v", st)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/config/diff?from="+top["sha"].(string), "")
	if code != 200 || !strings.Contains(body["diff"].(string), `+  "title": "Web traffic"`) || strings.Contains(body["diff"].(string), "updated_by") {
		t.Errorf("diff: %d %v", code, body)
	}
	if code, body = call(t, env.admin, env.srv, "GET", "/api/config/diff", ""); code != 400 {
		t.Errorf("diff without from: %d %v", code, body)
	}
	if code, body = call(t, env.admin, env.srv, "GET", "/api/config/diff?from=nope", ""); code != 400 {
		t.Errorf("diff of an unknown commit: %d %v", code, body)
	}
	if code, body = call(t, env.admin, env.srv, "GET", "/api/config/log?path=../etc", ""); code != 400 {
		t.Errorf("log with a bad path: %d %v", code, body)
	}
	viewer := env.login(t, "viewer", testPassword)
	if code, body = call(t, viewer, env.srv, "GET", "/api/config/log", ""); code != 403 {
		t.Errorf("viewer reads the log: %d %v", code, body)
	}
	if code, body = call(t, viewer, env.srv, "GET", "/api/config/diff?from=HEAD", ""); code != 403 {
		t.Errorf("viewer reads a diff: %d %v", code, body)
	}

	// A change that exports nothing new (a password reset) leaves no
	// commit behind.
	if code, body = call(t, env.admin, env.srv, "POST", "/api/users/viewer/password", "{}"); code != 200 {
		t.Fatalf("reset: %d %v", code, body)
	}
	repo.Flush(context.Background())
	code, body = call(t, env.admin, env.srv, "GET", "/api/config/log", "")
	if code != 200 || len(body["commits"].([]any)) != 2 {
		t.Errorf("a password reset made a commit: %v", body["commits"])
	}

	// Without a repository the endpoints say so.
	off := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	})
	if code, body = call(t, off.admin, off.srv, "GET", "/api/config/log", ""); code != 404 {
		t.Errorf("log with the history off: %d %v", code, body)
	}
}
