// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/confgit"
)

// TestConfigRemote: the mirror is set, shown and removed through
// /api/config/remote, pushed on set, and the viewer cannot touch it.
func TestConfigRemote(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	}, func(c *Config) {
		repo, err := confgit.Open(context.Background(), confgit.Options{DataDir: c.Root, Hostname: "test"})
		if err != nil {
			t.Fatal(err)
		}
		c.ConfGit = repo
	})
	mirror := filepath.ToSlash(filepath.Join(t.TempDir(), "mirror.git"))
	if out, err := exec.Command("git", "init", "--bare", "--quiet", "--initial-branch=main", mirror).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}

	code, body := call(t, env.admin, env.srv, "GET", "/api/config/remote", "")
	if code != 200 || body["url"] != nil {
		t.Fatalf("remote before set: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "PUT", "/api/config/remote", `{"url":"`+mirror+`"}`)
	if code != 200 || body["url"] != mirror || body["error"] != nil || body["pushed"] == nil || !strings.HasPrefix(body["public_key"].(string), "ssh-ed25519 ") {
		t.Fatalf("set: %d %v", code, body)
	}
	out, err := exec.Command("git", "--git-dir="+mirror, "rev-parse", "refs/heads/main").Output()
	if err != nil || strings.TrimSpace(string(out)) != body["pushed"] {
		t.Errorf("mirror head %q %v, pushed %v", out, err, body["pushed"])
	}
	for _, bad := range []string{`{"url":"https://example.com/x.git"}`, `{"url":""}`, `{"url":"relative"}`} {
		if code, body = call(t, env.admin, env.srv, "PUT", "/api/config/remote", bad); code != 400 {
			t.Errorf("set %s: %d %v", bad, code, body)
		}
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/config/remote", "")
	if code != 200 || body["url"] != mirror {
		t.Errorf("show: %d %v", code, body)
	}
	viewer := env.login(t, "viewer", testPassword)
	if code, body = call(t, viewer, env.srv, "DELETE", "/api/config/remote", ""); code != 403 {
		t.Errorf("viewer removes: %d %v", code, body)
	}
	if code, body = call(t, env.admin, env.srv, "DELETE", "/api/config/remote", ""); code != 200 || body["url"] != nil || body["public_key"] == nil {
		t.Errorf("remove: %d %v", code, body)
	}
	events, _ := os.ReadFile(auth.AuditPath(env.dir))
	if !strings.Contains(string(events), "config.remote.update") || !strings.Contains(string(events), "config.remote.delete") {
		t.Errorf("audit: %s", events)
	}
}
