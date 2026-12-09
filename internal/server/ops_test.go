// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/ops"
)

// TestOpsAPI: the steps need services.control; a field that is wrong is
// refused before the helper is asked, in the words the helper would use;
// without the helper the page hears so; with it, a step starts as a job
// whose output and end the page reads, and the start is audited.
func TestOpsAPI(t *testing.T) {
	root, err := os.MkdirTemp("", "ll")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) { c.Root = root })
	viewer := env.login(t, "viewer", testPassword)

	if code, _ := call(t, viewer, env.srv, "GET", "/api/ops", ""); code != 403 {
		t.Fatalf("a viewer lists the steps: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "POST", "/api/ops", `{"op":"backup"}`); code != 403 {
		t.Fatalf("a viewer starts a backup: %d", code)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/ops", "")
	if code != 200 || body["available"] != false || !strings.Contains(body["error"].(string), "root helper is not running") {
		t.Fatalf("without the helper: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/ops", `{"op":"backup"}`); code != 503 {
		t.Fatalf("a backup without the helper: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/ops", `{"op":"rm -rf"}`); code != 404 {
		t.Fatalf("an unknown step: %d", code)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/ops", `{"op":"restore","params":{"name":"logline-20261116T030000Z","confirm":"yes"}}`)
	if code != 400 || !strings.Contains(body["error"].(string), "type the backup's name") {
		t.Fatalf("a restore without the name typed: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/ops/..%2f..%2fetc", ""); code != 404 {
		t.Fatalf("a path as a job: %d", code)
	}

	// The helper, with a runner whose jobs end at once.
	p := install.Paths{Root: root}
	runner := &ops.Runner{Paths: p, Launch: func(id, dir string) (string, error) {
		if err := os.WriteFile(filepath.Join(dir, "output.log"), []byte("files and events, a complete copy\n"), 0o600); err != nil {
			return "", err
		}
		return "", os.WriteFile(filepath.Join(dir, "result.json"), []byte(`{"ended":"`+time.Now().UTC().Format(time.RFC3339)+`","exit":0,"ok":true}`), 0o600)
	}}
	install.RegisterHelperAction(ops.HelperAction, 0, ops.HelperFunc(runner))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = install.ServeHelper(ctx, p.HelperSocket(), logx.Discard()) }()
	hc := install.HelperClient{SocketPath: p.HelperSocket()}
	deadline := time.Now().Add(5 * time.Second)
	for hc.Ping(context.Background()) != nil {
		if time.Now().After(deadline) {
			t.Skip("the helper socket did not come up here")
		}
		time.Sleep(20 * time.Millisecond)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/ops", `{"op":"backup","params":{"files_only":"true"}}`)
	if code != 202 || body["command"] != "logline backup --no-clickhouse" || body["actor"] != "admin" {
		t.Fatalf("start: %d %v", code, body)
	}
	id := body["id"].(string)
	code, body = call(t, env.admin, env.srv, "GET", "/api/ops/"+id, "")
	if code != 200 || body["state"] != "done" || body["output"] != "files and events, a complete copy\n" {
		t.Fatalf("status: %d %v", code, body)
	}
	if body["args"] != nil {
		t.Errorf("the arguments are answered: %v", body["args"])
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/ops", "")
	if jobs, _ := body["jobs"].([]any); code != 200 || body["available"] != true || len(jobs) != 1 {
		t.Fatalf("list: %d %v", code, body)
	}
	// The restore waits for its dry run; the helper's refusal is a 409.
	code, body = call(t, env.admin, env.srv, "POST", "/api/ops", `{"op":"restore","params":{"name":"logline-20261116T030000Z","confirm":"logline-20261116T030000Z"}}`)
	if code != 409 || !strings.Contains(body["error"].(string), "run the dry run") {
		t.Fatalf("restore without a dry run: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/ops/20261116T030000Z-abcdef", ""); code != 404 {
		t.Fatalf("a job that is not there: %d", code)
	}
	data, _ := os.ReadFile(auth.AuditPath(env.dir))
	if !strings.Contains(string(data), `"event":"ops.start","actor":"admin"`) || !strings.Contains(string(data), `"target":"backup"`) {
		t.Errorf("audit:\n%s", data)
	}
}
