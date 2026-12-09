// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestMacros: macros are written with macros.write, read by everyone who
// searches, expanded in every search before parsing, named in the
// audit, checked when a saved search is saved, and kept from deletion
// while in use (D131-6).
func TestMacros(t *testing.T) {
	var mu sync.Mutex
	var sqls []string
	var ms *macro.Store
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		mu.Lock()
		sqls = append(sqls, string(q))
		mu.Unlock()
		if strings.Contains(string(q), "version()") {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		io.WriteString(w, "[\"count\"]\n[\"UInt64\"]\n[\"3\"]\n")
	}, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		ms = macro.OpenStore(st)
		c.Macros = ms
		ss, err := saved.Open(c.Root, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Saved = ss
	})
	spl.SetMacroExpander(ms.Expand)
	t.Cleanup(func() { spl.SetMacroExpander(nil) })
	viewer := env.login(t, "viewer", testPassword)

	if code, body := call(t, viewer, env.srv, "PUT", "/api/macros/web", `{"name":"web","definition":"index=web"}`); code != 403 {
		t.Errorf("readonly writes a macro: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/macros/web", `{"name":"web","definition":"index=web sourcetype=nginx:access","description":"the web logs"}`); code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/macros/errors_for(1)", `{"name":"errors_for","args":["min"],"definition":"`+"`web`"+` status>=$min$"}`); code != 201 {
		t.Fatalf("create with an argument: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/macros/other", `{"name":"web","definition":"index=x"}`); code != 400 || !strings.Contains(body["error"].(string), "path names other") {
		t.Errorf("a path that is not the macro: %d %v", code, body)
	}
	code, body := call(t, viewer, env.srv, "GET", "/api/macros", "")
	if list, _ := body["macros"].([]any); code != 200 || len(list) != 2 || list[0].(map[string]any)["id"] != "errors_for(1)" {
		t.Errorf("list: %d %v", code, body)
	}
	code, body = call(t, viewer, env.srv, "POST", "/api/macros/expand", "{\"query\":\"`errors_for(500)` | stats count\"}")
	if code != 200 || body["expanded"] != "index=web sourcetype=nginx:access status>=500 | stats count" || body["changed"] != true {
		t.Errorf("expand: %d %v", code, body)
	}

	// A search through a macro runs the expanded query; the audit keeps
	// both.
	code, body = call(t, viewer, env.srv, "POST", "/api/search", "{\"query\":\"`errors_for(500)` | stats count\",\"earliest\":\"-1h\"}")
	if code != 200 {
		t.Fatalf("search: %d %v", code, body)
	}
	mu.Lock()
	last := sqls[len(sqls)-1]
	mu.Unlock()
	if !strings.Contains(last, "'nginx:access'") || !strings.Contains(last, "500") {
		t.Errorf("the SQL does not carry the macro: %s", last)
	}
	lines := auditLines(t, env.dir, "search")
	if l := lines[len(lines)-1]; l.Details["query"] != "`errors_for(500)` | stats count" || !strings.HasPrefix(l.Details["expanded"].(string), "index=web sourcetype=nginx:access") {
		t.Errorf("search audit: %+v", l.Details)
	}
	code, body = call(t, viewer, env.srv, "POST", "/api/search", "{\"query\":\"`nope` | stats count\"}")
	if code != 400 || body["kind"] != "macro" || !strings.Contains(body["error"].(string), "unknown macro `nope`") {
		t.Errorf("an unknown macro: %d %v", code, body)
	}

	// A saved search is checked against the macros when it is saved.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved", "{\"title\":\"Bad\",\"query\":\"`nope`\"}"); code != 400 || !strings.Contains(body["error"].(string), "unknown macro") {
		t.Errorf("saving with an unknown macro: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/saved", "{\"title\":\"Web errors\",\"query\":\"`errors_for(500)` | stats count\"}"); code != 201 {
		t.Fatalf("saving with a macro: %d %v", code, body)
	}
	// In use: deleting needs force, and names the user.
	code, body = call(t, env.admin, env.srv, "DELETE", "/api/macros/errors_for(1)", "")
	if code != 409 || body["kind"] != "in_use" || !strings.Contains(body["error"].(string), "saved search web-errors") {
		t.Errorf("delete in use: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/macros/errors_for(1)?force=1", ""); code != 204 {
		t.Errorf("forced delete: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/macros/errors_for(1)", ""); code != 404 {
		t.Errorf("delete twice: %d", code)
	}
	if got := auditLines(t, env.dir, "macro.create"); len(got) != 2 {
		t.Errorf("macro.create audit: %d lines", len(got))
	}
}
