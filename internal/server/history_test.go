// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"testing"

	"github.com/Wimanaconda/logline/internal/history"
)

// A search that asks for it lands in the caller's history, once per
// query and range; nobody sees anyone else's, and entries can go.
func TestSearchHistory(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"sourcetype\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"nginx:access\",\"5\"]\n")
	}, func(c *Config) {
		h, err := history.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		c.History = h
	})
	run := func(c *http.Client, q string, hist bool) {
		t.Helper()
		body := `{"query":"` + q + `","earliest":"-1h"`
		if hist {
			body += `,"history":true`
		}
		if code, out := call(t, c, env.srv, "POST", "/api/search", body+"}"); code != 200 {
			t.Fatalf("search: %d %v", code, out)
		}
	}
	run(env.admin, "index=web | stats count by sourcetype", true)
	run(env.admin, "index=web | stats count by sourcetype", true)
	run(env.admin, "index=auth", true)
	run(env.admin, "index=quiet", false) // a dashboard panel or a script: not kept
	code, body := call(t, env.admin, env.srv, "GET", "/api/history", "")
	if code != 200 {
		t.Fatalf("history: %d %v", code, body)
	}
	list := body["history"].([]any)
	if len(list) != 2 {
		t.Fatalf("entries: %v", list)
	}
	first, second := list[0].(map[string]any), list[1].(map[string]any)
	if first["query"] != "index=auth" || first["runs"] != float64(1) || first["count"] != float64(1) || first["latest"] != "now" {
		t.Errorf("first: %v", first)
	}
	if second["query"] != "index=web | stats count by sourcetype" || second["runs"] != float64(2) || second["earliest"] != "-1h" {
		t.Errorf("second: %v", second)
	}
	// Another account has its own, empty, history.
	viewer := env.login(t, "viewer", testPassword)
	if code, body := call(t, viewer, env.srv, "GET", "/api/history", ""); code != 200 || len(body["history"].([]any)) != 0 {
		t.Errorf("viewer history: %d %v", code, body)
	}
	if code, _ := call(t, viewer, env.srv, "DELETE", "/api/history/"+first["id"].(string), ""); code != 404 {
		t.Errorf("viewer deleting admin's entry: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/history/"+first["id"].(string), ""); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if _, body := call(t, env.admin, env.srv, "GET", "/api/history", ""); len(body["history"].([]any)) != 1 {
		t.Errorf("after delete: %v", body)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/history", ""); code != 200 {
		t.Errorf("clear: %d", code)
	}
	if _, body := call(t, env.admin, env.srv, "GET", "/api/history", ""); len(body["history"].([]any)) != 0 {
		t.Errorf("after clear: %v", body)
	}
}
