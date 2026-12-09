// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Every API error has the one shape {"error","kind","request_id"}: the
// kind the handler named, else one from the status; the request id the
// response header carries. A path nothing answers is a JSON 404 too.
func TestErrorShape(t *testing.T) {
	env := newTest(t, nil)
	viewer := env.login(t, "viewer", testPassword)
	get := func(c *http.Client, method, path, body string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(method, env.srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Logline-Client", "test")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		json.NewDecoder(resp.Body).Decode(&m)
		return resp, m
	}
	cases := []struct {
		name   string
		client *http.Client
		method string
		path   string
		body   string
		status int
		kind   string
	}{
		{"unknown endpoint", env.admin, "GET", "/api/nope", "", 404, "not_found"},
		{"forbidden", viewer, "GET", "/api/settings", "", 403, "forbidden"},
		{"bad body", env.admin, "POST", "/api/parse", `{"query":`, 400, "invalid"},
		{"not found", env.admin, "GET", "/api/inputs/nope/tokens", "", 404, "not_found"},
		{"handler's own kind", env.admin, "POST", "/api/search", `{"query":"| nonsense"}`, 400, "plan"},
	}
	for _, c := range cases {
		resp, m := get(c.client, c.method, c.path, c.body)
		id := resp.Header.Get("X-Request-Id")
		if resp.StatusCode != c.status || m["kind"] != c.kind || m["request_id"] != id || m["error"] == "" || id == "" {
			t.Errorf("%s: %d %v (request id %q)", c.name, resp.StatusCode, m, id)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("%s: content type %q", c.name, ct)
		}
	}
	// A success carries neither.
	resp, m := get(env.admin, "GET", "/api/settings", "")
	if resp.StatusCode != 200 || m["kind"] != nil || m["request_id"] != nil {
		t.Errorf("success: %d %v", resp.StatusCode, m)
	}
}
