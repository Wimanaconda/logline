// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/lookup"
)

// lookupCH answers every ClickHouse request with one row, enough for the
// syncer's statements to pass.
func lookupCH(w http.ResponseWriter, r *http.Request) {
	io.ReadAll(r.Body) // cannot fail: the request body of the test server's client
	io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.8\"]\n")
}

// TestLookups: anyone who can search lists and reads lookups; lookups.write
// uploads, replaces, describes and deletes them; bad CSVs and names are
// refused.
func TestLookups(t *testing.T) {
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := lookup.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Lookups = st
	})
	viewer := env.login(t, "viewer", testPassword)
	pat := env.account(t, "pat", auth.RolePower)

	code, body := call(t, viewer, env.srv, "GET", "/api/lookups", "")
	if code != 200 || len(body["lookups"].([]any)) != 0 {
		t.Fatalf("empty list: %d %v", code, body)
	}
	csv := `{"csv":"host,team\nweb-01,platform\ndb-01,data\n","description":"who runs what"}`
	if code, body := call(t, viewer, env.srv, "PUT", "/api/lookups/hosts", csv); code != 403 {
		t.Errorf("viewer upload: %d %v", code, body)
	}
	code, body = call(t, pat, env.srv, "PUT", "/api/lookups/Hosts.csv", csv)
	if code != 201 {
		t.Fatalf("upload: %d %v", code, body)
	}
	m := body["lookup"].(map[string]any)
	if m["name"] != "hosts" || m["rows"] != float64(2) || m["description"] != "who runs what" || m["updated_by"] != "pat" {
		t.Errorf("uploaded: %v", m)
	}
	code, body = call(t, viewer, env.srv, "GET", "/api/lookups/hosts", "")
	if code != 200 || len(body["rows"].([]any)) != 2 || body["preview"] != false {
		t.Fatalf("read: %d %v", code, body)
	}
	if fields := body["lookup"].(map[string]any)["fields"].([]any); len(fields) != 2 || fields[1] != "team" {
		t.Errorf("fields: %v", fields)
	}
	res, err := viewer.Get(env.srv.URL + "/api/lookups/hosts?download=1")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/csv") || string(data) != "host,team\nweb-01,platform\ndb-01,data\n" {
		t.Errorf("download: %d %q %q", res.StatusCode, res.Header.Get("Content-Type"), data)
	}
	// A replace keeps the description; a description alone changes nothing else.
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/hosts", `{"csv":"host,team,tier\nweb-01,platform,prod\n"}`); code != 200 || body["lookup"].(map[string]any)["description"] != "who runs what" || body["lookup"].(map[string]any)["rows"] != float64(1) {
		t.Errorf("replace: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/hosts", `{"description":"the hosts"}`); code != 200 || body["lookup"].(map[string]any)["description"] != "the hosts" || body["lookup"].(map[string]any)["rows"] != float64(1) {
		t.Errorf("describe: %d %v", code, body)
	}
	for _, bad := range []struct{ path, body string }{
		{"/api/lookups/bad%20name", csv},
		{"/api/lookups/x", `{"csv":"a,b\n1,2,3\n"}`},
		{"/api/lookups/x", `{"csv":"a b\n1\n"}`},
		{"/api/lookups/x", `{"csv":""}`},
	} {
		if code, body := call(t, pat, env.srv, "PUT", bad.path, bad.body); code != 400 || body["kind"] != "invalid" {
			t.Errorf("%s %s: %d %v", bad.path, bad.body, code, body)
		}
	}
	if code, _ := call(t, viewer, env.srv, "DELETE", "/api/lookups/hosts", ""); code != 403 {
		t.Errorf("viewer delete: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "DELETE", "/api/lookups/hosts", ""); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "DELETE", "/api/lookups/hosts", ""); code != 404 {
		t.Errorf("second delete: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/lookups/hosts", ""); code != 404 {
		t.Errorf("read after delete: %d", code)
	}
}
