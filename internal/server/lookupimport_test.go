// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/lookup"
)

// TestLookupImportExport: JSON in and out, a check before a replace,
// paged rows, and cell edits against the hash the client read.
func TestLookupImportExport(t *testing.T) {
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := lookup.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Lookups = st
	})
	pat := env.account(t, "pat", auth.RolePower)
	viewer := env.login(t, "viewer", testPassword)

	// A JSON body that is the array itself, or "rows" in the request.
	req, _ := http.NewRequest("PUT", env.srv.URL+"/api/lookups/assets?description=from+json", strings.NewReader(`[{"host":"web-01","port":443},{"host":"db-01","owner":"data"}]`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Logline-Client", "test")
	res, err := pat.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 201 {
		t.Fatalf("JSON array upload: %d", res.StatusCode)
	}
	code, body := call(t, viewer, env.srv, "GET", "/api/lookups/assets", "")
	m := body["lookup"].(map[string]any)
	if code != 200 || fmt.Sprint(m["fields"]) != "[host port owner]" || m["description"] != "from json" {
		t.Fatalf("read: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/assets", `{"rows":[{"host":"x"}],"bogus":1}`); code != 400 {
		t.Errorf("an unknown request field: %d %v", code, body)
	}
	// The check says what a replace would do, and changes nothing.
	code, body = call(t, pat, env.srv, "PUT", "/api/lookups/assets?check=1", `{"csv":"host,site\nweb-01,a\n"}`)
	c := body["check"].(map[string]any)
	if code != 200 || fmt.Sprint(c["added"]) != "[site]" || fmt.Sprint(c["removed"]) != "[port owner]" || c["old_rows"] != float64(2) {
		t.Errorf("check: %d %v", code, body)
	}
	if _, body := call(t, viewer, env.srv, "GET", "/api/lookups/assets", ""); body["lookup"].(map[string]any)["rows"] != float64(2) {
		t.Error("the check replaced the lookup")
	}
	// JSON download.
	res, err = viewer.Get(env.srv.URL + "/api/lookups/assets?download=1&format=json")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.Header.Get("Content-Type") != "application/json" || !strings.Contains(string(data), `"owner": "data"`) || !strings.Contains(res.Header.Get("Content-Disposition"), "assets.json") {
		t.Errorf("json download: %q %s", res.Header, data)
	}
	// Paging.
	if code, body := call(t, viewer, env.srv, "GET", "/api/lookups/assets?offset=1&limit=1", ""); code != 200 || fmt.Sprint(body["rows"]) != "[[db-01  data]]" || body["offset"] != float64(1) {
		t.Errorf("page: %d %v", code, body)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/lookups/assets?limit=5000", ""); code != 400 {
		t.Errorf("a page too big: %d", code)
	}
	// Edits against the hash read; a stale one is a conflict.
	hash := m["hash"].(string)
	if code, _ := call(t, viewer, env.srv, "PATCH", "/api/lookups/assets", `{"hash":"`+hash+`","delete":[0]}`); code != 403 {
		t.Errorf("viewer edit: %d", code)
	}
	code, body = call(t, pat, env.srv, "PATCH", "/api/lookups/assets", `{"hash":"`+hash+`","set":[{"row":1,"field":"port","value":"5432"}],"add":[{"host":"web-02"}]}`)
	if code != 200 || body["lookup"].(map[string]any)["rows"] != float64(3) {
		t.Fatalf("edit: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PATCH", "/api/lookups/assets", `{"hash":"`+hash+`","delete":[0]}`); code != 409 || body["kind"] != "changed" {
		t.Errorf("stale edit: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PATCH", "/api/lookups/assets", `{"hash":"`+body["lookup"].(map[string]any)["hash"].(string)+`","set":[{"row":9,"field":"host","value":"x"}]}`); code != 400 {
		t.Errorf("a row that is not there: %d %v", code, body)
	}
	if _, body := call(t, viewer, env.srv, "GET", "/api/lookups/assets", ""); fmt.Sprint(body["rows"]) != "[[web-01 443 ] [db-01 5432 data] [web-02  ]]" {
		t.Errorf("after the edit: %v", body["rows"])
	}
}
