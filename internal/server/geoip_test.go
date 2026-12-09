// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/geoip/geoiptest"
	"github.com/Wimanaconda/logline/internal/state"
)

func newGeoIPEnv(t *testing.T, chHandler http.HandlerFunc, configure ...func(*Config)) *testEnv {
	t.Helper()
	return newTest(t, chHandler, append([]func(*Config){func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.State = st
		c.GeoIP = &geoip.Manager{State: st, DB: c.Database, Dir: c.Root}
	}}, configure...)...)
}

// upload sends a file's bytes as the body, as the Lookups page does.
func upload(t *testing.T, c *http.Client, srv *httptest.Server, method, path, file string) (int, map[string]any) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(method, srv.URL+path, bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(ClientHeader, "web")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out) // best effort: a test reads what came back
	return resp.StatusCode, out
}

// The API without a ClickHouse load: what is loaded (nothing), an upload
// kept and reviewed, discarded; a file that is not a database refused
// with what it is; lookups.write needed to change anything.
func TestGeoIPUploadReview(t *testing.T) {
	env := newGeoIPEnv(t, lookupCH)
	code, body := call(t, env.admin, env.srv, "GET", "/api/geoip", "")
	if code != 200 || body["database"] != nil || body["max_bytes"] != float64(geoip.MaxUpload) {
		t.Fatalf("nothing loaded: %d %v", code, body)
	}
	dir := t.TempDir()
	code, body = upload(t, env.admin, env.srv, "POST", "/api/geoip/uploads?name=dbip-city-lite-2026-11.csv.gz", geoiptest.DBIP(t, dir, true))
	if code != 201 {
		t.Fatalf("upload: %d %v", code, body)
	}
	up := body["upload"].(map[string]any)
	if up["format"] != geoip.FormatDBIP || up["rows"] != float64(9) || up["ipv4"] != float64(7) || up["ipv6"] != float64(2) || up["date"] != "2026-11" ||
		up["attribution"] != "IP Geolocation by DB-IP" || up["file"] != "dbip-city-lite-2026-11.csv.gz" {
		t.Errorf("review %v", up)
	}
	id := up["id"].(string)
	if code, body = call(t, env.admin, env.srv, "GET", "/api/geoip/uploads/"+id, ""); code != 200 {
		t.Errorf("the kept upload: %d %v", code, body)
	}
	if code, _ = call(t, env.admin, env.srv, "DELETE", "/api/geoip/uploads/"+id, ""); code != 204 {
		t.Errorf("discard: %d", code)
	}
	if code, _ = call(t, env.admin, env.srv, "POST", "/api/geoip/uploads/"+id+"/load", ""); code != 404 {
		t.Errorf("load of a discarded upload: %d", code)
	}
	// A MaxMind zip, reviewed through PUT ?check=1.
	code, body = upload(t, env.admin, env.srv, "PUT", "/api/geoip?check=1&name=GeoLite2-City-CSV_20261110.zip", geoiptest.MaxMind(t, dir))
	if up, _ := body["upload"].(map[string]any); code != 200 || up["format"] != geoip.FormatGeoLite2 || up["date"] != "2026-11-10" {
		t.Errorf("check: %d %v", code, body)
	}
	bad := dir + "/country.csv"
	if err := os.WriteFile(bad, []byte("1.0.0.0,1.0.0.255,AU\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, body = upload(t, env.admin, env.srv, "POST", "/api/geoip/uploads?name=country.csv", bad)
	if code != 422 || !strings.Contains(body["error"].(string), "IP to Country") {
		t.Errorf("a Country file: %d %v", code, body)
	}
	// Removing what is not there says so.
	if code, _ = call(t, env.admin, env.srv, "DELETE", "/api/geoip", ""); code != 404 {
		t.Errorf("remove with none: %d", code)
	}
	// The readonly role sees the database, and changes nothing.
	viewer := env.login(t, "viewer", testPassword)
	if code, _ = call(t, viewer, env.srv, "GET", "/api/geoip", ""); code != 200 {
		t.Errorf("viewer reads: %d", code)
	}
	if code, _ = upload(t, viewer, env.srv, "POST", "/api/geoip/uploads", bad); code != 403 {
		t.Errorf("viewer uploads: %d", code)
	}
	if code, _ = call(t, viewer, env.srv, "DELETE", "/api/geoip", ""); code != 403 {
		t.Errorf("viewer removes: %d", code)
	}
}

// A search with iplocation and no database loaded fails with where to
// load one.
func TestGeoIPSearchWithoutDatabase(t *testing.T) {
	env := newGeoIPEnv(t, lookupCH)
	code, body := call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=web | iplocation clientip | stats count by Country"}`)
	if code != 400 || !strings.Contains(body["error"].(string), "Settings, Lookups, GeoIP") {
		t.Errorf("no database: %d %v", code, body)
	}
}
