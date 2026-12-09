// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/intel"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

const intelDB = "logline_intel_srv_test"

// intelFeeds serves made-up feeds: a text list, and a TAXII 2.1 server
// with one collection that wants a token.
func intelFeeds(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/c2.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "# made-up command-and-control addresses\n203.0.113.250\n198.51.100.0/28\n")
	})
	tx := func(w http.ResponseWriter, r *http.Request, v any) bool {
		if r.Header.Get("Authorization") != "Bearer t0ken" {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		w.Header().Set("Content-Type", "application/taxii+json;version=2.1")
		json.NewEncoder(w).Encode(v) // best effort: the test reads what arrives
		return true
	}
	mux.HandleFunc("/taxii2/", func(w http.ResponseWriter, r *http.Request) {
		tx(w, r, map[string]any{"title": "Made-up TAXII", "api_roots": []string{"/feeds/"}})
	})
	mux.HandleFunc("/feeds/", func(w http.ResponseWriter, r *http.Request) { tx(w, r, map[string]any{"title": "Made-up root"}) })
	mux.HandleFunc("/feeds/collections/", func(w http.ResponseWriter, r *http.Request) {
		tx(w, r, map[string]any{"collections": []map[string]any{{"id": "phish", "title": "Phishing domains", "can_read": true}}})
	})
	mux.HandleFunc("/feeds/collections/phish/objects/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-TAXII-Date-Added-Last", "2026-11-10T00:00:00.000Z")
		tx(w, r, map[string]any{"more": false, "objects": []map[string]any{{
			"type": "indicator", "spec_version": "2.1", "id": "indicator--a", "name": "Made-up phishing kit", "confidence": 85,
			"pattern": "[domain-name:value = 'evil.example']", "pattern_type": "stix", "valid_from": "2026-11-01T00:00:00Z", "modified": "2026-11-01T00:00:00Z",
		}}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestThreatIntelEndToEnd adds a URL feed, a TAXII feed and a list
// through the API from made-up servers, matches them in searches (the
// command and the automatic enrichment), turns the built-in detection
// on and runs it the way the scheduler does: the matches become inbox
// items grouped by indicator and entity, and the page's overview counts
// them. The allowlist and the settings then change what matches, and a
// feed's removal is previewed and made.
func TestThreatIntelEndToEnd(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+intelDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+intelDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(intelDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC().Add(-3 * time.Minute).Format("2006-01-02 15:04:05.000")
	fw := func(src, dest, user string) map[string]any {
		f := map[string]any{"src": src, "dest": dest, "dest_port": 443, "action": "allowed", "user": user}
		return map[string]any{"_time": at, "_indextime": at, "index": "net", "host": "fw-1", "source": "syslog", "sourcetype": "cisco:asa",
			"_raw": fmt.Sprintf("allowed %s to %s:443", src, dest), "fields": f}
	}
	dns := func(src, query string) map[string]any {
		f := map[string]any{"src": src, "query": query}
		return map[string]any{"_time": at, "_indextime": at, "index": "dns", "host": "ns-1", "source": "dns", "sourcetype": "bind:named", "_raw": src + " query " + query, "fields": f}
	}
	if err := admin.Insert(ctx, "`"+intelDB+"`.`events`", []map[string]any{
		fw("10.0.0.5", "203.0.113.250", "alice"), fw("10.0.0.5", "203.0.113.250", "alice"), fw("10.0.0.6", "198.51.100.7", "bob"),
		fw("10.0.0.7", "192.0.2.80", "carol"), dns("10.0.0.8", "login.evil.example"), dns("10.0.0.9", "fine.example"),
	}); err != nil {
		t.Fatal(err)
	}
	feeds := intelFeeds(t)
	env := newDetectEnv(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		client, err := ch.Open(dsn, intelDB)
		if err != nil {
			t.Fatal(err)
		}
		c.Client, c.Database = client, intelDB
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Inbox = inbox.Open(st)
		c.Intel = &intel.Manager{State: st, DB: intelDB, Key: secrets.Generate(), Allow: intel.AllowAll}
	})
	get := func(path string) map[string]any { return mustGet(t, env.testEnv, path) }
	do := func(method, path, body string, want int) map[string]any {
		t.Helper()
		code, out := call(t, env.admin, env.srv, method, path, body)
		if code != want {
			t.Fatalf("%s %s: %d %v", method, path, code, out)
		}
		return out
	}

	// The page before any feed: the built-in detection is there, off,
	// and cannot run without indicators.
	page := get("/api/intel")
	det := page["detection"].(map[string]any)
	if det["id"] != IntelDetection || det["enabled"] != false || det["search_id"] != IntelSearch || len(det["problems"].([]any)) != 1 {
		t.Fatalf("the detection before a feed: %v", det)
	}
	do("PUT", "/api/detections/"+IntelDetection, `{"enabled":true}`, 400)

	// The wizard's preview and the TAXII discovery.
	pv := do("POST", "/api/intel/preview", fmt.Sprintf(`{"feed":{"kind":"url","url":%q}}`, feeds.URL+"/c2.txt"), 200)
	if pv["format"] != "text" || pv["count"].(float64) != 2 {
		t.Fatalf("preview: %v", pv)
	}
	disc := do("POST", "/api/intel/taxii/discover", fmt.Sprintf(`{"url":%q,"auth":{"kind":"header","header":"Authorization","secret":"Bearer t0ken"}}`, feeds.URL+"/taxii2/"), 200)
	roots := disc["api_roots"].([]any)
	root := roots[0].(map[string]any)
	if root["url"] != feeds.URL+"/feeds/" || len(root["collections"].([]any)) != 1 {
		t.Fatalf("discovery: %v", disc)
	}

	// Three feeds, each refreshed before the answer.
	for _, body := range []string{
		fmt.Sprintf(`{"wait":true,"feed":{"name":"Made-up C2","kind":"url","url":%q,"every":3600,"confidence":90,"enabled":true}}`, feeds.URL+"/c2.txt"),
		fmt.Sprintf(`{"wait":true,"feed":{"name":"Made-up TAXII","kind":"taxii","url":%q,"collection":"phish","every":3600,"expire_days":90,"source_confidence":true,"enabled":true,"auth":{"kind":"header","header":"Authorization","secret":"Bearer t0ken"}}}`, feeds.URL+"/feeds/"),
		`{"wait":true,"feed":{"name":"Our list","kind":"list","confidence":60,"enabled":true},"list":{"text":"192.0.2.80\nwatch@bad.example\n","threat":"from an incident"}}`,
	} {
		out := do("POST", "/api/intel/feeds", body, 201)
		f := out["feed"].(map[string]any)
		if out["error"] != nil || f["status"].(map[string]any)["state"] != "ok" {
			t.Fatalf("feed: %v", out)
		}
		if a := f["auth"].(map[string]any); a["secret"] != nil {
			t.Fatalf("the secret came back: %v", a)
		}
	}
	page = get("/api/intel")
	if a := page["active"].(map[string]any); a["rows"].(float64) != 5 {
		t.Fatalf("the build: %v", a)
	}
	ind := do("GET", "/api/intel/indicators?type=ip,cidr&sort=value", "", 200)
	if ind["total"].(float64) != 3 || ind["facets"].(map[string]any)["feed"].(map[string]any)["made-up-c2"].(float64) != 2 {
		t.Fatalf("indicators: %v", ind)
	}
	chk := do("POST", "/api/intel/check", `{"text":"198.51.100.7\nlogin.evil.example\n10.0.0.5"}`, 200)
	res := chk["results"].([]any)
	if res[0].(map[string]any)["match"] == nil || res[1].(map[string]any)["match"] == nil || res[2].(map[string]any)["match"] != nil {
		t.Fatalf("check: %v", chk)
	}

	// The command, and the enrichment of an events search.
	out := do("POST", "/api/search", `{"query":"index=net | ioc src dest | stats count by ioc_value, ioc_field","earliest":"-1h"}`, 200)
	got := map[string]string{}
	for _, r := range rulesOf(t, out, "rows") {
		got[fmt.Sprint(r["ioc_value"])] = fmt.Sprint(r["ioc_field"], " ", r["count"])
	}
	if got["203.0.113.250"] != "dest 2" || got["198.51.100.0/28"] != "dest 1" || got["192.0.2.80"] != "dest 1" || len(got) != 3 {
		t.Fatalf("ioc: %v", got)
	}
	out = do("POST", "/api/search", `{"query":"index=dns","earliest":"-1h"}`, 200)
	enriched := 0
	for _, r := range rulesOf(t, out, "rows") {
		if r["ioc_value"] == "evil.example" && r["query"] == "login.evil.example" && r["ioc_field"] == "query" {
			enriched++
		}
		if r["query"] == "fine.example" && r["ioc_value"] != nil {
			t.Fatalf("a clean event was enriched: %v", r)
		}
	}
	if enriched != 1 {
		t.Fatalf("the enrichment: %v", out["rows"])
	}

	// The detection on, run as the scheduler runs it.
	det = do("PUT", "/api/detections/"+IntelDetection, `{"enabled":true}`, 200)["detection"].(map[string]any)
	q := det["query"].(string)
	if !strings.HasPrefix(q, "index=* | ioc only=true min_confidence=50 src_ip src dest_ip dest url query") {
		t.Fatalf("the detection's search: %q", q)
	}
	run := do("POST", "/api/saved/"+IntelSearch+"/run", "", 200)["run"].(map[string]any)
	if run["fired"] != true || run["count"].(float64) != 5 || run["error"] != nil {
		t.Fatalf("the run: %v", run)
	}
	items := rulesOf(t, do("GET", "/api/inbox", "", 200), "items")
	labels := map[string]bool{}
	for _, it := range items {
		if it["source"] != "intel" || it["detection"] != IntelDetection {
			t.Errorf("item: %v", it)
		}
		labels[it["entity_label"].(string)] = true
	}
	for _, want := range []string{"ioc_value=203.0.113.250 user=alice src=10.0.0.5", "ioc_value=198.51.100.0/28 user=bob src=10.0.0.6", "ioc_value=evil.example src=10.0.0.8"} {
		if !labels[want] {
			t.Errorf("no item %q in %v", want, labels)
		}
	}
	ov := do("GET", "/api/intel/overview?hours=24", "", 200)
	if ov["matches"].(float64) != 5 || len(ov["top_indicators"].([]any)) != 4 || ov["top_indicators"].([]any)[0].(map[string]any)["indicator"] != "203.0.113.250" {
		t.Fatalf("overview: %v", ov)
	}
	detail := do("GET", "/api/intel/indicator?value=203.0.113.250", "", 200)
	if seen := detail["seen"].(map[string]any); seen["total"].(float64) != 2 || seen["entities"].([]any)[0].(map[string]any)["item"].(float64) == 0 {
		t.Fatalf("detail: %v", detail)
	}
	// A reader without the net index sees none of its matches.
	if _, err := env.auth.CreateUser("dana", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	if _, err := env.auth.SetUserIndexes("dana", []string{"dns"}); err != nil {
		t.Fatal(err)
	}
	dana := env.login(t, "dana", testPassword)
	code, ov := call(t, dana, env.srv, "GET", "/api/intel/overview", "")
	if code != 200 || ov["matches"].(float64) != 1 {
		t.Fatalf("dana's overview: %d %v", code, ov)
	}
	if code, _ := call(t, dana, env.srv, "POST", "/api/intel/feeds", `{"feed":{"name":"x","kind":"list"}}`); code != 403 {
		t.Fatalf("a user added a feed: %d", code)
	}

	// The allowlist's preview and save: the network leaves the matches.
	prev := do("POST", "/api/intel/allowlist/preview", `{"entries":[{"value":"198.51.100.0/24","note":"our partner"}]}`, 200)
	if s := prev["suppressed"].([]any); s[0].(float64) != 1 {
		t.Fatalf("allowlist preview: %v", prev)
	}
	do("PUT", "/api/intel/allowlist", `{"entries":[{"value":"198.51.100.0/24","note":"our partner"}]}`, 200)
	waitIntel(t, func() bool {
		vs := do("POST", "/api/intel/check", `{"values":["198.51.100.7"]}`, 200)["results"].([]any)
		return vs[0].(map[string]any)["match"] == nil
	})
	// The settings: a higher confidence goes into the detection's search.
	do("PUT", "/api/intel/settings", `{"min_confidence":80,"fields":["dest","query"],"types":["ip","domain"]}`, 200)
	d := do("GET", "/api/detections/"+IntelDetection, "", 200)
	if q := d["detection"].(map[string]any)["query"]; q != "index=* | ioc only=true min_confidence=80 type=ip,domain dest query" {
		t.Fatalf("the detection after the settings: %v", q)
	}
	// Removing the list: previewed, then done in the background.
	pr := do("DELETE", "/api/intel/feeds/our-list?preview=1", "", 200)
	if pr["only_here"].(float64) != 2 {
		t.Fatalf("removal preview: %v", pr)
	}
	do("DELETE", "/api/intel/feeds/our-list", "", 202)
	waitIntel(t, func() bool {
		p := do("GET", "/api/intel/progress/our-list", "", 200)
		return p["state"] == "done"
	})
	if a := get("/api/intel")["active"].(map[string]any); a["rows"].(float64) != 2 {
		t.Fatalf("after the removal: %v", a)
	}
}

func waitIntel(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out")
}
