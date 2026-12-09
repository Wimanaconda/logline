// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/geoip/geoiptest"
	"github.com/Wimanaconda/logline/internal/schema"
)

const geoipDB = "logline_geoip_api_test"

// TestGeoIPOnClickHouse loads a self-written DB-IP file through the
// API the Lookups page uses (upload, review, load in the background),
// puts events with public, private, reserved, IPv6 and unparseable
// addresses in a real ClickHouse, and checks what iplocation gives,
// that a stats after it counts every event, the replace with a MaxMind
// zip through the one-call PUT, and the error once it is removed.
func TestGeoIPOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+geoipDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+geoipDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(geoipDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC().Add(-5 * time.Minute).Format("2006-01-02 15:04:05.000")
	addrs := []string{"45.33.32.156", "45.33.32.156", "1.0.0.9", "10.0.0.5", "192.168.1.20", "203.0.113.9", "2001:200::7", "2a02:c7c::1", "fe80::1", "not-an-address"}
	var rows []map[string]any
	for i, a := range addrs {
		f := map[string]any{"clientip": a, "status": 200 + i}
		raw, _ := json.Marshal(f) // cannot fail: plain values
		rows = append(rows, map[string]any{"_time": at, "_indextime": at, "index": "web", "host": "web-1", "source": "access.log", "sourcetype": "json", "_raw": string(raw), "fields": f})
	}
	// One event with no address at all.
	rows = append(rows, map[string]any{"_time": at, "_indextime": at, "index": "web", "host": "web-1", "source": "access.log", "sourcetype": "json", "_raw": `{"status":500}`, "fields": map[string]any{"status": 500}})
	if err := admin.Insert(ctx, "`"+geoipDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	env := newGeoIPEnv(t, lookupCH, func(c *Config) {
		client, err := ch.Open(dsn, geoipDB)
		if err != nil {
			t.Fatal(err)
		}
		c.Client, c.Database = client, geoipDB
		c.GeoIP.DB = geoipDB
	})
	search := func(q string) (int, map[string]any) {
		return call(t, env.admin, env.srv, "POST", "/api/search", fmt.Sprintf(`{"query":%q,"earliest":"-1h"}`, q))
	}

	// Nothing loaded: the search says where to load one.
	code, body := search("index=web | iplocation clientip")
	if code != 400 || !strings.Contains(body["error"].(string), "Settings, Lookups, GeoIP") {
		t.Fatalf("no database: %d %v", code, body)
	}

	// Upload, review, load in the background, follow it.
	dir := t.TempDir()
	code, body = upload(t, env.admin, env.srv, "POST", "/api/geoip/uploads?name=dbip-city-lite-2026-11.csv.gz", geoiptest.DBIP(t, dir, true))
	if code != 201 {
		t.Fatalf("upload: %d %v", code, body)
	}
	id := body["upload"].(map[string]any)["id"].(string)
	if code, body = call(t, env.admin, env.srv, "POST", "/api/geoip/uploads/"+id+"/load", ""); code != 202 {
		t.Fatalf("load: %d %v", code, body)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		_, body = call(t, env.admin, env.srv, "GET", "/api/geoip", "")
		if l, _ := body["load"].(map[string]any); l == nil || l["state"] != "running" || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	db, _ := body["database"].(map[string]any)
	if l := body["load"].(map[string]any); l["state"] != "done" || db == nil || db["version"] != float64(1) || db["title"] != "DB-IP IP to City Lite" || db["attribution"] != "IP Geolocation by DB-IP" {
		t.Fatalf("after the load: %v", body)
	}

	code, body = search("index=web | iplocation clientip | table clientip City Region Country lat lon | sort clientip")
	if code != 200 {
		t.Fatalf("iplocation: %d %v", code, body)
	}
	got := map[string]string{}
	for _, r := range body["rows"].([]any) {
		m := r.(map[string]any)
		got[fmt.Sprint(m["clientip"])] = fmt.Sprintf("%v|%v|%v|%v|%v", m["City"], m["Region"], m["Country"], m["lat"], m["lon"])
	}
	for addr, want := range map[string]string{
		"45.33.32.156": "Testville|California|United States|37.5483|-121.9886",
		"1.0.0.9":      "Testfield|Example State|Australia|-27.4705|153.0260",
		"2001:200::7":  "Demoville|Tokyo|Japan|35.6895|139.6917",
		"2a02:c7c::1":  "Sampleton, Upper|England|United Kingdom|51.5142|-0.0931",
		"10.0.0.5":     "||||", "192.168.1.20": "||||", "203.0.113.9": "||||", "fe80::1": "||||", "not-an-address": "||||",
	} {
		if got[addr] != want {
			t.Errorf("%s: got %q, want %q", addr, got[addr], want)
		}
	}
	// Planned to SQL, so the stats after it counts every event, the one
	// with no address among the empty ones.
	code, body = search("index=web | iplocation clientip | stats count by Country")
	if code != 200 || body["residual"] != nil {
		t.Fatalf("stats by Country: %d %v", code, body)
	}
	counts := map[string]float64{}
	for _, r := range body["rows"].([]any) {
		m := r.(map[string]any)
		counts[fmt.Sprint(m["Country"])] = m["count"].(float64)
	}
	if counts["United States"] != 2 || counts["Australia"] != 1 || counts["Japan"] != 1 || counts["United Kingdom"] != 1 || counts[""] != 6 {
		t.Errorf("counts by Country: %v", counts)
	}
	if !strings.Contains(body["sql"].(string), "dictGet('"+geoipDB+".geoip_v1_net'") {
		t.Errorf("the SQL does not read the dictionary: %s", body["sql"])
	}

	// The replace, in one call: the search reads the new database whole.
	code, body = upload(t, env.admin, env.srv, "PUT", "/api/geoip?name=GeoLite2-City-CSV_20261110.zip", geoiptest.MaxMind(t, dir))
	if code != 200 || body["database"].(map[string]any)["version"] != float64(2) {
		t.Fatalf("replace: %d %v", code, body)
	}
	code, body = search(`index=web clientip="45.33.32.156" | head 1 | iplocation prefix=geo_ allfields=true clientip | table geo_*`)
	if code != 200 || len(body["rows"].([]any)) != 1 {
		t.Fatalf("allfields: %d %v", code, body)
	}
	r := body["rows"].([]any)[0].(map[string]any)
	if r["geo_City"] != "Testville" || r["geo_PostalCode"] != "94536" || r["geo_Timezone"] != "America/Los_Angeles" || r["geo_MetroCode"] != "807" || r["geo_Continent"] != "North America" || r["geo_CountryCode"] != "US" {
		t.Errorf("allfields from MaxMind: %v", r)
	}

	// Removed: the search fails as before.
	if code, body = call(t, env.admin, env.srv, "DELETE", "/api/geoip", ""); code != 200 {
		t.Fatalf("remove: %d %v", code, body)
	}
	code, body = search("index=web | iplocation clientip | stats count by Country")
	if code != 400 || !strings.Contains(body["error"].(string), "none is loaded") {
		t.Errorf("after the remove: %d %v", code, body)
	}
}
