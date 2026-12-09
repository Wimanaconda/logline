// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/logx"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/state"
)

// indexesCH is a ClickHouse with an events table in parts: system.parts
// lists them, and the count per part answers for the parts a query
// names. It remembers which parts were counted.
type indexesCH struct {
	mu      sync.Mutex
	parts   []string // system.parts rows, as JSON lines
	counts  map[string]string
	counted []string
	sqls    []string
}

func (f *indexesCH) handler(w http.ResponseWriter, r *http.Request) {
	q, _ := io.ReadAll(r.Body)
	sql := string(q)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(sql, "version()"):
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.8\"]\n")
	case strings.Contains(sql, "system.parts"):
		f.sqls = append(f.sqls, sql)
		io.WriteString(w, "[\"0\",\"name\",\"rows\",\"bytes_on_disk\",\"data_uncompressed_bytes\",\"lo\",\"hi\"]\n[\"UInt8\",\"String\",\"UInt64\",\"UInt64\",\"UInt64\",\"UInt32\",\"UInt32\"]\n"+strings.Join(f.parts, ""))
	case strings.Contains(sql, "_part IN"):
		f.sqls = append(f.sqls, sql)
		io.WriteString(w, "[\"shard\",\"_part\",\"index\",\"count()\",\"raw\",\"first\",\"last\"]\n[\"UInt8\",\"String\",\"String\",\"UInt64\",\"UInt64\",\"Int64\",\"Int64\"]\n")
		_, list, _ := strings.Cut(sql, "_part IN (")
		list, _, _ = strings.Cut(list, ")")
		for _, n := range strings.Split(list, ", ") {
			n = strings.Trim(n, "'")
			f.counted = append(f.counted, n)
			io.WriteString(w, f.counts[n])
		}
	default:
		f.sqls = append(f.sqls, sql)
		io.WriteString(w, "[\"x\"]\n[\"String\"]\n")
	}
}

// TestIndexes: GET /api/indexes adds up each index across the parts,
// shares a part's bytes on disk by raw text, counts a part once (a later
// look counts only the new parts), says who may search each index, and
// lists the indexes made on the page; PUT and DELETE make and forget
// them, an administrator's alone.
func TestIndexes(t *testing.T) {
	f := &indexesCH{counts: map[string]string{}}
	// Part a: web and main; part b: web alone; part c: _internal.
	f.parts = []string{
		"[\"0\",\"a_1_1_0\",\"300\",\"1000\",\"9000\",\"1793500000\",\"1793600000\"]\n",
		"[\"0\",\"b_2_2_0\",\"100\",\"400\",\"3000\",\"1793600000\",\"1793700000\"]\n",
		"[\"0\",\"c_3_3_0\",\"50\",\"100\",\"500\",\"1793400000\",\"1793650000\"]\n",
	}
	f.counts["a_1_1_0"] = "[\"0\",\"a_1_1_0\",\"web\",\"200\",\"6000\",\"1793500000000\",\"1793590000000\"]\n[\"0\",\"a_1_1_0\",\"main\",\"100\",\"2000\",\"1793510000000\",\"1793600000000\"]\n"
	f.counts["b_2_2_0"] = "[\"0\",\"b_2_2_0\",\"web\",\"100\",\"2500\",\"1793600000000\",\"1793700000000\"]\n"
	f.counts["c_3_3_0"] = "[\"0\",\"c_3_3_0\",\"_internal\",\"50\",\"400\",\"1793400000000\",\"1793650000000\"]\n"
	env := newTest(t, f.handler, func(c *Config) {
		st, err := state.OpenFiles(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		c.State = st
		rs, err := retention.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Retention = retention.New(rs, c.Client, "logline", logx.Discard())
	})
	if _, err := env.auth.SetUserIndexes("viewer", []string{"web"}); err != nil {
		t.Fatal(err)
	}
	get := func(path string) map[string]any {
		t.Helper()
		code, body := call(t, env.admin, env.srv, "GET", path, "")
		if code != 200 {
			t.Fatalf("%s: %d %v", path, code, body)
		}
		return body
	}
	byName := func(body map[string]any) map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, x := range body["indexes"].([]any) {
			m := x.(map[string]any)
			out[m["name"].(string)] = m
		}
		return out
	}
	body := get("/api/indexes")
	tot := body["totals"].(map[string]any)
	if tot["events"] != float64(450) || tot["disk_bytes"] != float64(1500) || tot["data_bytes"] != float64(12500) || tot["parts"] != float64(3) ||
		tot["raw_bytes"] != float64(10900) || tot["oldest"] != "2026-10-30T22:40:00Z" || tot["newest"] != "2026-11-03T10:00:00Z" || body["counted"] != float64(1) {
		t.Errorf("totals: %v counted %v", tot, body["counted"])
	}
	idx := byName(body)
	web, main, in := idx["web"], idx["main"], idx["_internal"]
	if web["events"] != float64(300) || web["raw_bytes"] != float64(8500) || web["first"] != "2026-11-01T02:26:40Z" || web["last"] != "2026-11-03T10:00:00Z" {
		t.Errorf("web: %v", web)
	}
	// a's 1000 bytes shared 6000:2000, and all of b's 400.
	if web["disk_bytes"] != float64(750+400) || main["disk_bytes"] != float64(250) || in["disk_bytes"] != float64(100) {
		t.Errorf("disk: web %v main %v _internal %v", web["disk_bytes"], main["disk_bytes"], in["disk_bytes"])
	}
	if in["builtin"] != true || web["builtin"] != nil {
		t.Errorf("builtin: %v %v", in["builtin"], web["builtin"])
	}
	// The data first, the biggest first, then the platform's own.
	order := []string{}
	for _, x := range body["indexes"].([]any) {
		order = append(order, x.(map[string]any)["name"].(string))
	}
	// _metrics has no events here, but the policy names it (30 days from
	// the start), so it is listed, last.
	if strings.Join(order, ",") != "web,main,_internal,_metrics" {
		t.Errorf("order: %v", order)
	}
	readers := func(m map[string]any) []string {
		var out []string
		for _, r := range m["readers"].([]any) {
			out = append(out, r.(string))
		}
		return out
	}
	if r := readers(web); !slices.Contains(r, "admin") || !slices.Contains(r, "user") {
		t.Errorf("web readers: %v", r)
	}
	if r := readers(in); !slices.Contains(r, "admin") || slices.Contains(r, "user") {
		t.Errorf("_internal readers: %v", r)
	}
	if a, _ := web["accounts"].([]any); len(a) != 1 || a[0] != "viewer" {
		t.Errorf("web accounts: %v", web["accounts"])
	}
	f.counted = nil
	get("/api/indexes")
	if len(f.counted) != 0 {
		t.Errorf("cached answer counted parts again: %v", f.counted)
	}

	// A merge: a and b become d; c stays. Only d is counted.
	f.mu.Lock()
	f.parts = []string{f.parts[2], "[\"0\",\"d_1_2_1\",\"400\",\"1300\",\"12000\",\"1793500000\",\"1793700000\"]\n"}
	f.counts["d_1_2_1"] = "[\"0\",\"d_1_2_1\",\"web\",\"300\",\"8500\",\"1793500000000\",\"1793700000000\"]\n[\"0\",\"d_1_2_1\",\"main\",\"100\",\"2000\",\"1793510000000\",\"1793600000000\"]\n"
	f.counted = nil
	f.mu.Unlock()
	idx = byName(get("/api/indexes?refresh=1"))
	if strings.Join(f.counted, ",") != "d_1_2_1" {
		t.Errorf("counted after the merge: %v", f.counted)
	}
	if idx["web"]["events"] != float64(300) || idx["main"]["events"] != float64(100) || idx["_internal"]["events"] != float64(50) {
		t.Errorf("after the merge: %v", idx)
	}

	// Made on the page: listed before any events, with what it is for.
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/indexes/security", `{"description":"  Firewall and IDS alerts  "}`); code != 200 || body["description"] != "Firewall and IDS alerts" || body["created_by"] != "admin" {
		t.Fatalf("put: %d %v", code, body)
	}
	idx = byName(get("/api/indexes"))
	if s := idx["security"]; s == nil || s["made"] != true || s["description"] != "Firewall and IDS alerts" || s["events"] != float64(0) || s["created_at"] == nil {
		t.Errorf("made index: %v", s)
	}
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/indexes/security", `{"description":"IDS"}`); code != 200 {
		t.Fatalf("update: %d", code)
	}
	if s := byName(get("/api/indexes"))["security"]; s["description"] != "IDS" {
		t.Errorf("updated: %v", s)
	}
	for _, bad := range []struct{ name, body string }{
		{"_mine", `{}`}, {"Web", `{}`}, {"-web", `{}`}, {"web", `{"description":"two\nlines"}`},
		{"web", `{"description":"` + strings.Repeat("x", 301) + `"}`},
	} {
		if code, body := call(t, env.admin, env.srv, "PUT", "/api/indexes/"+bad.name, bad.body); code != 400 {
			t.Errorf("put %s %s: %d %v", bad.name, bad.body, code, body)
		}
	}
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "PUT", "/api/indexes/mine", `{}`); code != 403 {
		t.Errorf("viewer put: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/indexes", ""); code != 403 {
		t.Errorf("viewer get: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/indexes/security", ""); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/indexes/security", ""); code != 404 {
		t.Errorf("delete again: %d", code)
	}
	if byName(get("/api/indexes"))["security"] != nil {
		t.Errorf("forgotten index still listed")
	}
}

// TestIndexesBudget: a first look at a large table counts the newest
// parts up to the budget and says how much it counted; the next look
// carries on. ClickHouse down still lists the indexes made on the page.
func TestIndexesBudget(t *testing.T) {
	f := &indexesCH{counts: map[string]string{}}
	f.parts = []string{
		"[\"0\",\"old_1_1_0\",\"200000000\",\"1000\",\"9000\",\"1793500000\",\"1793600000\"]\n",
		"[\"0\",\"new_2_2_0\",\"200000000\",\"1000\",\"9000\",\"1793600000\",\"1793700000\"]\n",
		"[\"0\",\"mid_3_3_0\",\"100000000\",\"1000\",\"9000\",\"1793550000\",\"1793650000\"]\n",
	}
	f.counts["old_1_1_0"] = "[\"0\",\"old_1_1_0\",\"web\",\"200000000\",\"9000\",\"1793500000000\",\"1793600000000\"]\n"
	f.counts["new_2_2_0"] = "[\"0\",\"new_2_2_0\",\"web\",\"200000000\",\"9000\",\"1793600000000\",\"1793700000000\"]\n"
	f.counts["mid_3_3_0"] = "[\"0\",\"mid_3_3_0\",\"web\",\"100000000\",\"9000\",\"1793550000000\",\"1793650000000\"]\n"
	down := false
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if down {
			q, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(q), "version()") {
				http.Error(w, "Code: 210. Connection refused", http.StatusInternalServerError)
				return
			}
		}
		f.handler(w, r)
	}, func(c *Config) {
		st, err := state.OpenFiles(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		c.State = st
	})
	code, body := call(t, env.admin, env.srv, "GET", "/api/indexes", "")
	if code != 200 || body["counted"] != float64(0.6) || strings.Join(f.counted, ",") != "new_2_2_0,mid_3_3_0" {
		t.Fatalf("first look: %d counted %v parts %v", code, body["counted"], f.counted)
	}
	f.counted = nil
	code, body = call(t, env.admin, env.srv, "GET", "/api/indexes?refresh=1", "")
	if code != 200 || body["counted"] != float64(1) || strings.Join(f.counted, ",") != "old_1_1_0" {
		t.Fatalf("second look: %d counted %v parts %v", code, body["counted"], f.counted)
	}

	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/indexes/security", `{"description":"IDS"}`); code != 200 {
		t.Fatal(code)
	}
	down = true
	code, body = call(t, env.admin, env.srv, "GET", "/api/indexes?refresh=1", "")
	if code != 200 || !strings.HasPrefix(body["error"].(string), "ClickHouse") || len(body["indexes"].([]any)) != 1 {
		t.Fatalf("ClickHouse down: %d %v", code, body)
	}
}

// TestIndexesShards: where the events are split across shards, the
// figures read every shard's parts and events through cluster(), and two
// shards' parts of the same name are two parts.
func TestIndexesShards(t *testing.T) {
	f := &indexesCH{counts: map[string]string{}}
	f.parts = []string{
		"[\"1\",\"p_1_1_0\",\"10\",\"100\",\"900\",\"1793500000\",\"1793600000\"]\n",
		"[\"2\",\"p_1_1_0\",\"30\",\"300\",\"2700\",\"1793500000\",\"1793600000\"]\n",
	}
	f.counts["p_1_1_0"] = "[\"1\",\"p_1_1_0\",\"web\",\"10\",\"500\",\"1793500000000\",\"1793600000000\"]\n[\"2\",\"p_1_1_0\",\"web\",\"30\",\"1500\",\"1793500000000\",\"1793600000000\"]\n"
	env := newTest(t, f.handler)
	p := &cluster.Picker{Local: cluster.Replica{Node: "a", Local: true, Client: env.server.cfg.Client}}
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline"}
	for i, n := range []struct {
		name  string
		shard int
	}{{"a", 1}, {"b", 2}} {
		if err := m.Add(cluster.Node{Name: n.name, Addr: "10.0.0." + string(rune('1'+i)), Roles: cluster.FullNode, KeeperID: i + 1, Shard: n.shard}); err != nil {
			t.Fatal(err)
		}
	}
	p.SetMembership(m)
	env.server.cfg.Replicas = p
	code, body := call(t, env.admin, env.srv, "GET", "/api/indexes", "")
	if code != 200 {
		t.Fatalf("indexes: %d %v", code, body)
	}
	web := body["indexes"].([]any)[0].(map[string]any)
	if web["events"] != float64(40) || web["raw_bytes"] != float64(2000) || web["disk_bytes"] != float64(400) || body["counted"] != float64(1) {
		t.Errorf("web across shards: %v counted %v", web, body["counted"])
	}
	for _, sql := range f.sqls {
		if strings.Contains(sql, "system.parts") && !strings.Contains(sql, "SELECT _shard_num, name") || !strings.Contains(sql, "FROM cluster('logline', ") {
			t.Errorf("a node of a shard should read every shard: %s", sql)
		}
	}
}
