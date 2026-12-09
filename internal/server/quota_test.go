// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
)

// quotaClickHouse answers the quota's query_log sums with what the test
// sets, and a search with no rows, noting the log_comment it carried.
type quotaClickHouse struct {
	mu       sync.Mutex
	searches int
	rows     int64
	comments []string
	asked    int
}

func (f *quotaClickHouse) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	sql := string(body)
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Contains(sql, "system.query_log") {
		f.asked++
		fmt.Fprintf(w, "[\"s\",\"r\",\"t\"]\n[\"UInt64\",\"UInt64\",\"DateTime\"]\n[%d,%d,\"2026-11-11T12:00:00Z\"]\n", f.searches, f.rows)
		return
	}
	if r.URL.Query().Get("query_id") == "" {
		http.Error(w, "Code: 60. DB::Exception: Unknown table. (UNKNOWN_TABLE)", http.StatusNotFound)
		return
	}
	f.comments = append(f.comments, r.URL.Query().Get("log_comment"))
	io.WriteString(w, "[\"_time\",\"_raw\"]\n[\"DateTime64(3)\",\"String\"]\n")
}

// TestQuotas: an account over its searches or rows of the last hour is
// refused with 429 kind quota, for a search and a job alike; an account's
// own limits win over its role's (D135-4, 5).
func TestQuotas(t *testing.T) {
	f := &quotaClickHouse{searches: 2, rows: 500}
	env := newTest(t, f.handler)
	if code, body := call(t, env.admin, env.srv, "POST", "/api/roles", `{"name":"metered","capabilities":["search"],"indexes":["*"],"search_limits":{"searches_per_hour":3}}`); code != 201 {
		t.Fatalf("role: %d %v", code, body)
	}
	if _, err := env.auth.CreateUser("dana", "", auth.Role("metered"), testPassword, false); err != nil {
		t.Fatal(err)
	}
	dana := env.login(t, "dana", testPassword)
	search := func() (int, map[string]any) {
		return call(t, dana, env.srv, "POST", "/api/search", `{"query":"index=web","earliest":"-1h"}`)
	}

	// Two of three used: the search runs, its queries naming dana.
	if code, body := search(); code != 200 {
		t.Fatalf("first: %d %v", code, body)
	}
	f.mu.Lock()
	comments := append([]string(nil), f.comments...)
	f.mu.Unlock()
	if len(comments) == 0 || comments[0] != "dana" {
		t.Errorf("log_comment: %v", comments)
	}
	// That one counted at once: the next is over, as a search and as a job.
	code, body := search()
	if code != 429 || body["kind"] != "quota" || body["quota"] != "searches_per_hour" || body["used"] != float64(3) || body["limit"] != float64(3) {
		t.Errorf("over: %d %v", code, body)
	}
	if code, body := call(t, dana, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web"}`); code != 429 || body["kind"] != "quota" {
		t.Errorf("job over: %d %v", code, body)
	}
	code, body = call(t, dana, env.srv, "GET", "/api/searches", "")
	if mine, _ := body["mine"].(map[string]any); code != 200 || mine["searches_per_hour"] != float64(3) || fmt.Sprint(mine["used"]) != "map[rows:500 searches:3]" {
		t.Errorf("mine: %d %v", code, body["mine"])
	}

	// Her own limits: more searches, but a rows quota she is over.
	if code, body := call(t, dana, env.srv, "PATCH", "/api/users/dana", `{"search_limits":{"searches_per_hour":100}}`); code != 403 {
		t.Errorf("own limits: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/dana", `{"search_limits":{"searches_per_hour":-1}}`); code != 400 {
		t.Errorf("bad limits: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/dana", `{"search_limits":{"searches_per_hour":100,"rows_per_hour":100}}`); code != 200 {
		t.Fatalf("set: %d %v", code, body)
	}
	if code, body := search(); code != 429 || body["quota"] != "rows_per_hour" {
		t.Errorf("rows over: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/dana", `{"search_limits":{"searches_per_hour":100,"rows_per_hour":1000}}`); code != 200 {
		t.Fatalf("raise: %d %v", code, body)
	}
	if code, body := search(); code != 200 {
		t.Errorf("under both: %d %v", code, body)
	}
	// Back to the role's: over again.
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/users/dana", `{"search_limits":{}}`); code != 200 || body["user"].(map[string]any)["search_limits"] != nil {
		t.Fatalf("clear: %d %v", code, body)
	}
	if code, _ := search(); code != 429 {
		t.Errorf("after clearing: %d", code)
	}
	// The sums were asked for once in the ten seconds.
	f.mu.Lock()
	asked := f.asked
	f.mu.Unlock()
	if asked != 1 {
		t.Errorf("query_log asked %d times", asked)
	}
	// An account without quotas never asks.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=web","earliest":"-1h"}`); code != 200 {
		t.Errorf("admin: %d %v", code, body)
	}
}
