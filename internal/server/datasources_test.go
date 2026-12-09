// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// The data sources answer groups what ClickHouse returns per index:
// sourcetypes with their newest event, the top hosts and sources and
// a trend; it is served from a cache the second time.
func TestDataSources(t *testing.T) {
	queries := 0
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		sql := string(q)
		if strings.Contains(sql, "version()") {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		queries++
		switch {
		case strings.Contains(sql, "`sourcetype`"):
			io.WriteString(w, "[\"index\",\"sourcetype\",\"c\",\"last\"]\n[\"String\",\"String\",\"UInt64\",\"DateTime64(3, 'UTC')\"]\n"+
				"[\"web\",\"nginx:access\",\"900\",\"2026-11-07 12:00:05.000\"]\n[\"web\",\"app:json\",\"100\",\"2026-11-07 12:00:09.000\"]\n[\"_internal\",\"logline\",\"40\",\"2026-11-07 11:59:00.000\"]\n")
		case strings.Contains(sql, "`host`"):
			io.WriteString(w, "[\"index\",\"host\",\"c\"]\n[\"String\",\"String\",\"UInt64\"]\n[\"web\",\"web-01\",\"600\"]\n[\"web\",\"web-02\",\"400\"]\n[\"_internal\",\"logline\",\"40\"]\n")
		case strings.Contains(sql, "`source`"):
			io.WriteString(w, "[\"index\",\"source\",\"c\"]\n[\"String\",\"String\",\"UInt64\"]\n[\"web\",\"tcp:5140\",\"1000\"]\n[\"_internal\",\"engine\",\"40\"]\n")
		case strings.Contains(sql, "intDiv"):
			io.WriteString(w, "[\"index\",\"b\",\"c\"]\n[\"String\",\"Int64\",\"UInt64\"]\n[\"web\",\"0\",\"10\"]\n[\"web\",\"23\",\"990\"]\n[\"web\",\"24\",\"3\"]\n[\"_internal\",\"5\",\"40\"]\n")
		default:
			t.Errorf("unexpected query: %s", sql)
		}
	})
	code, body := call(t, env.admin, env.srv, "GET", "/api/datasources", "")
	if code != 200 {
		t.Fatalf("datasources: %d %v", code, body)
	}
	if body["hours"] != float64(24) || body["events"] != float64(1040) {
		t.Errorf("hours/events: %v %v", body["hours"], body["events"])
	}
	idx := body["indexes"].([]any)
	if len(idx) != 2 {
		t.Fatalf("indexes: %v", idx)
	}
	web := idx[0].(map[string]any)
	if web["name"] != "web" || web["count"] != float64(1000) || web["last"] != "2026-11-07T12:00:09Z" {
		t.Errorf("web: %v", web)
	}
	if sts := web["sourcetypes"].([]any); len(sts) != 2 || sts[0].(map[string]any)["name"] != "nginx:access" || sts[0].(map[string]any)["last"] != "2026-11-07T12:00:05Z" {
		t.Errorf("sourcetypes: %v", sts)
	}
	if hosts := web["hosts"].([]any); len(hosts) != 2 || hosts[1].(map[string]any)["count"] != float64(400) {
		t.Errorf("hosts: %v", hosts)
	}
	if srcs := web["sources"].([]any); len(srcs) != 1 {
		t.Errorf("sources: %v", srcs)
	}
	trend := web["trend"].([]any)
	// The bucket past the window's end folds into the last one.
	if len(trend) != 24 || trend[0] != float64(10) || trend[23] != float64(993) {
		t.Errorf("trend: %v", trend)
	}
	// The platform's own index sorts after the data.
	if idx[1].(map[string]any)["name"] != "_internal" {
		t.Errorf("order: %v", idx[1])
	}
	// Cached: no more queries for the same window.
	n := queries
	if code, _ = call(t, env.admin, env.srv, "GET", "/api/datasources?hours=24", ""); code != 200 || queries != n {
		t.Errorf("second call: %d, %d more queries", code, queries-n)
	}
	if code, _ = call(t, env.admin, env.srv, "GET", "/api/datasources?hours=24&refresh=1", ""); code != 200 || queries != n+4 {
		t.Errorf("refresh: %d, %d more queries", code, queries-n)
	}
	if code, _ = call(t, env.admin, env.srv, "GET", "/api/datasources?hours=0", ""); code != 400 {
		t.Errorf("hours=0: %d", code)
	}
	if code, _ = call(t, env.admin, env.srv, "GET", "/api/datasources?hours=721", ""); code != 400 {
		t.Errorf("hours=721: %d", code)
	}
}
