// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// The fields of an index come from a sample of its newest events, the
// core columns first; a field's values from the events carrying it.
func TestIndexFields(t *testing.T) {
	var sqls []string
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		sql := string(q)
		if strings.Contains(sql, "version()") {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		sqls = append(sqls, sql)
		switch {
		case strings.Contains(sql, "OVER ()"):
			io.WriteString(w, "[\"v\",\"c\",\"total\"]\n[\"String\",\"UInt64\",\"UInt64\"]\n[\"200\",\"70\",\"100\"]\n[\"404\",\"30\",\"100\"]\n")
		case strings.Contains(sql, "JSONAllPaths"):
			io.WriteString(w, "[\"path\",\"c\"]\n[\"String\",\"UInt64\"]\n[\"status\",\"100\"]\n[\"url\",\"90\"]\n[\"trace_id\",\"3\"]\n")
		case strings.HasPrefix(sql, "SELECT count() FROM"):
			io.WriteString(w, "[\"count()\"]\n[\"UInt64\"]\n[\"100\"]\n")
		default:
			t.Errorf("unexpected query: %s", sql)
		}
	})
	code, body := call(t, env.admin, env.srv, "GET", "/api/fields?index=web&index=app*&sourcetype=nginx:access&earliest=-1h", "")
	if code != 200 {
		t.Fatalf("fields: %d %v", code, body)
	}
	if body["sample"] != float64(100) {
		t.Errorf("sample: %v", body["sample"])
	}
	fields := body["fields"].([]any)
	names := []string{}
	for _, f := range fields {
		names = append(names, f.(map[string]any)["name"].(string))
	}
	if strings.Join(names, " ") != "host source sourcetype status url trace_id" {
		t.Errorf("fields: %v", names)
	}
	if fields[0].(map[string]any)["count"] != float64(100) || fields[5].(map[string]any)["count"] != float64(3) {
		t.Errorf("counts: %v", fields)
	}
	if len(sqls) != 2 || !strings.Contains(sqls[0], "(`index` = 'web' OR `index` LIKE 'app%')") || !strings.Contains(sqls[0], "`sourcetype` = 'nginx:access'") || !strings.Contains(sqls[1], "LIMIT 20000") {
		t.Errorf("sql: %q", sqls)
	}
	// Cached: the same question again asks nothing.
	n := len(sqls)
	if code, _ = call(t, env.admin, env.srv, "GET", "/api/fields?index=web&index=app*&sourcetype=nginx:access&earliest=-1h", ""); code != 200 || len(sqls) != n {
		t.Errorf("second call: %d, %d queries", code, len(sqls)-n)
	}
	// No index: every index but the platform's own.
	call(t, env.admin, env.srv, "GET", "/api/fields", "")
	// The literal holds a backslash and an underscore: LIKE's escaped underscore.
	if !strings.Contains(sqls[len(sqls)-1], "`index` NOT LIKE '\\\\_%'") {
		t.Errorf("no index: %q", sqls[len(sqls)-1])
	}
	// A field's values, with the count of events carrying it.
	code, body = call(t, env.admin, env.srv, "GET", "/api/fields?index=web&field=status", "")
	if code != 200 || body["field"] != "status" || body["sample"] != float64(100) {
		t.Fatalf("values: %d %v", code, body)
	}
	if vals := body["values"].([]any); len(vals) != 2 || vals[0].(map[string]any)["value"] != "200" || vals[0].(map[string]any)["count"] != float64(70) {
		t.Errorf("values: %v", vals)
	}
	if last := sqls[len(sqls)-1]; !strings.Contains(last, "toString(`fields`.`status`)") || !strings.Contains(last, "`fields`.`status` IS NOT NULL") {
		t.Errorf("values sql: %q", last)
	}
	// A core column is read as itself.
	call(t, env.admin, env.srv, "GET", "/api/fields?index=web&field=host", "")
	if last := sqls[len(sqls)-1]; !strings.Contains(last, "toString(`host`)") {
		t.Errorf("core sql: %q", last)
	}
	if code, _ = call(t, env.admin, env.srv, "GET", "/api/fields?earliest=yesterday", ""); code != 400 {
		t.Errorf("bad earliest: %d", code)
	}
}

// The search page's This search fields come from the job's own
// result, not from GET /api/fields: the first page of a done job
// carries the field summary of the events it returned, the job view
// carries the query and range that ran (what the page labels them
// with), and a search that matched nothing carries no fields at all,
// whatever the index holds.
func TestSearchFieldsComeFromTheJob(t *testing.T) {
	events := `["_time","_raw","host","source","sourcetype","index","_indextime","fields"]
["DateTime64(3)","String","String","String","String","String","DateTime64(3)","JSON"]
["2026-11-05 14:22:01.000","Failed password","web-01","syslog:5514","linux_secure","os","2026-11-05 14:22:02.000",{"action":"failure","src":"203.0.113.9"}]
["2026-11-05 14:22:09.000","Failed password","web-02","syslog:5514","linux_secure","os","2026-11-05 14:22:10.000",{"action":"failure"}]
`
	none := `["_time","_raw","host","source","sourcetype","index","_indextime","fields"]
["DateTime64(3)","String","String","String","String","String","DateTime64(3)","JSON"]
`
	var catalog int
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		sql := string(q)
		switch {
		case strings.Contains(sql, "version()"):
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
		case strings.Contains(sql, "JSONAllPaths"):
			catalog++
			io.WriteString(w, "[\"path\",\"c\"]\n[\"String\",\"UInt64\"]\n[\"mount\",\"100\"]\n")
		case strings.Contains(sql, "count()"):
			io.WriteString(w, "[\"_time\",\"count\"]\n[\"DateTime64(3)\",\"UInt64\"]\n")
		case strings.Contains(sql, "`mount`"):
			io.WriteString(w, none)
		default:
			io.WriteString(w, events)
		}
	})
	viewer := env.login(t, "viewer", testPassword)
	run := func(query string) (map[string]any, map[string]any) {
		t.Helper()
		code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs", `{"query":`+strconv.Quote(query)+`,"earliest":"-24h","latest":"now","limit":1000,"timeline":true,"fields":true,"wait_s":5}`)
		if code != 200 && code != 202 {
			t.Fatalf("submit %q: %d %v", query, code, body)
		}
		j := job(body)
		if j["state"] != "done" {
			_, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+j["id"].(string)+"?wait=5", "")
			if j = job(body); j["state"] != "done" {
				t.Fatalf("job %q: %v", query, body)
			}
		}
		code, page := call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+j["id"].(string)+"/results?offset=0&count=1000", "")
		if code != 200 {
			t.Fatalf("results %q: %d %v", query, code, page)
		}
		return j, page
	}

	j, page := run("index=os action=failure")
	if j["query"] != "index=os action=failure" || j["earliest"] != "-24h" || j["latest"] != "now" {
		t.Errorf("job view: %v", j)
	}
	fields := map[string]map[string]any{}
	for _, f := range page["fields"].([]any) {
		fields[f.(map[string]any)["name"].(string)] = f.(map[string]any)
	}
	if page["total"] != float64(2) || fields["action"]["count"] != float64(2) || fields["src"]["count"] != float64(1) || fields["host"]["distinct"] != float64(2) {
		t.Errorf("field summary of the returned events: total %v, fields %v", page["total"], fields)
	}

	// Nothing matched: no fields, though the index has some.
	_, page = run("index=_metrics source=firewall mount=/var/lib/logline")
	if page["total"] != float64(0) || page["events"] != true || page["fields"] != nil {
		t.Errorf("empty result: total %v, events %v, fields %v", page["total"], page["events"], page["fields"])
	}
	if catalog != 0 {
		t.Errorf("a search asked for the index's catalog %d times", catalog)
	}
}
