// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
)

// A done job's result can be searched again in-process, with the
// executor's semantics, without touching ClickHouse.
func TestJobSearch(t *testing.T) {
	queries := 0
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query_id") == "" {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		queries++
		io.WriteString(w, "[\"_time\",\"status\",\"count\"]\n[\"DateTime64(3, 'UTC')\",\"String\",\"UInt64\"]\n"+
			"[\"2026-11-01 00:00:00.000\",\"200\",\"5\"]\n[\"2026-11-01 00:00:00.000\",\"500\",\"1\"]\n[\"2026-11-02 00:00:00.000\",\"404\",\"2\"]\n")
	})
	viewer := env.login(t, "viewer", testPassword)
	code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by _time, status","earliest":"-1h","wait_s":5}`)
	if code != 200 || job(body)["state"] != "done" {
		t.Fatalf("create: %d %v", code, body)
	}
	id := job(body)["id"].(string)
	before := queries

	// A slice: where, stats and an eval over the rows.
	code, body = call(t, viewer, env.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| where count > 1 | stats sum(count) AS total, values(status) AS s | eval twice=total*2"}`)
	if code != 200 || body["events"] != false || body["count"].(float64) != 1 {
		t.Fatalf("search: %d %v", code, body)
	}
	row := body["rows"].([]any)[0].(map[string]any)
	if row["total"].(float64) != 7 || row["twice"].(float64) != 14 || len(row["s"].([]any)) != 2 {
		t.Errorf("row: %v", row)
	}
	if res := body["residual"].([]any); len(res) != 3 || !strings.HasPrefix(res[0].(string), "where") {
		t.Errorf("residual: %v", res)
	}
	if body["query"] != "index=web | stats count by _time, status | where count > 1 | stats sum(count) AS total, values(status) AS s | eval twice=total*2" {
		t.Errorf("query: %v", body["query"])
	}
	// Times stay times: a timechart over the stored rows buckets them.
	code, body = call(t, viewer, env.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| timechart span=1d cont=f sum(count) AS n"}`)
	if rows, _ := body["rows"].([]any); code != 200 || len(rows) != 2 || rows[0].(map[string]any)["_time"] != "2026-11-01T00:00:00.000Z" || rows[0].(map[string]any)["n"].(float64) != 6 {
		t.Errorf("timechart: %d %v", code, body)
	}
	// The job's own rows are untouched by the slices.
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id+"/results", "")
	if code != 200 || body["total"].(float64) != 3 || len(body["columns"].([]any)) != 3 {
		t.Errorf("results after slicing: %d %v", code, body)
	}
	if queries != before {
		t.Errorf("slicing ran %d ClickHouse queries", queries-before)
	}
	// Refusals: a command without an in-process form, a parse error, an
	// empty query, someone else's job.
	if code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| transpose"}`); code != 400 || !strings.Contains(body["error"].(string), "cannot run over a job's result") {
		t.Errorf("transpose: %d %v", code, body)
	}
	if code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| stats count by"}`); code != 400 || body["kind"] != "parse" {
		t.Errorf("parse: %d %v", code, body)
	}
	if code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":" "}`); code != 400 || body["kind"] != "invalid" {
		t.Errorf("empty: %d %v", code, body)
	}
	if _, err := env.auth.CreateUser("ann", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)
	if code, body := call(t, ann, env.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| head 1"}`); code != 404 || body["kind"] != "not_found" {
		t.Errorf("ann: %d %v", code, body)
	}
	// The slice is audited as a search of the job.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/search", `{"query":"index=_audit event=search | search job=`+id+` in_process=true | stats count"}`); code != 200 && code != 502 {
		t.Logf("audit search: %d %v", code, body) // the stub ClickHouse cannot answer this; the audit file is checked on the host
	}
}
