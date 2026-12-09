// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/history"
)

// TestJobProgressPagesHistory covers what the search page needs of jobs:
// a running job's progress read from system.processes, later pages of a
// result without the summary (brief), and a job with history: true in
// the owner's search history.
func TestJobProgressPagesHistory(t *testing.T) {
	var once sync.Once
	started, release := make(chan string, 4), make(chan struct{})
	inClause := regexp.MustCompile(`IN \('([^']+)'`)
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		switch {
		case strings.Contains(sql, "system.processes"):
			// The progress query names the running jobs' ids; answer for
			// the first with numbers the way ClickHouse's JSONCompact
			// output writes them (64-bit integers as strings).
			m := inClause.FindStringSubmatch(sql)
			if m == nil {
				t.Errorf("progress query without ids: %s", sql)
				return
			}
			io.WriteString(w, "[\"id\",\"r\",\"b\",\"t\",\"m\",\"e\"]\n[\"String\",\"UInt64\",\"UInt64\",\"UInt64\",\"Int64\",\"Float64\"]\n[\""+m[1]+"\",\"1200\",\"34000\",\"5000\",\"1048576\",1.5]\n")
		case r.URL.Query().Get("query_id") != "":
			started <- r.URL.Query().Get("query_id")
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			io.WriteString(w, "[\"status\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"200\",\"5\"]\n[\"500\",\"1\"]\n[\"404\",\"2\"]\n[\"301\",\"7\"]\n[\"302\",\"3\"]\n")
		default:
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
		}
	}, func(c *Config) {
		h, err := history.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		c.History = h
	})
	viewer := env.login(t, "viewer", testPassword)

	code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by status","earliest":"-1h","history":true}`)
	if code != 202 {
		t.Fatalf("submit: %d %v", code, body)
	}
	id := job(body)["id"].(string)
	if qid := <-started; qid != id {
		t.Fatalf("query id %q, job %q", qid, id)
	}

	// While it runs, the job and the list carry its progress.
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id, "")
	j := job(body)
	if code != 200 || j["state"] != "running" {
		t.Fatalf("running job: %d %v", code, body)
	}
	p, _ := j["progress"].(map[string]any)
	if p == nil || p["read_rows"].(float64) != 1200 || p["read_bytes"].(float64) != 34000 || p["total_rows"].(float64) != 5000 || p["memory_bytes"].(float64) != 1048576 || p["elapsed_ms"].(float64) != 1500 {
		t.Errorf("progress = %v", j["progress"])
	}
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs", "")
	if list, _ := body["jobs"].([]any); code != 200 || len(list) != 1 || list[0].(map[string]any)["progress"] == nil {
		t.Errorf("list while running: %d %v", code, body)
	}

	// Done: the first page carries the whole summary, a brief later page
	// the rows alone, and the search is in the owner's history.
	once.Do(func() { close(release) })
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id+"?wait=5", "")
	if code != 200 || job(body)["state"] != "done" || job(body)["progress"] != nil {
		t.Fatalf("after release: %d %v", code, body)
	}
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id+"/results?offset=0&count=2", "")
	if rows, _ := body["rows"].([]any); code != 200 || len(rows) != 2 || body["total"].(float64) != 5 || body["sql"] == "" || body["sql"] == nil {
		t.Errorf("first page: %d %v", code, body)
	}
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id+"/results?offset=2&count=2&brief=1", "")
	rows, _ := body["rows"].([]any)
	if code != 200 || len(rows) != 2 || body["offset"].(float64) != 2 || body["total"].(float64) != 5 || body["count"].(float64) != 2 {
		t.Errorf("brief page: %d %v", code, body)
	}
	if body["sql"] != "" || body["fields"] != nil || body["timeline"] != nil || body["stages"] != nil {
		t.Errorf("brief page carries the summary: %v", body)
	}
	if rows[0].(map[string]any)["status"] != "404" {
		t.Errorf("brief page rows = %v", rows)
	}
	code, body = call(t, viewer, env.srv, "GET", "/api/history", "")
	hist, _ := body["history"].([]any)
	if code != 200 || len(hist) != 1 || hist[0].(map[string]any)["query"] != "index=web | stats count by status" || hist[0].(map[string]any)["count"].(float64) != 5 {
		t.Errorf("history: %d %v", code, body)
	}
}
