// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
)

const keptDB = "logline_jobs_test"

// TestKeptJobs: on ClickHouse, a job that ends is kept: a large result
// leaves the engine's memory and is read back in pages, streamed as
// NDJSON and CSV, and sliced; another engine (a fresh server on the same
// ClickHouse) finds the job, its rows, a failed job's error and the
// history, and deleting it there forgets it (D134-1 to 3).
func TestKeptJobs(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+keptDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+keptDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(keptDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Add(-time.Minute)
	var rows []map[string]any
	for i := 0; i < 3000; i++ {
		ts := now.Add(-time.Duration(i) * time.Second)
		rows = append(rows, map[string]any{"_time": ts.Format("2006-01-02 15:04:05.000"), "_indextime": ts.Format("2006-01-02 15:04:05.000"), "index": "web",
			"host": fmt.Sprintf("h%d", i%3), "source": "s", "sourcetype": "st", "_raw": fmt.Sprintf("n=%d", i), "fields": map[string]any{"n": i}})
	}
	if err := admin.Insert(ctx, "`"+keptDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	engine := func() *testEnv {
		return newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
			client, err := ch.Open(dsn, keptDB)
			if err != nil {
				t.Fatal(err)
			}
			c.Client, c.Database, c.KeepJobs = client, keptDB, true
		})
	}
	one := engine()
	code, body := call(t, one.admin, one.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by n","earliest":"-1d","wait_s":20}`)
	if code != 200 || job(body)["state"] != "done" || job(body)["result"].(map[string]any)["count"].(float64) != 3000 {
		t.Fatalf("submit: %d %v", code, body)
	}
	id := job(body)["id"].(string)
	// Kept, and let go of: the view says kept once the rows are written.
	deadline := time.Now().Add(15 * time.Second)
	for {
		_, body = call(t, one.admin, one.srv, "GET", "/api/v1/jobs/"+id, "")
		if job(body)["kept"] == true {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not kept: %v", body)
		}
		time.Sleep(100 * time.Millisecond)
	}
	code, body = call(t, one.admin, one.srv, "GET", "/api/v1/jobs/"+id+"/results?offset=2990&count=20", "")
	if code != 200 || body["total"].(float64) != 3000 || len(body["rows"].([]any)) != 10 {
		t.Fatalf("a page from ClickHouse: %d total=%v rows=%d", code, body["total"], len(body["rows"].([]any)))
	}
	get := func(e *testEnv, path string) (int, string) {
		resp, err := e.admin.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, nd := get(one, "/api/v1/jobs/"+id+"/results?format=ndjson"); code != 200 || strings.Count(nd, "\n") != 3000 || !strings.HasPrefix(nd, "{") {
		t.Errorf("ndjson: %d, %d lines", code, strings.Count(nd, "\n"))
	}
	if code, csv := get(one, "/api/v1/jobs/"+id+"/results?format=csv"); code != 200 || strings.Count(csv, "\r\n") != 3001 || !strings.HasPrefix(csv, "n,count") {
		t.Errorf("csv: %d, %d lines, %.30q", code, strings.Count(csv, "\r\n"), csv)
	}
	// A page of the kept result as CSV and as NDJSON: the last two rows.
	if code, csv := get(one, "/api/v1/jobs/"+id+"/results?format=csv&offset=2998&count=5"); code != 200 || strings.Count(csv, "\r\n") != 3 || !strings.HasPrefix(csv, "n,count") {
		t.Errorf("csv page: %d, %d lines, %.60q", code, strings.Count(csv, "\r\n"), csv)
	}
	if code, nd := get(one, "/api/v1/jobs/"+id+"/results?format=ndjson&offset=2998"); code != 200 || strings.Count(nd, "\n") != 2 {
		t.Errorf("ndjson page: %d, %d lines", code, strings.Count(nd, "\n"))
	}
	code, body = call(t, one.admin, one.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| stats sum(count) AS total, max(n) AS top"}`)
	if code != 200 || fmt.Sprint(body["rows"]) != "[map[top:2999 total:3000]]" {
		t.Errorf("slice of a kept result: %d %v", code, body["rows"])
	}
	// A job that fails is kept with its error.
	code, body = call(t, one.admin, one.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by","wait_s":10}`)
	failed := job(body)["id"].(string)
	if job(body)["state"] != "failed" {
		t.Fatalf("failing job: %d %v", code, body)
	}
	time.Sleep(500 * time.Millisecond)

	// Another engine on the same ClickHouse.
	two := engine()
	code, body = call(t, two.admin, two.srv, "GET", "/api/v1/jobs/"+id, "")
	if code != 200 || job(body)["state"] != "done" || job(body)["kept"] != true {
		t.Fatalf("the other engine reads it: %d %v", code, body)
	}
	code, body = call(t, two.admin, two.srv, "GET", "/api/v1/jobs/"+id+"/results?count=5", "")
	if code != 200 || len(body["rows"].([]any)) != 5 || body["total"].(float64) != 3000 {
		t.Fatalf("its rows there: %d %v", code, body["total"])
	}
	code, body = call(t, two.admin, two.srv, "GET", "/api/v1/jobs/"+failed+"/results", "")
	if code != 400 || body["kind"] != "parse" {
		t.Errorf("a kept failed job's error: %d %v", code, body)
	}
	_, body = call(t, two.admin, two.srv, "GET", "/api/v1/jobs", "")
	ids := map[string]bool{}
	for _, j := range body["jobs"].([]any) {
		ids[j.(map[string]any)["id"].(string)] = true
	}
	if !ids[id] || !ids[failed] {
		t.Errorf("the history on the other engine lacks the jobs: %v", ids)
	}
	// The viewer does not see the admin's job, there either.
	viewer := two.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, two.srv, "GET", "/api/v1/jobs/"+id, ""); code != 404 {
		t.Errorf("another account: %d", code)
	}
	if code, _ := call(t, two.admin, two.srv, "DELETE", "/api/v1/jobs/"+id, ""); code != 200 {
		t.Fatalf("delete there: %d", code)
	}
	if code, _ := call(t, two.admin, two.srv, "GET", "/api/v1/jobs/"+id, ""); code != 404 {
		t.Errorf("after the delete: %d", code)
	}
}
