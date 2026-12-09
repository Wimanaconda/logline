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

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
)

const shareDB = "logline_jobshare_test"

// TestSharedJobs: on ClickHouse, a done job shared by its owner opens
// for every other account that may search, on this engine and on
// another one, from its shared copy once the job's own rows have
// expired, whatever the reader's index access: an account that cannot
// search the job's index reads its rows and slices them, and the same
// search submitted again by it runs with its own access and finds
// nothing (D358-3 as the owner changed it on 2026-11-18). Before the
// share and after the unshare nobody else opens it, and nobody signed
// out ever does; sharing again renews it without doubling its rows;
// unsharing puts its own lifetime back, so a result past it reads as
// expired. A jobs table made before sharing gets the new record
// lifetime when the engine starts (D358-1 to 4).
func TestSharedJobs(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+shareDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+shareDB+"` SYNC") }) // best effort: a leftover test database
	for _, stmt := range schema.Statements(shareDB) {
		if err := admin.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	// The jobs table as 1.3 made it: its record lived a week after the
	// job ended, whatever its expiry.
	if err := admin.Exec(ctx, "CREATE TABLE `"+shareDB+"`.`jobs` (`id` String, `owner` String, `state` LowCardinality(String), "+
		"`created` DateTime64(3, 'UTC'), `finished` DateTime64(3, 'UTC'), `expires` DateTime64(3, 'UTC'), `version` UInt64, `deleted` UInt8, "+
		"`doc` String CODEC(ZSTD(3))) ENGINE = ReplacingMergeTree(`version`) ORDER BY `id` TTL toDateTime(`finished`) + toIntervalDay(7)"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Minute)
	var rows []map[string]any
	for i := 0; i < 3000; i++ {
		ts := now.Add(-time.Duration(i) * time.Second)
		rows = append(rows, map[string]any{"_time": ts.Format("2006-01-02 15:04:05.000"), "_indextime": ts.Format("2006-01-02 15:04:05.000"), "index": "web",
			"host": fmt.Sprintf("h%d", i%3), "source": "s", "sourcetype": "st", "_raw": fmt.Sprintf("n=%d", i), "fields": map[string]any{"n": i}})
	}
	if err := admin.Insert(ctx, "`"+shareDB+"`.`events`", rows); err != nil {
		t.Fatal(err)
	}
	engine := func() *testEnv {
		e := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
			client, err := ch.Open(dsn, shareDB)
			if err != nil {
				t.Fatal(err)
			}
			c.Client, c.Database, c.KeepJobs = client, shareDB, true
		})
		// alice shares; the viewer (readonly) holds the same indexes;
		// narrow holds another index only, and reads the shared rows all
		// the same.
		if _, err := e.auth.CreateUser("alice", "", auth.RoleUser, testPassword, false); err != nil {
			t.Fatal(err)
		}
		if code, body := call(t, e.admin, e.srv, "POST", "/api/roles", `{"name":"narrow","capabilities":["search"],"indexes":["other"]}`); code != 201 {
			t.Fatalf("role: %d %v", code, body)
		}
		if _, err := e.auth.CreateUser("narrow", "", auth.Role("narrow"), testPassword, false); err != nil {
			t.Fatal(err)
		}
		return e
	}
	one := engine()
	alice, viewer, narrow := one.login(t, "alice", testPassword), one.login(t, "viewer", testPassword), one.login(t, "narrow", testPassword)

	// The table made before sharing now keeps a shared record as long.
	res, err := admin.Query(ctx, "SELECT engine_full FROM system.tables WHERE database = '"+shareDB+"' AND name = 'jobs'")
	if err != nil || len(res.Rows) == 0 {
		t.Fatal(err)
	}
	call(t, alice, one.srv, "GET", "/api/v1/jobs", "") // makes the tables
	if res, err = admin.Query(ctx, "SELECT engine_full FROM system.tables WHERE database = '"+shareDB+"' AND name = 'jobs'"); err != nil || !strings.Contains(fmt.Sprint(res.Rows[0][0]), "greatest(") {
		t.Fatalf("the record lifetime was not moved: %v %v", res, err)
	}

	// A job with a short lifetime of its own, kept and let go of.
	code, body := call(t, alice, one.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by n","earliest":"-1d","wait_s":20,"ttl_s":8}`)
	if code != 200 || job(body)["state"] != "done" {
		t.Fatalf("submit: %d %v", code, body)
	}
	id := job(body)["id"].(string)
	ownExpiry, _ := time.Parse(time.RFC3339Nano, job(body)["expires"].(string))
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		_, body = call(t, alice, one.srv, "GET", "/api/v1/jobs/"+id, "")
		if job(body)["kept"] == true {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not kept: %v", body)
		}
	}
	// Not shared: nobody else opens it, and only its owner shares it.
	if code, _ := call(t, viewer, one.srv, "GET", "/api/v1/jobs/"+id, ""); code != 404 {
		t.Errorf("before the share, another account: %d", code)
	}
	if code, _ := call(t, viewer, one.srv, "POST", "/api/v1/jobs/"+id+"/share", ""); code != 404 {
		t.Errorf("another account shares it: %d", code)
	}
	code, body = call(t, alice, one.srv, "POST", "/api/v1/jobs/"+id+"/share", "")
	v := job(body)
	if code != 200 || v["shared"] != true || v["shared_by"] != "alice" || v["shared_until"] != v["expires"] || !strings.Contains(fmt.Sprint(body["link"]), "job="+id) {
		t.Fatalf("share: %d %v", code, body)
	}
	until, _ := time.Parse(time.RFC3339Nano, v["shared_until"].(string))
	if d := time.Until(until); d < 7*24*time.Hour-time.Minute || d > 7*24*time.Hour {
		t.Errorf("shared until %v from now", d)
	}
	count := func(sql string) int64 {
		t.Helper()
		r, err := admin.Query(ctx, sql)
		if err != nil {
			t.Fatal(err)
		}
		return toInt(r.Rows[0][0])
	}
	if n := count("SELECT count() FROM `" + shareDB + "`.`job_rows_shared` WHERE id = '" + id + "'"); n != 3000 {
		t.Errorf("rows shared: %d", n)
	}
	if n := count("SELECT count() FROM `" + shareDB + "`.`jobs` WHERE id = '" + id + "' AND toDateTime(expires) > now() + toIntervalDay(6)"); n != 1 {
		t.Errorf("the record's expiry is not the share's: %d", n)
	}

	// While the engine that ran it still holds it, the viewer opens it
	// there too.
	code, body = call(t, viewer, one.srv, "GET", "/api/v1/jobs/"+id, "")
	if code != 200 || job(body)["shared"] != true || job(body)["kept"] != true {
		t.Fatalf("the viewer opens the held job: %d %v", code, body)
	}
	if code, body = call(t, viewer, one.srv, "GET", "/api/v1/jobs/"+id+"/results?count=5", ""); code != 200 || body["total"].(float64) != 3000 {
		t.Fatalf("the held job's rows: %d %v", code, body)
	}

	// Past the job's own expiry, its rows gone from job_rows.
	time.Sleep(time.Until(ownExpiry) + time.Second)
	if err := admin.Exec(ctx, "OPTIMIZE TABLE `"+shareDB+"`.`job_rows` FINAL"); err != nil {
		t.Fatal(err)
	}
	if n := count("SELECT count() FROM `" + shareDB + "`.`job_rows` WHERE id = '" + id + "'"); n != 0 {
		t.Fatalf("the job's own rows did not expire: %d", n)
	}
	get := func(c *http.Client, e *testEnv, path string) (int, string) {
		t.Helper()
		resp, err := c.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	two := engine()
	for _, e := range []*testEnv{one, two} {
		reader := viewer
		if e == two {
			reader = two.login(t, "viewer", testPassword)
		}
		code, body = call(t, reader, e.srv, "GET", "/api/v1/jobs/"+id, "")
		if code != 200 || job(body)["shared"] != true || job(body)["shared_by"] != "alice" || job(body)["user"] != "alice" {
			t.Fatalf("the viewer opens it: %d %v", code, body)
		}
		code, body = call(t, reader, e.srv, "GET", "/api/v1/jobs/"+id+"/results?offset=2990&count=20", "")
		if code != 200 || body["total"].(float64) != 3000 || len(body["rows"].([]any)) != 10 {
			t.Fatalf("its rows from the shared copy: %d %v", code, body["total"])
		}
		if code, nd := get(reader, e, "/api/v1/jobs/"+id+"/results?format=ndjson"); code != 200 || strings.Count(nd, "\n") != 3000 {
			t.Errorf("ndjson: %d, %d lines", code, strings.Count(nd, "\n"))
		}
		code, body = call(t, reader, e.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| stats sum(count) AS total"}`)
		if code != 200 || fmt.Sprint(body["rows"]) != "[map[total:3000]]" {
			t.Errorf("a slice of the shared result: %d %v", code, body)
		}
		// The viewer does not manage it.
		if code, _ := call(t, reader, e.srv, "DELETE", "/api/v1/jobs/"+id, ""); code != 404 {
			t.Errorf("the viewer deletes it: %d", code)
		}
	}
	// An account that cannot search the job's index reads the shared
	// rows as the viewer does, on both engines, and slices them; it
	// manages nothing.
	for _, e := range []*testEnv{one, two} {
		reader := narrow
		if e == two {
			reader = two.login(t, "narrow", testPassword)
		}
		code, body = call(t, reader, e.srv, "GET", "/api/v1/jobs/"+id, "")
		if code != 200 || job(body)["shared"] != true || job(body)["result"] == nil {
			t.Fatalf("an account without its indexes opens it: %d %v", code, body)
		}
		code, body = call(t, reader, e.srv, "GET", "/api/v1/jobs/"+id+"/results?offset=2990&count=20", "")
		if code != 200 || body["total"].(float64) != 3000 || len(body["rows"].([]any)) != 10 {
			t.Fatalf("an account without its indexes, results: %d %v", code, body["total"])
		}
		if code, csv := get(reader, e, "/api/v1/jobs/"+id+"/results?format=csv"); code != 200 || strings.Count(csv, "\r\n") != 3001 {
			t.Errorf("an account without its indexes, csv: %d, %d lines", code, strings.Count(csv, "\r\n"))
		}
		code, body = call(t, reader, e.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| stats sum(count) AS total"}`)
		if code != 200 || fmt.Sprint(body["rows"]) != "[map[total:3000]]" {
			t.Errorf("an account without its indexes, a slice: %d %v", code, body)
		}
		for _, m := range []string{"DELETE /api/v1/jobs/" + id, "POST /api/v1/jobs/" + id + "/share", "DELETE /api/v1/jobs/" + id + "/share"} {
			method, path, _ := strings.Cut(m, " ")
			if code, _ := call(t, reader, e.srv, method, path, ""); code != 404 {
				t.Errorf("an account without its indexes, %s: %d", m, code)
			}
		}
	}
	// API tokens read the shared job only when their shared_results
	// allows it (D364-2): on by default without an index list, off by
	// default with one; a token kept off reads it as not found, its
	// rows and slices too. The viewer is readonly and makes its own
	// tokens (#364).
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"no index list", `{"name":"all"}`, 200},
		{"an index list", `{"name":"web only","indexes":["web"]}`, 404},
		{"an index list, shared results on", `{"name":"web and shared","indexes":["web"],"shared_results":true}`, 200},
		{"no index list, shared results off", `{"name":"no shared","shared_results":false}`, 404},
	} {
		code, body := call(t, viewer, one.srv, "POST", "/api/tokens", c.body)
		if code != 201 {
			t.Fatalf("%s: token: %d %v", c.name, code, body)
		}
		secret := body["secret"].(string)
		if code, _ := bearerCall(t, one, secret, "GET", "/api/v1/jobs/"+id, ""); code != c.want {
			t.Errorf("a token with %s reads the shared job: %d, want %d", c.name, code, c.want)
		}
		if code, _ := bearerCall(t, one, secret, "GET", "/api/v1/jobs/"+id+"/results?count=5", ""); code != c.want {
			t.Errorf("a token with %s reads the shared rows: %d, want %d", c.name, code, c.want)
		}
		if code, _ := bearerCall(t, one, secret, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| stats count"}`); code != c.want {
			t.Errorf("a token with %s slices the shared rows: %d, want %d", c.name, code, c.want)
		}
	}
	// The owner's tokens kept off shared results read her own job as
	// they would without the share: one with all her indexes reads it;
	// one kept to web does not, since the job ran over all of hers.
	for _, c := range []struct {
		body string
		want int
	}{
		{`{"name":"mine","shared_results":false}`, 200},
		{`{"name":"mine, web","indexes":["web"]}`, 403},
	} {
		code, body = call(t, alice, one.srv, "POST", "/api/tokens", c.body)
		if code != 201 || body["token"].(map[string]any)["shared_results"] != false {
			t.Fatalf("alice's token: %d %v", code, body)
		}
		if code, _ := bearerCall(t, one, body["secret"].(string), "GET", "/api/v1/jobs/"+id+"/results?count=5", ""); code != c.want {
			t.Errorf("the owner's token %s reads her own shared job: %d, want %d", c.body, code, c.want)
		}
	}

	// Run again: the same search, submitted by that account, runs with
	// its own access and finds nothing in an index it may not read.
	code, body = call(t, narrow, one.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by n","earliest":"-1d","wait_s":20}`)
	if code != 200 || job(body)["state"] != "done" || job(body)["user"] != "narrow" || job(body)["id"] == id {
		t.Fatalf("run again by an account without its indexes: %d %v", code, body)
	}
	again := job(body)["id"].(string)
	if code, body = call(t, narrow, one.srv, "GET", "/api/v1/jobs/"+again+"/results", ""); code != 200 || body["total"].(float64) != 0 {
		t.Errorf("run again found what the account may not read: %d %v", code, body["total"])
	}
	if code, _ := call(t, viewer, one.srv, "GET", "/api/v1/jobs/"+again, ""); code != 404 {
		t.Errorf("the run-again job, not shared, read by another account: %d", code)
	}
	if code, _ := call(t, &http.Client{}, one.srv, "GET", "/api/v1/jobs/"+id, ""); code != 401 {
		t.Errorf("signed out: %d", code)
	}
	opened := auditLines(t, one.dir, "job.open_shared")
	actors := map[string]bool{}
	for _, l := range opened {
		if l.Target == id {
			actors[l.Actor] = true
		}
	}
	if !actors["viewer"] || !actors["narrow"] || actors["alice"] {
		t.Errorf("job.open_shared: %v", opened)
	}
	// The owner's list says it is shared, and until when, on any engine.
	_, body = call(t, two.login(t, "alice", testPassword), two.srv, "GET", "/api/v1/jobs", "")
	listed := false
	for _, j := range body["jobs"].([]any) {
		if j := j.(map[string]any); j["id"] == id {
			listed = j["shared"] == true && j["shared_until"] == v["shared_until"] && j["expires"] == v["shared_until"]
		}
	}
	if !listed {
		t.Errorf("the list on the other engine does not say it is shared: %v", body["jobs"])
	}

	// Sharing again renews it from the shared copy; the rows read once.
	time.Sleep(10 * time.Millisecond)
	code, body = call(t, alice, one.srv, "POST", "/api/v1/jobs/"+id+"/share", "")
	if code != 200 || job(body)["shared_until"] == v["shared_until"] {
		t.Fatalf("renew: %d %v", code, body)
	}
	code, body = call(t, viewer, one.srv, "GET", "/api/v1/jobs/"+id+"/results?count=0", "")
	if code != 200 || body["total"].(float64) != 3000 || len(body["rows"].([]any)) != 3000 {
		t.Fatalf("after the renewal: %d %v", code, body["total"])
	}

	// Unsharing puts the job's own lifetime back: past, so expired.
	code, body = call(t, alice, one.srv, "DELETE", "/api/v1/jobs/"+id+"/share", "")
	if code != 200 || body["was_shared"] != true || job(body)["shared"] != nil || job(body)["result_expired"] != true {
		t.Fatalf("unshare: %d %v", code, body)
	}
	for _, c := range []*http.Client{viewer, narrow} {
		if code, _ := call(t, c, one.srv, "GET", "/api/v1/jobs/"+id, ""); code != 404 {
			t.Errorf("after the unshare, another account: %d", code)
		}
	}
	if code, _ := call(t, alice, one.srv, "GET", "/api/v1/jobs/"+id+"/results", ""); code != 410 {
		t.Errorf("after the unshare, the owner's results: %d", code)
	}
	if n := count("SELECT count() FROM `" + shareDB + "`.`job_rows_shared` WHERE id = '" + id + "'"); n != 0 {
		t.Errorf("rows still shared: %d", n)
	}
	if n := count("SELECT count() FROM `" + shareDB + "`.`jobs` WHERE id = '" + id + "'"); n != 1 {
		t.Errorf("record versions after the unshare: %d, want the unshared one alone", n)
	}
	if code, body := call(t, alice, one.srv, "POST", "/api/v1/jobs/"+id+"/share", ""); code != 410 || body["kind"] != "expired" {
		t.Errorf("sharing an expired result: %d %v", code, body)
	}
	for _, ev := range []string{"job.share", "job.unshare"} {
		if lines := auditLines(t, one.dir, ev); len(lines) == 0 || lines[0].Actor != "alice" || lines[0].Target != id {
			t.Errorf("%s: %v", ev, lines)
		}
	}
}
