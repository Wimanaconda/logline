// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
)

// jobCall is call with a bearer token instead of a session.
func jobCall(t *testing.T, srv string, secret, method, path, body string) (int, map[string]any, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, srv+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header
}

func job(body map[string]any) map[string]any {
	j, _ := body["job"].(map[string]any)
	return j
}

func TestJobs(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query_id") == "" {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		io.WriteString(w, "[\"status\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"200\",\"5\"]\n[\"500\",\"1\"]\n[\"404\",\"2\"]\n")
	})
	viewer := env.login(t, "viewer", testPassword)

	// The index and the description need only a sign-in.
	if code, body := call(t, viewer, env.srv, "GET", "/api/v1", ""); code != 200 || body["openapi"] != "/api/v1/openapi.json" {
		t.Errorf("index: %d %v", code, body)
	}
	if code, body := call(t, viewer, env.srv, "GET", "/api/v1/openapi.json", ""); code != 200 || body["openapi"] != "3.1.0" || body["paths"].(map[string]any)["/api/v1/jobs/{id}/results"] == nil {
		t.Errorf("openapi: %d %v", code, body["openapi"])
	}
	if code, _, _ := jobCall(t, env.srv.URL, "", "GET", "/api/v1/openapi.json", ""); code != 401 {
		t.Errorf("openapi without auth: %d", code)
	}

	// A readonly account submits a job and waits for it.
	code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs", `{"query":" index=web | stats count by status ","earliest":"-1h"}`)
	if code != 202 || job(body)["user"] != "viewer" || job(body)["query"] != "index=web | stats count by status" || job(body)["latest"] != "now" || job(body)["ttl_s"].(float64) != 600 {
		t.Fatalf("create: %d %v", code, body)
	}
	id := job(body)["id"].(string)
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id+"?wait=5", "")
	j := job(body)
	if code != 200 || j["state"] != "done" || j["results"] != "/api/v1/jobs/"+id+"/results" || j["started"] == nil || j["expires"] == nil {
		t.Fatalf("wait: %d %v", code, body)
	}
	if sum := j["result"].(map[string]any); sum["count"].(float64) != 3 || sum["columns"].([]any)[1] != "count" || sum["events"] != false {
		t.Errorf("summary: %v", sum)
	}
	// Its results, whole and paged.
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id+"/results", "")
	if code != 200 || body["total"].(float64) != 3 || body["count"].(float64) != 3 || len(body["rows"].([]any)) != 3 || body["sql"] == nil {
		t.Fatalf("results: %d %v", code, body)
	}
	code, body = call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id+"/results?offset=1&count=1", "")
	if rows := body["rows"].([]any); code != 200 || body["offset"].(float64) != 1 || body["count"].(float64) != 1 || rows[0].(map[string]any)["status"] != "500" {
		t.Errorf("page: %d %v", code, body)
	}
	req, _ := http.NewRequest("GET", env.srv.URL+"/api/v1/jobs/"+id+"/results?format=csv", nil)
	resp, err := viewer.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	csvBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/csv; charset=utf-8" || string(csvBody) != "status,count\r\n200,5\r\n500,1\r\n404,2\r\n" {
		t.Errorf("csv: %s %q", resp.Header.Get("Content-Type"), csvBody)
	}
	// offset or count pages a CSV or an NDJSON result too, as the JSON
	// form is paged; with neither, every row is sent.
	file := func(query string) (ctype, body string) {
		t.Helper()
		req, _ := http.NewRequest("GET", env.srv.URL+"/api/v1/jobs/"+id+"/results?"+query, nil)
		resp, err := viewer.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.Header.Get("Content-Type"), string(b)
	}
	for query, want := range map[string]string{
		"format=csv&offset=1&count=1": "status,count\r\n500,1\r\n",
		"format=csv&offset=2":         "status,count\r\n404,2\r\n",
		"format=csv&count=2":          "status,count\r\n200,5\r\n500,1\r\n",
		"format=csv&offset=9":         "status,count\r\n",
		"format=csv&offset=0&count=0": "status,count\r\n200,5\r\n500,1\r\n404,2\r\n",
	} {
		if ctype, got := file(query); ctype != "text/csv; charset=utf-8" || got != want {
			t.Errorf("%s: %s %q, want %q", query, ctype, got, want)
		}
	}
	if ctype, got := file("format=ndjson"); ctype != "application/x-ndjson" || strings.Count(got, "\n") != 3 || !strings.HasPrefix(got, `{"count":"5","status":"200"}`) {
		t.Errorf("ndjson: %s %q", ctype, got)
	}
	if ctype, got := file("format=ndjson&offset=1&count=1"); ctype != "application/x-ndjson" || got != `{"count":"1","status":"500"}`+"\n" {
		t.Errorf("ndjson page: %s %q", ctype, got)
	}
	// The job is in the viewer's list and the admin's; another account sees
	// nothing of it.
	if code, body := call(t, viewer, env.srv, "GET", "/api/v1/jobs", ""); code != 200 || len(body["jobs"].([]any)) != 1 || body["kept"].(float64) != 1 {
		t.Errorf("list: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/v1/jobs/"+id, ""); code != 200 || job(body)["user"] != "viewer" {
		t.Errorf("admin get: %d %v", code, body)
	}
	if _, err := env.auth.CreateUser("ann", "", auth.RoleUser, testPassword, false); err != nil {
		t.Fatal(err)
	}
	ann := env.login(t, "ann", testPassword)
	if code, body := call(t, ann, env.srv, "GET", "/api/v1/jobs/"+id, ""); code != 404 || body["kind"] != "not_found" {
		t.Errorf("ann get: %d %v", code, body)
	}
	if code, _ := call(t, ann, env.srv, "DELETE", "/api/v1/jobs/"+id, ""); code != 404 {
		t.Errorf("ann delete: %d", code)
	}
	if code, body := call(t, ann, env.srv, "GET", "/api/v1/jobs", ""); code != 200 || len(body["jobs"].([]any)) != 0 {
		t.Errorf("ann list: %d %v", code, body)
	}

	// A search-scoped token submits and waits in one call.
	code, body = call(t, env.admin, env.srv, "POST", "/api/tokens", `{"name":"ci","scope":"search"}`)
	if code != 201 {
		t.Fatalf("token: %d %v", code, body)
	}
	secret := body["secret"].(string)
	code, body, hdr := jobCall(t, env.srv.URL, secret, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by status","wait_s":5,"ttl_s":99999}`)
	tj := job(body)
	if code != 200 || tj["state"] != "done" || tj["via"] != "token" || tj["ttl_s"].(float64) != 3600 || hdr.Get("Location") != "/api/v1/jobs/"+tj["id"].(string) {
		t.Fatalf("token job: %d %v %v", code, body, hdr)
	}

	// A query that does not parse is a failed job, with the error the
	// synchronous search would have given; its results answer the same.
	code, body = call(t, viewer, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by","wait_s":5}`)
	fj := job(body)
	if code != 200 || fj["state"] != "failed" || fj["result"] != nil {
		t.Fatalf("failed job: %d %v", code, body)
	}
	if e := fj["error"].(map[string]any); e["kind"] != "parse" || e["status"].(float64) != 400 || e["detail"].(map[string]any)["pos"] == nil {
		t.Errorf("failed job error: %v", e)
	}
	if code, body := call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+fj["id"].(string)+"/results", ""); code != 400 || body["kind"] != "parse" || body["job"] == nil {
		t.Errorf("failed results: %d %v", code, body)
	}
	// Bad submissions.
	for _, c := range []string{`{"query":""}`, `{"query":"index=web","tz":"Mars/Olympus"}`, `{"query":"index=web","ttl_s":-1}`, `nope`} {
		if code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs", c); code != 400 || body["kind"] != "invalid" {
			t.Errorf("%s: %d %v", c, code, body)
		}
	}
	if code, body := call(t, viewer, env.srv, "GET", "/api/v1/jobs/nope", ""); code != 404 || body["kind"] != "not_found" {
		t.Errorf("missing: %d %v", code, body)
	}

	// Delete releases the result.
	if code, body := call(t, viewer, env.srv, "DELETE", "/api/v1/jobs/"+id, ""); code != 200 || body["was"] != "done" {
		t.Errorf("delete: %d %v", code, body)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/v1/jobs/"+id, ""); code != 404 {
		t.Errorf("after delete: %d", code)
	}

	// Audit: the submit, the search it ran (with the job id, as the
	// submitting account), and the delete.
	creates := auditLines(t, env.dir, "job.create")
	if len(creates) != 3 || creates[0].Actor != "viewer" || creates[0].Target != id || creates[0].Details["query"] != "index=web | stats count by status" {
		t.Errorf("job.create lines: %+v", creates)
	}
	var ran bool
	for _, l := range auditLines(t, env.dir, "search") {
		if l.Details["job"] == id {
			ran = l.OK && l.Actor == "viewer" && l.Details["query_id"] == id && l.Details["count"].(float64) == 3 && l.RequestID == creates[0].RequestID
		}
	}
	if !ran {
		t.Error("no search audit line for the job")
	}
	if dels := auditLines(t, env.dir, "job.delete"); len(dels) != 1 || dels[0].Target != id || dels[0].Details["state"] != "done" {
		t.Errorf("job.delete lines: %+v", dels)
	}
}

func TestJobsQueueAndCancel(t *testing.T) {
	f := newSlow()
	env := newTest(t, f.handler, func(c *Config) {
		c.Limits.Concurrency, c.Limits.PerUser, c.Limits.PerAdmin = 3, 1, 1
		c.JobsPerUser = 3
	})
	// The first job runs; the second waits on the admin's cap behind it.
	code, body := call(t, env.admin, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count"}`)
	if code != 202 {
		t.Fatalf("first: %d %v", code, body)
	}
	first := job(body)["id"].(string)
	if qid := <-f.started; qid != first {
		t.Fatalf("query id %q, job %q", qid, first)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count","wait_s":1}`)
	second := job(body)
	if code != 202 || second["state"] != "queued" || second["queue_ahead"].(float64) != 0 || second["started"] != nil {
		t.Fatalf("second: %d %v", code, body)
	}
	// Their state shows beside the running searches, and the running
	// job is a running search: cancelling it there cancels the job.
	if code, body := call(t, env.admin, env.srv, "GET", "/api/searches", ""); code != 200 || body["jobs"].(map[string]any)["queued"].(float64) != 1 || body["running"].(float64) != 1 {
		t.Errorf("searches: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/v1/jobs/"+first+"/results", ""); code != 409 || body["kind"] != "running" {
		t.Errorf("results while running: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/searches/"+first, ""); code != 200 {
		t.Fatalf("cancel search: %d", code)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/v1/jobs/"+first+"?wait=5", "")
	if code != 200 || job(body)["state"] != "cancelled" || job(body)["error"].(map[string]any)["kind"] != "cancelled" {
		t.Fatalf("after cancel: %d %v", code, body)
	}
	if k := f.killed(); len(k) != 1 || !strings.Contains(k[0], "'"+first+"'") {
		t.Errorf("kills = %q", k)
	}
	if code, body := call(t, env.admin, env.srv, "GET", "/api/v1/jobs/"+first+"/results", ""); code != 409 || body["kind"] != "cancelled" {
		t.Errorf("cancelled results: %d %v", code, body)
	}
	// The slot freed, the second job starts; deleting it cancels its search.
	secondID := second["id"].(string)
	if qid := <-f.started; qid != secondID {
		t.Fatalf("second started as %q", qid)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/v1/jobs/"+secondID, ""); code != 200 || body["was"] != "running" {
		t.Errorf("delete running: %d %v", code, body)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(f.killed()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if k := f.killed(); len(k) != 2 || !strings.Contains(k[1], "'"+secondID+"'") {
		t.Errorf("kills = %q", k)
	}
	if cancels := auditLines(t, env.dir, "job.cancel"); len(cancels) != 1 || cancels[0].Target != secondID || cancels[0].Details["state"] != "running" {
		t.Errorf("job.cancel lines: %+v", cancels)
	}

	// The account holds the cancelled job and may hold three: two more
	// queue, a fourth drops the finished one, a fifth is refused.
	ids := []string{}
	for i := 0; i < 2; i++ {
		code, body := call(t, env.admin, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count"}`)
		if code != 202 {
			t.Fatalf("fill %d: %d %v", i, code, body)
		}
		ids = append(ids, job(body)["id"].(string))
	}
	<-f.started
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count"}`); code != 202 {
		t.Fatalf("fourth: %d", code)
	}
	if code, _ := call(t, env.admin, env.srv, "GET", "/api/v1/jobs/"+first, ""); code != 404 {
		t.Errorf("the cancelled job was kept over the cap: %d", code)
	}
	req, _ := http.NewRequest("POST", env.srv.URL+"/api/v1/jobs", strings.NewReader(`{"query":"index=web | stats count"}`))
	req.Header.Set(ClientHeader, "web")
	resp, err := env.admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != 429 || out["kind"] != "busy" || out["scope"] != "queue" || out["queue_scope"] != "user" || out["cap"].(float64) != 3 || resp.Header.Get("Retry-After") != "5" {
		t.Errorf("full: %d %v %q", resp.StatusCode, out, resp.Header.Get("Retry-After"))
	}
	if rej := auditLines(t, env.dir, "job.rejected"); len(rej) != 1 || rej[0].OK || rej[0].Details["reason"] != "queue_full" {
		t.Errorf("job.rejected lines: %+v", rej)
	}
}

// TestJobReuse: reuse_s answers the caller's finished job of the same
// query, range, zone and limit instead of a new search; another limit,
// another account or a job older than the age starts a search (D132-8).
func TestJobReuse(t *testing.T) {
	var searches atomic.Int32
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query_id") == "" {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		searches.Add(1)
		io.WriteString(w, "[\"status\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"200\",\"5\"]\n")
	})
	viewer := env.login(t, "viewer", testPassword)
	submit := func(c *http.Client, body string) (int, map[string]any) {
		return call(t, c, env.srv, "POST", "/api/v1/jobs", body)
	}
	code, body := submit(viewer, `{"query":"index=web | stats count by status","earliest":"-1h","wait_s":5,"reuse_s":300}`)
	if code != 200 || body["reused"] != nil || job(body)["state"] != "done" || job(body)["ttl_s"].(float64) != 600 {
		t.Fatalf("first: %d %v", code, body)
	}
	first := job(body)["id"]
	n := searches.Load()
	code, body = submit(viewer, `{"query":"index=web | stats count by status","earliest":"-1h","reuse_s":300}`)
	if code != 200 || body["reused"] != true || job(body)["id"] != first || job(body)["result"] == nil || searches.Load() != n {
		t.Fatalf("reuse: %d %v (searches %d then %d)", code, body, n, searches.Load())
	}
	// Another limit is another request.
	if code, body = submit(viewer, `{"query":"index=web | stats count by status","earliest":"-1h","limit":7,"wait_s":5,"reuse_s":300}`); body["reused"] != nil || job(body)["id"] == first {
		t.Errorf("another limit reused: %d %v", code, body)
	}
	// Another account never gets the viewer's.
	if code, body = submit(env.admin, `{"query":"index=web | stats count by status","earliest":"-1h","wait_s":5,"reuse_s":300}`); body["reused"] != nil || job(body)["id"] == first {
		t.Errorf("another account reused: %d %v", code, body)
	}
	// Without reuse_s every submit is a job of its own.
	if code, body = submit(viewer, `{"query":"index=web | stats count by status","earliest":"-1h","wait_s":5}`); body["reused"] != nil || job(body)["id"] == first {
		t.Errorf("no reuse_s reused: %d %v", code, body)
	}
	if code, _ := submit(viewer, `{"query":"index=web","reuse_s":3601}`); code != 400 {
		t.Errorf("reuse_s too large: %d", code)
	}
	// reuse_s keeps a new job at least that long.
	if _, body = submit(viewer, `{"query":"index=web | head 1","reuse_s":1800,"ttl_s":60}`); job(body)["ttl_s"].(float64) != 1800 {
		t.Errorf("ttl under reuse_s: %v", job(body)["ttl_s"])
	}
}
