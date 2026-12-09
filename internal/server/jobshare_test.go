// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
)

// TestShareCap: an account shares at most maxSharedJobs jobs and
// maxSharedBytes of their rows, and the error says which and how to
// make room (D358-4).
func TestShareCap(t *testing.T) {
	sized := func(n int, each int64) []keptJob {
		out := make([]keptJob, n)
		for i := range out {
			out[i].Share = &jobShare{Bytes: each}
		}
		return out
	}
	if err := checkShareCap("alice", sized(maxSharedJobs-1, 1<<20), 1<<20); err != nil {
		t.Errorf("under both caps: %v", err)
	}
	err := checkShareCap("alice", sized(maxSharedJobs, 1), 1)
	if err == nil || !strings.Contains(err.Error(), "alice shares 20 of 20 jobs; unshare one") {
		t.Errorf("over the count: %v", err)
	}
	err = checkShareCap("alice", sized(2, 200<<20), 150<<20)
	if err == nil || !strings.Contains(err.Error(), "sharing this job (150.0 MiB) would put alice's shared results at 550.0 MiB, over the 512.0 MiB") {
		t.Errorf("over the size: %v", err)
	}
}

// TestShareState: a share lasts until its end, and a view of a shared
// job says who shared it, when, and that it is kept until then.
func TestShareState(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	sh := &jobShare{By: "alice", At: now, Until: now.Add(shareFor), Expires: now.Add(time.Minute)}
	if sh.activeOrNil(now.Add(time.Hour)) != sh || sh.activeOrNil(now.Add(shareFor)) != nil || (*jobShare)(nil).activeOrNil(now) != nil {
		t.Error("activeOrNil")
	}
	exp := now.Add(time.Minute)
	v := JobView{Expires: &exp}
	applyShare(&v, nil)
	if v.Shared || *v.Expires != exp {
		t.Errorf("no share changed the view: %+v", v)
	}
	applyShare(&v, sh)
	if !v.Shared || v.SharedBy != "alice" || !v.SharedAt.Equal(now) || !v.SharedUntil.Equal(sh.Until) || !v.Expires.Equal(sh.Until) {
		t.Errorf("shared view: %+v", v)
	}
	// The record's lifetime follows the later of a week after the job
	// ended and its expiry.
	if !strings.Contains(jobRecordTTL, "greatest(") || !strings.Contains(jobRecordTTL, "`expires`") {
		t.Errorf("record TTL %q", jobRecordTTL)
	}
}

// TestShareWithoutKeptJobs: sharing needs the jobs kept in ClickHouse;
// without them the owner is told so, anyone else reads 404, and
// unsharing a job that is not shared is fine.
func TestShareWithoutKeptJobs(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query_id") == "" {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		io.WriteString(w, "[\"status\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"200\",\"5\"]\n")
	})
	viewer := env.login(t, "viewer", testPassword)
	code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by status","wait_s":5}`)
	if code != 200 {
		t.Fatalf("submit: %d %v", code, body)
	}
	id := job(body)["id"].(string)
	if code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs/"+id+"/share", ""); code != 503 || body["kind"] != "unavailable" {
		t.Errorf("share without kept jobs: %d %v", code, body)
	}
	if code, body := call(t, viewer, env.srv, "DELETE", "/api/v1/jobs/"+id+"/share", ""); code != 200 || body["was_shared"] != false {
		t.Errorf("unshare a job not shared: %d %v", code, body)
	}
	// An admin may; another account may not, nor see the job.
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/v1/jobs/"+id+"/share", ""); code != 503 {
		t.Errorf("an admin shares it: %d", code)
	}
	if _, err := env.auth.CreateUser("bob", "", "user", testPassword, false); err != nil {
		t.Fatal(err)
	}
	bob := env.login(t, "bob", testPassword)
	for _, m := range []string{"POST", "DELETE"} {
		if code, _ := call(t, bob, env.srv, m, "/api/v1/jobs/"+id+"/share", ""); code != 404 {
			t.Errorf("%s by another account: %d", m, code)
		}
	}
	if code, _ := call(t, bob, env.srv, "GET", "/api/v1/jobs/"+id, ""); code != 404 {
		t.Errorf("another account reads a job that is not shared: %d", code)
	}
	if code, _ := call(t, &http.Client{}, env.srv, "POST", "/api/v1/jobs/"+id+"/share", ""); code != 401 {
		t.Errorf("signed out: %d", code)
	}
	// The API description has the endpoint.
	_, body = call(t, viewer, env.srv, "GET", "/api/v1/openapi.json", "")
	share, _ := body["paths"].(map[string]any)["/api/v1/jobs/{id}/share"].(map[string]any)
	if share["post"] == nil || share["delete"] == nil {
		t.Errorf("openapi lacks the share endpoint: %v", share)
	}
}

// TestSharedResultWhateverTheIndexes: a shared job's result is read by
// an account whatever its index access, its owner's too; a job that is
// not shared still asks that the indexes it ran with be within the
// reader's, and so does sharing one, of the sharer (D358-3 as the owner
// changed it on 2026-11-18).
func TestSharedResultWhateverTheIndexes(t *testing.T) {
	s := &Server{}
	res := &SearchResponse{Indexes: []string{"web"}}
	as := func(indexes ...string) *http.Request {
		p := principal{User: auth.User{Name: "narrow"}, Access: auth.Access{Indexes: indexes}}
		return httptest.NewRequest("GET", "/api/v1/jobs/x/results", nil).WithContext(context.WithValue(context.Background(), principalKey{}, p))
	}
	shared := &jobShare{By: "alice", Until: time.Now().Add(time.Hour)}
	for _, c := range []struct {
		name string
		jr   *jobRead
		r    *http.Request
		want bool
	}{
		{"read through its share, another index only", &jobRead{viaShare: true, looked: true, share: shared}, as("other"), true},
		{"read through its share, no index at all", &jobRead{viaShare: true, looked: true, share: shared}, as(), true},
		{"its owner's, shared, after the owner's access narrowed", &jobRead{looked: true, share: shared}, as("other"), true},
		{"not shared, access narrowed", &jobRead{looked: true}, as("other"), false},
		{"not shared, access covers it", &jobRead{looked: true}, as("web"), true},
		{"sharing it without the index", nil, as("other"), false},
		{"sharing it with the index", nil, as("web"), true},
	} {
		w := httptest.NewRecorder()
		if got := s.mayRead(w, c.r, c.jr, res); got != c.want || (!got && w.Code != http.StatusForbidden) {
			t.Errorf("%s: %v (%d), want %v", c.name, got, w.Code, c.want)
		}
	}
}

// TestSliceStaysInTheResult: searching within a job's result runs over
// its stored rows only. Commands that would read anything else (a
// subsearch, a lookup table, a join, the GeoIP or indicator tables) are
// refused before any query, so a shared result's reader reaches no
// event outside it.
func TestSliceStaysInTheResult(t *testing.T) {
	queries := 0
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("query_id") == "" {
			io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
			return
		}
		queries++
		io.WriteString(w, "[\"host\",\"count\"]\n[\"String\",\"UInt64\"]\n[\"a\",\"5\"]\n")
	})
	viewer := env.login(t, "viewer", testPassword)
	code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs", `{"query":"index=web | stats count by host","wait_s":5}`)
	if code != 200 || job(body)["state"] != "done" {
		t.Fatalf("submit: %d %v", code, body)
	}
	id := job(body)["id"].(string)
	before := queries
	for _, q := range []string{
		"| join host [search index=secret]",
		"| append [search index=secret]",
		"| appendcols [search index=secret]",
		"| where host=[search index=secret | return host]",
		"| eval x=[search index=secret | return host]",
		"| lookup hosts host",
		"| inputlookup append=true hosts",
		"| iplocation host",
		"| multisearch [search index=secret] [search index=web]",
	} {
		if code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"`+strings.ReplaceAll(q, `"`, `\"`)+`"}`); code != 400 {
			t.Errorf("%s: %d %v", q, code, body)
		}
	}
	if queries != before {
		t.Errorf("a slice queried ClickHouse %d times", queries-before)
	}
	if code, body := call(t, viewer, env.srv, "POST", "/api/v1/jobs/"+id+"/search", `{"query":"| stats sum(count) AS n"}`); code != 200 || fmt.Sprint(body["rows"]) != "[map[n:5]]" {
		t.Errorf("a slice of the rows: %d %v", code, body)
	}
}
