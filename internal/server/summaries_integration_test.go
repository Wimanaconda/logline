// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/summary"
)

const summariesDB = "logline_summaries_e2e"

// TestSummariesEndToEnd makes a summary through the API over the sample
// dataset, backfills it, and searches: the search page's answer reads
// the summary and is the answer the events give with the bypass; an
// account that may not read the summary's index, or that the summary is
// not shared with, reads the events; `from summary=` reads it alone; a
// delete is previewed, refused without the name, then done.
func TestSummariesEndToEnd(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := devdata.Load(ctx, admin, summariesDB, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+summariesDB+"` SYNC") }) // best effort: a leftover test database
	var m *summary.Manager
	env := newTest(t, lookupCH, func(c *Config) {
		client, err := ch.Open(dsn, summariesDB)
		if err != nil {
			t.Fatal(err)
		}
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		m = &summary.Manager{State: st}
		c.Client, c.Database, c.Summaries = client, summariesDB, m
	})
	ann := env.account(t, "ann", auth.RoleUser)
	if _, err := env.auth.SetUserIndexes("ann", []string{"os"}); err != nil {
		t.Fatal(err)
	}
	pat := env.account(t, "pat", auth.RolePower)

	// The sample dataset sits at devdata.Base, a fixed date, so the
	// window and the backfill reach back to it however long ago that is.
	days := int(time.Since(devdata.Base).Hours()/24) + 3
	earliest := fmt.Sprintf("-%dd", days)
	q := "index=web status>=400 | timechart count, avg(bytes), dc(clientip) by host"
	code, body := call(t, env.admin, env.srv, "POST", "/api/summaries/check", jsonBody(t, map[string]any{"query": q + " | sort _time", "earliest": earliest, "estimate": true}))
	if code != 200 || body["ok"] != true || body["mode"] != "view" || body["summary_query"] == nil {
		t.Fatalf("check: %d %v", code, body)
	}
	if est, _ := body["estimate"].(map[string]any); est == nil {
		t.Errorf("no estimate: %v", body["estimate_error"])
	}
	if code, body := call(t, ann, env.srv, "POST", "/api/summaries", jsonBody(t, map[string]any{"name": "nope", "query": q, "span": "5m"})); code != 403 {
		t.Fatalf("a user made a summary: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/summaries", jsonBody(t, map[string]any{"name": "web_errors", "query": q, "span": "5m", "backfill_days": days}))
	if code != 201 {
		t.Fatalf("create: %d %v", code, body)
	}
	id := body["summary"].(map[string]any)["id"].(string)
	for i := 0; i < days+10; i++ {
		m.Tick(ctx)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/summaries/"+id, "")
	if code != 200 {
		t.Fatalf("get: %d %v", code, body)
	}
	v := body["summary"].(map[string]any)
	if v["rows"].(float64) == 0 || v["covered_from"] == nil {
		t.Fatalf("not filled: %v", v)
	}

	search := func(c interface{}, query string, bypass bool) (map[string]any, []map[string]any) {
		t.Helper()
		client := env.admin
		switch x := c.(type) {
		case string:
			client = map[string]*http.Client{"ann": ann, "pat": pat}[x]
		}
		code, body := call(t, client, env.srv, "POST", "/api/search", jsonBody(t, map[string]any{"query": query, "earliest": earliest, "no_summary": bypass}))
		if code != 200 {
			t.Fatalf("%s: %d %v", query, code, body)
		}
		sm, _ := body["summary"].(map[string]any)
		return sm, rulesOf(t, body, "rows")
	}
	user := "index=web status>=400 | timechart span=1h count, dc(clientip) by host"
	sm, fromSummary := search(nil, user, false)
	if sm == nil || sm["name"] != "web_errors" {
		t.Fatalf("the search did not read the summary: %v", sm)
	}
	sm, fromEvents := search(nil, user, true)
	if sm != nil {
		t.Fatalf("the bypass read the summary: %v", sm)
	}
	if len(fromEvents) == 0 || !reflect.DeepEqual(fromSummary, fromEvents) {
		t.Fatalf("from the summary\n%v\nfrom the events\n%v", fromSummary, fromEvents)
	}
	// ann may not read index=web: no summary, and no rows.
	if sm, _ := search("ann", user, false); sm != nil {
		t.Errorf("ann read a summary of an index she may not read: %v", sm)
	}
	// pat reads web, but the summary is admin's own until shared.
	if sm, _ := search("pat", user, false); sm != nil {
		t.Errorf("pat read a private summary: %v", sm)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/summaries/"+id, `{"shared": true}`); code != 200 {
		t.Fatalf("share: %d %v", code, body)
	}
	if sm, _ := search("pat", user, false); sm == nil {
		t.Errorf("pat did not read the shared summary")
	}
	if code, _ := call(t, pat, env.srv, "POST", "/api/summaries/"+id+"/pause", ""); code != 403 {
		t.Errorf("pat paused admin's summary: %d", code)
	}
	// The explicit read.
	sm, rows := search(nil, "| from summary=web_errors span=1d", false)
	if sm == nil || sm["explicit"] != true || len(rows) == 0 {
		t.Fatalf("from summary: %v %v", sm, rows)
	}
	// The hits reach the record on the next tick.
	m.Tick(ctx)
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Get(id); s.Hits < 3 {
		t.Errorf("hits %d", s.Hits)
	}
	// Delete: previewed, refused without the name, then done.
	code, body = call(t, env.admin, env.srv, "GET", "/api/summaries/"+id+"/preview?action=delete", "")
	if code != 200 || body["confirm"] != "web_errors" || len(body["steps"].([]any)) == 0 {
		t.Fatalf("preview: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "DELETE", "/api/summaries/"+id, `{"confirm": "wrong"}`); code != 400 {
		t.Errorf("delete without the name: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "DELETE", "/api/summaries/"+id, `{"confirm": "web_errors"}`); code != 200 {
		t.Fatalf("delete: %d %v", code, body)
	}
	res, err := admin.Query(ctx, "SELECT count() FROM system.tables WHERE database = '"+summariesDB+"' AND startsWith(name, 'summary_')")
	if err != nil || fmt.Sprint(res.Rows[0][0]) != "0" {
		t.Fatalf("tables left: %v %v", err, res.Rows)
	}
}
