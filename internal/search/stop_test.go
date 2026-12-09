// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// fakeClickHouse holds every SELECT open until its request goes away, as a
// long query would, and answers KILL QUERY as ClickHouse does: one row per
// query it stopped.
type fakeClickHouse struct {
	mu       sync.Mutex
	queryIDs []string // query_id of every SELECT
	kills    []string // the SQL of every KILL QUERY
	users    []string // the account of every request
	running  map[string]bool
}

func newFake(t *testing.T) (*fakeClickHouse, *ch.Client) {
	t.Helper()
	f := &fakeClickHouse{running: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		f.mu.Lock()
		f.users = append(f.users, r.Header.Get("X-ClickHouse-User"))
		if strings.HasPrefix(sql, "KILL QUERY") {
			f.kills = append(f.kills, sql)
			var rows []string
			for id := range f.running {
				if strings.Contains(sql, "'"+id+"'") {
					rows = append(rows, `["finished","`+id+`","logline_search","SELECT"]`)
					delete(f.running, id)
				}
			}
			f.mu.Unlock()
			io.WriteString(w, "[\"kill_status\",\"query_id\",\"user\",\"query\"]\n[\"String\",\"String\",\"String\",\"String\"]\n"+strings.Join(rows, "\n"))
			return
		}
		id := r.URL.Query().Get("query_id")
		f.queryIDs = append(f.queryIDs, id)
		f.running[id] = true
		f.mu.Unlock()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	c, err := ch.Open("http://logline:main-pw@"+strings.TrimPrefix(srv.URL, "http://"), "logline")
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func TestStopKillsTheQuery(t *testing.T) {
	cases := []struct {
		name   string
		ctx    func() (context.Context, func())
		reason string
	}{
		{"timeout", func() (context.Context, func()) {
			return context.WithTimeout(context.Background(), 100*time.Millisecond)
		}, StopTimeout},
		{"cancelled", func() (context.Context, func()) {
			ctx, cancel := context.WithCancelCause(context.Background())
			time.AfterFunc(100*time.Millisecond, func() { cancel(ErrCancelled) })
			return ctx, func() { cancel(nil) }
		}, StopCancelled},
		{"client closed", func() (context.Context, func()) {
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(100*time.Millisecond, cancel)
			return ctx, cancel
		}, StopClosed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, main := newFake(t)
			searchUser := main.As("logline_search", "search-pw")
			ctx, done := c.ctx()
			defer done()
			_, err := Run(ctx, searchUser, "index=web | stats count", Options{Database: "logline", QueryID: "req-1234", Killer: main})
			var se *StoppedError
			if !errors.As(err, &se) {
				t.Fatalf("err = %v, want a StoppedError", err)
			}
			if se.Reason != c.reason || !se.Killed || se.KillErr != nil || se.QueryID != "req-1234" {
				t.Errorf("stopped = %+v", se)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.queryIDs) != 1 || f.queryIDs[0] != "req-1234" {
				t.Errorf("query ids sent = %q", f.queryIDs)
			}
			if len(f.kills) != 1 || f.kills[0] != "KILL QUERY WHERE query_id IN ('req-1234') SYNC" {
				t.Errorf("kills = %q", f.kills)
			}
			// The search ran as the search user; the kill as the main one.
			if len(f.users) != 2 || f.users[0] != "logline_search" || f.users[1] != "logline" {
				t.Errorf("accounts = %q", f.users)
			}
			if c.reason == StopTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Error("a timeout should still read as context.DeadlineExceeded")
			}
		})
	}
}

func TestStopWithoutKiller(t *testing.T) {
	f, main := newFake(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := Run(ctx, main, "index=web", Options{Database: "logline", QueryID: "req-1"})
	var se *StoppedError
	if !errors.As(err, &se) || se.Killed || se.Reason != StopTimeout {
		t.Fatalf("err = %v", err)
	}
	if len(f.kills) != 0 {
		t.Errorf("killed without a killer: %q", f.kills)
	}
}

func TestTimelineGetsItsOwnQueryID(t *testing.T) {
	f, main := newFake(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := Timeline(ctx, main, "index=web", Options{Database: "logline", QueryID: "req-9", Killer: main})
	var se *StoppedError
	if !errors.As(err, &se) || !se.Killed || se.QueryID != "req-9-timeline" {
		t.Fatalf("err = %v (%+v)", err, se)
	}
	if len(f.kills) != 1 || !strings.Contains(f.kills[0], "'req-9-timeline'") {
		t.Errorf("kills = %q", f.kills)
	}
}

func TestLimitErrors(t *testing.T) {
	cases := []struct{ body, limit string }{
		{"Code: 159. DB::Exception: Timeout exceeded: elapsed 120000.5 ms, maximum: 120000.000 ms. (TIMEOUT_EXCEEDED) (version 26.8.34.13 (official build))", LimitTime},
		{"Code: 241. DB::Exception: Query memory limit exceeded: would use 773.26 MiB, maximum: 563.20 MiB. (MEMORY_LIMIT_EXCEEDED)", LimitMemory},
		{"Code: 158. DB::Exception: Limit for rows (controlled by 'max_rows_to_read' setting) exceeded, max rows: 10.00. (TOO_MANY_ROWS)", LimitScan},
		{"Code: 307. DB::Exception: Limit for rows or bytes to read exceeded, max bytes: 1000.00 B. (TOO_MANY_BYTES)", LimitScan},
		{"Code: 396. DB::Exception: Limit for result exceeded, max rows: 100.00 thousand. (TOO_MANY_ROWS_OR_BYTES)", LimitResult},
		{"Code: 452. DB::Exception: Setting max_execution_time should not be changed. (SETTING_CONSTRAINT_VIOLATION)", LimitSetting},
	}
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, c.body, http.StatusInternalServerError)
		}))
		client, _ := ch.Open(srv.URL, "logline")
		_, err := Run(context.Background(), client, "index=web | stats count", Options{Database: "logline"})
		srv.Close()
		var le *LimitError
		if !errors.As(err, &le) || le.Limit != c.limit || le.SQL == "" {
			t.Errorf("%s: err = %v, want limit %s", c.body[:9], err, c.limit)
		}
	}
	// Anything else stays a query error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "Code: 62. DB::Exception: Syntax error. (SYNTAX_ERROR)", http.StatusBadRequest)
	}))
	defer srv.Close()
	client, _ := ch.Open(srv.URL, "logline")
	_, err := Run(context.Background(), client, "index=web", Options{Database: "logline"})
	var qe *QueryError
	var ce *ch.Error
	if !errors.As(err, &qe) || !errors.As(err, &ce) || ce.Code != 62 || ce.Name != "SYNTAX_ERROR" {
		t.Errorf("syntax error: %v", err)
	}
}

// rowsClickHouse answers every SELECT with n rows of one column.
func rowsClickHouse(t *testing.T, n int, seen *[]string) *ch.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		*seen = append(*seen, string(body))
		if strings.HasPrefix(string(body), "KILL") {
			io.WriteString(w, "[\"kill_status\"]\n[\"String\"]\n")
			return
		}
		io.WriteString(w, "[\"host\",\"count\"]\n[\"String\",\"UInt64\"]\n")
		for i := 0; i < n; i++ {
			io.WriteString(w, `["web-0`+string(rune('0'+i%10))+`", 1]`+"\n")
		}
	}))
	t.Cleanup(srv.Close)
	c, _ := ch.Open(srv.URL, "logline")
	return c
}

func TestResultCaps(t *testing.T) {
	var seen []string
	c := rowsClickHouse(t, 6, &seen)
	// Six rows come back for a cap of five: the search asked for six to
	// see whether the cap cut it, and cuts.
	res, err := Run(context.Background(), c, "index=web | stats count by host", Options{Database: "logline", TableRows: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 5 || !res.Limited || res.LimitedBy != CutRows || !strings.HasSuffix(seen[0], "LIMIT 6") {
		t.Errorf("rows cap: %d rows, limited %v by %q, sql %q", len(res.Rows), res.Limited, res.LimitedBy, seen[0])
	}
	// The stages say where the time went: parse, plan, then the query
	// with the rows it returned; stats ran in SQL, so nothing in the engine.
	var names []string
	for _, st := range res.Stages {
		names = append(names, st.Name)
	}
	if want := []string{"parse", "plan", "clickhouse"}; !reflect.DeepEqual(names, want) {
		t.Errorf("stages = %q, want %q", names, want)
	}
	if q := res.Stages[2]; q.Rows == nil || *q.Rows != 6 || q.MS < 0 || res.Stages[0].Rows != nil {
		t.Errorf("query stage = %+v, parse stage = %+v", q, res.Stages[0])
	}
	// Exactly at the cap is not cut.
	seen = nil
	c = rowsClickHouse(t, 5, &seen)
	res, err = Run(context.Background(), c, "index=web | stats count by host", Options{Database: "logline", TableRows: 5})
	if err != nil || res.Limited || len(res.Rows) != 5 {
		t.Errorf("at the cap: %v %+v", err, res)
	}
	// A byte cap stops reading and says so, and kills the query by id.
	seen = nil
	c = rowsClickHouse(t, 1000, &seen)
	res, err = Run(context.Background(), c, "index=web | stats count by host", Options{Database: "logline", MaxBytes: 2000, QueryID: "q-bytes", Killer: c})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Limited || res.LimitedBy != CutBytes || len(res.Rows) == 0 || len(res.Rows) >= 1000 {
		t.Errorf("bytes cap: %d rows, limited %v by %q", len(res.Rows), res.Limited, res.LimitedBy)
	}
	if len(seen) != 2 || !strings.Contains(seen[1], "'q-bytes'") {
		t.Errorf("no kill after the byte cut: %q", seen)
	}
	// The event cap still reads as before.
	seen = nil
	c = rowsClickHouse(t, 3, &seen)
	res, _ = Run(context.Background(), c, "index=web", Options{Database: "logline", Limit: 3, TableRows: 1})
	if !res.Limited || res.LimitedBy != CutEvents || len(res.Rows) != 3 {
		t.Errorf("event cap: %+v", res)
	}
}
