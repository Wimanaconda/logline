// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// fakeClickHouse answers the measurement's queries in the format the
// client asks for (JSONCompactEachRowWithNamesAndTypes) and refuses any
// query naming a table in deny, as ClickHouse does without a grant. It
// keeps the account and query id of every search it is sent.
type fakeClickHouse struct {
	deny     map[string]bool
	searches []string // "user query_id" per search
}

func (f *fakeClickHouse) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	sql := string(body)
	if id := req.URL.Query().Get("query_id"); strings.HasPrefix(id, "bench-") {
		f.searches = append(f.searches, req.Header.Get("X-ClickHouse-User")+" "+id)
		answer := json.NewEncoder(w)
		answer.Encode([]string{"_time", "_raw"})
		answer.Encode([]string{"DateTime64(3)", "String"})
		answer.Encode([]any{"2026-11-08 10:00:00.000", "hello"})
		return
	}
	for table := range f.deny {
		if strings.Contains(sql, table) {
			http.Error(w, "Code: 497. DB::Exception: Not enough privileges", http.StatusInternalServerError)
			return
		}
	}
	answer := func(names, types []string, rows ...[]any) {
		enc := json.NewEncoder(w)
		enc.Encode(names)
		enc.Encode(types)
		for _, row := range rows {
			enc.Encode(row)
		}
	}
	switch {
	case strings.Contains(sql, "GROUP BY `index`"):
		answer([]string{"index", "count()"}, []string{"String", "UInt64"}, []any{"web", 120}, []any{"app", 60})
	case strings.Contains(sql, "dateDiff"):
		answer([]string{"avg(l)", "quantiles(0.5, 0.95, 0.99)(l)", "max(l)"}, []string{"Float64", "Array(Float64)", "Int64"}, []any{250.5, []any{200.0, 900.0, 990.0}, 1000})
	case strings.Contains(sql, "system.query_log"):
		answer([]string{"count()", "sum(written_rows)"}, []string{"UInt64", "UInt64"}, []any{30, 84000})
	case strings.Contains(sql, "GROUP BY partition"):
		answer([]string{"max(n)"}, []string{"UInt64"}, []any{3})
	case strings.Contains(sql, "system.parts"):
		answer([]string{"count()", "sum(bytes_on_disk)", "sum(data_uncompressed_bytes)"}, []string{"UInt64", "UInt64", "UInt64"}, []any{7, 1024, 10240})
	case strings.Contains(sql, "system.merges"):
		answer([]string{"count()"}, []string{"UInt64"}, []any{1})
	case strings.Contains(sql, "system.events"):
		answer([]string{"event", "value"}, []string{"String", "UInt64"}, []any{"DelayedInserts", 2}, []any{"RejectedInserts", 0})
	case strings.Contains(sql, "system.disks"):
		answer([]string{"free_space", "total_space"}, []string{"UInt64", "UInt64"}, []any{5000000000, 10000000000})
	case strings.Contains(sql, "system.metrics"):
		answer([]string{"value"}, []string{"Int64"}, []any{123456})
	default:
		http.Error(w, "unexpected query: "+sql, http.StatusBadRequest)
	}
}

// A system table the account may not read records its error in place of
// its figures while the other sections still fill; with every table
// readable there are no errors at all. /proc that cannot be read is
// reported the same way.
func TestMeasureRecordsTableErrors(t *testing.T) {
	f := &fakeClickHouse{deny: map[string]bool{"system.parts": true, "system.disks": true}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	o := MeasureOptions{Client: client, Database: "logline", Window: time.Minute, Sample: time.Millisecond, Searches: []string{}, Proc: filepath.Join(t.TempDir(), "no-proc")}
	r, err := Measure(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Ingest.Events != 180 || r.Ingest.ByIndex["web"] != 120 || r.Ingest.PerSecond != 3 || r.Ingest.LagP95Ms != 900 || r.Ingest.LagMaxMs != 1000 {
		t.Errorf("ingest: %+v", r.Ingest)
	}
	c := r.ClickHouse
	if c.Inserts != 30 || c.RowsPerInsert != 2800 || c.Merges != 1 || c.DelayedInserts != 2 || c.MemoryUsed != 123456 {
		t.Errorf("figures read: %+v", c)
	}
	if len(c.Errors) != 2 || !strings.Contains(c.Errors["system.parts"], "privileges") || c.Errors["system.disks"] == "" {
		t.Errorf("errors: %v", c.Errors)
	}
	if c.ActiveParts != 0 || c.MaxPartsInPart != 0 || c.BytesOnDisk != 0 || c.DiskTotal != 0 {
		t.Errorf("refused tables left figures: %+v", c)
	}
	if r.ProcessError == "" || len(r.Processes) != 0 {
		t.Errorf("processes: %q %+v", r.ProcessError, r.Processes)
	}
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"errors":{"system.disks":`) || !strings.Contains(string(b), `"process_error":`) {
		t.Errorf("json: %s", b)
	}

	f.deny = nil
	r, err = Measure(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	c = r.ClickHouse
	if len(c.Errors) != 0 || c.ActiveParts != 7 || c.MaxPartsInPart != 3 || c.Compression != 10 || c.DiskFree != 5000000000 {
		t.Errorf("all readable: %+v", c)
	}
	if b, _ := json.Marshal(r); strings.Contains(string(b), `"errors"`) {
		t.Errorf("json has errors with none: %s", b)
	}
}

// The searches run as the search account under a bench- query id, and
// the report says which account it was; without one they run as the
// engine's account and the report says that too.
func TestMeasureSearchesAsSearchAccount(t *testing.T) {
	f := &fakeClickHouse{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	client, err := ch.Open("http://logline:pw@"+strings.TrimPrefix(srv.URL, "http://"), "logline")
	if err != nil {
		t.Fatal(err)
	}
	o := MeasureOptions{Client: client, SearchClient: client.As("logline_search", "x"), Database: "logline", Window: time.Minute, Sample: time.Millisecond,
		Searches: []string{"index=web | head 1"}, Proc: filepath.Join(t.TempDir(), "no-proc")}
	r, err := Measure(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if r.SearchAs != "logline_search" || !r.SearchBounded || len(r.Searches) != 1 || r.Searches[0].Error != "" || r.Searches[0].Rows != 1 {
		t.Errorf("report: as %q bounded %v searches %+v", r.SearchAs, r.SearchBounded, r.Searches)
	}
	if len(f.searches) != 1 || !strings.HasPrefix(f.searches[0], "logline_search bench-") {
		t.Errorf("ClickHouse saw %q", f.searches)
	}
	o.SearchClient = nil
	if r, err = Measure(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if r.SearchAs != "logline" || r.SearchBounded || len(f.searches) != 2 || !strings.HasPrefix(f.searches[1], "logline bench-") {
		t.Errorf("without a search account: as %q bounded %v, ClickHouse saw %q", r.SearchAs, r.SearchBounded, f.searches)
	}
}
