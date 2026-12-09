// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
)

// The clickhouse errors check reads system.errors for the write-side
// counters of the last hour: ok when there are none, a warning naming
// them, their counts and last messages when there are, and a warning
// when the table cannot be read.
func TestDoctorClickHouseErrors(t *testing.T) {
	var mu sync.Mutex
	rows, fail, query := "", false, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := io.ReadAll(r.Body) // cannot fail: an in-memory test request
		query = string(b)
		if fail {
			http.Error(w, "Code: 497. DB::Exception: Not enough privileges. (ACCESS_DENIED)", 500)
			return
		}
		io.WriteString(w, "[\"name\",\"value\",\"last_error_time\",\"last_error_message\"]\n[\"String\",\"UInt64\",\"DateTime\",\"String\"]\n"+rows)
	}))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "logline")
	if err != nil {
		t.Fatal(err)
	}
	check := func() health.Check {
		c := &checker{p: Paths{Root: t.TempDir()}, client: client}
		c.clickhouseErrors(context.Background())
		return c.r[0]
	}
	if got := check(); got.Name != "clickhouse errors" || got.Status != health.OK || !strings.Contains(got.Message, "no insert, merge or write failures") {
		t.Errorf("none: %+v", got)
	}
	for _, want := range []string{"system.errors", "INTERVAL 1 HOUR", "name LIKE '%TOO_MANY_PARTS%'", "name LIKE '%MERGE%'", "remote = 0"} {
		if !strings.Contains(query, want) {
			t.Errorf("the query lacks %s:\n%s", want, query)
		}
	}
	mu.Lock()
	rows = "[\"TOO_MANY_PARTS\",12,\"2026-11-08 12:00:05\",\"Too many parts (3001) in all partitions in total in table 'logline.events'\"]\n" +
		"[\"NOT_ENOUGH_SPACE\",1,\"2026-11-08 11:30:00\",\"Not enough space on disk default\"]\n"
	mu.Unlock()
	got := check()
	if got.Status != health.Warn || !strings.Contains(got.Message, "TOO_MANY_PARTS x12 (last 12:00:05: Too many parts") || !strings.Contains(got.Message, "NOT_ENOUGH_SPACE x1") || !strings.Contains(got.Fix, "source=clickhouse_errors") {
		t.Errorf("failures: %+v", got)
	}
	mu.Lock()
	fail = true
	mu.Unlock()
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "cannot read system.errors") || !strings.Contains(got.Message, "ACCESS_DENIED") {
		t.Errorf("unreadable: %+v", got)
	}
}
