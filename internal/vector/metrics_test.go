// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vector

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseMetrics(t *testing.T) {
	text := `# HELP vector_buffer_size_events Number of events in a buffer.
# TYPE vector_buffer_size_events gauge
vector_buffer_size_events{buffer_type="disk",component_id="clickhouse",component_kind="sink",stage="0"} 1234 1731030000000
vector_component_discarded_events_total{component_id="finalize",intentional="false"} 7
up 1
broken{a="b" 3
`
	ms := ParseMetrics(strings.NewReader(text))
	if len(ms) != 3 {
		t.Fatalf("%d metrics: %+v", len(ms), ms)
	}
	if ms[0].Name != "vector_buffer_size_events" || ms[0].Value != 1234 || ms[0].Labels["component_id"] != "clickhouse" || ms[0].Labels["buffer_type"] != "disk" {
		t.Errorf("first: %+v", ms[0])
	}
	if ms[1].Value != 7 || ms[2].Name != "up" {
		t.Errorf("rest: %+v", ms[1:])
	}
	if got := splitLabels(`a="x,y",b="z"`); len(got) != 2 || got[0] != `a="x,y"` {
		t.Errorf("labels: %q", got)
	}
}

// fakeVector is an exporter whose counters a test moves: reloads,
// refusals, a restart (uptime back to zero) and an outage (no answer).
type fakeVector struct {
	mu                        sync.Mutex
	reloaded, refused, uptime int
	down                      bool
}

func (f *fakeVector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		hj, ok := w.(http.Hijacker)
		if ok {
			if c, _, err := hj.Hijack(); err == nil {
				c.Close()
			}
		}
		return
	}
	fmt.Fprintf(w, "vector_started_total 1\nvector_uptime_seconds %d\n", f.uptime)
	if f.reloaded > 0 {
		fmt.Fprintf(w, "vector_reloaded_total{host=\"h\"} %d 1731030000000\n", f.reloaded)
	}
	if f.refused > 0 {
		fmt.Fprintf(w, "vector_reload_errors_total %d\n", f.refused)
	}
}

func (f *fakeVector) set(fn func()) { f.mu.Lock(); fn(); f.mu.Unlock() }

// A written configuration is "reloaded" once Vector's reloaded counter
// moves and it keeps answering for the grace, "refused" once its
// reload-errors counter moves (with the reason from the journal),
// "down" when it stops answering after taking it, and "unknown" when
// nothing is seen in time or there is no exporter to ask.
func TestAwaitReload(t *testing.T) {
	f := &fakeVector{uptime: 100}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	addr := strings.TrimPrefix(srv.URL, "http://")
	origJournal, origGrace := JournalErrors, reloadGrace
	t.Cleanup(func() { JournalErrors, reloadGrace = origJournal, origGrace })
	reloadGrace = 300 * time.Millisecond
	JournalErrors = func(ctx context.Context, unit string, since time.Time) []string {
		return ErrorLines(`{"level":"INFO","message":"Configuration file changed."}
{"level":"ERROR","message":"Error binding socket.","error":"TCP bind failed: Address in use (os error 98)"}
{"level":"ERROR","message":"Error binding socket.","error":"TCP bind failed: Address in use (os error 98)"}
{"level":"ERROR","message":"An error occurred that Vector couldn't handle: TCP bind failed: Address in use (os error 98)."}
not json`)
	}
	ctx := context.Background()
	before := ReadReloads(ctx, addr)
	if !before.Known || before.Starts != 1 || before.Reloaded != 0 || before.Refused != 0 || before.Uptime != 100 {
		t.Fatalf("before: %+v", before)
	}
	if r := AwaitReload(ctx, addr, before, "logline-vector.service", time.Now(), 700*time.Millisecond); r.Outcome != "unknown" {
		t.Errorf("nothing moved: %+v", r)
	}

	f.set(func() { f.reloaded = 1 })
	if r := AwaitReload(ctx, addr, before, "logline-vector.service", time.Now(), 3*time.Second); r.Outcome != "reloaded" || r.After.Reloaded != 1 {
		t.Errorf("reloaded: %+v", r)
	}

	before = ReadReloads(ctx, addr)
	f.set(func() { f.refused = 1 })
	r := AwaitReload(ctx, addr, before, "logline-vector.service", time.Now(), 3*time.Second)
	want := "Error binding socket: TCP bind failed: Address in use (os error 98); An error occurred that Vector couldn't handle: TCP bind failed: Address in use (os error 98)"
	if r.Outcome != "refused" || r.Error != want {
		t.Errorf("refused: %+v", r)
	}

	// Took the configuration, then died within the grace: down, with
	// the journal's reason.
	before = ReadReloads(ctx, addr)
	f.set(func() { f.reloaded = 2 })
	go func() { time.Sleep(100 * time.Millisecond); f.set(func() { f.down = true }) }()
	if r := AwaitReload(ctx, addr, before, "logline-vector.service", time.Now(), 3*time.Second); r.Outcome != "down" || r.Error != want {
		t.Errorf("died after the reload: %+v", r)
	}

	// Still down for the whole wait after answering before the write.
	start := time.Now()
	if r := AwaitReload(ctx, addr, before, "logline-vector.service", time.Now(), 800*time.Millisecond); r.Outcome != "down" || time.Since(start) < 800*time.Millisecond {
		t.Errorf("down throughout: %+v", r)
	}

	// Restarted since the write (uptime back to zero) and stays up: it
	// started on the new file, so it is running it.
	f.set(func() { f.down = false; f.reloaded = 0; f.uptime = 1 })
	if r := AwaitReload(ctx, addr, before, "logline-vector.service", time.Now(), 3*time.Second); r.Outcome != "reloaded" {
		t.Errorf("restarted: %+v", r)
	}

	// No exporter at all: unknown, quickly.
	start = time.Now()
	if r := AwaitReload(ctx, "127.0.0.1:1", Reloads{}, "", time.Now(), 5*time.Second); r.Outcome != "unknown" || time.Since(start) > 2*time.Second {
		t.Errorf("no exporter: %+v after %s", r, time.Since(start))
	}
}
