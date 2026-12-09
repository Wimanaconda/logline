// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package selfmetrics

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Vector's exporter becomes one summary event and one per component:
// counters as per-second rates from the second sample on (summed over
// the label sets a counter is split by), gauges as they are, and the
// components' events in and out added up for the summary.
func TestVectorSample(t *testing.T) {
	var received atomic.Int64
	received.Store(1000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := received.Load()
		fmt.Fprintf(w, `# HELP vector_started_total Starts.
vector_started_total 1
vector_reloaded_total 2
vector_component_received_events_total{component_id="in_syslog",component_kind="source",component_type="syslog"} %d
vector_component_received_bytes_total{component_id="in_syslog",component_kind="source",component_type="syslog"} %d
vector_component_sent_events_total{component_id="in_syslog",component_kind="source",component_type="syslog"} %d
vector_component_received_events_total{component_id="clickhouse",component_kind="sink",component_type="clickhouse"} %d
vector_component_sent_events_total{component_id="clickhouse",component_kind="sink",component_type="clickhouse"} %d
vector_component_errors_total{component_id="clickhouse",component_kind="sink",component_type="clickhouse",error_type="request_failed",stage="sending"} 3
vector_component_errors_total{component_id="clickhouse",component_kind="sink",component_type="clickhouse",error_type="encoder_failed",stage="processing"} 1
vector_component_discarded_events_total{component_id="finalize",component_kind="transform",component_type="remap",intentional="false"} 5
vector_buffer_events{buffer_type="disk",component_id="clickhouse",component_kind="sink",component_type="clickhouse",stage="0"} 42
vector_buffer_byte_size{buffer_type="disk",component_id="clickhouse",component_kind="sink",component_type="clickhouse",stage="0"} 8192
vector_utilization{component_id="clickhouse",component_kind="sink",component_type="clickhouse"} 0.25
`, n, n*100, n, n-10, n-10)
	}))
	t.Cleanup(srv.Close)
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	c := New(Options{VectorMetrics: strings.TrimPrefix(srv.URL, "http://"), Logger: slog.New(slog.DiscardHandler), Proc: t.TempDir(), Cgroup: t.TempDir(),
		Now: func() time.Time { return now }})
	first := c.Sample(context.Background())
	byType := func(evs []Event, source string) []Event {
		var out []Event
		for _, e := range evs {
			if e.Source == source {
				out = append(out, e)
			}
		}
		return out
	}
	if s := byType(first, "vector"); len(s) != 1 || s[0].Fields["starts"] != 1.0 || s[0].Fields["reloads"] != 2.0 || s[0].Fields["components"] != 3.0 || s[0].Fields["buffer_events"] != 42.0 || s[0].Fields["events_in_ps"] != nil {
		t.Errorf("first summary: %+v", s)
	}
	if cs := byType(first, "vector_component"); len(cs) != 3 || cs[0].Fields["component"] != "clickhouse" || cs[0].Fields["utilization_pct"] != 25.0 || cs[0].Fields["events_in_ps"] != nil {
		t.Errorf("first components: %+v", cs)
	}
	// Ten seconds on, 500 more events were received and 500 sent.
	received.Add(500)
	now = now.Add(10 * time.Second)
	second := c.Sample(context.Background())
	s := byType(second, "vector")[0].Fields
	if s["events_in_ps"] != 50.0 || s["events_out_ps"] != 50.0 || s["errors_ps"] != 0.0 || s["discarded_ps"] != 0.0 {
		t.Errorf("second summary: %+v", s)
	}
	cs := byType(second, "vector_component")
	sys := cs[2].Fields
	if sys["component"] != "in_syslog" || sys["kind"] != "source" || sys["events_in_ps"] != 50.0 || sys["bytes_in_bps"] != 5000.0 {
		t.Errorf("syslog: %+v", sys)
	}
	ch := cs[0].Fields
	if ch["events_out_ps"] != 50.0 || ch["buffer_bytes"] != 8192.0 || ch["errors_ps"] != 0.0 {
		t.Errorf("clickhouse: %+v", ch)
	}
	// _raw carries the figures as key=value, so the event reads on its own.
	if raw := byType(second, "vector_component")[2].Row("h")["_raw"].(string); !strings.Contains(raw, "component=in_syslog") || !strings.Contains(raw, "events_in_ps=50") {
		t.Errorf("_raw: %s", raw)
	}
	// No exporter: no vector events, one warning, and the sample goes on.
	srv.Close()
	third := c.Sample(context.Background())
	if len(byType(third, "vector")) != 0 || len(byType(third, "vector_component")) != 0 || !c.vectorFailed {
		t.Errorf("without the exporter: %+v", third)
	}
}
