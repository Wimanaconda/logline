// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package e2e

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/selfmetrics"
	"github.com/Wimanaconda/logline/internal/spl"
)

const metricsDB = "logline_metrics_test"

// TestSelfMetrics runs the collector against a real ClickHouse, three
// samples into an empty database, and reads them back with the searches
// the Health page charts are.
func TestSelfMetrics(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	client, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Exec(ctx, "DROP DATABASE IF EXISTS `"+metricsDB+"`"); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range schema.Statements(metricsDB) {
		if err := client.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { client.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+metricsDB+"`") })
	client.Database = metricsDB

	c := selfmetrics.New(selfmetrics.Options{
		Client: client, DB: metricsDB, Interval: time.Second, Hostname: "metrics-test",
		Disks:    map[string]string{"engine": t.TempDir()},
		Services: install.MetricsServices(),
		Engine:   func() selfmetrics.EngineStats { return selfmetrics.EngineStats{SearchesRunning: 1} },
	})
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { c.Run(run); close(done) }()
	time.Sleep(2500 * time.Millisecond) // three samples, a second apart
	stop()
	<-done

	q := func(query string) *exec.Table { return metricsTable(t, client, query) }
	sources := map[string]int64{}
	for _, r := range q("index=_metrics | stats count by source").Rows {
		sources[fmt.Sprint(r["source"])] = r["count"].(int64)
	}
	// The host, service and disk events come from /proc and statfs, which
	// the collector reads on Linux only; elsewhere the ClickHouse and
	// engine events are what there is to check.
	linux := runtime.GOOS == "linux"
	want := []string{"clickhouse", "engine"}
	if linux {
		want = append(want, "host", "service", "disk")
	} else {
		t.Logf("not Linux: the host, service and disk events are not sampled here")
	}
	for _, s := range want {
		if sources[s] < 2 {
			t.Errorf("source=%s: %d events, want one a sample (%v)", s, sources[s], sources)
		}
	}
	if n := q("* | stats count").Rows[0]["count"].(int64); n != 0 {
		t.Errorf("a search that names no index found %d metrics events", n)
	}

	// The figures the Health page draws, as it draws them.
	// timechart fills the empty minutes of the hour with nulls.
	if linux {
		memMax := 0.0
		for _, r := range q("index=_metrics source=host | timechart span=1m max(mem_used_pct) as mem").Rows {
			memMax = max(memMax, toFloat(r["mem"]))
		}
		if memMax <= 0 {
			t.Error("no host memory in the timechart")
		}
		cpu := q("index=_metrics source=host cpu_load_percent=* | stats count as n, max(cpu_load_percent) as cpu").Rows
		if cpu[0]["n"].(int64) < 2 {
			t.Errorf("cpu_load_percent on fewer than the samples after the first: %+v", cpu)
		}
	}
	parts := q("index=_metrics source=clickhouse | stats max(parts) as parts, max(memory_bytes) as mem, max(selects_ps) as sel").Rows[0]
	if toFloat(parts["parts"]) < 1 || toFloat(parts["mem"]) <= 0 || toFloat(parts["sel"]) <= 0 {
		t.Errorf("clickhouse figures: %+v", parts)
	}
	eng := q("index=_metrics source=engine | stats max(searches_running) as s, max(goroutines) as g").Rows[0]
	if toFloat(eng["s"]) != 1 || toFloat(eng["g"]) < 1 {
		t.Errorf("engine figures: %+v", eng)
	}
	if !linux {
		t.Logf("sources %v", sources)
		return
	}
	disk := q("index=_metrics source=disk disk=engine | stats latest(storage_used_pct) as pct, latest(storage) as total").Rows
	if len(disk) != 1 || toFloat(disk[0]["total"]) <= 0 {
		t.Errorf("disk figures: %+v", disk)
	}
	// The ClickHouse server in the test runs in a container: its
	// processes are visible here by name, the engine is this process.
	svc := map[string]bool{}
	for _, r := range q("index=_metrics source=service | stats max(mem_used) as mem by service").Rows {
		svc[fmt.Sprint(r["service"])] = toFloat(r["mem"]) > 0
	}
	if !svc["engine"] {
		t.Errorf("no engine service figures: %v", svc)
	}
	t.Logf("sources %v, services %v", sources, svc)
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case float64:
		return x
	case uint64:
		return float64(x)
	}
	var f float64
	fmt.Sscan(fmt.Sprint(v), &f)
	return f
}

func metricsTable(t *testing.T, client *ch.Client, query string) *exec.Table {
	t.Helper()
	pl, err := spl.Parse(query)
	if err != nil {
		t.Fatalf("parse %q: %v", query, err)
	}
	p, err := plan.Build(pl, plan.Options{Database: metricsDB, Now: time.Now().Add(time.Minute), DefaultEarliest: "-1h", DefaultLatest: "now", EventLimit: 1000, Indexes: chsql.EveryIndex})
	if err != nil {
		t.Fatalf("plan %q: %v", query, err)
	}
	res, err := client.Query(context.Background(), p.SQL)
	if err != nil {
		t.Fatalf("query %q: %v\n%s", query, err, p.SQL)
	}
	out, err := exec.Run(search.ToTable(res, p.SQLEvents), p.Residual)
	if err != nil {
		t.Fatalf("residual %q: %v", query, err)
	}
	return out
}
