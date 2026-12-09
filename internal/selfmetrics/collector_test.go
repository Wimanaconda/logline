// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package selfmetrics

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

func write(t *testing.T, root, name, body string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakeHost writes a /proc and a cgroup tree whose counters are scaled by
// step, so two samples a step apart have known rates.
func fakeHost(t *testing.T, proc, cg string, step uint64) {
	t.Helper()
	write(t, proc, "meminfo", "MemTotal:       16000000 kB\nMemFree:  1000 kB\nMemAvailable:   12000000 kB\nSwapTotal: 1000 kB\nSwapFree: 400 kB\n")
	// busy grows 50 ticks a step, total 200: 25% busy.
	write(t, proc, "stat", "cpu  "+u(1000+40*step)+" 0 "+u(500+10*step)+" "+u(8000+140*step)+" "+u(100+10*step)+" 0 0 0 0 0\ncpu0 1 2 3 4\n")
	write(t, proc, "loadavg", "0.52 0.40 0.30 1/200 999\n")
	write(t, proc, "net/dev", "Inter-|   Receive\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"+
		"    lo: 999 9 0 0 0 0 0 0 999 9 0 0 0 0 0 0\n"+
		"  eth0: "+u(10000+10000*step)+" "+u(100+10*step)+" 0 "+u(step)+" 0 0 0 0 "+u(5000+2000*step)+" "+u(50+5*step)+" 0 0 0 0 0 0\n")
	// sda (8:0) reads 2000 sectors a step, writes 4000, busy 500 ms.
	write(t, proc, "diskstats", "   8       0 sda 10 0 "+u(2000*step)+" 5 20 0 "+u(4000*step)+" 10 0 "+u(500*step)+" 100\n"+
		" 259       0 nvme0n1 1 0 8 1 1 0 8 1 0 1 1\n")
	// vector: 400 ticks of CPU a step; 42 is some other process.
	write(t, proc, "41/comm", "vector\n")
	write(t, proc, "41/stat", "41 (vector) S 1 41 41 0 -1 0 0 0 0 0 "+u(100+300*step)+" "+u(100*step)+" 0 0 20 0 8 0 100 1000 2000\n")
	write(t, proc, "41/statm", "5000 2000 100 10 0 300 0\n")
	write(t, proc, "41/io", "rchar: 1\nwchar: 2\nread_bytes: "+u(4096*step)+"\nwrite_bytes: "+u(8192*step)+"\n")
	write(t, proc, "42/comm", "other\n")
	write(t, proc, "42/stat", "42 (other) S 1 42 42 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 100 1000 2000\n")
	// clickhouse: from its cgroup, 2 CPU seconds a step.
	write(t, cg, "system.slice/logline-clickhouse.service/memory.current", "1073741824\n")
	write(t, cg, "system.slice/logline-clickhouse.service/cpu.stat", "usage_usec "+u(2000000*step)+"\nuser_usec 1\n")
	write(t, cg, "system.slice/logline-clickhouse.service/io.stat", "8:0 rbytes="+u(1000*step)+" wbytes="+u(10000*step)+" rios=1 wios=2\n259:0 rbytes=0 wbytes="+u(10000*step)+"\n")
}

func u(n uint64) string { return strconv.FormatUint(n, 10) }

func TestSample(t *testing.T) {
	proc, cg := t.TempDir(), t.TempDir()
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	// A 100 GiB filesystem on sda with 25 GiB free, whatever the platform.
	real := statfs
	statfs = func(path string) (free, total int64, dev string, err error) {
		if path != "/var/lib/logline" {
			return 0, 0, "", os.ErrNotExist
		}
		return 25 << 30, 100 << 30, "8:0", nil
	}
	t.Cleanup(func() { statfs = real })
	c := New(Options{
		Hostname: "h1", Proc: proc, Cgroup: cg, Now: func() time.Time { return now },
		Disks: map[string]string{"engine": "/var/lib/logline", "gone": "/mnt/gone"},
		Services: []Service{
			{Name: "clickhouse", Unit: "logline-clickhouse.service", Command: "clickhouse"},
			{Name: "vector", Unit: "logline-vector.service", Command: "vector"},
			{Name: "absent", Unit: "logline-absent.service", Command: "absent"},
		},
		Engine: func() EngineStats { return EngineStats{SearchesRunning: 2, JobsQueued: 1} },
	})
	fakeHost(t, proc, cg, 1)
	first := bySource(c.Sample(context.Background()))
	if len(first["net"]) != 0 {
		t.Errorf("net events without rates: %+v", first["net"])
	}
	if _, ok := first["host"][0].Fields["cpu_load_percent"]; ok {
		t.Error("the first sample has a rate")
	}
	if got := first["host"][0].Fields["mem_used"]; got != int64(4000000*1024) {
		t.Errorf("mem_used %v", got)
	}

	now = now.Add(10 * time.Second)
	fakeHost(t, proc, cg, 11) // ten steps later
	got := bySource(c.Sample(context.Background()))

	host := got["host"][0].Fields
	check(t, "host", host, map[string]any{"cpu_load_percent": 25.0, "load1": 0.52, "mem": int64(16000000 * 1024), "mem_free": int64(12000000 * 1024), "mem_used_pct": 25.0, "swap_used": int64(600 * 1024), "cpus": runtime.NumCPU(),
		"net_rx_bps": 10000.0, "net_tx_bps": 2000.0})

	if len(got["service"]) != 2 {
		t.Fatalf("services: %+v", got["service"])
	}
	svc := map[string]map[string]any{}
	for _, e := range got["service"] {
		svc[e.Fields["service"].(string)] = e.Fields
	}
	ch := svc["clickhouse"]
	check(t, "clickhouse", ch, map[string]any{"via": "cgroup", "mem_used": int64(1 << 30), "cpu_cores": 2.0, "cpu_load_percent": round(200 / float64(runtime.NumCPU())), "read_bps": 1000.0, "write_bps": 20000.0})
	vec := svc["vector"]
	// 400 ticks a step at 100 a second over ten seconds: 4 cores.
	check(t, "vector", vec, map[string]any{"via": "proc", "mem_used": int64(2000 * os.Getpagesize()), "cpu_cores": 4.0, "read_bps": 4096.0, "write_bps": 8192.0})

	if len(got["net"]) != 1 {
		t.Fatalf("net (loopback is skipped): %+v", got["net"])
	}
	check(t, "net", got["net"][0].Fields, map[string]any{"iface": "eth0", "rx_bps": 10000.0, "tx_bps": 2000.0, "rx_pps": 10.0, "rx_drops": 10.0, "rx_errors": 0.0})

	if len(got["disk"]) != 1 {
		t.Fatalf("disk (a path statfs cannot read is left out): %+v", got["disk"])
	}
	// Ten steps in ten seconds: 2000 sectors read and 4000 written a
	// second, busy 500 ms of every second.
	check(t, "disk", got["disk"][0].Fields, map[string]any{"disk": "engine", "mount": "/var/lib/logline", "storage": int64(100 << 30), "storage_free": int64(25 << 30),
		"storage_used": int64(75 << 30), "storage_used_pct": 75.0, "read_bps": 1024000.0, "write_bps": 2048000.0, "busy_pct": 50.0})
	check(t, "engine", got["engine"][0].Fields, map[string]any{"searches_running": 2, "jobs_queued": 1, "jobs_running": 0})
	if _, ok := got["clickhouse"]; ok {
		t.Error("a clickhouse event without a client")
	}

	// A restart: the counters go back to small values and no rate is
	// written for that sample.
	now = now.Add(10 * time.Second)
	fakeHost(t, proc, cg, 1)
	again := bySource(c.Sample(context.Background()))
	for _, e := range again["service"] {
		if _, ok := e.Fields["cpu_cores"]; ok {
			t.Errorf("a rate across a counter reset: %+v", e.Fields)
		}
	}
}

func bySource(events []Event) map[string][]Event {
	m := map[string][]Event{}
	for _, e := range events {
		m[e.Source] = append(m[e.Source], e)
	}
	return m
}

func check(t *testing.T, what string, got, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s %s = %v (%T), want %v (%T)", what, k, got[k], got[k], v, v)
		}
	}
}

// TestFirewallCounts: one firewall event per scope whose counts grew,
// with what they grew by since the previous sample.
func TestFirewallCounts(t *testing.T) {
	c := New(Options{Hostname: "h1"})
	totals := map[string]FirewallCount{"ui": {Allowed: 10, Refused: 2}, "agents": {Allowed: 5}}
	first := c.firewall(totals)
	if len(first) != 2 || first[0]["scope"] != "agents" || first[1]["refused"] != int64(2) {
		t.Fatalf("first: %v", first)
	}
	totals = map[string]FirewallCount{"ui": {Allowed: 13, Refused: 2, WouldRefuse: 1}, "agents": {Allowed: 5}}
	got := c.firewall(totals)
	if len(got) != 1 || got[0]["scope"] != "ui" || got[0]["allowed"] != int64(3) || got[0]["refused"] != int64(0) || got[0]["would_refuse"] != int64(1) {
		t.Errorf("deltas: %v", got)
	}
}

func TestRow(t *testing.T) {
	e := Event{Time: time.Date(2026, 11, 8, 12, 0, 0, 250e6, time.UTC), Source: "service",
		Fields: map[string]any{"service": "vector", "cpu_load_percent": 1.5, "mem_used": int64(1024), "mount": "/var/lib/a b"}}
	r := e.Row("h1")
	if r["_time"] != "2026-11-08 12:00:00.250" || r["index"] != "_metrics" || r["sourcetype"] != "logline:metrics" || r["source"] != "service" || r["host"] != "h1" {
		t.Errorf("row %+v", r)
	}
	if want := `cpu_load_percent=1.5 mem_used=1024 mount="/var/lib/a b" service=vector`; r["_raw"] != want {
		t.Errorf("_raw %q, want %q", r["_raw"], want)
	}
}

// TestCollectLogsEachStreakOnce runs the collector against a fake
// ClickHouse that refuses, delays or takes its inserts: one warning per
// streak of failures, one line when the writes resume saying how many
// samples were dropped, and a write slower than its budget is a failure.
func TestCollectLogsEachStreakOnce(t *testing.T) {
	var mu sync.Mutex
	refuse, slow, inserts := false, time.Duration(0), 0
	queriesFail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		refuse, slow, queriesFail := refuse, slow, queriesFail
		isInsert := strings.HasPrefix(r.URL.Query().Get("query"), "INSERT")
		if isInsert {
			inserts++
		}
		mu.Unlock()
		if !isInsert {
			if queriesFail {
				http.Error(w, "Code: 241. DB::Exception: Memory limit exceeded. (MEMORY_LIMIT_EXCEEDED)", 500)
				return
			}
			io.WriteString(w, "[\"metric\",\"value\"]\n[\"String\",\"Float64\"]\n")
			return
		}
		time.Sleep(slow)
		if refuse {
			http.Error(w, "Code: 242. DB::Exception: Table is in readonly mode. (TABLE_IS_READ_ONLY)", 500)
		}
	}))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	set := func(r bool, s time.Duration, q bool) { mu.Lock(); refuse, slow, queriesFail = r, s, q; mu.Unlock() }
	var logs bytes.Buffer
	const interval = 300 * time.Millisecond
	c := New(Options{Client: client, DB: "db", Interval: interval, Hostname: "h1", Proc: t.TempDir(), Cgroup: t.TempDir(),
		Logger: slog.New(slog.NewTextHandler(&logs, nil)), Engine: func() EngineStats { return EngineStats{} }})
	count := func(what string) int { return strings.Count(logs.String(), what) }
	writes := func() int { mu.Lock(); defer mu.Unlock(); return inserts }
	ctx := context.Background()

	set(true, 0, false)
	for range 3 {
		c.collect(ctx)
	}
	if count("writing index=_metrics failed") != 1 || count("TABLE_IS_READ_ONLY") != 1 {
		t.Errorf("three refused writes logged:\n%s", logs.String())
	}
	set(false, 0, false)
	c.collect(ctx)
	c.collect(ctx)
	if count("writing index=_metrics again") != 1 || count("dropped=3") != 1 {
		t.Errorf("the recovery:\n%s", logs.String())
	}

	// A write slower than its budget (one interval) is a failure, and
	// not a silent one.
	set(false, 2*interval, false)
	c.collect(ctx)
	set(false, 0, false)
	c.collect(ctx)
	if count("writing index=_metrics failed") != 2 || count("deadline exceeded") != 1 || count("dropped=1") != 1 {
		t.Errorf("the slow write:\n%s", logs.String())
	}

	// ClickHouse's own figures: the failing queries are logged once and
	// the sample is still written without them.
	set(false, 0, true)
	before := writes()
	c.collect(ctx)
	c.collect(ctx)
	set(false, 0, false)
	c.collect(ctx)
	if count("sampling ClickHouse for index=_metrics failed") != 1 || count("sampling ClickHouse for index=_metrics again") != 1 || writes() != before+3 {
		t.Errorf("the failing queries (%d writes):\n%s", writes()-before, logs.String())
	}

	// A sample taken during the shutdown is not written and logs nothing.
	n := logs.Len()
	before = writes()
	done, cancel := context.WithCancel(ctx)
	cancel()
	c.collect(done)
	if writes() != before || logs.Len() != n {
		t.Errorf("after the shutdown: %d writes, log\n%s", writes()-before, logs.String())
	}
}

func TestReadProcessCommWithParens(t *testing.T) {
	proc := t.TempDir()
	write(t, proc, "7/stat", "7 (a (b) c) R 1 7 7 0 -1 0 0 0 0 0 250 50 0 0 20 0 1 0 1 1 1\n")
	u, ok := readProcess(proc, 7)
	if !ok || u.CPU != 3 {
		t.Errorf("readProcess %+v %v", u, ok)
	}
	if u.IO {
		t.Error("io read without the file")
	}
}

// TestClickHouseErrors samples a fake system.errors: the first read is
// the baseline and emits nothing, a counter that grew is one event with
// the growth, an unchanged one is none, a read that failed leaves the
// baseline alone, and a counter that went backwards counts from zero.
func TestClickHouseErrors(t *testing.T) {
	var mu sync.Mutex
	rows, fail := "", false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body) // cannot fail: an in-memory test request
		if !strings.Contains(string(body), "system.errors") {
			io.WriteString(w, "[\"metric\",\"value\"]\n[\"String\",\"Float64\"]\n")
			return
		}
		if fail {
			http.Error(w, "Code: 241. DB::Exception: Memory limit exceeded. (MEMORY_LIMIT_EXCEEDED)", 500)
			return
		}
		io.WriteString(w, "[\"name\",\"code\",\"value\",\"last_error_time\",\"last_error_message\"]\n[\"String\",\"Int32\",\"UInt64\",\"DateTime\",\"String\"]\n"+rows)
	}))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	set := func(r string, f bool) { mu.Lock(); rows, fail = r, f; mu.Unlock() }
	c := New(Options{Client: client, DB: "db", Hostname: "h1", Proc: t.TempDir(), Cgroup: t.TempDir(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	errs := func() []Event { return bySource(c.Sample(context.Background()))["clickhouse_errors"] }

	set("[\"TOO_MANY_PARTS\",252,10,\"2026-11-08 12:00:00\",\"Too many parts\"]\n[\"TIMEOUT_EXCEEDED\",159,3,\"2026-11-08 11:00:00\",\"Timeout\"]\n", false)
	if got := errs(); len(got) != 0 {
		t.Errorf("the baseline sample emitted %+v", got)
	}
	set("[\"TOO_MANY_PARTS\",252,12,\"2026-11-08 12:00:05\",\"Too many parts (3001)\"]\n[\"TIMEOUT_EXCEEDED\",159,3,\"2026-11-08 11:00:00\",\"Timeout\"]\n[\"NOT_ENOUGH_SPACE\",243,1,\"2026-11-08 12:00:06\",\"No space\"]\n", false)
	got := errs()
	if len(got) != 2 {
		t.Fatalf("two counters grew: %+v", got)
	}
	check(t, "grown", got[0].Fields, map[string]any{"name": "TOO_MANY_PARTS", "code": int64(252), "value": int64(12), "delta": int64(2), "last_error_time": "2026-11-08T12:00:05Z", "last_error_message": "Too many parts (3001)"})
	check(t, "new", got[1].Fields, map[string]any{"name": "NOT_ENOUGH_SPACE", "value": int64(1), "delta": int64(1)})
	if r := got[0].Row("h1"); r["source"] != "clickhouse_errors" || !strings.Contains(r["_raw"].(string), "name=TOO_MANY_PARTS") {
		t.Errorf("row %+v", r)
	}
	if got := errs(); len(got) != 0 {
		t.Errorf("nothing changed, yet %+v", got)
	}
	// A failed read changes nothing; the next good one compares with the
	// last good one.
	set("", true)
	if got := errs(); len(got) != 0 {
		t.Errorf("a failed read emitted %+v", got)
	}
	set("[\"TOO_MANY_PARTS\",252,13,\"2026-11-08 12:01:00\",\"Too many parts\"]\n", false)
	if got := errs(); len(got) != 1 || got[0].Fields["delta"] != int64(1) {
		t.Errorf("after the failed read: %+v", got)
	}
	// ClickHouse restarted: the counter is small again and counts from zero.
	set("[\"TOO_MANY_PARTS\",252,2,\"2026-11-08 12:05:00\",\"Too many parts\"]\n", false)
	if got := errs(); len(got) != 1 || got[0].Fields["delta"] != int64(2) || got[0].Fields["value"] != int64(2) {
		t.Errorf("after a restart: %+v", got)
	}
}

// TestSearchLatency samples a fake system.query_log: the first read is
// the baseline, then each sample counts the searches finished since the
// newest one the last counted, with their percentiles (D135-9).
func TestSearchLatency(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	answer := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body) // cannot fail: an in-memory test request
		sql := string(body)
		switch {
		case strings.Contains(sql, "quantilesExact"):
			asked = append(asked, sql)
			io.WriteString(w, "[\"n\",\"q\",\"t\"]\n[\"UInt64\",\"Array(Float64)\",\"DateTime64(6)\"]\n"+answer)
		case strings.Contains(sql, "system.query_log"):
			io.WriteString(w, "[\"t\"]\n[\"DateTime64(6)\"]\n[\"2026-11-11T05:00:00.250000Z\"]\n")
		default:
			io.WriteString(w, "[\"metric\",\"value\"]\n[\"String\",\"Float64\"]\n")
		}
	}))
	defer srv.Close()
	client, err := ch.Open(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	c := New(Options{Client: client, DB: "db", Hostname: "h1", SearchUser: "logline_search", Proc: t.TempDir(), Cgroup: t.TempDir(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	chFields := func() map[string]any {
		evs := bySource(c.Sample(context.Background()))["clickhouse"]
		if len(evs) == 0 {
			return map[string]any{} // a sample with no ClickHouse figures has no event
		}
		return evs[0].Fields
	}
	if f := chFields(); f["searches"] != nil {
		t.Errorf("the baseline sample counted: %v", f["searches"])
	}
	answer = "[12,[40,310.5,920],\"2026-11-11T05:00:09.500000Z\"]\n"
	f := chFields()
	check(t, "searches", f, map[string]any{"searches": int64(12), "search_p50_ms": float64(40), "search_p95_ms": 310.5, "search_p99_ms": float64(920)})
	answer = "[0,[0,0,0],\"1970-01-01T00:00:00.000000Z\"]\n"
	f = chFields()
	if f["searches"] != int64(0) || f["search_p50_ms"] != nil {
		t.Errorf("no searches: %+v", f)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 || !strings.Contains(asked[0], "'2026-11-11 05:00:00.250000'") || !strings.Contains(asked[1], "'2026-11-11 05:00:09.500000'") || !strings.Contains(asked[0], "user = 'logline_search'") {
		t.Errorf("the queries: %q", asked)
	}
}
