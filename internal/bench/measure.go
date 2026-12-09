// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/vector"
)

// MeasureOptions say what to measure and over which window.
type MeasureOptions struct {
	Client *ch.Client // the engine's ClickHouse account (system tables)
	// SearchClient runs the timed searches: the search account, whose
	// ClickHouse profile bounds every search as it does the engine's.
	// nil runs them as Client, unbounded, and the report says so.
	SearchClient *ch.Client
	// Limits are the engine's search limits, applied to the timed
	// searches as the engine applies them: the caps on events, rows and
	// bytes, and the deadline. The zero value is the defaults.
	Limits   limits.Limits
	Database string
	// Window is how far back the ingest and insert figures look.
	Window time.Duration
	// Sample is how long processes are watched for their CPU use.
	Sample time.Duration
	// VectorMetrics is Vector's Prometheus exporter
	// (http://127.0.0.1:9598/metrics); empty skips Vector's figures.
	VectorMetrics string
	// Searches are timed one after another; nil uses DefaultSearches.
	Searches []string
	// Proc is the /proc to read processes from ("" is /proc).
	Proc string
}

// DefaultSearches are what the corpus does, over the indexes the load
// generator fills: an aggregate, a filter, a time chart, raw events, a
// wide count and a per-group average.
var DefaultSearches = []string{
	"index=web | stats count by status",
	"index=os action=failure | stats count by src | sort -count | head 10",
	"index=app level=error | timechart span=1m count by service",
	"index=web status>=500 | head 100",
	"index=* | stats count by index, sourcetype",
	"index=app | stats avg(duration_ms) as avg_ms, max(duration_ms) as max_ms by service",
}

// Report is a measurement.
type Report struct {
	At     time.Time `json:"at"`
	Window string    `json:"window"`
	// Cores is how many the host has, so a service's CPU figure (percent
	// of one core) can be read against the host.
	Cores  int `json:"cores,omitempty"`
	Ingest struct {
		Events     int64            `json:"events"`
		PerSecond  float64          `json:"per_second"`
		ByIndex    map[string]int64 `json:"by_index"`
		LagAvgMs   float64          `json:"lag_avg_ms"`
		LagP50Ms   float64          `json:"lag_p50_ms"`
		LagP95Ms   float64          `json:"lag_p95_ms"`
		LagP99Ms   float64          `json:"lag_p99_ms"`
		LagMaxMs   float64          `json:"lag_max_ms"`
		LagNoteSec string           `json:"lag_note"`
	} `json:"ingest"`
	ClickHouse struct {
		Inserts          int64   `json:"inserts"`
		InsertsPerSecond float64 `json:"inserts_per_second"`
		RowsPerInsert    float64 `json:"rows_per_insert"`
		ActiveParts      int64   `json:"active_parts"`
		MaxPartsInPart   int64   `json:"max_parts_in_partition"`
		Merges           int64   `json:"merges_running"`
		DelayedInserts   int64   `json:"delayed_inserts"`
		RejectedInserts  int64   `json:"rejected_inserts"`
		BytesOnDisk      int64   `json:"bytes_on_disk"`
		Compression      float64 `json:"compression_ratio"`
		DiskFree         int64   `json:"disk_free"`
		DiskTotal        int64   `json:"disk_total"`
		MemoryUsed       int64   `json:"memory_used"`
		// Errors are the system tables that could not be read, with why;
		// their figures above are missing, not zero.
		Errors map[string]string `json:"errors,omitempty"`
	} `json:"clickhouse"`
	Vector    *VectorFigures `json:"vector,omitempty"`
	Processes []Process      `json:"processes"`
	// ProcessError says why no process could be watched (/proc could not
	// be read: not Linux, or not the host).
	ProcessError string `json:"process_error,omitempty"`
	// SearchAs is the ClickHouse account the searches ran as, and
	// SearchBounded whether that is the search account, under its
	// profile's limits, rather than the engine's own.
	SearchAs      string   `json:"search_as"`
	SearchBounded bool     `json:"search_bounded"`
	Searches      []Timing `json:"searches"`
}

// VectorFigures are read from Vector's own metrics.
type VectorFigures struct {
	Received     float64            `json:"received_events"`
	Sent         float64            `json:"sent_events"`
	Discarded    float64            `json:"discarded_events"`
	Errors       float64            `json:"errors"`
	BufferEvents map[string]float64 `json:"buffer_events"`
	BufferBytes  map[string]float64 `json:"buffer_bytes"`
	Error        string             `json:"error,omitempty"`
}

// Process is one service's use while Measure watched it.
type Process struct {
	Name       string  `json:"name"`
	PID        int     `json:"pid"`
	CPUPercent float64 `json:"cpu_percent"` // of one core
	RSS        int64   `json:"rss"`
}

// Timing is one search under load.
type Timing struct {
	Query string  `json:"query"`
	Ms    float64 `json:"ms"`
	Rows  int     `json:"rows"`
	// LimitedBy names the cap that cut the result (events, rows or
	// bytes), as the engine reports it.
	LimitedBy string `json:"limited_by,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Measure takes a measurement.
func Measure(ctx context.Context, o MeasureOptions) (*Report, error) {
	if o.Window <= 0 {
		o.Window = 5 * time.Minute
	}
	if o.Sample <= 0 {
		o.Sample = 10 * time.Second
	}
	if o.Proc == "" {
		o.Proc = "/proc"
	}
	if o.Searches == nil {
		o.Searches = DefaultSearches
	}
	if o.SearchClient == nil {
		o.SearchClient = o.Client
	}
	if o.Limits == (limits.Limits{}) {
		o.Limits = limits.Defaults()
	}
	r := &Report{At: time.Now().UTC(), Window: o.Window.String(), Cores: runtime.NumCPU()}
	secs := int(o.Window.Seconds())
	q := func(sql string) ([][]any, error) {
		res, err := o.Client.Query(ctx, sql)
		if err != nil {
			return nil, err
		}
		return res.Rows, nil
	}
	table := fmt.Sprintf("`%s`.`events`", o.Database)

	// Ingest: what arrived in the window, and how late. The lag is
	// _indextime minus _time: the load generator stamps an event when it
	// sends it, so this is send to stored. Syslog and nginx times have
	// whole seconds, so their lag reads up to a second high.
	rows, err := q(fmt.Sprintf("SELECT `index`, count() FROM %s WHERE `_indextime` >= now() - INTERVAL %d SECOND GROUP BY `index`", table, secs))
	if err != nil {
		return nil, err
	}
	r.Ingest.ByIndex = map[string]int64{}
	for _, row := range rows {
		n := toInt(row[1])
		r.Ingest.ByIndex[fmt.Sprint(row[0])] = n
		r.Ingest.Events += n
	}
	r.Ingest.PerSecond = float64(r.Ingest.Events) / o.Window.Seconds()
	rows, err = q(fmt.Sprintf("SELECT avg(l), quantiles(0.5, 0.95, 0.99)(l), max(l) FROM (SELECT dateDiff('millisecond', `_time`, `_indextime`) AS l FROM %s WHERE `_indextime` >= now() - INTERVAL %d SECOND)", table, secs))
	if err != nil {
		return nil, err
	}
	if len(rows) == 1 {
		r.Ingest.LagAvgMs = toFloat(rows[0][0])
		if qs, ok := rows[0][1].([]any); ok && len(qs) == 3 {
			r.Ingest.LagP50Ms, r.Ingest.LagP95Ms, r.Ingest.LagP99Ms = toFloat(qs[0]), toFloat(qs[1]), toFloat(qs[2])
		}
		r.Ingest.LagMaxMs = toFloat(rows[0][2])
	}
	r.Ingest.LagNoteSec = "send to stored; times with whole seconds read up to 1 s high"

	// ClickHouse: inserts into the events table in the window, parts,
	// merges, delayed and rejected inserts (too many parts), disk. Each
	// system table is read on its own: one the account may not read
	// records its error in place of its figures, and the rest still show.
	c := &r.ClickHouse
	c.Errors = map[string]string{}
	from := func(table, sql string, fill func(rows [][]any)) {
		if _, failed := c.Errors[table]; failed {
			return
		}
		rows, err := q(sql)
		if err != nil {
			c.Errors[table] = err.Error()
			return
		}
		fill(rows)
	}
	one := func(fill func(row []any)) func([][]any) {
		return func(rows [][]any) {
			if len(rows) == 1 {
				fill(rows[0])
			}
		}
	}
	from("system.query_log", fmt.Sprintf("SELECT count(), sum(written_rows) FROM system.query_log WHERE type = 'QueryFinish' AND query_kind = 'Insert' AND event_time >= now() - INTERVAL %d SECOND AND has(tables, '%s.events')", secs, o.Database), one(func(row []any) {
		c.Inserts = toInt(row[0])
		c.InsertsPerSecond = float64(c.Inserts) / o.Window.Seconds()
		if c.Inserts > 0 {
			c.RowsPerInsert = float64(toInt(row[1])) / float64(c.Inserts)
		}
	}))
	from("system.parts", fmt.Sprintf("SELECT count(), sum(bytes_on_disk), sum(data_uncompressed_bytes) FROM system.parts WHERE active AND database = '%s' AND table = 'events'", o.Database), one(func(row []any) {
		c.ActiveParts, c.BytesOnDisk = toInt(row[0]), toInt(row[1])
		if c.BytesOnDisk > 0 {
			c.Compression = float64(toInt(row[2])) / float64(c.BytesOnDisk)
		}
	}))
	from("system.parts", fmt.Sprintf("SELECT max(n) FROM (SELECT count() AS n FROM system.parts WHERE active AND database = '%s' AND table = 'events' GROUP BY partition)", o.Database), one(func(row []any) {
		c.MaxPartsInPart = toInt(row[0])
	}))
	from("system.merges", fmt.Sprintf("SELECT count() FROM system.merges WHERE database = '%s' AND table = 'events'", o.Database), one(func(row []any) {
		c.Merges = toInt(row[0])
	}))
	from("system.events", "SELECT event, value FROM system.events WHERE event IN ('DelayedInserts', 'RejectedInserts')", func(rows [][]any) {
		for _, row := range rows {
			if fmt.Sprint(row[0]) == "DelayedInserts" {
				c.DelayedInserts = toInt(row[1])
			} else {
				c.RejectedInserts = toInt(row[1])
			}
		}
	})
	from("system.disks", "SELECT free_space, total_space FROM system.disks WHERE name = 'default'", one(func(row []any) {
		c.DiskFree, c.DiskTotal = toInt(row[0]), toInt(row[1])
	}))
	from("system.metrics", "SELECT value FROM system.metrics WHERE metric = 'MemoryTracking'", one(func(row []any) {
		c.MemoryUsed = toInt(row[0])
	}))

	if o.VectorMetrics != "" {
		r.Vector = vectorFigures(ctx, o.VectorMetrics)
	}
	if r.Processes, err = watchProcesses(ctx, o.Proc, o.Sample); err != nil {
		r.ProcessError = err.Error()
	}

	// Searches under load, as the engine runs them (internal/server
	// runSearch): as the search account, over every index (an admin's
	// access; a search with no index list reads nothing), with the
	// engine's caps on events, rows and bytes, a query id the engine's
	// account kills when the deadline passes, and that deadline.
	r.SearchAs, r.SearchBounded = o.SearchClient.User(), o.SearchClient != o.Client
	for _, s := range o.Searches {
		t := Timing{Query: s}
		opts := search.Options{Database: o.Database, Earliest: "-1h", Latest: "now", Limit: min(1000, o.Limits.Events),
			TableRows: o.Limits.TableRows, MaxBytes: o.Limits.TableBytes, QueryID: "bench-" + randomID(), Killer: o.Client, Indexes: chsql.EveryIndex}
		sctx, cancel := context.WithTimeout(ctx, o.Limits.EngineTimeout())
		start := time.Now()
		res, err := search.Run(sctx, o.SearchClient, s, opts)
		cancel()
		t.Ms = float64(time.Since(start).Microseconds()) / 1000
		if err != nil {
			t.Error = err.Error()
		} else {
			t.Rows = len(res.Rows)
			if res.Limited {
				t.LimitedBy = res.LimitedBy
			}
		}
		r.Searches = append(r.Searches, t)
	}
	return r, nil
}

func randomID() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // cannot fail: crypto/rand.Read never returns an error (Go 1.24+)
	return hex.EncodeToString(b[:])
}

// vectorFigures reads Vector's Prometheus exporter: events in and out of
// every component, discarded, errors, and what waits in the buffers.
func vectorFigures(ctx context.Context, url string) *VectorFigures {
	v := &VectorFigures{BufferEvents: map[string]float64{}, BufferBytes: map[string]float64{}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		v.Error = err.Error() // a malformed --vector-metrics URL
		return v
	}
	// logline bench measures the engine it is pointed at; not the engine's own outbound traffic.
	// nosemgrep: logline-http-outside-egress
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		v.Error = err.Error()
		return v
	}
	defer resp.Body.Close()
	for _, m := range ParsePrometheus(resp.Body) {
		switch m.Name {
		case "vector_component_received_events_total":
			if strings.HasPrefix(m.Labels["component_id"], "in_") {
				v.Received += m.Value
			}
		case "vector_component_sent_events_total":
			if m.Labels["component_kind"] == "sink" || strings.HasPrefix(m.Labels["component_id"], "out") {
				v.Sent += m.Value
			}
		case "vector_component_discarded_events_total":
			v.Discarded += m.Value
		case "vector_component_errors_total":
			v.Errors += m.Value
		// Vector 0.61 names a buffer's depth vector_buffer_size_*; older
		// releases used vector_buffer_events and _byte_size.
		case "vector_buffer_size_events", "vector_buffer_events":
			v.BufferEvents[m.Labels["component_id"]] += m.Value
		case "vector_buffer_size_bytes", "vector_buffer_byte_size":
			v.BufferBytes[m.Labels["component_id"]] += m.Value
		}
	}
	return v
}

// Metric is one Prometheus sample (vector.Metric).
type Metric = vector.Metric

// ParsePrometheus reads the Prometheus text format: name{labels} value.
func ParsePrometheus(r io.Reader) []Metric { return vector.ParseMetrics(r) }

// services are the processes Measure watches, by the name in
// /proc/<pid>/comm (15 characters at most).
var services = map[string]string{"clickhouse-serv": "clickhouse", "clickhouse": "clickhouse", "vector": "vector", "logline": "logline"}

// watchProcesses reads each service's CPU time twice, sample apart, and
// its resident memory, from /proc. The error is /proc not being
// readable at all; a service that is not running is simply absent.
func watchProcesses(ctx context.Context, proc string, sample time.Duration) ([]Process, error) {
	type snap struct {
		name  string
		ticks int64
		rss   int64
	}
	read := func() (map[int]snap, error) {
		out := map[int]snap{}
		dirs, err := os.ReadDir(proc)
		if err != nil {
			return nil, err
		}
		for _, d := range dirs {
			pid, err := strconv.Atoi(d.Name())
			if err != nil {
				continue
			}
			comm, err := os.ReadFile(filepath.Join(proc, d.Name(), "comm")) // #nosec G304 -- a /proc entry of a process id read from /proc
			if err != nil {
				continue
			}
			name, ok := services[strings.TrimSpace(string(comm))]
			if !ok {
				continue
			}
			st, err := os.ReadFile(filepath.Join(proc, d.Name(), "stat")) // #nosec G304 -- a /proc entry of a process id read from /proc
			if err != nil {
				continue
			}
			// The fields after the command, which may hold spaces, in
			// parentheses: utime and stime are the 14th and 15th.
			f := strings.Fields(string(st[strings.LastIndexByte(string(st), ')')+1:]))
			if len(f) < 13 {
				continue
			}
			ut, _ := strconv.ParseInt(f[11], 10, 64)  // best effort: a /proc field that does not parse reads as 0
			stt, _ := strconv.ParseInt(f[12], 10, 64) // best effort: as above
			s := snap{name: name, ticks: ut + stt}
			if status, err := os.ReadFile(filepath.Join(proc, d.Name(), "status")); err == nil { // #nosec G304 -- a /proc entry of a process id read from /proc
				for _, l := range strings.Split(string(status), "\n") {
					if strings.HasPrefix(l, "VmRSS:") {
						if f := strings.Fields(l); len(f) >= 2 {
							kb, _ := strconv.ParseInt(f[1], 10, 64) // best effort: a /proc field that does not parse reads as 0
							s.rss = kb << 10
						}
					}
				}
			}
			out[pid] = s
		}
		return out, nil
	}
	first, err := read()
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
	case <-time.After(sample):
	}
	second, err := read()
	if err != nil {
		return nil, err
	}
	const hz = 100 // USER_HZ on Linux
	var out []Process
	for pid, s := range second {
		p := Process{Name: s.name, PID: pid, RSS: s.rss}
		if f, ok := first[pid]; ok {
			p.CPUPercent = float64(s.ticks-f.ticks) / hz / sample.Seconds() * 100
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name || (out[i].Name == out[j].Name && out[i].PID < out[j].PID)
	})
	return out, nil
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case float64:
		return int64(x)
	case string:
		n, _ := strconv.ParseInt(x, 10, 64) // best effort: a ClickHouse figure that is not a number counts as 0
		return n
	}
	return 0
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int64:
		return float64(x)
	case string:
		f, _ := strconv.ParseFloat(x, 64) // best effort: a ClickHouse figure that is not a number counts as 0
		return f
	}
	return 0
}
