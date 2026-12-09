// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package selfmetrics samples the host, the three services and ClickHouse
// every few seconds and writes the figures as ordinary events in
// index=_metrics, so that every chart on the Health page is a search
// anyone can run and put on a dashboard.
//
// One sample is a handful of events, each named by its source:
//
//	source=host        cpu_load_percent load1 cpus mem mem_free mem_used mem_used_pct swap_used
//	                   net_rx_bps net_tx_bps (all interfaces but loopback)
//	source=service     service cpu_load_percent cpu_cores mem_used read_bps write_bps via
//	source=disk        disk mount storage storage_free storage_used storage_used_pct read_bps write_bps busy_pct
//	source=net         iface rx_bps tx_bps rx_pps tx_pps rx_errors tx_errors rx_drops tx_drops
//	source=clickhouse  memory_bytes queries_running queries_ps selects_ps inserts_ps failed_ps
//	                   select_avg_ms inserted_rows_ps inserted_bps read_rows_ps
//	                   parts max_parts_per_partition rows bytes_on_disk
//	                   searches search_p50_ms search_p95_ms search_p99_ms (the
//	                   searches ClickHouse finished since the previous sample)
//	source=engine      goroutines heap_bytes searches_running jobs_queued jobs_running
//	source=firewall    scope allowed refused would_refuse (one per scope that saw
//	                   traffic: the requests and connections since the previous
//	                   sample, docs/FIREWALL.md)
//	source=clickhouse_errors  name code value delta last_error_time last_error_message
//	                   (one per system.errors counter that grew since the previous sample)
//
// Where the CIM Performance model (internal/ingest/model.go) has a name for
// a figure the event uses it: cpu_load_percent, mem, mem_free, mem_used,
// storage, storage_free, storage_used, mount. The other names carry their
// unit (_bytes, _bps, _ps, _pct, _ms).
//
// Rates (the _ps, _bps and cpu fields) are over the interval since the
// previous sample, so the first sample after a start carries none of them.
// A figure that cannot be read on this host is left out of the event
// rather than written as zero.
package selfmetrics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/schema"
)

const (
	// Index is where the collector writes. Like _internal and _audit it
	// starts with an underscore, so a search that names no index does not
	// reach it.
	Index = "_metrics"
	// Sourcetype is the sourcetype of every event the collector writes.
	Sourcetype = "logline:metrics"
	// DefaultInterval is how often the collector samples.
	DefaultInterval = 10 * time.Second
)

// EngineStats is what the engine reports about itself each sample.
type EngineStats struct {
	SearchesRunning int
	JobsQueued      int
	JobsRunning     int
	// Firewall are the firewall's counts per scope since the engine
	// started; each sample writes what they grew by.
	Firewall map[string]FirewallCount
}

// FirewallCount is one firewall scope's running totals.
type FirewallCount struct {
	Allowed, Refused, WouldRefuse int64
}

// Service is one of the platform's services as the collector finds it:
// by its systemd unit's cgroup on an installed host, else by its processes.
type Service struct {
	Name string // engine, vector, clickhouse
	Unit string // systemd unit, e.g. logline.service; "" skips the cgroup
	// Command is the prefix of the processes' command name
	// (/proc/[pid]/comm) to sum when the cgroup is not there. "" with
	// Self set means this process.
	Command string
	Self    bool
}

// Options configure a Collector.
type Options struct {
	Client *ch.Client // nil: nothing is written and ClickHouse is not sampled
	DB     string
	// Table is the events table the rows go to: "" is events, and a data
	// node of a cluster writes through the Distributed table
	// (schema.DistributedTable), so its rows sit on the shard its host's
	// hash picks, with its other events.
	Table    string
	Interval time.Duration // 0 is DefaultInterval
	Hostname string        // the events' host; "" is os.Hostname
	// Disks are extra paths sampled as source=disk, by name, besides the
	// disks ClickHouse reports in system.disks (whose paths are read
	// locally when they exist here).
	Disks    map[string]string
	Services []Service
	Engine   func() EngineStats // nil leaves the engine's own figures out
	// VectorMetrics is Vector's exporter (host:port on loopback, see
	// ingest.DefaultMetricsAddress): its components' events in and out,
	// drops, errors and buffers are sampled as source=vector and
	// source=vector_component. "" skips Vector.
	VectorMetrics string
	// SearchUser is the ClickHouse account searches run as, whose
	// finished queries give the search latency percentiles; "" is
	// logline_search (install.ClickHouseSearchUser).
	SearchUser string
	Logger     *slog.Logger
	// Proc and Cgroup are where procfs and the cgroup v2 hierarchy are
	// mounted; "" is /proc and /sys/fs/cgroup. Tests point them at a fake
	// tree.
	Proc, Cgroup string
	Now          func() time.Time
}

// Event is one sampled event before it becomes a row.
type Event struct {
	Time   time.Time
	Source string
	Fields map[string]any
}

// Collector samples and writes. It is not safe for concurrent use; Run
// owns it.
type Collector struct {
	o      Options
	prev   map[string]float64
	prevAt time.Time
	next   map[string]float64
	// A failure is logged once per streak, and the recovery once with the
	// number of samples the streak dropped, so a gap in index=_metrics is
	// always explained in index=_internal.
	failed   bool // the last write failed
	dropped  int  // samples dropped in this streak
	chFailed bool // the last sample's ClickHouse queries failed
	// errPrev is system.errors as the previous sample saw it, by name;
	// nil until the first successful read, which is the baseline.
	errPrev map[string]float64
	// vectorFailed: the last scrape of Vector's exporter failed.
	vectorFailed bool
	// searchSince is the finish time of the newest search the last
	// sample counted; zero until the first read, which is the baseline.
	searchSince time.Time
	// fwPrev are the firewall's totals at the previous sample.
	fwPrev map[string]FirewallCount
}

// New returns a collector with the defaults filled in.
func New(o Options) *Collector {
	if o.Interval <= 0 {
		o.Interval = DefaultInterval
	}
	if o.Hostname == "" {
		o.Hostname, _ = os.Hostname() // best effort: "" for a host without a name
	}
	if o.Proc == "" {
		o.Proc = "/proc"
	}
	if o.Cgroup == "" {
		o.Cgroup = "/sys/fs/cgroup"
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Collector{o: o}
}

// Run samples every interval until ctx is done.
func (c *Collector) Run(ctx context.Context) {
	t := time.NewTicker(c.o.Interval)
	defer t.Stop()
	for {
		c.collect(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// collect takes one sample and writes it. Sampling and the write each
// have an interval as their budget: the five ClickHouse queries of a slow
// server cannot use up the write's time. The write's budget does not end
// with ctx, so a shutdown lets a write in flight finish (Run returns once
// it has); a sample cut short by the shutdown is not written.
func (c *Collector) collect(ctx context.Context) {
	sctx, cancel := context.WithTimeout(ctx, c.o.Interval)
	events := c.Sample(sctx)
	cancel()
	if c.o.Client == nil || len(events) == 0 || ctx.Err() != nil {
		return
	}
	rows := make([]map[string]any, len(events))
	for i, e := range events {
		rows[i] = e.Row(c.o.Hostname)
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.o.Interval)
	defer cancel()
	table := c.o.Table
	if table == "" {
		table = "events"
	}
	err := c.o.Client.InsertWith(wctx, fmt.Sprintf("`%s`.`%s`", c.o.DB, table), rows, schema.InsertSettings(table))
	switch {
	case err != nil:
		c.dropped++
		if !c.failed {
			c.o.Logger.Warn("writing index=_metrics failed; samples are dropped until ClickHouse takes them again", "err", err.Error())
			c.failed = true
		}
	case c.failed:
		c.o.Logger.Info("writing index=_metrics again", "dropped", c.dropped)
		c.failed, c.dropped = false, 0
	}
}

// Sample reads everything once and returns the events.
func (c *Collector) Sample(ctx context.Context) []Event {
	now := c.o.Now().UTC()
	c.next = map[string]float64{}
	dt := 0.0
	if !c.prevAt.IsZero() {
		dt = now.Sub(c.prevAt).Seconds()
	}
	var out []Event
	add := func(source string, f map[string]any) {
		if len(f) > 0 {
			out = append(out, Event{Time: now, Source: source, Fields: f})
		}
	}
	host := c.host(dt)
	add("host", host)
	for _, s := range c.o.Services {
		if f := c.service(s, dt); f != nil {
			add("service", f)
		}
	}
	diskstats, _ := readDiskstats(c.o.Proc)
	disks := maps.Clone(c.o.Disks)
	if disks == nil {
		disks = map[string]string{}
	}
	var chFields map[string]any
	var chErrors []map[string]any
	if c.o.Client != nil {
		chFields, chErrors = c.clickhouse(ctx, dt, disks)
	}
	for _, name := range slices.Sorted(maps.Keys(disks)) {
		if f := c.disk(name, disks[name], diskstats, dt); f != nil {
			add("disk", f)
		}
	}
	if nets, ok := readNet(c.o.Proc); ok {
		var rx, tx float64
		rates := false
		for _, name := range slices.Sorted(maps.Keys(nets)) {
			f := c.net(name, nets[name], dt)
			if f == nil {
				continue
			}
			add("net", f)
			r, okR := f["rx_bps"].(float64)
			t, okT := f["tx_bps"].(float64)
			if okR && okT {
				rx, tx, rates = rx+r, tx+t, true
			}
		}
		// The host's throughput across its interfaces, for the chart
		// that does not need to know them.
		if rates {
			host["net_rx_bps"], host["net_tx_bps"] = round(rx), round(tx)
		}
	}
	add("clickhouse", chFields)
	for _, e := range chErrors {
		add("clickhouse_errors", e)
	}
	vsum, vcomps := c.vector(ctx, dt)
	add("vector", vsum)
	for _, f := range vcomps {
		add("vector_component", f)
	}
	if c.o.Engine != nil {
		st := c.o.Engine()
		add("engine", c.engine(st))
		for _, f := range c.firewall(st.Firewall) {
			add("firewall", f)
		}
	}
	c.prev, c.prevAt = c.next, now
	return out
}

// rate is how fast a counter grew since the previous sample, per second;
// ok is false on the first sample and when the counter went backwards (a
// restart).
func (c *Collector) rate(key string, v, dt float64) (float64, bool) {
	c.next[key] = v
	p, seen := c.prev[key]
	if !seen || dt <= 0 || v < p {
		return 0, false
	}
	return (v - p) / dt, true
}

// round keeps two decimals: enough for a chart, short in _raw.
func round(v float64) float64 { return math.Round(v*100) / 100 }

func (c *Collector) host(dt float64) map[string]any {
	f := map[string]any{"cpus": runtime.NumCPU()}
	if t, ok := readCPU(c.o.Proc); ok {
		busy, okB := c.rate("host.cpu.busy", float64(t.Busy), dt)
		total, okT := c.rate("host.cpu.total", float64(t.Total), dt)
		if okB && okT && total > 0 {
			f["cpu_load_percent"] = round(100 * busy / total)
		}
	}
	if l, ok := readLoad1(c.o.Proc); ok {
		f["load1"] = round(l)
	}
	if m, ok := readMeminfo(c.o.Proc); ok {
		f["mem"] = m.Total
		f["mem_free"] = m.Available
		f["mem_used"] = m.Total - m.Available
		if m.Total > 0 {
			f["mem_used_pct"] = round(100 * float64(m.Total-m.Available) / float64(m.Total))
		}
		if m.SwapTotal > 0 {
			f["swap_used"] = m.SwapTotal - m.SwapFree
		}
	}
	return f
}

func (c *Collector) service(s Service, dt float64) map[string]any {
	var u usage
	via := ""
	if s.Unit != "" {
		if cu, ok := readCgroup(filepath.Join(c.o.Cgroup, "system.slice", s.Unit)); ok {
			u, via = cu, "cgroup"
		}
	}
	if via == "" {
		var pids []int
		if s.Self {
			pids = []int{os.Getpid()}
		} else if s.Command != "" {
			pids = findProcesses(c.o.Proc, s.Command)
		}
		u.IO = len(pids) > 0
		for _, pid := range pids {
			pu, ok := readProcess(c.o.Proc, pid)
			if !ok {
				continue
			}
			via = "proc"
			u.CPU += pu.CPU
			u.Mem += pu.Mem
			u.Read += pu.Read
			u.Write += pu.Write
			u.IO = u.IO && pu.IO
		}
	}
	if via == "" {
		return nil // not running here
	}
	f := map[string]any{"service": s.Name, "via": via, "mem_used": u.Mem}
	key := "service." + s.Name + "." + via
	if cpu, ok := c.rate(key+".cpu", u.CPU, dt); ok {
		f["cpu_cores"] = round(cpu)
		f["cpu_load_percent"] = round(100 * cpu / float64(runtime.NumCPU()))
	}
	if u.IO {
		if r, ok := c.rate(key+".read", float64(u.Read), dt); ok {
			f["read_bps"] = math.Round(r)
		}
		if w, ok := c.rate(key+".write", float64(u.Write), dt); ok {
			f["write_bps"] = math.Round(w)
		}
	}
	return f
}

// statfs is filesystem, which only Linux implements (fs_other.go fails,
// and the disk events are left out). Tests replace it with a fake so the
// disk sample is checked on every platform.
var statfs = filesystem

func (c *Collector) disk(name, path string, stats map[string]diskCounters, dt float64) map[string]any {
	free, total, dev, err := statfs(path)
	if err != nil || total == 0 {
		return nil
	}
	used := total - free
	f := map[string]any{"disk": name, "mount": path, "storage": total, "storage_free": free, "storage_used": used,
		"storage_used_pct": round(100 * float64(used) / float64(total))}
	if d, ok := stats[dev]; ok {
		key := "disk." + name
		if r, ok := c.rate(key+".read", float64(d.ReadBytes), dt); ok {
			f["read_bps"] = math.Round(r)
		}
		if w, ok := c.rate(key+".write", float64(d.WriteBytes), dt); ok {
			f["write_bps"] = math.Round(w)
		}
		if b, ok := c.rate(key+".busy", float64(d.BusyMS), dt); ok {
			f["busy_pct"] = round(min(100, b/10)) // ms busy per second, as a percentage
		}
	}
	return f
}

func (c *Collector) net(name string, n netCounters, dt float64) map[string]any {
	f := map[string]any{"iface": name}
	key := "net." + name
	put := func(field, k string, v uint64, scale float64) {
		if r, ok := c.rate(key+"."+k, float64(v), dt); ok {
			f[field] = round(r * scale)
		}
	}
	put("rx_bps", "rxb", n.RxBytes, 1)
	put("tx_bps", "txb", n.TxBytes, 1)
	put("rx_pps", "rxp", n.RxPackets, 1)
	put("tx_pps", "txp", n.TxPackets, 1)
	// Errors and drops are counts in the interval, not rates: a chart of
	// them is a chart of incidents.
	put("rx_errors", "rxe", n.RxErrors, dt)
	put("tx_errors", "txe", n.TxErrors, dt)
	put("rx_drops", "rxd", n.RxDrop, dt)
	put("tx_drops", "txd", n.TxDrop, dt)
	if len(f) == 1 {
		return nil // the first sample: only the name
	}
	return f
}

// clickhouse samples system.metrics, system.events and system.parts, adds
// ClickHouse's own disks (system.disks) to disks so that each is sampled
// from this host when its path is local, and returns the clickhouse
// event's fields and one clickhouse_errors event per system.errors
// counter that grew since the previous sample.
func (c *Collector) clickhouse(ctx context.Context, dt float64, disks map[string]string) (map[string]any, []map[string]any) {
	failed := false
	// q runs one sampling query; ok is false when it failed, which the
	// rows (nil) cannot tell from an empty answer.
	q := func(sql string) (rows [][]any, ok bool) {
		qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		res, err := c.o.Client.Query(qctx, sql)
		if err != nil {
			failed = true
			// A cancelled context is the shutdown, not ClickHouse.
			if !c.chFailed && !errors.Is(err, context.Canceled) {
				c.o.Logger.Warn("sampling ClickHouse for index=_metrics failed; its figures are left out until it answers again", "err", err.Error())
				c.chFailed = true
			}
			return nil, false
		}
		return res.Rows, true
	}
	rowsOf := func(sql string) [][]any {
		rows, _ := q(sql) // a failed query reads as no rows
		return rows
	}
	defer func() {
		if !failed && c.chFailed {
			c.o.Logger.Info("sampling ClickHouse for index=_metrics again")
			c.chFailed = false
		}
	}()
	f := map[string]any{}
	for _, r := range rowsOf("SELECT metric, toFloat64(value) FROM system.metrics WHERE metric IN ('MemoryTracking', 'Query')" +
		" UNION ALL SELECT metric, value FROM system.asynchronous_metrics WHERE metric = 'MaxPartCountForPartition'") {
		v := num(cell(r, 1))
		switch fmt.Sprint(cell(r, 0)) {
		case "MemoryTracking":
			f["memory_bytes"] = int64(v)
		case "Query":
			// The sampling query itself is one of them.
			f["queries_running"] = int64(max(0, v-1))
		case "MaxPartCountForPartition":
			f["max_parts_per_partition"] = int64(v)
		}
	}
	ev := map[string]float64{}
	for _, r := range rowsOf("SELECT event, value FROM system.events WHERE event IN ('Query', 'SelectQuery', 'InsertQuery', 'FailedQuery'," +
		" 'SelectQueryTimeMicroseconds', 'InsertedRows', 'InsertedBytes', 'SelectedRows')") {
		ev[fmt.Sprint(cell(r, 0))] = num(cell(r, 1))
	}
	rates := map[string]float64{}
	for _, name := range slices.Sorted(maps.Keys(ev)) {
		if r, ok := c.rate("ch."+name, ev[name], dt); ok {
			rates[name] = r
		}
	}
	for field, event := range map[string]string{"queries_ps": "Query", "selects_ps": "SelectQuery", "inserts_ps": "InsertQuery",
		"failed_ps": "FailedQuery", "inserted_rows_ps": "InsertedRows", "inserted_bps": "InsertedBytes", "read_rows_ps": "SelectedRows"} {
		if r, ok := rates[event]; ok {
			f[field] = round(r)
		}
	}
	// The collector's own five queries a sample count in these; at the
	// default interval they are half a query a second.
	if n, ok := rates["SelectQuery"]; ok && n > 0 {
		if us, ok := rates["SelectQueryTimeMicroseconds"]; ok {
			f["select_avg_ms"] = round(us / n / 1000)
		}
	}
	c.searchLatency(f, q)
	if rows := rowsOf(fmt.Sprintf("SELECT count(), sum(rows), sum(bytes_on_disk) FROM system.parts WHERE active AND database = '%s' AND table = 'events'", c.o.DB)); len(rows) > 0 {
		f["parts"] = int64(num(cell(rows[0], 0)))
		f["rows"] = int64(num(cell(rows[0], 1)))
		f["bytes_on_disk"] = int64(num(cell(rows[0], 2)))
	}
	for _, r := range rowsOf("SELECT name, path FROM system.disks WHERE type = 'Local' OR type = 'local'") {
		name, path := fmt.Sprint(cell(r, 0)), fmt.Sprint(cell(r, 1))
		if _, taken := disks[name]; taken {
			continue
		}
		if _, err := os.Stat(path); err == nil {
			disks[name] = path
		}
	}
	var errs []map[string]any
	if rows, ok := q("SELECT name, code, value, last_error_time, last_error_message FROM system.errors WHERE remote = 0 AND value > 0"); ok {
		errs = c.clickhouseErrors(rows)
	}
	return f, errs
}

// searchLatency adds how long the searches ClickHouse finished since the
// previous sample took: their number and the 50th, 95th and 99th
// percentile of their duration (D135-9), from system.query_log for the
// search account. A search's subsearches and timeline are queries of
// their own and left out. The first read is the baseline and adds
// nothing; a sample with no searches says searches=0 and no percentiles.
// ClickHouse writes its query log every 7.5 seconds, so a search shows
// in the sample after the one it finished in, or the one after that.
func (c *Collector) searchLatency(f map[string]any, q func(string) ([][]any, bool)) {
	user := c.o.SearchUser
	if user == "" {
		user = "logline_search"
	}
	if c.searchSince.IsZero() {
		rows, ok := q("SELECT max(event_time_microseconds) FROM system.query_log WHERE event_date >= yesterday() AND type = 'QueryFinish'")
		if ok {
			c.searchSince = time.Now().UTC()
			if t, isTime := cell(firstRow(rows), 0).(time.Time); isTime && t.Year() > 1970 {
				c.searchSince = t
			}
		}
		return
	}
	since := c.searchSince.UTC().Format("2006-01-02 15:04:05.000000")
	rows, ok := q(fmt.Sprintf(`SELECT count(), quantilesExact(0.5, 0.95, 0.99)(query_duration_ms), max(event_time_microseconds)
FROM system.query_log
WHERE event_date >= toDate(toDateTime64('%[1]s', 6, 'UTC')) AND event_time_microseconds > toDateTime64('%[1]s', 6, 'UTC')
  AND type = 'QueryFinish' AND is_initial_query AND user = '%[2]s' AND NOT match(query_id, '-(sub[0-9]+|timeline)$')`, since, strings.ReplaceAll(user, "'", "")))
	if !ok {
		return
	}
	r := firstRow(rows)
	n := int64(num(cell(r, 0)))
	f["searches"] = n
	if n == 0 {
		return
	}
	if qs, isList := cell(r, 1).([]any); isList && len(qs) == 3 {
		f["search_p50_ms"], f["search_p95_ms"], f["search_p99_ms"] = round(num(qs[0])), round(num(qs[1])), round(num(qs[2]))
	}
	if t, isTime := cell(r, 2).(time.Time); isTime && t.After(c.searchSince) {
		c.searchSince = t
	}
}

// firstRow is a result's first row, or none.
func firstRow(rows [][]any) []any {
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

// clickhouseErrors turns system.errors into events: one for each counter
// that grew since the previous sample, with how much it grew by, so a
// search over them is a timeline of ClickHouse's failures with their
// last message. The first successful read is the baseline and emits
// nothing; a counter that went backwards (ClickHouse restarted) counts
// from zero again. A read that failed leaves the baseline alone.
func (c *Collector) clickhouseErrors(rows [][]any) []map[string]any {
	seen := make(map[string]float64, len(rows))
	var out []map[string]any
	for _, r := range rows {
		name := fmt.Sprint(cell(r, 0))
		v := num(cell(r, 2))
		seen[name] = v
		if c.errPrev == nil {
			continue
		}
		prev, known := c.errPrev[name]
		if known && v == prev {
			continue
		}
		delta := v - prev
		if !known || v < prev {
			delta = v
		}
		at := fmt.Sprint(cell(r, 3))
		if t, ok := cell(r, 3).(time.Time); ok {
			at = t.UTC().Format(time.RFC3339)
		}
		msg := fmt.Sprint(cell(r, 4))
		if len(msg) > 500 {
			msg = msg[:500] + "..."
		}
		out = append(out, map[string]any{"name": name, "code": int64(num(cell(r, 1))), "value": int64(v), "delta": int64(delta),
			"last_error_time": at, "last_error_message": msg})
	}
	c.errPrev = seen
	return out
}

// firewall is one event per scope whose counts grew since the previous
// sample (the first sample counts from the engine's start).
func (c *Collector) firewall(now map[string]FirewallCount) []map[string]any {
	var out []map[string]any
	for _, scope := range slices.Sorted(maps.Keys(now)) {
		cur, prev := now[scope], c.fwPrev[scope]
		d := FirewallCount{cur.Allowed - prev.Allowed, cur.Refused - prev.Refused, cur.WouldRefuse - prev.WouldRefuse}
		if d.Allowed < 0 || d.Refused < 0 || d.WouldRefuse < 0 {
			d = cur // the totals started again
		}
		if d == (FirewallCount{}) {
			continue
		}
		out = append(out, map[string]any{"scope": scope, "allowed": d.Allowed, "refused": d.Refused, "would_refuse": d.WouldRefuse})
	}
	c.fwPrev = now
	return out
}

func (c *Collector) engine(st EngineStats) map[string]any {
	samples := []metrics.Sample{{Name: "/sched/goroutines:goroutines"}, {Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(samples)
	f := map[string]any{"searches_running": st.SearchesRunning, "jobs_queued": st.JobsQueued, "jobs_running": st.JobsRunning}
	if samples[0].Value.Kind() == metrics.KindUint64 {
		f["goroutines"] = samples[0].Value.Uint64()
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		f["heap_bytes"] = samples[1].Value.Uint64()
	}
	return f
}

// Row is the event as a row of the events table. _raw is the fields as
// key=value pairs in name order, so the event reads well in the search
// page and a search on _raw finds it too.
func (e Event) Row(host string) map[string]any {
	ts := e.Time.Format("2006-01-02 15:04:05.000")
	var raw strings.Builder
	for i, k := range slices.Sorted(maps.Keys(e.Fields)) {
		if i > 0 {
			raw.WriteByte(' ')
		}
		raw.WriteString(k)
		raw.WriteByte('=')
		raw.WriteString(rawValue(e.Fields[k]))
	}
	return map[string]any{
		"_time": ts, "_indextime": ts, "index": Index, "host": host, "source": e.Source, "sourcetype": Sourcetype,
		"_raw": raw.String(), "fields": e.Fields,
	}
}

func rawValue(v any) string {
	switch x := v.(type) {
	case string:
		if x == "" || strings.ContainsAny(x, " \"=") {
			b, _ := json.Marshal(x) // cannot fail: a string
			return string(b)
		}
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

func cell(row []any, i int) any {
	if i < len(row) {
		return row[i]
	}
	return nil
}

func num(v any) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case float64:
		return x
	case string:
		f, _ := strconv.ParseFloat(x, 64) // best effort: a ClickHouse figure that is not a number counts as 0
		return f
	}
	return 0
}
