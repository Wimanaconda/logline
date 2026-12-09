// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/limits"
)

// StatusReport is everything the Health page shows, built in one call so
// the page and `logline status` agree.
type StatusReport struct {
	Status    health.Status `json:"status"`
	CheckedAt time.Time     `json:"checked_at"`
	Installed bool          `json:"installed"`
	Checks    health.Report `json:"checks"`

	Services    []ServiceStatus `json:"services"`
	HelperError string          `json:"helper_error,omitempty"` // service control unavailable when set

	Versions struct {
		Engine     string `json:"engine"`
		ClickHouse string `json:"clickhouse"`
		Vector     string `json:"vector"`
	} `json:"versions"`

	System struct {
		Hostname string  `json:"hostname"`
		CPUs     int     `json:"cpus"`
		Load1    float64 `json:"load1"`
		// CPUPct is the share of the whole host's CPU time that was busy
		// over the last half minute or so (cpuGauge); absent where it
		// cannot be read.
		CPUPct       *float64 `json:"cpu_pct,omitempty"`
		RAMTotal     int64    `json:"ram_total"`
		RAMAvailable int64    `json:"ram_available"`
		DiskFree     int64    `json:"disk_free"`
		DiskTotal    int64    `json:"disk_total"`
		DataDir      string   `json:"data_dir"`
		EngineUptime int64    `json:"engine_uptime_s"`
	} `json:"system"`

	ClickHouse struct {
		MemoryLimit  int64  `json:"memory_limit"`
		MemoryUsed   int64  `json:"memory_used"`
		Parts        int64  `json:"parts"`
		Rows         int64  `json:"rows"`
		Bytes        int64  `json:"bytes"`
		Uncompressed int64  `json:"uncompressed"`
		OldestDay    string `json:"oldest_day"`
		NewestDay    string `json:"newest_day"`
		Error        string `json:"error,omitempty"`
	} `json:"clickhouse"`

	Ingest struct {
		PerMinute    []IngestPoint      `json:"per_minute"`    // last 60 minutes
		ByIndex      []IndexVolume      `json:"by_index"`      // last 24 hours
		BySourcetype []SourcetypeVolume `json:"by_sourcetype"` // last 24 hours
		ByInput      []InputRate        `json:"by_input"`      // from Vector's samples, last 24 hours
		LastHour     int64              `json:"last_hour"`
		Last24h      int64              `json:"last_24h"`
	} `json:"ingest"`

	Budget struct {
		VectorBuffer int64 `json:"vector_buffer"`
		MaxEvents    int   `json:"max_events"`
	} `json:"budget"`

	// Searches is what runs now against the concurrency caps; the engine
	// fills it in, with the searches the caller may see.
	Searches *limits.Status `json:"searches,omitempty"`
}

// ServiceStatus is one unit as the page shows it.
type ServiceStatus struct {
	Name string `json:"name"` // engine, vector, clickhouse
	UnitInfo
}

// IngestPoint is events indexed in one minute.
type IngestPoint struct {
	Time  time.Time `json:"_time"`
	Count int64     `json:"count"`
}

// IndexVolume is events per index over the window.
type IndexVolume struct {
	Index string    `json:"index"`
	Count int64     `json:"count"`
	Last  time.Time `json:"last"`
}

// StatusOptions say where Status runs.
type StatusOptions struct {
	Paths   Paths
	Sys     *Sys
	Client  *ch.Client
	DB      string
	DataDir string // engine data directory (for the disk figure in development)
	// Store is the engine's inputs store, with its key; nil opens the
	// one in DataDir (or the installed host's) with the host's key.
	Store   *ingest.Store
	Version string
	Started time.Time
	// NodeClient reaches another data node's ClickHouse with the engine's
	// own clients, for the shard checks; nil uses root's.
	NodeClient NodeOpener
}

var (
	vectorVersionOnce sync.Once
	vectorVersion     string
)

// Status gathers the report. Slow parts run concurrently; nothing here
// takes more than a few seconds even when a component is down.
func Status(ctx context.Context, o StatusOptions) *StatusReport {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	r := &StatusReport{CheckedAt: time.Now().UTC(), Installed: o.Paths.Installed()}
	r.Versions.Engine = o.Version
	r.System.Hostname, _ = os.Hostname() // best effort: "" for a host without a name
	r.System.CPUs = runtime.NumCPU()
	r.System.Load1 = loadAvg()
	// Before the report's own work, which would count as load.
	if pct, ok := hostCPU.percent(); ok {
		r.System.CPUPct = &pct
	}
	r.System.RAMTotal, r.System.RAMAvailable = memTotal(), memAvailable()
	r.System.DataDir = o.DataDir
	if !o.Started.IsZero() {
		r.System.EngineUptime = int64(time.Since(o.Started).Seconds())
	}
	diskPath := o.DataDir
	if r.Installed {
		diskPath = o.Paths.Data()
	}
	if free, total, err := DiskFree(nearestExisting(diskPath)); err == nil {
		r.System.DiskFree, r.System.DiskTotal = free, total
	}
	r.Budget.VectorBuffer = envInt64("LOGLINE_VECTOR_BUFFER")
	r.Budget.MaxEvents = int(envInt64("LOGLINE_MAX_EVENTS"))

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		r.Checks = Checks(ctx, o.Paths, o.Sys, o.Client, o.DB, o.DataDir, inputsFor(o), o.NodeClient)
	}()
	go func() {
		defer wg.Done()
		r.gatherClickHouse(ctx, o.Client, o.DB)
		r.gatherIngestRates(ctx, o)
	}()
	go func() {
		defer wg.Done()
		r.gatherServices(ctx, o)
	}()
	wg.Wait()

	r.Status = health.OK
	if r.Checks.Warned() {
		r.Status = health.Warn
	}
	if r.Checks.Failed() {
		r.Status = health.Fail
	}
	return r
}

func (r *StatusReport) gatherServices(ctx context.Context, o StatusOptions) {
	if !r.Installed || o.Sys.Rehearsal {
		return
	}
	var have map[string]string
	_ = readJSON(o.Paths.Versions(), &have) // best effort: without versions.json the versions are asked of the binaries below
	r.Versions.Vector = have["vector"]
	if r.Versions.Vector == "" {
		vectorVersionOnce.Do(func() {
			if bin := os.Getenv("LOGLINE_VECTOR_BINARY"); bin != "" {
				if out, err := exec.CommandContext(ctx, bin, "--version").Output(); err == nil { // #nosec G702 G204 -- bin is one of the installer's own pinned binaries, run without a shell
					f := strings.Fields(string(out))
					if len(f) >= 2 {
						vectorVersion = f[1]
					}
				}
			}
		})
		r.Versions.Vector = vectorVersion
	}
	for _, name := range []string{"clickhouse", "vector", "engine"} {
		r.Services = append(r.Services, ServiceStatus{Name: name, UnitInfo: UnitStatus(ctx, o.Sys, ServiceUnits[name])})
	}
	hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := (HelperClient{SocketPath: o.Paths.HelperSocket()}).Ping(hctx); err != nil {
		r.HelperError = err.Error()
	}
}

func (r *StatusReport) gatherClickHouse(ctx context.Context, client *ch.Client, db string) {
	if client == nil {
		r.ClickHouse.Error = "no ClickHouse client"
		return
	}
	q := func(sql string) ([][]any, error) {
		qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		res, err := client.Query(qctx, sql)
		if err != nil {
			return nil, err
		}
		return res.Rows, nil
	}
	v, err := client.Ping(ctx)
	if err != nil {
		r.ClickHouse.Error = err.Error()
		return
	}
	r.Versions.ClickHouse = v
	if rows, err := q("SELECT name, value FROM system.server_settings WHERE name = 'max_server_memory_usage'"); err == nil && len(rows) > 0 {
		r.ClickHouse.MemoryLimit = toInt(cell(rows[0], 1))
	}
	if rows, err := q("SELECT value FROM system.metrics WHERE metric = 'MemoryTracking'"); err == nil && len(rows) > 0 {
		r.ClickHouse.MemoryUsed = toInt(cell(rows[0], 0))
	}
	if rows, err := q(fmt.Sprintf("SELECT count(), sum(rows), sum(bytes_on_disk), sum(data_uncompressed_bytes), min(partition), max(partition) FROM system.parts WHERE active AND database = '%s' AND table = 'events'", db)); err == nil && len(rows) > 0 {
		r.ClickHouse.Parts = toInt(cell(rows[0], 0))
		r.ClickHouse.Rows = toInt(cell(rows[0], 1))
		r.ClickHouse.Bytes = toInt(cell(rows[0], 2))
		r.ClickHouse.Uncompressed = toInt(cell(rows[0], 3))
		if r.ClickHouse.Parts > 0 {
			r.ClickHouse.OldestDay = fmt.Sprint(cell(rows[0], 4))
			r.ClickHouse.NewestDay = fmt.Sprint(cell(rows[0], 5))
		}
	} else if err != nil {
		r.ClickHouse.Error = err.Error()
	}
	table := fmt.Sprintf("`%s`.`events`", db)
	if rows, err := q("SELECT toStartOfMinute(`_indextime`) AS t, count() AS c FROM " + table + " WHERE `_indextime` >= now() - INTERVAL 60 MINUTE GROUP BY t ORDER BY t"); err == nil {
		for _, row := range rows {
			t := toTime(cell(row, 0))
			r.Ingest.PerMinute = append(r.Ingest.PerMinute, IngestPoint{Time: t, Count: toInt(cell(row, 1))})
			r.Ingest.LastHour += toInt(cell(row, 1))
		}
	}
	if rows, err := q("SELECT `index`, count() AS c, max(`_indextime`) AS last FROM " + table + " WHERE `_indextime` >= now() - INTERVAL 24 HOUR GROUP BY `index` ORDER BY c DESC LIMIT 25"); err == nil {
		for _, row := range rows {
			t := toTime(cell(row, 2))
			r.Ingest.ByIndex = append(r.Ingest.ByIndex, IndexVolume{Index: fmt.Sprint(cell(row, 0)), Count: toInt(cell(row, 1)), Last: t})
			r.Ingest.Last24h += toInt(cell(row, 1))
		}
	}
}

// gatherIngestRates fills the per-sourcetype volumes from the events
// table and the per-input rates from Vector's samples; a query that
// fails leaves its list empty, the checks say why.
func (r *StatusReport) gatherIngestRates(ctx context.Context, o StatusOptions) {
	if o.Client == nil {
		return
	}
	if st, err := sourcetypeVolumes(ctx, o.Client, o.DB); err == nil {
		r.Ingest.BySourcetype = st
	}
	inputs := inputsFor(o)
	if len(inputs) == 0 {
		return
	}
	if samples, err := inputSamples(ctx, o.Client, o.DB); err == nil {
		r.Ingest.ByInput = inputRates(inputs, samples, time.Now())
	}
}

// inputsFor is the engine's inputs: from its own store when it gave one,
// else from the data directory (or the installed host's) with the host's key.
func inputsFor(o StatusOptions) []ingest.Input {
	if o.Store != nil {
		inputs, err := o.Store.Inputs()
		if err == nil {
			return inputs
		}
	}
	dataDir := o.DataDir
	if dataDir == "" && o.Paths.Installed() {
		dataDir = o.Paths.EngineData()
	}
	return loadInputs(o.Paths, dataDir)
}

func loadAvg() float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	var l1 float64
	fmt.Sscan(string(data), &l1)
	return l1
}

func envInt64(key string) int64 {
	var n int64
	fmt.Sscan(os.Getenv(key), &n)
	return n
}

// cell returns a column of a row, nil when the row is short.
func cell(row []any, i int) any {
	if i < len(row) {
		return row[i]
	}
	return nil
}

// toTime accepts what the ClickHouse client hands back for a DateTime:
// a time.Time when the column type was recognized, else an ISO string.
func toTime(v any) time.Time {
	switch x := v.(type) {
	case time.Time:
		return x
	case string:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, x); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}
