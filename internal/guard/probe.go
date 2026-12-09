// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// Use is a path Logline writes and what it keeps there.
type Use struct {
	Path string `json:"path"`
	What string `json:"what"`
}

// FS is one filesystem as a sample read it, with every path of
// Logline's on it.
type FS struct {
	// Key tells filesystems apart: the device ("8:1"), or the path when
	// the device cannot be read.
	Key   string `json:"key"`
	Mount string `json:"mount"`
	Uses  []Use  `json:"uses"`
	// Total, Used and Avail are df's: Used is the blocks in use and
	// Avail what an unprivileged writer (ClickHouse, Vector) may still
	// take, so Used+Avail can be below Total by the root reserve.
	Total int64 `json:"total"`
	Used  int64 `json:"used"`
	Avail int64 `json:"avail"`
	// Disks are ClickHouse's disks on this filesystem, and EventsBytes
	// what the events table holds on them: a roll-off frees space here
	// only when there is some.
	Disks       []string `json:"disks,omitempty"`
	EventsBytes int64    `json:"events_bytes,omitempty"`
	// LargestDay is the largest day of the events table on these disks,
	// for the merge headroom.
	LargestDay int64 `json:"largest_day,omitempty"`
	// Pending is what parts a merge replaced take on these disks: a
	// merge writes its part before the ones it merged go, and ClickHouse
	// removes those about eight minutes later (old_parts_lifetime), so
	// this space comes back without anything being deleted.
	Pending int64  `json:"pending,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Pct is the share in use, as df prints it: used over used plus
// available.
func (f FS) Pct() float64 {
	if f.Used+f.Avail <= 0 {
		return 0
	}
	return float64(f.Used) * 100 / float64(f.Used+f.Avail)
}

// Memory is the memory as a sample read it.
type Memory struct {
	// Total and Available are the host's (MemTotal, MemAvailable), or,
	// in a container or a slice with a memory limit, the limit and what
	// is left under it (its usage without the inactive page cache, as
	// the kernel reclaims that first), whichever leaves less.
	Total     int64  `json:"total"`
	Available int64  `json:"available"`
	Source    string `json:"source"` // host, or the cgroup's path
	// ClickHouseUsed and ClickHouseLimit are ClickHouse's tracked memory
	// and its max_server_memory_usage; 0 when ClickHouse did not answer.
	ClickHouseUsed  int64 `json:"clickhouse_used,omitempty"`
	ClickHouseLimit int64 `json:"clickhouse_limit,omitempty"`
	// Engine is the engine's own resident memory.
	Engine int64  `json:"engine,omitempty"`
	Error  string `json:"error,omitempty"`
}

// HostPct is the host's (or the limit's) share in use.
func (m Memory) HostPct() float64 {
	if m.Total <= 0 {
		return 0
	}
	return float64(m.Total-m.Available) * 100 / float64(m.Total)
}

// ClickHousePct is ClickHouse's share of its own limit.
func (m Memory) ClickHousePct() float64 {
	if m.ClickHouseLimit <= 0 {
		return 0
	}
	return float64(m.ClickHouseUsed) * 100 / float64(m.ClickHouseLimit)
}

// Pct is the worse of the two.
func (m Memory) Pct() float64 { return max(m.HostPct(), m.ClickHousePct()) }

// Sample is one reading of everything the guard watches.
type Sample struct {
	At     time.Time `json:"at"`
	FS     []FS      `json:"filesystems"`
	Memory Memory    `json:"memory"`
}

// Prober reads a sample.
type Prober interface {
	Sample(ctx context.Context) Sample
}

// HostProber reads this host: the paths it is given, ClickHouse's own
// disks and memory, /proc and the cgroup the engine runs in.
type HostProber struct {
	Uses   []Use
	Client *ch.Client
	DB     string
	// Root is prefixed to /proc and /sys paths (tests); "" is /.
	Root string
}

// chDisk is a disk of ClickHouse's, with what the events table holds on
// it.
type chDisk struct {
	name, path  string
	free, total int64
	events, day int64
	// pending is what the parts a merge replaced (inactive parts) take
	// on the disk until ClickHouse removes them, minutes later.
	pending      int64
	local, found bool
}

// Sample reads the filesystems and the memory.
func (p *HostProber) Sample(ctx context.Context) Sample {
	s := Sample{At: time.Now().UTC()}
	disks, chMem, chErr := p.clickhouse(ctx)
	mounts := readMounts(filepath.Join(p.Root, "/proc/self/mountinfo"))
	byKey := map[string]*FS{}
	var order []string
	add := func(u Use, fallback func() (int64, int64)) *FS {
		path := nearestExisting(u.Path)
		key, total, used, avail, err := statFS(path)
		if err != nil {
			if fallback == nil {
				key = "path:" + u.Path
				f := &FS{Key: key, Mount: u.Path, Uses: []Use{u}, Error: err.Error()}
				if _, ok := byKey[key]; !ok {
					byKey[key] = f
					order = append(order, key)
				}
				return byKey[key]
			}
			// ClickHouse's own figures for a disk the engine cannot stat.
			free, tot := fallback()
			key, total, used, avail = "path:"+u.Path, tot, tot-free, free
		}
		f, ok := byKey[key]
		if !ok {
			f = &FS{Key: key, Total: total, Used: used, Avail: avail}
			if m, ok := mounts[strings.TrimPrefix(key, "dev:")]; ok {
				f.Mount = m
			}
			byKey[key] = f
			order = append(order, key)
		}
		for _, have := range f.Uses {
			if have == u {
				return f
			}
		}
		f.Uses = append(f.Uses, u)
		return f
	}
	for _, d := range disks {
		if !d.local {
			continue
		}
		d := d
		what := "ClickHouse disk " + d.name
		switch {
		case d.name == "backups":
			what = UseClickHouseBackups // the disk ClickHouse's BACKUP writes to
		case d.name == "default" || d.events > 0:
			what = UseClickHouse
		}
		f := add(Use{Path: d.path, What: what}, func() (int64, int64) { return d.free, d.total })
		f.Disks = append(f.Disks, d.name)
		f.EventsBytes += d.events
		f.Pending += d.pending
		f.LargestDay = max(f.LargestDay, d.day)
	}
	for _, u := range p.Uses {
		add(u, nil)
	}
	for _, k := range order {
		f := byKey[k]
		if f.Mount == "" {
			f.Mount = shortestPath(f.Uses)
		}
		s.FS = append(s.FS, *f)
	}
	s.Memory = readMemory(p.Root)
	s.Memory.ClickHouseUsed, s.Memory.ClickHouseLimit = chMem[0], chMem[1]
	if chErr != nil && s.Memory.Error == "" {
		s.Memory.Error = "ClickHouse's own figures were not read: " + chErr.Error()
	}
	return s
}

// clickhouse reads ClickHouse's disks with what the events table holds
// on each (and its largest day there), and its memory and limit.
func (p *HostProber) clickhouse(ctx context.Context) ([]chDisk, [2]int64, error) {
	var mem [2]int64
	if p.Client == nil {
		return nil, mem, nil
	}
	qctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	res, err := p.Client.Query(qctx, "SELECT name, path, free_space, total_space, type FROM system.disks")
	if err != nil {
		return nil, mem, err
	}
	var disks []chDisk
	idx := map[string]int{}
	for _, r := range res.Rows {
		d := chDisk{name: str(r, 0), path: str(r, 1), free: num(r, 2), total: num(r, 3)}
		typ := strings.ToLower(str(r, 4))
		d.local = typ == "local" || typ == ""
		idx[d.name] = len(disks)
		disks = append(disks, d)
	}
	res, err = p.Client.Query(qctx, fmt.Sprintf("SELECT disk_name, partition_id, sum(bytes_on_disk) FROM system.parts WHERE active AND database = %s AND table = 'events' GROUP BY disk_name, partition_id", quote(p.DB)))
	if err == nil {
		for _, r := range res.Rows {
			if i, ok := idx[str(r, 0)]; ok {
				b := num(r, 2)
				disks[i].events += b
				disks[i].day = max(disks[i].day, b)
			}
		}
	}
	if res3, err3 := p.Client.Query(qctx, "SELECT disk_name, sum(bytes_on_disk) FROM system.parts WHERE NOT active GROUP BY disk_name"); err3 == nil {
		for _, r := range res3.Rows {
			if i, ok := idx[str(r, 0)]; ok {
				disks[i].pending += num(r, 1)
			}
		}
	}
	res, err2 := p.Client.Query(qctx, "SELECT (SELECT toInt64(value) FROM system.metrics WHERE metric = 'MemoryTracking'), (SELECT toInt64OrZero(value) FROM system.server_settings WHERE name = 'max_server_memory_usage')")
	if err2 == nil && len(res.Rows) == 1 {
		mem[0], mem[1] = num(res.Rows[0], 0), num(res.Rows[0], 1)
	}
	if err == nil {
		err = err2
	}
	return disks, mem, err
}

func str(r []any, i int) string {
	if i >= len(r) || r[i] == nil {
		return ""
	}
	return fmt.Sprint(r[i])
}

func num(r []any, i int) int64 {
	if i >= len(r) {
		return 0
	}
	switch x := r[i].(type) {
	case float64:
		return int64(x)
	case float32:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case uint64:
		return int64(min(x, uint64(math.MaxInt64)))
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			f, _ := x.Float64() // best effort: a figure that does not parse reads as 0
			n = int64(f)
		}
		return n
	case string:
		n, _ := strconv.ParseInt(x, 10, 64) // best effort: a figure that does not parse reads as 0
		return n
	}
	return 0
}

func quote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// nearestExisting is path, or the nearest parent of it that exists: a
// directory not made yet (no backups taken) is on its parent's
// filesystem.
func nearestExisting(path string) string {
	p := filepath.Clean(path)
	for {
		if _, err := os.Stat(p); err == nil {
			return p
		}
		parent := filepath.Dir(p)
		if parent == p {
			return p
		}
		p = parent
	}
}

func shortestPath(uses []Use) string {
	if len(uses) == 0 {
		return ""
	}
	paths := make([]string, len(uses))
	for i, u := range uses {
		paths[i] = u.Path
	}
	sort.Slice(paths, func(i, j int) bool {
		return len(paths[i]) < len(paths[j]) || len(paths[i]) == len(paths[j]) && paths[i] < paths[j]
	})
	return paths[0]
}

// engineRSS is the engine's resident memory from the Go runtime's view:
// what it took from the system, less what it handed back.
func engineRSS() int64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return int64(ms.Sys - ms.HeapReleased)
}
