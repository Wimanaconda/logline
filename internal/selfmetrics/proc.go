// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package selfmetrics

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The readers below parse the procfs and cgroup v2 files the collector
// samples. Each takes the directory it reads under so that the tests can
// point them at a fake tree; a file that is missing or unreadable reads as
// "not known" (ok false), never as zero.

// clockTicks is USER_HZ, the unit of the CPU times in /proc/[pid]/stat. It
// is 100 on every Linux architecture Logline runs on.
const clockTicks = 100

// meminfo is the parts of /proc/meminfo the host event carries, in bytes.
type meminfo struct {
	Total, Available, SwapTotal, SwapFree int64
}

func readMeminfo(proc string) (meminfo, bool) {
	data, err := os.ReadFile(filepath.Join(proc, "meminfo")) // #nosec G304 -- a fixed name under /proc
	if err != nil {
		return meminfo{}, false
	}
	var m meminfo
	var have int
	for line := range strings.Lines(string(data)) {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		switch name {
		case "MemTotal":
			m.Total = n
			have++
		case "MemAvailable":
			m.Available = n
			have++
		case "SwapTotal":
			m.SwapTotal = n
		case "SwapFree":
			m.SwapFree = n
		}
	}
	return m, have == 2
}

// cpuTimes is the first line of /proc/stat in clock ticks: the time all
// CPUs spent busy and in total since boot.
type cpuTimes struct {
	Busy, Total uint64
}

// ReadCPU is the first line of /proc/stat under proc ("" is /proc): the
// clock ticks all CPUs spent busy and in total since boot. Two reads a
// moment apart give the share of the host that was busy between them
// (the Health page's CPU now); ok is false where it cannot be read.
func ReadCPU(proc string) (busy, total uint64, ok bool) {
	if proc == "" {
		proc = "/proc"
	}
	t, ok := readCPU(proc)
	return t.Busy, t.Total, ok
}

func readCPU(proc string) (cpuTimes, bool) {
	f, err := os.Open(filepath.Join(proc, "stat")) // #nosec G304 -- a fixed name under /proc
	if err != nil {
		return cpuTimes{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		var t cpuTimes
		for i, v := range fields[1:] {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return cpuTimes{}, false
			}
			// user nice system idle iowait irq softirq steal guest
			// guest_nice: guest time is already counted in user and
			// nice, so the total stops at steal.
			if i >= 8 {
				break
			}
			t.Total += n
			if i != 3 && i != 4 { // idle, iowait
				t.Busy += n
			}
		}
		return t, true
	}
	return cpuTimes{}, false
}

func readLoad1(proc string) (float64, bool) {
	data, err := os.ReadFile(filepath.Join(proc, "loadavg")) // #nosec G304 -- a fixed name under /proc
	if err != nil {
		return 0, false
	}
	f := strings.Fields(string(data))
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	return v, err == nil
}

// netCounters is one interface's counters from /proc/net/dev.
type netCounters struct {
	RxBytes, RxPackets, RxErrors, RxDrop uint64
	TxBytes, TxPackets, TxErrors, TxDrop uint64
}

// readNet returns every interface but loopback.
func readNet(proc string) (map[string]netCounters, bool) {
	data, err := os.ReadFile(filepath.Join(proc, "net", "dev")) // #nosec G304 -- a fixed name under /proc
	if err != nil {
		return nil, false
	}
	out := map[string]netCounters{}
	for line := range strings.Lines(string(data)) {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		f := strings.Fields(rest)
		if name == "lo" || len(f) < 12 {
			continue
		}
		var n [12]uint64
		bad := false
		for i := range n {
			v, err := strconv.ParseUint(f[i], 10, 64)
			if err != nil {
				bad = true
				break
			}
			n[i] = v
		}
		if bad {
			continue
		}
		out[name] = netCounters{RxBytes: n[0], RxPackets: n[1], RxErrors: n[2], RxDrop: n[3],
			TxBytes: n[8], TxPackets: n[9], TxErrors: n[10], TxDrop: n[11]}
	}
	return out, true
}

// diskCounters is one block device's line of /proc/diskstats.
type diskCounters struct {
	ReadBytes, WriteBytes uint64
	BusyMS                uint64 // time spent doing I/O
}

// readDiskstats returns the devices by "major:minor".
func readDiskstats(proc string) (map[string]diskCounters, bool) {
	data, err := os.ReadFile(filepath.Join(proc, "diskstats")) // #nosec G304 -- a fixed name under /proc
	if err != nil {
		return nil, false
	}
	out := map[string]diskCounters{}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) < 13 {
			continue
		}
		num := func(i int) uint64 { v, _ := strconv.ParseUint(f[i], 10, 64); return v } // best effort: a /proc field that does not parse reads as 0
		// major minor name reads merged sectors ms writes merged sectors
		// ms in-flight io_ms ...; sectors are 512 bytes whatever the
		// device's own sector size.
		out[f[0]+":"+f[1]] = diskCounters{ReadBytes: num(5) * 512, WriteBytes: num(9) * 512, BusyMS: num(12)}
	}
	return out, true
}

// usage is what a service used: CPU time in seconds, resident memory in
// bytes, and bytes read and written since it started.
type usage struct {
	CPU         float64
	Mem         int64
	Read, Write uint64
	IO          bool // Read and Write are known
}

// readCgroup reads a cgroup v2 directory (memory.current, cpu.stat,
// io.stat). The memory figure includes the page cache the cgroup is
// charged for, which is what systemd shows as the unit's memory.
func readCgroup(dir string) (usage, bool) {
	var u usage
	mem, err := os.ReadFile(filepath.Join(dir, "memory.current")) // #nosec G304 -- a fixed name in the service's cgroup directory
	if err != nil {
		return u, false
	}
	u.Mem, _ = strconv.ParseInt(strings.TrimSpace(string(mem)), 10, 64)       // best effort: a cgroup file that does not parse reads as 0
	if data, err := os.ReadFile(filepath.Join(dir, "cpu.stat")); err == nil { // #nosec G304 -- a fixed name in the service's cgroup directory
		for line := range strings.Lines(string(data)) {
			if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
				n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64) // best effort: as above
				u.CPU = float64(n) / 1e6
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "io.stat")); err == nil { // #nosec G304 -- a fixed name in the service's cgroup directory
		u.IO = true
		for _, f := range strings.Fields(string(data)) {
			if v, ok := strings.CutPrefix(f, "rbytes="); ok {
				n, _ := strconv.ParseUint(v, 10, 64) // best effort: as above
				u.Read += n
			} else if v, ok := strings.CutPrefix(f, "wbytes="); ok {
				n, _ := strconv.ParseUint(v, 10, 64) // best effort: as above
				u.Write += n
			}
		}
	}
	return u, true
}

// readProcess reads one process's /proc/[pid]/stat, statm and io. io is
// readable only by the process's owner or root; without it the I/O figures
// are left out.
func readProcess(proc string, pid int) (usage, bool) {
	dir := filepath.Join(proc, strconv.Itoa(pid))
	var u usage
	stat, err := os.ReadFile(filepath.Join(dir, "stat")) // #nosec G304 -- a fixed name under /proc for a process id
	if err != nil {
		return u, false
	}
	// The command name in parentheses may hold spaces and parentheses;
	// the fields resume after the last ')'.
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return u, false
	}
	f := strings.Fields(string(stat[i+1:]))
	if len(f) < 13 {
		return u, false
	}
	// f[0] is field 3 (state); utime and stime are fields 14 and 15.
	ut, _ := strconv.ParseUint(f[11], 10, 64) // best effort: a /proc field that does not parse reads as 0
	st, _ := strconv.ParseUint(f[12], 10, 64) // best effort: as above
	u.CPU = float64(ut+st) / clockTicks
	if statm, err := os.ReadFile(filepath.Join(dir, "statm")); err == nil { // #nosec G304 -- a fixed name under /proc for a process id
		if sf := strings.Fields(string(statm)); len(sf) >= 2 {
			pages, _ := strconv.ParseInt(sf[1], 10, 64) // best effort: as above
			u.Mem = pages * int64(os.Getpagesize())
		}
	}
	if io, err := os.ReadFile(filepath.Join(dir, "io")); err == nil { // #nosec G304 -- a fixed name under /proc for a process id
		u.IO = true
		for line := range strings.Lines(string(io)) {
			if v, ok := strings.CutPrefix(line, "read_bytes: "); ok {
				u.Read, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64) // best effort: as above
			} else if v, ok := strings.CutPrefix(line, "write_bytes: "); ok {
				u.Write, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64) // best effort: as above
			}
		}
	}
	return u, true
}

// findProcesses returns the pids whose command name (/proc/[pid]/comm,
// at most 15 characters) starts with prefix.
func findProcesses(proc, prefix string) []int {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(proc, e.Name(), "comm")) // #nosec G304 -- a fixed name under /proc for a process id read from /proc
		if err != nil {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(string(comm)), prefix) {
			pids = append(pids, pid)
		}
	}
	return pids
}
