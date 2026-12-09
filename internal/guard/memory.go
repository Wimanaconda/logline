// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"bufio"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// readMemory reads the host's memory from /proc/meminfo and, when the
// engine runs under a memory limit (a container, a slice with
// MemoryMax), what is left under the tightest limit above it: the
// figure the kernel's out-of-memory killer acts on there. The engine's
// own unit and scopes are left out, since their limit is the engine's
// and not the machine's.
func readMemory(root string) Memory {
	m := Memory{Source: "host", Engine: engineRSS()}
	info := meminfo(filepath.Join(root, "/proc/meminfo"))
	m.Total, m.Available = info["MemTotal"], info["MemAvailable"]
	if m.Total == 0 {
		m.Error = "/proc/meminfo is not readable here"
	}
	cg := ownCgroup(filepath.Join(root, "/proc/self/cgroup"))
	if cg == "" {
		return m
	}
	base := filepath.Join(root, "/sys/fs/cgroup")
	for p := cg; p != "/" && p != "." && p != ""; p = path.Dir(p) {
		name := path.Base(p)
		if strings.HasSuffix(name, ".service") || strings.HasSuffix(name, ".scope") {
			continue
		}
		dir := filepath.Join(base, filepath.FromSlash(p))
		limit := readLimit(filepath.Join(dir, "memory.max"))
		if limit <= 0 {
			continue
		}
		cur := readInt(filepath.Join(dir, "memory.current"))
		inactive := statField(filepath.Join(dir, "memory.stat"), "inactive_file")
		avail := max(limit-max(cur-inactive, 0), 0)
		if m.Total == 0 || avail < m.Available {
			m.Total, m.Available, m.Source = limit, avail, "cgroup "+p
			m.Error = ""
		}
	}
	return m
}

func meminfo(file string) map[string]int64 {
	out := map[string]int64{}
	fh, err := os.Open(file) // #nosec G304 -- a fixed path under /proc, or a test's file
	if err != nil {
		return out
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		k, rest, ok := strings.Cut(sc.Text(), ":")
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
		out[k] = n
	}
	return out
}

// ownCgroup is the engine's cgroup v2 path ("/system.slice/x.service"),
// "" without one.
func ownCgroup(file string) string {
	b, err := os.ReadFile(file) // #nosec G304 -- a fixed path under /proc, or a test's file
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			return path.Clean("/" + strings.TrimSpace(rest))
		}
	}
	return ""
}

// readLimit reads memory.max: 0 for "max" (no limit) or a file that is
// not there.
func readLimit(file string) int64 {
	b, err := os.ReadFile(file) // #nosec G304 -- a path under /sys/fs/cgroup the engine's own cgroup names
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(b))
	if s == "max" {
		return 0
	}
	n, _ := strconv.ParseInt(s, 10, 64) // best effort: a limit that does not parse is no limit
	return n
}

func readInt(file string) int64 {
	b, err := os.ReadFile(file) // #nosec G304 -- a path under /sys/fs/cgroup the engine's own cgroup names
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64) // best effort: reads as 0
	return n
}

func statField(file, key string) int64 {
	b, err := os.ReadFile(file) // #nosec G304 -- a path under /sys/fs/cgroup the engine's own cgroup names
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok && k == key {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64) // best effort: reads as 0
			return n
		}
	}
	return 0
}

// readMounts maps each device ("8:1") to its mount point, from
// /proc/self/mountinfo; the first mount of a device wins (a bind mount
// of it comes later).
func readMounts(file string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(file) // #nosec G304 -- a fixed path under /proc, or a test's file
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		if _, ok := out[f[2]]; !ok {
			out[f[2]] = unescapeMount(f[4])
		}
	}
	return out
}

// unescapeMount undoes mountinfo's octal escapes (\040 for a space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
