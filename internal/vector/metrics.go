// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vector

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

// Metric is one sample from Vector's Prometheus exporter.
type Metric struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// ParseMetrics reads the Prometheus text format: name{labels} value
// [timestamp]. Comments, blank lines and lines it cannot read are
// skipped.
func ParseMetrics(r io.Reader) []Metric {
	var out []Metric
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := Metric{Labels: map[string]string{}}
		rest := line
		if i := strings.IndexByte(line, '{'); i >= 0 {
			j := strings.LastIndexByte(line, '}')
			if j < i {
				continue
			}
			m.Name = line[:i]
			for _, kv := range splitLabels(line[i+1 : j]) {
				if k, val, ok := strings.Cut(kv, "="); ok {
					m.Labels[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(val), `"`)
				}
			}
			rest = strings.TrimSpace(line[j+1:])
		} else {
			name, r2, _ := strings.Cut(line, " ")
			m.Name, rest = name, strings.TrimSpace(r2)
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		m.Value = v
		out = append(out, m)
	}
	return out
}

// splitLabels splits a=b,c="d,e" at the commas outside quotes.
func splitLabels(s string) []string {
	var out []string
	in, start := false, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			if i == 0 || s[i-1] != '\\' {
				in = !in
			}
		case ',':
			if !in {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// MetricsURL is the exporter's URL for a bind address.
func MetricsURL(addr string) string {
	if addr == "" {
		return ""
	}
	return "http://" + addr + "/metrics"
}

// Scrape reads Vector's exporter at addr (host:port). It is quick to
// fail: a host without Vector refuses the connection at once.
func Scrape(ctx context.Context, addr string) ([]Metric, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, MetricsURL(addr), nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Transport: egress.Direct()}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vector metrics: HTTP %d", resp.StatusCode)
	}
	return ParseMetrics(resp.Body), nil
}

// Reloads are Vector's own counters of its life: starts, configuration
// reloads that succeeded, reloads it refused (the old configuration kept
// running), and how long it has been up, which goes back to zero when it
// restarts. Known is false when the exporter could not be read.
type Reloads struct {
	Starts, Reloaded, Refused float64
	Uptime                    float64 // seconds
	Known                     bool
}

// ReadReloads scrapes the counters. A counter Vector has not incremented
// since it started is not in the exporter at all, so absent is zero.
func ReadReloads(ctx context.Context, addr string) Reloads {
	ms, err := Scrape(ctx, addr)
	if err != nil {
		return Reloads{}
	}
	r := Reloads{Known: true}
	for _, m := range ms {
		switch m.Name {
		case "vector_started_total":
			r.Starts += m.Value
		case "vector_reloaded_total":
			r.Reloaded += m.Value
		case "vector_reload_errors_total":
			r.Refused += m.Value
		case "vector_uptime_seconds":
			r.Uptime = m.Value
		}
	}
	return r
}

// ReloadResult is what became of a configuration written for Vector to
// pick up with --watch-config.
type ReloadResult struct {
	// Outcome is "reloaded" (Vector runs the new configuration and was
	// still up a few seconds later), "refused" (Vector rolled the reload
	// back and kept the old configuration running), "down" (Vector took
	// the configuration and then stopped answering: a source that cannot
	// bind its port, say, ends the process, and systemd restarts it into
	// the same failure until the input is fixed), or "unknown" (no
	// exporter to ask, or nothing was seen within the wait).
	Outcome string `json:"outcome"`
	// Error is what Vector logged since the write, for a refused or down
	// outcome, when the journal can be read.
	Error string  `json:"error,omitempty"`
	After Reloads `json:"-"`
}

// reloadGrace is how long Vector must keep answering after it took a
// configuration before the outcome is "reloaded": a source that fails
// to bind ends the process about a second after the reload.
var reloadGrace = 3 * time.Second

// AwaitReload watches Vector's counters from before the write until the
// outcome is clear or the timeout passes. Vector's watcher reloads within
// a second or two of the write. unit and since are for the journal, where
// the reason of a refused or fatal configuration is. Without an exporter
// before the write it looks once more a second later and then gives up,
// so a host without Vector (development) is not kept waiting.
func AwaitReload(ctx context.Context, addr string, before Reloads, unit string, since time.Time, timeout time.Duration) ReloadResult {
	wait := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	journal := func() string { return strings.Join(JournalErrors(ctx, unit, since), "; ") }
	if !before.Known {
		if !wait(time.Second) {
			return ReloadResult{Outcome: "unknown", After: before}
		}
		if before = ReadReloads(ctx, addr); !before.Known {
			return ReloadResult{Outcome: "unknown", After: before}
		}
		// It answers now: whatever it runs is the file as written, since
		// it started after the write; the grace below says if it lasts.
		before.Reloaded--
	}
	deadline := time.Now().Add(timeout)
	var okSince time.Time // when Vector was first seen running the new configuration
	sawGap := false
	for {
		cur := ReadReloads(ctx, addr)
		switch {
		case !cur.Known:
			if !okSince.IsZero() {
				return ReloadResult{Outcome: "down", Error: journal(), After: cur}
			}
			sawGap = true
		case cur.Refused > before.Refused:
			return ReloadResult{Outcome: "refused", Error: journal(), After: cur}
		case cur.Reloaded > before.Reloaded || cur.Reloaded < before.Reloaded || cur.Uptime < before.Uptime:
			// Reloaded, or restarted since the write (its counters went
			// back), in which case it started on the new file.
			if okSince.IsZero() {
				okSince = time.Now()
			} else if time.Since(okSince) >= reloadGrace {
				return ReloadResult{Outcome: "reloaded", After: cur}
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			if okSince.IsZero() && sawGap {
				return ReloadResult{Outcome: "down", Error: journal(), After: cur}
			}
			return ReloadResult{Outcome: "unknown", After: cur}
		}
		if !wait(500 * time.Millisecond) {
			return ReloadResult{Outcome: "unknown", After: cur}
		}
	}
}

// JournalErrors are the distinct ERROR lines Vector's unit logged since a
// time, as "message: error", newest last; at most five. It reads
// journalctl, so it is empty where there is none (development, a
// container without systemd). Tests replace it.
var JournalErrors = func(ctx context.Context, unit string, since time.Time) []string {
	if unit == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "journalctl", "-u", unit, "--since", "@"+strconv.FormatInt(since.Unix(), 10), "-o", "cat", "--no-pager").Output() // #nosec G204 -- journalctl with Vector's unit name and a time, without a shell
	if err != nil {
		return nil
	}
	return ErrorLines(string(out))
}

// ErrorLines picks the ERROR lines out of Vector's JSON log output and
// shortens each to its message and error, distinct, at most five.
func ErrorLines(log string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(log, "\n") {
		var rec struct {
			Level   string `json:"level"`
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Level != "ERROR" {
			continue
		}
		s := strings.TrimSuffix(rec.Message, ".")
		if rec.Error != "" {
			s += ": " + rec.Error
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) == 5 {
			break
		}
	}
	return out
}
