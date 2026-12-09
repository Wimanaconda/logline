// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Level is a resource's state.
type Level string

const (
	LevelOK       Level = "ok"
	LevelWarning  Level = "warning"
	LevelCritical Level = "critical"
)

// The kinds of resource.
const (
	KindDisk   = "disk"
	KindMemory = "memory"
)

// MemoryID is the memory's resource id.
const MemoryID = "memory"

// Resource is one filesystem or the memory, as the guard judges it.
type Resource struct {
	ID    string  `json:"id"`
	Kind  string  `json:"kind"`
	Name  string  `json:"name"`
	Uses  []Use   `json:"uses,omitempty"`
	Total int64   `json:"total"`
	Used  int64   `json:"used"`
	Free  int64   `json:"free"`
	Pct   float64 `json:"pct"`
	Level Level   `json:"level"`
	// Since is when the resource took its level.
	Since      time.Time  `json:"since"`
	Thresholds Thresholds `json:"thresholds"`
	// RatePerMin is how fast a filesystem fills, in bytes a minute over
	// the last few minutes (negative when it empties); FullInMin the
	// minutes left at that rate, absent when it does not fill.
	RatePerMin float64  `json:"rate_per_min,omitempty"`
	FullInMin  *float64 `json:"full_in_min,omitempty"`
	// Early says critical was raised by the forecast, before the
	// threshold.
	Early bool `json:"early,omitempty"`
	// Disks, EventsBytes and LargestDay are a filesystem's ClickHouse
	// disks, what the events table holds on them, and its largest day;
	// Headroom is false when the free space is under 1.1 times the
	// largest day, so ClickHouse may not find room to merge that day.
	Disks       []string `json:"disks,omitempty"`
	EventsBytes int64    `json:"events_bytes,omitempty"`
	LargestDay  int64    `json:"largest_day,omitempty"`
	// Pending is the space the parts a merge replaced take until
	// ClickHouse removes them (FS.Pending): freed within minutes.
	Pending  int64   `json:"pending,omitempty"`
	Headroom bool    `json:"headroom"`
	Memory   *Memory `json:"memory,omitempty"`
	Error    string  `json:"error,omitempty"`
	// Grace says the resource is watched only, since it was already past
	// critical at the guard's first start on its node (Status.Grace,
	// D448-21): it holds nothing back while at critical.
	Grace bool `json:"grace,omitempty"`
}

// Judge is one sample judged afresh, with no history: what a guard
// starting now would make of it (the upgrade's check reads it).
func Judge(sample Sample, s Settings, now time.Time) []Resource {
	var res []Resource
	for _, f := range sample.FS {
		res = append(res, judgeFS(&tracker{}, f, s, now))
	}
	if sample.Memory.Total > 0 || sample.Memory.Error != "" {
		res = append(res, judgeMemory(&tracker{}, sample.Memory, s, now))
	}
	return res
}

// point is one sample of a filesystem's use, for the forecast.
type point struct {
	at   time.Time
	used int64
}

// tracker keeps a resource's level and its recent samples between
// ticks.
type tracker struct {
	level Level
	since time.Time
	// earlyAt is when the forecast last raised the resource to critical:
	// it stays so for the forecast's own window after, since a halt
	// stops the fill the forecast read (and would otherwise let it go at
	// once, and halt again a minute later).
	earlyAt time.Time
	points  []point
}

// forecastSpan is the window the fill rate is fitted over, and
// forecastMin the samples it needs first.
const (
	forecastSpan = 3 * time.Minute
	forecastMin  = 60 * time.Second
	// warnBand keeps a warning until the resource is this many points
	// under its warning threshold, so a value at the threshold does not
	// flap between ok and warning.
	warnBand = 2
)

// nextLevel is the level a resource moves to from prev at pct: critical
// from the critical threshold (or early, past the warning, when the
// forecast says so), kept until pct is back at the resume point;
// warning from the warning threshold, kept until warnBand points under.
func nextLevel(prev Level, pct float64, th Thresholds, early bool) Level {
	switch {
	case pct >= th.Critical:
		return LevelCritical
	case prev == LevelCritical && pct > th.Resume:
		return LevelCritical
	case early && pct >= th.Warn:
		return LevelCritical
	case pct >= th.Warn:
		return LevelWarning
	case (prev == LevelWarning || prev == LevelCritical) && pct > th.Warn-warnBand:
		return LevelWarning
	}
	return LevelOK
}

// rate fits a line to the points of the last forecastSpan and returns
// its slope in bytes a minute; ok is false with too little to fit.
func rate(points []point, now time.Time) (float64, bool) {
	var xs, ys []float64
	for _, p := range points {
		if now.Sub(p.at) <= forecastSpan {
			xs = append(xs, p.at.Sub(now).Minutes())
			ys = append(ys, float64(p.used))
		}
	}
	if len(xs) < 3 || -xs[0] < forecastMin.Minutes() {
		return 0, false
	}
	var mx, my float64
	for i := range xs {
		mx += xs[i]
		my += ys[i]
	}
	n := float64(len(xs))
	mx, my = mx/n, my/n
	var sxy, sxx float64
	for i := range xs {
		sxy += (xs[i] - mx) * (ys[i] - my)
		sxx += (xs[i] - mx) * (xs[i] - mx)
	}
	if sxx == 0 {
		return 0, false
	}
	return sxy / sxx, true
}

// judgeFS turns a filesystem's sample into its resource, moving its
// tracker on.
func judgeFS(t *tracker, f FS, s Settings, now time.Time) Resource {
	r := Resource{ID: f.Key, Kind: KindDisk, Name: f.Mount, Uses: f.Uses, Total: f.Total, Used: f.Used, Free: f.Avail,
		Thresholds: s.Disk, Disks: f.Disks, EventsBytes: f.EventsBytes, LargestDay: f.LargestDay, Pending: f.Pending, Error: f.Error, Headroom: true}
	if f.Error != "" && f.Total == 0 {
		r.Level, r.Since = LevelOK, now
		if t.level != "" {
			r.Level, r.Since = t.level, t.since
		}
		return r
	}
	r.Pct = round1(f.Pct())
	t.points = append(t.points, point{at: now, used: f.Used})
	for len(t.points) > 0 && now.Sub(t.points[0].at) > forecastSpan {
		t.points = t.points[1:]
	}
	early := false
	if perMin, ok := rate(t.points, now); ok {
		r.RatePerMin = math.Round(perMin)
		if perMin > 0 {
			left := float64(f.Avail) / perMin
			left = math.Round(left*10) / 10
			r.FullInMin = &left
			if s.EarlyMinutes > 0 && left <= float64(s.EarlyMinutes) {
				early = true
				t.earlyAt = now
			}
		}
	}
	if !early && s.EarlyMinutes > 0 && !t.earlyAt.IsZero() && now.Sub(t.earlyAt) < time.Duration(s.EarlyMinutes)*time.Minute {
		early = true // the forecast's hold (tracker.earlyAt)
	}
	if f.LargestDay > 0 && float64(f.Avail) < 1.1*float64(f.LargestDay) {
		r.Headroom = false
	}
	level := nextLevel(t.level, r.Pct, s.Disk, early)
	if level == LevelOK && !r.Headroom {
		level = LevelWarning
	}
	r.Early = level == LevelCritical && r.Pct < s.Disk.Critical && early
	if level != t.level {
		t.level, t.since = level, now
	}
	if level != LevelCritical {
		t.earlyAt = time.Time{}
	}
	r.Level, r.Since = t.level, t.since
	return r
}

// judgeMemory turns the memory's sample into its resource.
func judgeMemory(t *tracker, m Memory, s Settings, now time.Time) Resource {
	mm := m
	r := Resource{ID: MemoryID, Kind: KindMemory, Name: "memory", Total: m.Total, Used: m.Total - m.Available, Free: m.Available,
		Thresholds: s.Memory, Memory: &mm, Error: m.Error, Headroom: true}
	if m.Total == 0 {
		r.Level, r.Since = LevelOK, now
		if t.level != "" {
			r.Level, r.Since = t.level, t.since
		}
		return r
	}
	r.Pct = round1(m.Pct())
	level := nextLevel(t.level, r.Pct, s.Memory, false)
	if level != t.level {
		t.level, t.since = level, now
	}
	r.Level, r.Since = t.level, t.since
	return r
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// Human is a byte count for people: 1.5 GiB.
func Human(n int64) string {
	const unit = 1024
	if n < unit && n > -unit {
		return fmt.Sprintf("%d B", n)
	}
	f := float64(n)
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		f /= unit
		if math.Abs(f) < unit {
			return fmt.Sprintf("%.1f %s", f, u)
		}
	}
	return fmt.Sprintf("%.1f PiB", f/unit)
}

// Sentence says what a resource is at, for the banner, the log and the
// audit: "the filesystem at /var/lib/logline (ClickHouse disk default,
// Vector's buffer) is 92.1% full (critical at 90%)".
func (r Resource) Sentence() string {
	if r.Kind == KindMemory {
		s := fmt.Sprintf("memory is %.1f%% used (critical at %g%%)", r.Pct, r.Thresholds.Critical)
		if r.Memory != nil && r.Memory.ClickHousePct() > r.Memory.HostPct() {
			s = fmt.Sprintf("ClickHouse uses %.1f%% of its memory limit (%s of %s; critical at %g%%)", r.Memory.ClickHousePct(), Human(r.Memory.ClickHouseUsed), Human(r.Memory.ClickHouseLimit), r.Thresholds.Critical)
		}
		return s
	}
	what := ""
	if len(r.Uses) > 0 {
		names := make([]string, 0, len(r.Uses))
		for _, u := range r.Uses {
			names = append(names, u.What)
		}
		what = " (" + joinShort(byWeight(names)) + ")"
	}
	s := fmt.Sprintf("the filesystem at %s%s is %.1f%% full, %s free (critical at %g%%)", r.Name, what, r.Pct, Human(r.Free), r.Thresholds.Critical)
	if r.Early && r.FullInMin != nil {
		switch m := *r.FullInMin; {
		case m < 1.5:
			s += ", and at the rate it fills it is full within a minute or two"
		default:
			s += fmt.Sprintf(", and at the rate it fills it is full in about %.0f minutes", m)
		}
	}
	return s
}

// useWeight orders what a filesystem holds for a sentence: the events
// first, what is lost when it fills next.
var useWeight = map[string]int{UseClickHouse: 0, UseVector: 1, UseEngine: 2, UseBackups: 3, UseClickHouseBackups: 4, UseLogs: 5}

func byWeight(names []string) []string {
	out := append([]string(nil), names...)
	w := func(s string) int {
		if n, ok := useWeight[s]; ok {
			return n
		}
		return 9
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && w(out[j]) < w(out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// The names of what Logline keeps on a filesystem.
const (
	UseClickHouse        = "ClickHouse's data"
	UseClickHouseBackups = "ClickHouse's backups"
	UseVector            = "Vector's buffer"
	UseEngine            = "the engine's data"
	UseBackups           = "the nightly backups"
	UseLogs              = "the logs"
)

// joinShort joins up to three names and says how many more.
func joinShort(names []string) string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) <= 3 {
		return join(out)
	}
	return strings.Join(out[:3], ", ") + fmt.Sprintf(" and %d more", len(out)-3)
}

func join(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	}
	s := ""
	for i, x := range xs {
		switch {
		case i == 0:
			s = x
		case i == len(xs)-1:
			s += " and " + x
		default:
			s += ", " + x
		}
	}
	return s
}
