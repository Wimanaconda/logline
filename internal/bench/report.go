// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package bench

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The ceiling run of docs/BENCH.md: the same load at one, four and ten
// times the bench rate, each step a directory that scripts/bench-ceiling.sh
// writes (step.json, run.jsonl from `bench measure --every`, backup.json
// from the backup taken halfway, restarts.txt). `bench report` reads the
// steps and writes the sizing rows and a verdict on where the host gave,
// so the figures in INSTALL.md and BENCH.md come from the data rather
// than from a reading of it.

// Step is one rate of a ceiling run.
type Step struct {
	Name string `json:"name"` // 1x, 4x, 10x
	// Rate is the events a second the generator was asked for.
	Rate float64 `json:"rate"`
	// Burst is the factor the generator multiplied the rate by for
	// BurstFor out of every BurstEvery; 0 means no bursts.
	Burst      float64 `json:"burst,omitempty"`
	BurstEvery string  `json:"burst_every,omitempty"`
	BurstFor   string  `json:"burst_for,omitempty"`
	// Started and StepDuration bound the step when the script that ran
	// it wrote them: reports measured after the step's window (its
	// duration, one more measurement for the drain, and a minute of
	// slack) belong to a measurer that outlived its step and are
	// ignored, counted in Ignored.
	Started      time.Time `json:"started,omitempty"`
	StepDuration string    `json:"step_duration,omitempty"`
	Ignored      int       `json:"-"`
	// SentPerSecond is what the generator sent over the whole step,
	// from the last total in load.log; 0 when the file is absent. A
	// generator that fell short of the rate (it shares the host in the
	// container recipe) is named as what gave, rather than the pipeline.
	SentPerSecond float64 `json:"-"`

	Reports []Report      `json:"-"`
	Backup  *BackupWindow `json:"-"`
	// Restarts is each unit's NRestarts after the step, from
	// restarts.txt (one "unit N" line each); nil when the file is absent.
	Restarts map[string]int64 `json:"-"`
}

// sentTotal matches the generator's running total in load.log:
// "total: sent 3695944 (3080 a second)".
var sentTotal = regexp.MustCompile(`total: sent \d+ \((\d+) a second\)`)

// clipToWindow drops the reports measured after the step's window when
// step.json bounds it, returning the rest and how many were dropped.
// The window is the step's duration, one more measurement interval
// (the report after the load that shows the drain) and a minute.
func clipToWindow(s Step) ([]Report, int) {
	if s.Started.IsZero() || s.StepDuration == "" || len(s.Reports) == 0 {
		return s.Reports, 0
	}
	d, err := time.ParseDuration(s.StepDuration)
	if err != nil || d <= 0 {
		return s.Reports, 0
	}
	every, _ := time.ParseDuration(s.Reports[0].Window) // best effort: an unreadable window adds nothing to the slack
	end := s.Started.Add(d + every + time.Minute)
	kept := s.Reports[:0:0]
	for _, r := range s.Reports {
		if !r.At.After(end) {
			kept = append(kept, r)
		}
	}
	return kept, len(s.Reports) - len(kept)
}

// BackupWindow is the backup taken in the middle of a step: when it ran
// and how long it took, so the reports measured during it show what a
// backup costs the lag and the searches.
type BackupWindow struct {
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Seconds float64   `json:"seconds"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
}

// ReadStep reads a step's directory: step.json and run.jsonl are
// required, backup.json and restarts.txt are read when present.
func ReadStep(dir string) (Step, error) {
	var s Step
	b, err := os.ReadFile(filepath.Join(dir, "step.json")) // #nosec G304 -- a fixed name in the bench run directory the operator names
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("%s: %v", filepath.Join(dir, "step.json"), err)
	}
	if s.Name == "" {
		s.Name = filepath.Base(dir)
	}
	if s.Rate <= 0 {
		return s, fmt.Errorf("%s: rate must be above 0", filepath.Join(dir, "step.json"))
	}
	f, err := os.Open(filepath.Join(dir, "run.jsonl")) // #nosec G304 -- a fixed name in the bench run directory the operator names
	if err != nil {
		return s, err
	}
	defer f.Close()
	if s.Reports, err = ReadReports(f); err != nil {
		return s, fmt.Errorf("%s: %v", filepath.Join(dir, "run.jsonl"), err)
	}
	s.Reports, s.Ignored = clipToWindow(s)
	if b, err := os.ReadFile(filepath.Join(dir, "load.log")); err == nil { // #nosec G304 -- a fixed name in the bench run directory the operator names
		for _, m := range sentTotal.FindAllStringSubmatch(string(b), -1) {
			s.SentPerSecond, _ = strconv.ParseFloat(m[1], 64) // best effort: the pattern admits only digits
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "backup.json")); err == nil { // #nosec G304 -- a fixed name in the bench run directory the operator names
		var w BackupWindow
		if err := json.Unmarshal(b, &w); err != nil {
			return s, fmt.Errorf("%s: %v", filepath.Join(dir, "backup.json"), err)
		}
		s.Backup = &w
	}
	if b, err := os.ReadFile(filepath.Join(dir, "restarts.txt")); err == nil { // #nosec G304 -- a fixed name in the bench run directory the operator names
		s.Restarts = map[string]int64{}
		for _, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			n, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				continue
			}
			s.Restarts[fields[0]] = n
		}
	}
	return s, nil
}

// Range is the least and the most a figure was over a step.
type Range struct{ Min, Max float64 }

// Figures is what a step's reports add up to.
type Figures struct {
	Step Step
	// Steady are the reports whose windows lie inside the load: all of
	// them but the first and the last when there are three or more.
	Steady   []Report
	Duration time.Duration // from the first report to the last
	Events   int64         // indexed over every report
	Cores    int           // the host's, from the reports; 0 if unknown
	Indexed  Range         // events a second, steady reports
	// The rate held when every steady report indexed at least the
	// checklist's share of the rate asked for.
	Held bool
	// GeneratorShort: the generator sent under the rate's share of what
	// was asked, so the step tested less than its rate. IngestShort:
	// a steady report indexed under the share of what was sent.
	GeneratorShort, IngestShort bool

	LagP50 Range // milliseconds, every report
	LagP95 Range
	LagMax Range
	// LagP95First and LagP95Last are the first and last steady reports',
	// for seeing the lag grow.
	LagP95First, LagP95Last float64

	Inserts       Range // a second, steady
	RowsPerInsert Range
	Parts         int64 // the most active parts in one partition
	Merges        int64 // the most merges running at once
	Rejected      float64
	Discarded     float64
	VectorErrors  float64
	Buffer        Range // the fullest Vector buffer, events, every report
	BufferFirst   float64
	BufferLast    float64

	DiskGrowth    int64   // bytes the events table grew over the step
	BytesPerEvent float64 // on disk
	DiskPerDay    float64 // bytes a day at the indexed rate
	Compression   float64 // the last report's

	// CPU is each service's use in percent of one core (the processes of
	// one service added together), RSS its resident memory in bytes.
	CPU map[string]Range
	RSS map[string]Range
	// RSSFirst and RSSLast are ClickHouse's at the first and last steady
	// report, for seeing memory grow.
	RSSFirst, RSSLast float64

	Search       Range // milliseconds, every report
	SearchWorst  string
	SearchFailed int
	SearchCut    int

	// During a backup (reports measured while it ran) against the rest.
	BackupSearchMax  float64
	BackupLagP95     float64
	OutsideSearchMax float64
	OutsideLagP95    float64
	BackupReports    int
}

// Summarize adds a step's reports up.
func Summarize(s Step, o CheckOptions) Figures {
	o.Rate = s.Rate
	o = o.withDefaults()
	f := Figures{Step: s, CPU: map[string]Range{}, RSS: map[string]Range{}, Held: true}
	n := len(s.Reports)
	if n == 0 {
		f.Held = false
		return f
	}
	f.Steady = s.Reports
	if n >= 3 {
		f.Steady = s.Reports[1 : n-1]
	}
	// What the pipeline had to keep up with: the rate asked for, or
	// what the generator managed when it fell short of that.
	target := s.Rate
	if s.SentPerSecond > 0 && s.SentPerSecond < s.Rate {
		target = s.SentPerSecond
	}
	if s.SentPerSecond > 0 && s.SentPerSecond < o.MinRateShare*s.Rate {
		f.GeneratorShort = true
		f.Held = false
	}
	first, last := s.Reports[0], s.Reports[n-1]
	f.Duration = last.At.Sub(first.At)
	f.Compression = last.ClickHouse.Compression
	f.DiskGrowth = last.ClickHouse.BytesOnDisk - first.ClickHouse.BytesOnDisk
	f.Rejected = float64(last.ClickHouse.RejectedInserts - first.ClickHouse.RejectedInserts)
	if first.Vector != nil && last.Vector != nil {
		f.Discarded = last.Vector.Discarded - first.Vector.Discarded
		f.VectorErrors = last.Vector.Errors - first.Vector.Errors
	}
	if n == 1 {
		f.Rejected = float64(last.ClickHouse.RejectedInserts)
		if last.Vector != nil {
			f.Discarded, f.VectorErrors = last.Vector.Discarded, last.Vector.Errors
		}
	}
	var eventsAfterFirst int64
	for i, r := range s.Reports {
		f.Events += r.Ingest.Events
		if i > 0 {
			eventsAfterFirst += r.Ingest.Events
		}
		f.Cores = max(f.Cores, r.Cores)
		f.LagP50 = f.LagP50.add(r.Ingest.LagP50Ms, i == 0)
		f.LagP95 = f.LagP95.add(r.Ingest.LagP95Ms, i == 0)
		f.LagMax = f.LagMax.add(r.Ingest.LagMaxMs, i == 0)
		f.Parts = max(f.Parts, r.ClickHouse.MaxPartsInPart)
		f.Merges = max(f.Merges, r.ClickHouse.Merges)
		var buffer float64
		if r.Vector != nil {
			for _, v := range r.Vector.BufferEvents {
				buffer = max(buffer, v)
			}
		}
		f.Buffer = f.Buffer.add(buffer, i == 0)
		if i == 0 {
			f.BufferFirst = buffer
		}
		f.BufferLast = buffer
		cpu, rss := map[string]float64{}, map[string]float64{}
		for _, p := range r.Processes {
			cpu[p.Name] += p.CPUPercent
			rss[p.Name] += float64(p.RSS)
		}
		for name, v := range cpu {
			_, seen := f.CPU[name]
			f.CPU[name] = f.CPU[name].add(v, !seen)
			f.RSS[name] = f.RSS[name].add(rss[name], !seen)
		}
		inBackup := s.Backup != nil && !r.At.Before(s.Backup.Start) && !r.At.After(s.Backup.End)
		if inBackup {
			f.BackupReports++
			f.BackupLagP95 = max(f.BackupLagP95, r.Ingest.LagP95Ms)
		} else {
			f.OutsideLagP95 = max(f.OutsideLagP95, r.Ingest.LagP95Ms)
		}
		for _, t := range r.Searches {
			if t.Error != "" {
				f.SearchFailed++
				continue
			}
			if t.LimitedBy != "" {
				f.SearchCut++
			}
			if t.Ms > f.Search.Max || f.SearchWorst == "" {
				f.SearchWorst = t.Query
			}
			f.Search = f.Search.add(t.Ms, f.SearchWorst == t.Query && f.Search.Max == 0 && f.Search.Min == 0)
			if inBackup {
				f.BackupSearchMax = max(f.BackupSearchMax, t.Ms)
			} else {
				f.OutsideSearchMax = max(f.OutsideSearchMax, t.Ms)
			}
		}
	}
	for i, r := range f.Steady {
		f.Indexed = f.Indexed.add(r.Ingest.PerSecond, i == 0)
		f.Inserts = f.Inserts.add(r.ClickHouse.InsertsPerSecond, i == 0)
		f.RowsPerInsert = f.RowsPerInsert.add(r.ClickHouse.RowsPerInsert, i == 0)
		if r.Ingest.PerSecond < o.MinRateShare*target {
			f.Held = false
			f.IngestShort = true
		}
		if i == 0 {
			f.LagP95First = r.Ingest.LagP95Ms
			f.RSSFirst = serviceRSS(r, "clickhouse")
		}
		f.LagP95Last = r.Ingest.LagP95Ms
		f.RSSLast = serviceRSS(r, "clickhouse")
	}
	// The disk the table grew by, per event indexed after the first
	// report (whose events were on disk before its bytes were read), and
	// scaled to a day at the steady rate.
	if eventsAfterFirst > 0 && f.DiskGrowth > 0 {
		f.BytesPerEvent = float64(f.DiskGrowth) / float64(eventsAfterFirst)
		mid := (f.Indexed.Min + f.Indexed.Max) / 2
		f.DiskPerDay = f.BytesPerEvent * mid * 86400
	}
	return f
}

func (r Range) add(v float64, first bool) Range {
	if first {
		return Range{Min: v, Max: v}
	}
	return Range{Min: math.Min(r.Min, v), Max: math.Max(r.Max, v)}
}

func serviceRSS(r Report, name string) float64 {
	var v float64
	for _, p := range r.Processes {
		if p.Name == name {
			v += float64(p.RSS)
		}
	}
	return v
}

// Gave lists what gave during a step, one phrase each, judged by the
// checklist's thresholds and by the trends across the reports: the rate
// not held, the lag growing, parts piling up, Vector's buffer growing,
// a service's CPU near the host's cores, ClickHouse's memory growing,
// and the searches slowing or failing. An empty list means the step
// held.
func Gave(f Figures, o CheckOptions) []string {
	o.Rate = f.Step.Rate
	o = o.withDefaults()
	var out []string
	if len(f.Step.Reports) == 0 {
		return []string{"no reports"}
	}
	if f.GeneratorShort {
		out = append(out, fmt.Sprintf("the generator sent %s a second of the %s asked for: the host running it, not the pipeline, fell short", commas(f.Step.SentPerSecond), commas(f.Step.Rate)))
	}
	if f.IngestShort {
		against := fmt.Sprintf("the %s asked for", commas(f.Step.Rate))
		if f.Step.SentPerSecond > 0 && f.Step.SentPerSecond < f.Step.Rate {
			against = fmt.Sprintf("the %s sent", commas(f.Step.SentPerSecond))
		}
		out = append(out, fmt.Sprintf("indexed %s to %s a second of %s (ingest did not keep up)", commas(f.Indexed.Min), commas(f.Indexed.Max), against))
	}
	lagLimit := float64(o.LagP95 / time.Millisecond)
	if f.LagP95.Max > lagLimit {
		if len(f.Steady) >= 2 && f.LagP95Last > 2*f.LagP95First {
			out = append(out, fmt.Sprintf("lag p95 grew from %s to %s over the step (queueing)", ms(f.LagP95First), ms(f.LagP95Last)))
		} else {
			out = append(out, fmt.Sprintf("lag p95 reached %s, over %s", ms(f.LagP95.Max), o.LagP95))
		}
	}
	if f.Parts > o.MaxParts {
		out = append(out, fmt.Sprintf("%d active parts in one partition, over %d (merges did not keep up)", f.Parts, o.MaxParts))
	}
	if f.Rejected > 0 {
		out = append(out, fmt.Sprintf("ClickHouse rejected %s inserts (too many parts)", commas(f.Rejected)))
	}
	if f.Buffer.Max > o.MaxBuffer || (len(f.Step.Reports) >= 3 && f.BufferLast > 2*f.BufferFirst && f.BufferLast > o.MaxBuffer/2) {
		out = append(out, fmt.Sprintf("Vector's buffer grew to %s events (ClickHouse inserts fell behind)", commas(f.Buffer.Max)))
	}
	if f.Discarded > 0 {
		out = append(out, fmt.Sprintf("Vector discarded %s events", commas(f.Discarded)))
	}
	if f.Cores > 0 {
		for _, name := range sortedKeys(f.CPU) {
			if f.CPU[name].Max >= 0.9*float64(f.Cores)*100 {
				out = append(out, fmt.Sprintf("%s used %.0f%% of a core, near the host's %d cores (CPU)", name, f.CPU[name].Max, f.Cores))
			}
		}
	}
	if f.RSSFirst > 0 && f.RSSLast > 1.5*f.RSSFirst && len(f.Steady) >= 3 {
		out = append(out, fmt.Sprintf("ClickHouse's memory grew from %s to %s over the step", bytesHuman(int64(f.RSSFirst)), bytesHuman(int64(f.RSSLast))))
	}
	if f.SearchFailed > 0 {
		out = append(out, fmt.Sprintf("%d %s failed", f.SearchFailed, map[bool]string{true: "search", false: "searches"}[f.SearchFailed == 1]))
	}
	if f.Search.Max > o.SearchMs {
		out = append(out, fmt.Sprintf("a search took %s, over %s: %s", ms(f.Search.Max), ms(o.SearchMs), f.SearchWorst))
	}
	for _, unit := range sortedKeysInt(f.Step.Restarts) {
		if f.Step.Restarts[unit] > 0 {
			out = append(out, fmt.Sprintf("%s restarted %d time%s", unit, f.Step.Restarts[unit], plural(int(f.Step.Restarts[unit]))))
		}
	}
	return out
}

// Rows writes the steps as rows of INSTALL.md's "Events per hour a host
// takes" table, header included, with the host and profile given.
func Rows(steps []Step, host, profile string, o CheckOptions) string {
	var b strings.Builder
	b.WriteString("| Host (CPUs, RAM, disk) | Profile | Sustained rate | Lag p95 | CPU (ClickHouse, Vector) | Memory (ClickHouse, Vector) | Disk a day | Run | Measured |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range steps {
		f := Summarize(s, o)
		if len(s.Reports) == 0 {
			fmt.Fprintf(&b, "| %s | %s | %s a second asked: no reports | | | | | | |\n", host, profile, commas(s.Rate))
			continue
		}
		rate := fmt.Sprintf("%s a second asked", commas(s.Rate))
		if s.Burst > 1 && s.BurstEvery != "" && s.BurstFor != "" {
			rate += fmt.Sprintf(" with %s bursts at %s every %s", s.BurstFor, commas(s.Rate*s.Burst), s.BurstEvery)
		}
		if f.Held {
			rate += fmt.Sprintf(", %s to %s indexed (%s million an hour)", commas(f.Indexed.Min), commas(f.Indexed.Max), oneDecimal(f.Indexed.Max*3600/1e6))
		} else {
			rate += fmt.Sprintf(", %s to %s indexed: not held", commas(f.Indexed.Min), commas(f.Indexed.Max))
		}
		lag := fmt.Sprintf("%s (p50 up to %s, max %s)", ms(f.LagP95.Max), ms(f.LagP50.Max), ms(f.LagMax.Max))
		if len(f.Steady) >= 2 && f.LagP95Last > 2*f.LagP95First {
			lag = fmt.Sprintf("%s growing to %s (max %s)", ms(f.LagP95First), ms(f.LagP95Last), ms(f.LagMax.Max))
		}
		cpu := fmt.Sprintf("%s; %s", pctRange(f.CPU["clickhouse"]), pctRange(f.CPU["vector"]))
		if f.Cores > 0 {
			cpu += fmt.Sprintf(" (of %d cores)", f.Cores)
		}
		mem := fmt.Sprintf("%s to %s; %s", bytesHuman(int64(f.RSS["clickhouse"].Min)), bytesHuman(int64(f.RSS["clickhouse"].Max)), bytesHuman(int64(f.RSS["vector"].Max)))
		disk := "not measured"
		if f.DiskPerDay > 0 {
			disk = fmt.Sprintf("about %s (%.0f bytes an event, compressed %.1fx)", bytesHuman(int64(f.DiskPerDay)), f.BytesPerEvent, f.Compression)
		}
		run := fmt.Sprintf("%s, %s events", roundDuration(f.Duration), commas(float64(f.Events)))
		if s.Backup != nil && s.Backup.OK {
			run += fmt.Sprintf(", a backup of %s halfway", roundDuration(time.Duration(s.Backup.Seconds*float64(time.Second))))
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", host, profile, rate, lag, cpu, mem, disk, run, s.Reports[0].At.UTC().Format("2006-01-02"))
	}
	return b.String()
}

// Details writes what the row leaves out, one block per step.
func Details(steps []Step, o CheckOptions) string {
	var b strings.Builder
	for _, s := range steps {
		f := Summarize(s, o)
		fmt.Fprintf(&b, "%s (%s a second asked)\n", s.Name, commas(s.Rate))
		if len(s.Reports) == 0 {
			b.WriteString("  no reports\n")
			continue
		}
		fmt.Fprintf(&b, "  %d reports over %s; %d steady; %d events indexed", len(s.Reports), roundDuration(f.Duration), len(f.Steady), f.Events)
		if s.Ignored > 0 {
			fmt.Fprintf(&b, "; %d report%s after the step's window ignored", s.Ignored, plural(s.Ignored))
		}
		if s.SentPerSecond > 0 {
			fmt.Fprintf(&b, "; the generator sent %s a second over the step", commas(s.SentPerSecond))
		}
		b.WriteString("\n")
		fmt.Fprintf(&b, "  inserts %s to %s a second, %s to %s rows each; at most %d parts in a partition, %d merges at once; rejected %s\n",
			oneDecimal(f.Inserts.Min), oneDecimal(f.Inserts.Max), commas(f.RowsPerInsert.Min), commas(f.RowsPerInsert.Max), f.Parts, f.Merges, commas(f.Rejected))
		fmt.Fprintf(&b, "  Vector buffer %s to %s events (first %s, last %s); discarded %s; errors %s\n",
			commas(f.Buffer.Min), commas(f.Buffer.Max), commas(f.BufferFirst), commas(f.BufferLast), commas(f.Discarded), commas(f.VectorErrors))
		for _, name := range sortedKeys(f.CPU) {
			fmt.Fprintf(&b, "  %-11s cpu %s, memory %s to %s\n", name, pctRange(f.CPU[name]), bytesHuman(int64(f.RSS[name].Min)), bytesHuman(int64(f.RSS[name].Max)))
		}
		fmt.Fprintf(&b, "  searches %s to %s", ms(f.Search.Min), ms(f.Search.Max))
		if f.SearchWorst != "" {
			fmt.Fprintf(&b, " (slowest: %s)", f.SearchWorst)
		}
		fmt.Fprintf(&b, "; %d cut by a cap, %d failed\n", f.SearchCut, f.SearchFailed)
		if s.Backup != nil {
			if !s.Backup.OK {
				fmt.Fprintf(&b, "  backup halfway failed: %s\n", s.Backup.Error)
			} else if f.BackupReports == 0 {
				fmt.Fprintf(&b, "  backup halfway took %s; no report was measured while it ran\n", roundDuration(time.Duration(s.Backup.Seconds*float64(time.Second))))
			} else {
				fmt.Fprintf(&b, "  backup halfway took %s; while it ran (%d report%s) searches up to %s and lag p95 %s, otherwise up to %s and %s\n",
					roundDuration(time.Duration(s.Backup.Seconds*float64(time.Second))), f.BackupReports, plural(f.BackupReports), ms(f.BackupSearchMax), ms(f.BackupLagP95), ms(f.OutsideSearchMax), ms(f.OutsideLagP95))
			}
		}
		if s.Restarts != nil {
			parts := []string{}
			for _, u := range sortedKeysInt(s.Restarts) {
				parts = append(parts, fmt.Sprintf("%s %d", u, s.Restarts[u]))
			}
			fmt.Fprintf(&b, "  restarts: %s\n", strings.Join(parts, ", "))
		}
	}
	return b.String()
}

// Verdict names the highest step that held and what gave at the first
// step above it. A step below the ceiling that gave is named too, as
// something other than the load (a step a higher rate held cannot
// have been too much).
func Verdict(steps []Step, o CheckOptions) string {
	var b strings.Builder
	var held *Step
	var gaveAt *Step
	var gaveWhat []string
	gaves := map[string][]string{}
	for i := range steps {
		s := steps[i]
		f := Summarize(s, o)
		gave := Gave(f, o)
		if len(gave) == 0 {
			fmt.Fprintf(&b, "%s (%s a second): held\n", s.Name, commas(s.Rate))
			if held == nil || s.Rate > held.Rate {
				held = &steps[i]
			}
			continue
		}
		gaves[s.Name] = gave
		fmt.Fprintf(&b, "%s (%s a second): gave\n", s.Name, commas(s.Rate))
		for _, g := range gave {
			fmt.Fprintf(&b, "  - %s\n", g)
		}
	}
	var below []string
	for i := range steps {
		s := steps[i]
		gave, ok := gaves[s.Name]
		if !ok {
			continue
		}
		if held != nil && s.Rate < held.Rate {
			below = append(below, fmt.Sprintf("%s (%s)", s.Name, gave[0]))
			continue
		}
		if gaveAt == nil || s.Rate < gaveAt.Rate {
			gaveAt, gaveWhat = &steps[i], gave
		}
	}
	switch {
	case held != nil && gaveAt == nil:
		fmt.Fprintf(&b, "The host held every step up to %s a second (%s million an hour); its ceiling is above that. A higher step would find it.\n", commas(held.Rate), oneDecimal(held.Rate*3600/1e6))
	case held != nil && gaveAt != nil:
		fmt.Fprintf(&b, "The host holds %s a second (%s million an hour) and gave at %s a second; the first thing to give: %s.\n", commas(held.Rate), oneDecimal(held.Rate*3600/1e6), commas(gaveAt.Rate), gaveWhat[0])
	case held == nil && gaveAt != nil:
		fmt.Fprintf(&b, "The host held no step; at %s a second: %s.\n", commas(gaveAt.Rate), gaveWhat[0])
	}
	if len(below) > 0 {
		fmt.Fprintf(&b, "Below the ceiling, %s gave for something other than the load, since a higher step held: look at the step, not the host.\n", strings.Join(below, "; "))
	}
	return b.String()
}

func pctRange(r Range) string {
	if r.Min == r.Max {
		return fmt.Sprintf("%.0f%% of a core", r.Max)
	}
	return fmt.Sprintf("%.0f to %.0f%% of a core", r.Min, r.Max)
}

func sortedKeys(m map[string]Range) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysInt(m map[string]int64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// commas writes a count with thousands separators, rounded to a whole.
func commas(v float64) string {
	s := strconv.FormatInt(int64(math.Round(v)), 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func oneDecimal(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }

func ms(v float64) string {
	if v >= 10000 {
		return fmt.Sprintf("%.1f s", v/1000)
	}
	if v >= 1000 {
		return fmt.Sprintf("%.2f s", v/1000)
	}
	return fmt.Sprintf("%.0f ms", v)
}

func bytesHuman(b int64) string {
	const u = 1024
	if b < u {
		return fmt.Sprintf("%d B", b)
	}
	f, i := float64(b), 0
	for f >= u && i < 4 {
		f /= u
		i++
	}
	return fmt.Sprintf("%.1f %s", f, []string{"B", "KiB", "MiB", "GiB", "TiB"}[i])
}

func roundDuration(d time.Duration) string {
	switch {
	case d >= time.Hour:
		return d.Round(time.Minute).String()
	case d >= time.Minute:
		return d.Round(time.Second).String()
	}
	return d.Round(time.Millisecond).String()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
