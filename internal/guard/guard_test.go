// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

func TestDefaultsValidate(t *testing.T) {
	d := Defaults()
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if d.Off || d.DiskAction != ActionHalt || d.MemoryAction != ActionHalt {
		t.Fatalf("defaults must guard and halt, deleting nothing: %+v", d)
	}
	if d.Disk != (Thresholds{Warn: 80, Critical: 90, Resume: 85}) {
		t.Errorf("disk thresholds %+v", d.Disk)
	}
	if !d.IsProtected("_audit") || d.MinDaysOf("web") != 1 {
		t.Errorf("protected or minimum days: %+v", d)
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Settings)
		want string
	}{
		{"resume above critical", func(s *Settings) { s.Disk.Resume = 95 }, "resume point"},
		{"resume too close", func(s *Settings) { s.Disk.Resume = 89.5 }, "at least 2 points"},
		{"warn above critical", func(s *Settings) { s.Memory.Warn = 97 }, "must not be above critical"},
		{"out of range", func(s *Settings) { s.Disk.Critical = 100 }, "from 10 to 99"},
		{"bad disk action", func(s *Settings) { s.DiskAction = ActionShed }, "disk_action"},
		{"bad memory action", func(s *Settings) { s.MemoryAction = ActionRollOff }, "memory_action"},
		{"min days", func(s *Settings) { s.MinDays = 0 }, "min_days"},
		{"index name", func(s *Settings) { s.IndexMinDays = map[string]int{"Bad Name": 3} }, "not an index name"},
		{"index days", func(s *Settings) { s.IndexMinDays = map[string]int{"web": 0} }, "from 1 to 3650"},
		{"protected name", func(s *Settings) { s.Protected = []string{"a'b"} }, "not an index name"},
		{"early", func(s *Settings) { s.EarlyMinutes = -1 }, "early_minutes"},
	}
	for _, c := range cases {
		s := Defaults()
		c.edit(&s)
		err := s.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestSettingsStore(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, ver, err := ReadSettings(st)
	if err != nil || ver != state.Absent || s.DiskAction != ActionHalt {
		t.Fatalf("no document: %+v %q %v", s, ver, err)
	}
	s.DiskAction = ActionRollOff
	s.Protected = []string{"web", "_audit", "web"}
	if err := SaveSettings(st, s, ver); err != nil {
		t.Fatal(err)
	}
	got, ver2, err := ReadSettings(st)
	if err != nil || got.DiskAction != ActionRollOff || strings.Join(got.Protected, ",") != "_audit,web" || ver2 == ver {
		t.Fatalf("read back: %+v %q %v", got, ver2, err)
	}
	// A write over a version another writer replaced is refused.
	if err := SaveSettings(st, s, ver); !errors.Is(err, state.ErrConflict) {
		t.Errorf("stale write: %v", err)
	}
	// A document that leaves fields out takes the defaults for them.
	if _, err := st.Write(SettingsDoc, []byte(`{"disk_action":"rolloff"}`), state.Any); err != nil {
		t.Fatal(err)
	}
	got, _, _ = ReadSettings(st)
	if got.Disk != Defaults().Disk || got.MemoryAction != ActionHalt || !got.IsProtected("_audit") {
		t.Errorf("partial document: %+v", got)
	}
	if !strings.Contains(got.Describe(), "rolloff") {
		t.Errorf("describe: %s", got.Describe())
	}
}

func TestNextLevel(t *testing.T) {
	th := Thresholds{Warn: 80, Critical: 90, Resume: 85}
	cases := []struct {
		prev  Level
		pct   float64
		early bool
		want  Level
	}{
		{LevelOK, 50, false, LevelOK},
		{LevelOK, 80, false, LevelWarning},
		{LevelWarning, 79, false, LevelWarning}, // within the band
		{LevelWarning, 77.9, false, LevelOK},
		{LevelOK, 90, false, LevelCritical},
		{LevelCritical, 86, false, LevelCritical}, // hysteresis: above the resume point
		{LevelCritical, 85, false, LevelWarning},  // back at the resume point
		{LevelCritical, 60, false, LevelOK},
		{LevelOK, 82, true, LevelCritical}, // the forecast, past the warning
		{LevelOK, 70, true, LevelOK},       // the forecast alone below the warning
	}
	for _, c := range cases {
		if got := nextLevel(c.prev, c.pct, th, c.early); got != c.want {
			t.Errorf("nextLevel(%s, %g, early=%v) = %s, want %s", c.prev, c.pct, c.early, got, c.want)
		}
	}
}

func TestRate(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	var pts []point
	for i := 0; i <= 24; i++ { // two minutes, every five seconds, 1 MiB a minute
		at := now.Add(time.Duration(i-24) * 5 * time.Second)
		pts = append(pts, point{at: at, used: int64(1<<30) + int64(i)*(1<<20)/12})
	}
	r, ok := rate(pts, now)
	if !ok || r < 0.99*(1<<20) || r > 1.01*(1<<20) {
		t.Fatalf("rate %v %v, want about 1 MiB a minute", r, ok)
	}
	if _, ok := rate(pts[20:], now); ok {
		t.Error("twenty seconds of samples is too little to fit")
	}
}

func TestJudgeFSForecastAndHeadroom(t *testing.T) {
	s := Defaults()
	tr := &tracker{}
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	total := int64(10 << 30)
	var r Resource
	// Filling at 300 MiB a minute from 81%: about 1.9 GiB free, full in
	// under 7 minutes; the forecast (10 min) raises it once it has a
	// minute of samples, before the threshold.
	for i := 0; i < 120; i++ {
		used := int64(float64(total)*0.81) + int64(i)*(300<<20)/12
		r = judgeFS(tr, FS{Key: "dev:1:1", Mount: "/data", Total: total, Used: used, Avail: total - used, Disks: []string{"default"}, EventsBytes: 1 << 30}, s, now)
		now = now.Add(5 * time.Second)
		if r.Level == LevelCritical {
			break
		}
	}
	if r.Level != LevelCritical || !r.Early || r.FullInMin == nil || *r.FullInMin > 10 {
		t.Fatalf("forecast: %+v", r)
	}
	if !strings.Contains(r.Sentence(), "full in") {
		t.Errorf("sentence: %s", r.Sentence())
	}
	// The fill stops (the halt): the forecast's hold keeps it critical
	// for its window, then it lets go.
	used := r.Used
	for i := 0; i < 12; i++ {
		r = judgeFS(tr, FS{Key: "dev:1:1", Mount: "/data", Total: total, Used: used, Avail: total - used}, s, now)
		now = now.Add(5 * time.Second)
	}
	if r.Level != LevelCritical {
		t.Fatalf("within the forecast's hold: %s", r.Level)
	}
	for i := 0; i < 140; i++ {
		r = judgeFS(tr, FS{Key: "dev:1:1", Mount: "/data", Total: total, Used: used, Avail: total - used}, s, now)
		now = now.Add(5 * time.Second)
	}
	if r.Level == LevelCritical {
		t.Fatalf("past the forecast's hold with nothing filling: %s", r.Level)
	}
	// Less free space than the largest day: a warning at 50%.
	tr2 := &tracker{}
	r = judgeFS(tr2, FS{Key: "dev:1:2", Mount: "/small", Total: 4 << 30, Used: 2 << 30, Avail: 2 << 30, LargestDay: 3 << 30}, s, now)
	if r.Level != LevelWarning || r.Headroom {
		t.Errorf("merge headroom: %+v", r)
	}
}

// fakeProber hands out the samples a test sets.
type fakeProber struct {
	mu sync.Mutex
	s  Sample
}

func (f *fakeProber) Sample(ctx context.Context) Sample {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.s
	s.FS = append([]FS(nil), f.s.FS...)
	return s
}

func (f *fakeProber) set(pct float64, mem float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := int64(100 << 30)
	used := int64(float64(total) * pct / 100)
	f.s = Sample{FS: []FS{{Key: "dev:8:1", Mount: "/var/lib/logline", Uses: []Use{{Path: "/var/lib/logline/clickhouse", What: "ClickHouse disk default"}}, Total: total, Used: used, Avail: total - used, Disks: []string{"default"}, EventsBytes: 10 << 30}},
		Memory: Memory{Total: 8 << 30, Available: int64(float64(8<<30) * (100 - mem) / 100), Source: "host"}}
}

type harness struct {
	g      *Guard
	p      *fakeProber
	st     state.Store
	mu     sync.Mutex
	holds  []Hold
	audits []string
	now    time.Time
}

func newHarness(t *testing.T, s *Settings) *harness {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if s != nil {
		if err := SaveSettings(st, *s, state.Any); err != nil {
			t.Fatal(err)
		}
	}
	h := &harness{p: &fakeProber{}, st: st, now: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)}
	h.p.set(50, 30)
	h.g = New(Options{State: st, Prober: h.p, Now: func() time.Time { return h.now }, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Audit:  func(event string, d map[string]any) { h.mu.Lock(); h.audits = append(h.audits, event); h.mu.Unlock() },
		OnHold: func(x Hold) { h.mu.Lock(); h.holds = append(h.holds, x); h.mu.Unlock() }})
	return h
}

func (h *harness) tick() {
	h.g.Tick(context.Background())
	h.now = h.now.Add(Every)
}

func TestGuardHaltsAndResumes(t *testing.T) {
	h := newHarness(t, nil)
	h.tick()
	if halted, _ := h.g.Halted(); halted {
		t.Fatal("halted at 50%")
	}
	h.p.set(91, 30)
	h.tick()
	halted, why := h.g.Halted()
	if !halted || !strings.Contains(why, "/var/lib/logline") || !strings.Contains(why, "91.0% full") {
		t.Fatalf("at 91%%: %v %q", halted, why)
	}
	st := h.g.Status()
	if len(st.Held) == 0 || st.Since.IsZero() {
		t.Errorf("status while halted: %+v", st)
	}
	// Between the resume point and critical: still halted (hysteresis).
	h.p.set(87, 30)
	h.tick()
	if halted, _ := h.g.Halted(); !halted {
		t.Fatal("resumed above the resume point")
	}
	// An administrator's resume works now: there is room.
	if err := h.g.Resume("admin"); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if halted, _ := h.g.Halted(); halted {
		t.Fatal("still halted after Resume with room")
	}
	// At critical again, Resume is refused: no room.
	h.p.set(93, 30)
	h.tick()
	if err := h.g.Resume("admin"); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("resume at 93%%: %v", err)
	}
	// Below the resume point it lifts by itself.
	h.p.set(80, 30)
	h.tick()
	if halted, _ := h.g.Halted(); halted {
		t.Fatal("still halted at 80%")
	}
	h.mu.Lock()
	audits := strings.Join(h.audits, ",")
	h.mu.Unlock()
	if audits != "guard.halt,guard.resume,guard.halt,guard.resume" {
		t.Errorf("audits: %s", audits)
	}
	hist, err := History(h.st, 0)
	if err != nil {
		t.Fatal(err)
	}
	var events []string
	for _, e := range hist {
		events = append(events, e.Event)
	}
	if got := strings.Join(events, ","); got != "resume,halt,resume,resume-now,halt" {
		t.Errorf("history newest first: %s", got)
	}
	// The status is in the store for the other nodes, doctor and the CLI.
	gs, ok, err := ReadNodeStatus(h.st, "")
	if err != nil || !ok || gs.Halted || len(gs.Resources) != 2 {
		t.Errorf("written status: %+v %v %v", gs, ok, err)
	}
}

// TestUDPDroppedPerHalt: Vector's counter of the halted UDP sink goes
// on across halts; each halt reports what it grew by while it lasted.
func TestUDPDroppedPerHalt(t *testing.T) {
	h := newHarness(t, nil)
	counter := int64(500) // what earlier halts left on Vector's counter
	h.g.o.UDPDropped = func(ctx context.Context) (int64, bool) { return counter, true }
	h.p.set(92, 30)
	h.tick()
	counter += 40
	for i := 0; i < 4; i++ { // 20 s: the count is read every 15
		h.tick()
	}
	if st := h.g.Status(); !st.UDPCounted || st.UDPDropped != 40 {
		t.Fatalf("dropped this halt: %+v", st)
	}
	h.p.set(80, 30)
	h.tick()
	hist, _ := History(h.st, 1)
	if len(hist) != 1 || hist[0].Event != "resume" || hist[0].Rows != 40 || !strings.Contains(hist[0].Detail, "40 UDP events") || !strings.Contains(hist[0].Detail, "80.0% full") {
		t.Errorf("resume entry: %+v", hist)
	}
}

func TestGuardRestartKeepsTheHalt(t *testing.T) {
	h := newHarness(t, nil)
	h.p.set(95, 30)
	h.tick()
	if halted, _ := h.g.Halted(); !halted {
		t.Fatal("not halted at 95%")
	}
	// A new engine on the same store starts halted, and stays so above
	// the resume point.
	g2 := New(Options{State: h.st, Prober: h.p, Now: func() time.Time { return h.now }})
	if halted, _ := g2.Halted(); !halted {
		t.Fatal("a restarted guard forgot the halt")
	}
	h.p.set(88, 30)
	g2.Tick(context.Background())
	if halted, _ := g2.Halted(); !halted {
		t.Fatal("a restarted guard let go above the resume point")
	}
}

func TestGuardMemoryActions(t *testing.T) {
	s := Defaults()
	s.MemoryAction = ActionShed
	h := newHarness(t, &s)
	shed := 0
	h.g.o.Shed = func(ctx context.Context) string { shed++; return "stopped a search" }
	h.p.set(50, 96)
	h.tick()
	if halted, _ := h.g.Halted(); halted {
		t.Fatal("shedding must not halt ingestion")
	}
	if !h.g.Shedding() || shed != 1 {
		t.Fatalf("shedding %v, shed %d", h.g.Shedding(), shed)
	}
	h.p.set(50, 89)
	h.tick()
	if h.g.Shedding() {
		t.Fatal("still shedding below the resume point")
	}
	// The default halts on memory.
	h2 := newHarness(t, nil)
	h2.p.set(50, 96)
	h2.tick()
	if halted, why := h2.g.Halted(); !halted || !strings.Contains(why, "memory") {
		t.Fatalf("memory halt: %v %q", halted, why)
	}
}

func TestGuardOff(t *testing.T) {
	s := Defaults()
	s.Off = true
	h := newHarness(t, &s)
	h.p.set(97, 97)
	h.tick()
	if halted, _ := h.g.Halted(); halted || h.g.Shedding() {
		t.Fatal("an off guard acted")
	}
	if st := h.g.Status(); !st.Off || st.Worst().Level != LevelCritical {
		t.Errorf("an off guard still measures: %+v", st)
	}
}

func TestGuardRequests(t *testing.T) {
	h := newHarness(t, nil)
	h.p.set(92, 30)
	h.tick()
	h.p.set(88, 30)
	h.tick()
	if halted, _ := h.g.Halted(); !halted {
		t.Fatal("not halted")
	}
	if err := Ask(h.st, "", Request{Action: RequestResume, By: "ops"}); err != nil {
		t.Fatal(err)
	}
	h.tick() // takes the request
	h.tick() // acts on the kick
	if halted, _ := h.g.Halted(); halted {
		t.Fatal("the resume request was not taken")
	}
	if v, _ := h.st.Stat(requestDoc("")); v != "" {
		t.Error("the request was left in the store")
	}
	if err := Ask(h.st, "", Request{Action: "explode"}); err == nil {
		t.Error("an unknown request was accepted")
	}
	// A stale request is dropped, not run late.
	h.p.set(92, 30)
	h.tick()
	h.p.set(88, 30)
	h.tick()
	if err := Ask(h.st, "", Request{Action: RequestResume, By: "ops", At: h.now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	h.tick()
	h.tick()
	if halted, _ := h.g.Halted(); !halted {
		t.Fatal("a stale request was run")
	}
}

func TestRollOffWithoutPlannerFallsBackToHalt(t *testing.T) {
	s := Defaults()
	s.DiskAction = ActionRollOff
	h := newHarness(t, &s)
	h.p.set(93, 30)
	h.tick()
	st := h.g.Status()
	if !st.Halted || !strings.Contains(st.NoRollOff, "cannot roll off") {
		t.Fatalf("fallback: %+v", st)
	}
	if _, err := h.g.Preview(context.Background(), "", 0); err == nil {
		t.Error("a preview without a planner")
	}
}

func TestReadMemoryCgroup(t *testing.T) {
	root := t.TempDir()
	write := func(p, s string) {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("proc/meminfo", "MemTotal:       32000000 kB\nMemAvailable:   20000000 kB\n")
	write("proc/self/cgroup", "0::/docker/abc/system.slice/logline.service\n")
	// The engine's own unit has a limit of its own: left out.
	write("sys/fs/cgroup/docker/abc/system.slice/logline.service/memory.max", "1073741824\n")
	write("sys/fs/cgroup/docker/abc/system.slice/memory.max", "max\n")
	write("sys/fs/cgroup/docker/abc/memory.max", "3221225472\n")
	write("sys/fs/cgroup/docker/abc/memory.current", "2147483648\n")
	write("sys/fs/cgroup/docker/abc/memory.stat", "anon 1\ninactive_file 536870912\nactive_file 2\n")
	m := readMemory(root)
	if m.Total != 3221225472 || m.Available != 3221225472-(2147483648-536870912) || !strings.Contains(m.Source, "/docker/abc") {
		t.Fatalf("cgroup memory: %+v", m)
	}
	if p := m.HostPct(); p < 49 || p > 51 {
		t.Errorf("pct %v", p)
	}
	// Without a limit: the host's.
	write("sys/fs/cgroup/docker/abc/memory.max", "max\n")
	m = readMemory(root)
	if m.Total != 32000000*1024 || m.Source != "host" {
		t.Errorf("host memory: %+v", m)
	}
}

func TestMountsAndPaths(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "mountinfo")
	if err := os.WriteFile(f, []byte("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 7:2 / /var/lib/with\\040space rw - ext4 /dev/loop2 rw\n31 22 7:2 / /bind rw - ext4 /dev/loop2 rw\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := readMounts(f)
	if m["8:1"] != "/" || m["7:2"] != "/var/lib/with space" {
		t.Errorf("mounts: %v", m)
	}
	if got := nearestExisting(filepath.Join(dir, "not", "yet")); got != dir {
		t.Errorf("nearest existing: %s", got)
	}
}

func TestDropStep(t *testing.T) {
	p := &Planner{Exported: []string{"exp"}}
	s := Defaults()
	s.IndexMinDays = map[string]int{"keep30": 30}
	pi := &partInfo{id: "20261120", onFS: 1000, size: 1000, rows: 100, counts: map[string]int64{"web": 50, "_audit": 10, "_internal": 10, "keep30": 20, "exp": 10}}
	st, why := p.dropStep(pi, s, "20261125", 1)
	if st == nil {
		t.Fatal(why)
	}
	if st.Rows != 50 || st.KeptRows != 50 || st.Bytes != 500 {
		t.Fatalf("pass 1: %+v", st)
	}
	whys := map[string]string{}
	for _, ix := range st.Indexes {
		whys[ix.Index] = ix.Why
	}
	if whys["_audit"] != "protected" || !strings.Contains(whys["_internal"], "last") || !strings.Contains(whys["keep30"], "30") || !strings.Contains(whys["exp"], "exported") || whys["web"] != "" {
		t.Errorf("why kept: %v", whys)
	}
	// Pass 2 lets the platform's unprotected indexes go too.
	st, _ = p.dropStep(pi, s, "20261125", 2)
	if st.Rows != 60 {
		t.Errorf("pass 2 rows %d", st.Rows)
	}
	// A day of protected events alone may not go.
	only := &partInfo{id: "20261120", onFS: 10, size: 10, rows: 10, counts: map[string]int64{"_audit": 10}}
	if st, why := p.dropStep(only, s, "20261125", 2); st != nil || !strings.Contains(why, "protected") {
		t.Errorf("protected-only day: %+v %q", st, why)
	}
	if ageDays("20261124", "20261125") != 1 {
		t.Error("yesterday is a day old")
	}
}
