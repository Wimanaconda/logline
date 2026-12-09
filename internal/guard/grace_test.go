// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package guard

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// firstStart makes the harness's guard again as the guard's first start
// on its node (D448-21).
func (h *harness) firstStart() {
	h.g = New(Options{State: h.st, Prober: h.p, Now: func() time.Time { return h.now }, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Audit:        func(event string, d map[string]any) { h.mu.Lock(); h.audits = append(h.audits, event); h.mu.Unlock() },
		GraceOnStart: true})
}

func halted(g *Guard) bool { h, _ := g.Halted(); return h }

// TestGraceOnFirstStart: a disk already past critical when the guard
// first starts on its node is watched only, through a restart, while a
// resource that reaches critical afterwards is guarded; the grace ends
// at the resume point and the disk is guarded from then on.
func TestGraceOnFirstStart(t *testing.T) {
	h := newHarness(t, nil)
	h.p.set(92, 30)
	h.firstStart()
	h.tick()
	if halted(h.g) {
		t.Fatal("the first start halted for a disk that was already at 92%")
	}
	st := h.g.Status()
	if len(st.Grace) != 1 || st.Grace[0].Kind != KindDisk || st.Grace[0].Pct != 92 {
		t.Fatalf("grace: %+v", st.Grace)
	}
	if w := st.Worst(); w.Level != LevelCritical || !w.Grace {
		t.Fatalf("the disk is critical and in its grace: %+v", w)
	}
	hist, _ := History(h.st, 1)
	if len(hist) != 1 || hist[0].Event != "grace" || !strings.Contains(hist[0].Detail, "watched only") {
		t.Errorf("history: %+v", hist)
	}
	// Resume has nothing to refuse for a disk in its grace.
	if err := h.g.Resume("admin"); err != nil {
		t.Errorf("resume: %v", err)
	}

	// A restart of the engine keeps the grace.
	h.g = New(Options{State: h.st, Prober: h.p, Now: func() time.Time { return h.now }})
	h.p.set(93, 30)
	h.tick()
	if halted(h.g) || len(h.g.Status().Grace) != 1 {
		t.Fatalf("a restart lost the grace: %+v", h.g.Status())
	}

	// Memory reaching critical later is guarded: it was not critical
	// when first measured.
	h.p.set(93, 96)
	h.tick()
	if hd, why := h.g.Halted(); !hd || !strings.Contains(why, "memory") || strings.Contains(why, "filesystem") {
		t.Fatalf("memory at 96%% after the start: %v %q", hd, why)
	}
	h.p.set(93, 30)
	h.tick()
	if halted(h.g) {
		t.Fatal("still halted with memory back")
	}

	// Back at its resume point the grace ends, and from then on the disk
	// is guarded like any other.
	h.p.set(84, 30)
	h.tick()
	if st := h.g.Status(); len(st.Grace) != 0 || halted(h.g) {
		t.Fatalf("at 84%%: %+v", st)
	}
	h.p.set(91, 30)
	h.tick()
	if !halted(h.g) {
		t.Fatal("not halted at 91% after the grace ended")
	}
}

// TestGraceEndsWhenSettingsSaved: an administrator who saves the
// settings has chosen; the guard acts on them at once.
func TestGraceEndsWhenSettingsSaved(t *testing.T) {
	h := newHarness(t, nil)
	h.p.set(95, 30)
	h.firstStart()
	h.tick()
	if halted(h.g) {
		t.Fatal("halted in the grace")
	}
	s := Defaults()
	s.UpdatedAt = h.now
	if err := SaveSettings(h.st, s, state.Any); err != nil {
		t.Fatal(err)
	}
	h.tick()
	if !halted(h.g) || len(h.g.Status().Grace) != 0 {
		t.Fatalf("saved settings did not end the grace: %+v", h.g.Status())
	}
}

// TestGraceEndsWhenAboutToFill: a disk in its grace that would be full
// within the forecast's minutes is guarded, since a full disk loses
// more than a halt does.
func TestGraceEndsWhenAboutToFill(t *testing.T) {
	h := newHarness(t, nil)
	h.p.set(92, 30)
	h.firstStart()
	for i := 0; i < 20 && !halted(h.g); i++ {
		h.tick()
		h.p.set(92+float64(i+1)*0.2, 30) // 2.4 GiB a minute on 100 GiB
	}
	if !halted(h.g) {
		t.Fatalf("a disk filling within minutes stayed in its grace: %+v", h.g.Status())
	}
	hist, _ := History(h.st, 0)
	var ends []string
	for _, e := range hist {
		if e.Event == "grace-end" {
			ends = append(ends, e.Detail)
		}
	}
	if len(ends) != 1 || !strings.Contains(ends[0], "would be full in about") {
		t.Errorf("grace end: %q", ends)
	}
}

// TestGraceOnlyAtTheStart: a start that is not the guard's first on its
// node, and a resource first measured after the window, get no grace.
func TestGraceOnlyAtTheStart(t *testing.T) {
	h := newHarness(t, nil)
	h.p.set(92, 30)
	h.tick()
	if !halted(h.g) {
		t.Fatal("a guard that is not on its first start must act")
	}

	h2 := newHarness(t, nil)
	h2.p.set(50, 30)
	h2.firstStart()
	h2.tick()
	h2.now = h2.now.Add(graceWindow)
	h2.p.mu.Lock()
	h2.p.s.FS = append(h2.p.s.FS, FS{Key: "dev:8:2", Mount: "/data", Total: 100, Used: 95, Avail: 5})
	h2.p.mu.Unlock()
	h2.tick()
	if !halted(h2.g) || len(h2.g.Status().Grace) != 0 {
		t.Fatalf("a disk first measured after the window: %+v", h2.g.Status())
	}
}

// TestGraceStartTakesUpNoOldHalt: a first start after a rollback to a
// release without the guard does not take up the halt the node wrote
// before it.
func TestGraceStartTakesUpNoOldHalt(t *testing.T) {
	h := newHarness(t, nil)
	h.p.set(95, 30)
	h.tick()
	if !halted(h.g) {
		t.Fatal("not halted")
	}
	h.p.set(93, 30)
	h.firstStart()
	if halted(h.g) {
		t.Fatal("the first start took up the old halt")
	}
	h.g.Tick(context.Background())
	if halted(h.g) || len(h.g.Status().Grace) != 1 {
		t.Fatalf("after the first sample: %+v", h.g.Status())
	}
}

func TestFirstStart(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !FirstStart(st, "", time.Time{}) {
		t.Error("no status written: a first start")
	}
	at := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	if err := state.Put(st, "guard/status/local.json", Status{Node: "local", Checked: at}); err != nil {
		t.Fatal(err)
	}
	if FirstStart(st, "", time.Time{}) || FirstStart(st, "", at.Add(-time.Hour)) {
		t.Error("a status written since: not a first start")
	}
	if !FirstStart(st, "", at.Add(time.Hour)) {
		t.Error("an upgrade from a release without the guard after the last status: a first start")
	}
	if !FirstStart(st, "node-2", time.Time{}) {
		t.Error("another node's status does not count")
	}
}
