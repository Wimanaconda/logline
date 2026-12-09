// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// TestWinEventLog reads this host's System log from its oldest record,
// checks the events are the flat JSON windows:event:json reads, and that
// a channel the account cannot read (Security, unless elevated) or that
// is not there is reported without stopping the others.
func TestWinEventLog(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenState(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	gov := NewGovernor(400, 256)
	s := agent.Settings{}.WithDefaults()
	rec := &recorder{}
	pipe := NewPipeline(quiet, rec, gov, s)
	spec := agent.Input{ID: "win", Type: agent.InputWinEventLog, Channels: []string{"System", "Security", "No-Such-Channel/Operational"}, StartAt: "beginning", RenderMessage: true}
	in, err := newWinEventLogInput(spec, &env{log: quiet, pipe: pipe, gov: gov, state: st, settings: s})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go pipe.Run(ctx)
	go func() { defer close(done); in.Run(ctx) }()
	waitFor(t, "System events", func() bool { return len(rec.raws()) >= 50 })
	time.Sleep(500 * time.Millisecond)
	cancel()
	<-done
	rec.mu.Lock()
	evs := append([]agent.Event(nil), rec.evs...)
	rec.mu.Unlock()
	var messages int
	for _, e := range evs[:50] {
		var obj map[string]any
		if err := json.Unmarshal([]byte(e.Raw), &obj); err != nil {
			t.Fatalf("not JSON: %s", e.Raw)
		}
		if e.Sourcetype != "windows:event:json" || e.Time == 0 {
			t.Errorf("event: %+v", e)
		}
		if obj["EventID"] == nil || obj["EventTime"] == nil || obj["Computer"] == "" || obj["Hostname"] != nil || obj["SourceName"] == "" || obj["RecordNumber"] == nil {
			t.Errorf("fields: %s", e.Raw)
		}
		if obj["Message"] != nil {
			messages++
		}
		if !strings.HasPrefix(e.Source, "eventlog:") {
			t.Errorf("source: %s", e.Source)
		}
	}
	if messages == 0 {
		t.Error("no message was rendered")
	}
	note := in.Status().Note
	if !strings.Contains(note, "No-Such-Channel/Operational: no such channel") {
		t.Errorf("missing channel not noted: %q", note)
	}
	t.Logf("%d events read; note: %s", len(evs), note)
	// Restart from the acknowledged record: nothing is sent twice.
	if err := st.Flush(0, true); err != nil {
		t.Fatal(err)
	}
	var last uint64
	if !st.Position("win", "System", &last) || last == 0 {
		t.Fatal("no position for System")
	}
	rec2 := &recorder{}
	pipe2 := NewPipeline(quiet, rec2, gov, s)
	in2, _ := newWinEventLogInput(agent.Input{ID: "win", Type: agent.InputWinEventLog, Channels: []string{"System"}}, &env{log: quiet, pipe: pipe2, gov: gov, state: st, settings: s})
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go pipe2.Run(ctx2)
	go func() { defer close(done2); in2.Run(ctx2) }()
	time.Sleep(3 * time.Second)
	cancel2()
	<-done2
	for _, e := range rec2.raws() {
		var obj struct{ RecordNumber uint64 }
		json.Unmarshal([]byte(e), &obj)
		if obj.RecordNumber <= last {
			t.Errorf("record %d sent again after %d", obj.RecordNumber, last)
		}
	}
}

// TestEvtCallKeepsBuffers: evtCall must carry go:uintptrescapes, or a
// buffer on the stack moves while the event log writes to it and events
// render as nothing (found on a live host: a resumed subscription's first
// event was skipped).
func TestEvtCallKeepsBuffers(t *testing.T) {
	b, err := os.ReadFile("wineventlog_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "//go:uintptrescapes\nfunc evtCall(") {
		t.Error("evtCall lost its //go:uintptrescapes directive")
	}
}
