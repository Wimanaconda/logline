// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// TestJournald follows the host's journal: it needs journalctl and a
// running journal (a systemd host or container), and is skipped without
// them.
func TestJournald(t *testing.T) {
	if _, err := exec.LookPath("journalctl"); err != nil {
		t.Skip("no journalctl")
	}
	if _, err := exec.LookPath("logger"); err != nil {
		t.Skip("no logger")
	}
	if out, err := exec.Command("journalctl", "--lines=1", "--quiet").CombinedOutput(); err != nil || len(out) == 0 {
		t.Skip("no journal to read")
	}
	dir := t.TempDir()
	st, err := OpenState(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	tag := fmt.Sprintf("lltest%d", time.Now().UnixNano()%100000)
	run := func(want int, write ...string) []agent.Event {
		t.Helper()
		gov := NewGovernor(400, 256)
		s := agent.Settings{}.WithDefaults()
		rec := &recorder{}
		pipe := NewPipeline(quiet, rec, gov, s)
		in, err := newJournaldInput(agent.Input{ID: "j", Type: agent.InputJournald}, &env{log: quiet, pipe: pipe, gov: gov, state: st, settings: s})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go pipe.Run(ctx)
		go func() { defer close(done); in.Run(ctx) }()
		time.Sleep(time.Second)
		for _, w := range write {
			if out, err := exec.Command("logger", "-t", tag, w).CombinedOutput(); err != nil {
				t.Fatalf("logger: %v %s", err, out)
			}
		}
		mine := func() []agent.Event {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			var out []agent.Event
			for _, e := range rec.evs {
				if e.Fields["process"] == tag {
					out = append(out, e)
				}
			}
			return out
		}
		waitFor(t, "journal events", func() bool { return len(mine()) >= want })
		time.Sleep(500 * time.Millisecond)
		cancel()
		<-done
		if err := st.Flush(0, true); err != nil {
			t.Fatal(err)
		}
		return mine()
	}
	first := run(2, "first one", "first two")
	if len(first) != 2 || first[0].Raw != "first one" || first[0].Sourcetype != "journald" || first[0].Fields["pid"] == "" || first[0].Fields["priority"] == "" {
		t.Errorf("first: %+v", first)
	}
	// Written while stopped: read after the acknowledged cursor, once.
	exec.Command("logger", "-t", tag, "while stopped").Run()
	second := run(2, "after restart")
	var raws []string
	for _, e := range second {
		raws = append(raws, e.Raw)
	}
	if strings.Join(raws, "|") != "while stopped|after restart" {
		t.Errorf("after restart: %v", raws)
	}
}
