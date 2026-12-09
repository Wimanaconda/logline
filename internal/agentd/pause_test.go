// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// TestPipelinePause is the engine's resource protection asking the
// agent to wait: nothing is sent or committed while paused, and the
// batch goes, and its position is committed, once the pause lifts.
func TestPipelinePause(t *testing.T) {
	rec := &recorder{}
	p := NewPipeline(quiet, rec, NewGovernor(400, 256), agent.Settings{})
	if !p.Pause("ingestion is halted on the engine") || p.Paused() == "" {
		t.Fatal("pause")
	}
	if p.Pause("ingestion is halted on the engine: 91%") {
		t.Error("a new reason is not a change of state")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go p.Run(ctx)
	c := &commitLog{}
	for i := 0; i < 3; i++ {
		if err := p.Emit(ctx, item{ev: agent.Event{Raw: "e"}, c: c, source: "s", pos: i}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(1500 * time.Millisecond)
	if n := len(rec.raws()); n != 0 || c.get() != nil {
		t.Fatalf("sent %d, committed %v while paused", n, c.get())
	}
	if !p.Pause("") {
		t.Error("lifting the pause is a change")
	}
	waitFor(t, "commit", func() bool { return c.get() != nil })
	if got := c.get(); len(got) != 1 || got[0] != 2 || len(rec.raws()) != 3 {
		t.Errorf("after the pause: commits %v, sent %d", got, len(rec.raws()))
	}
}
