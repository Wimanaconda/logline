// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
)

// TestPausedTick is the scheduler while resource protection sheds load:
// the health alerts run (so the halt is told), the other scheduled
// searches wait, and the minute they waited for is caught up once the
// pause ends.
func TestPausedTick(t *testing.T) {
	r := &fakeRunner{report: health.Report{{Name: "resource guard", Status: health.Fail, Message: "memory is critical"}}}
	s, store := newScheduler(t, r, nil)
	var paused atomic.Bool
	paused.Store(true)
	s.o.Paused = paused.Load
	var guardAlert Search
	for _, b := range Builtins() {
		if b.ID == "resource-guard" {
			guardAlert = b
		}
	}
	if guardAlert.ID == "" || guardAlert.Alert.Status != "fail" || guardAlert.Schedule.Cron != "* * * * *" || guardAlert.Alert.Severity != "critical" {
		t.Fatalf("the resource-guard built-in: %+v", guardAlert)
	}
	guardAlert.Alert.ThrottleS = 0
	every := Search{Title: "Every minute", Owner: "jdoe", Query: "index=app", Schedule: &Schedule{Cron: "* * * * *", Enabled: true}}
	for _, sv := range []Search{guardAlert, every} {
		if _, err := store.Create(sv); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().UTC().Truncate(time.Minute)
	s.Tick(context.Background(), at)
	states := s.States()
	if st := states["resource-guard"]; len(st.Runs) != 1 || !st.Runs[0].Fired {
		t.Fatalf("the health alert while paused: %+v", st)
	}
	if st := states["every-minute"]; len(st.Runs) != 0 {
		t.Fatalf("a scheduled search ran while paused: %+v", st)
	}
	paused.Store(false)
	s.Tick(context.Background(), at.Add(time.Minute))
	if st := s.States()["every-minute"]; len(st.Runs) != 1 {
		t.Errorf("after the pause: %+v", st)
	}
}
