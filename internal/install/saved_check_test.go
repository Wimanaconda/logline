// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/fsutil"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/saved"
	"path/filepath"
)

func TestDoctorScheduled(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 8, 21, 0, 0, 0, time.UTC)
	check := func() health.Check {
		c := &checker{}
		c.scheduled(dir, now)
		return c.r[0]
	}
	if got := check(); got.Status != health.OK || got.Message != "none scheduled" {
		t.Errorf("empty: %+v", got)
	}
	store, err := saved.Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := check(); got.Status != health.OK || !strings.HasPrefix(got.Message, fmt.Sprintf("%d scheduled", len(saved.Builtins()))) {
		t.Errorf("seeded: %+v", got)
	}
	states := map[string]saved.State{
		"disk-space":   {LastRun: now.Add(-3 * time.Minute), Runs: []saved.Run{{Fired: true, Actions: []saved.ActionResult{{Type: "email", Error: "not set up"}}}}},
		"backup-stale": {LastRun: now.Add(-10 * time.Minute), LastError: "ClickHouse is down"},
	}
	if err := fsutil.WriteJSON(filepath.Join(dir, saved.StateFile), states, 0o640); err != nil {
		t.Fatal(err)
	}
	got := check()
	if got.Status != health.Warn || !strings.Contains(got.Message, "the last run 3m ago") || !strings.Contains(got.Message, "failed: backup-stale") {
		t.Errorf("failing: %+v", got)
	}
	delete(states, "backup-stale")
	fsutil.WriteJSON(filepath.Join(dir, saved.StateFile), states, 0o640)
	if got := check(); got.Status != health.Warn || !strings.Contains(got.Message, "an action failed when it last fired: disk-space") {
		t.Errorf("action failing: %+v", got)
	}
	_ = store
}
