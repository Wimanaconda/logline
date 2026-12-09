// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
)

// TestBackupsState: /api/backups carries what the Backups page shows
// beside the list: the schedule and its next window, the last check of
// the target in the nightly backup's sandbox (only the target's set
// now), the verifications, and the space where the backups are.
func TestBackupsState(t *testing.T) {
	root := t.TempDir()
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) { c.Root = root })
	p := install.Paths{Root: root}
	sys := &install.Sys{Log: &install.Log{}, Rehearsal: true}
	for _, d := range []string{p.Data(), p.Units()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p.Unit(install.BackupTimer), []byte(install.BackupTimerFile("23:15")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.BackupIndexFile(), []byte(`{"time":"2026-11-20T00:00:00Z","target":"path","location":"/mnt/my backups","encrypted":false,"backups":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := install.WriteBackupCheck(p, sys, install.BackupCheck{Kind: "path", Location: "/mnt/my backups", OK: true, Sandboxed: true, Via: "engine", Free: 5, Total: 10}); err != nil {
		t.Fatal(err)
	}
	if err := install.RecordVerification(p, sys, "logline-20261120T023000Z", "/mnt/my backups", nil); err != nil {
		t.Fatal(err)
	}
	// A copy read from another target earlier is not this target's.
	if err := install.RecordVerification(p, sys, "logline-20261119T023000Z", "s3://old-bucket/x", nil); err != nil {
		t.Fatal(err)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/backups", "")
	if code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	sched, _ := body["schedule"].(map[string]any)
	if sched["at"] != "23:15" || sched["delay_minutes"] != float64(30) {
		t.Errorf("schedule: %v", body["schedule"])
	}
	if from, err := time.Parse(time.RFC3339, sched["next_from"].(string)); err != nil || from.Before(time.Now()) || from.Local().Hour() != 23 {
		t.Errorf("next: %v %v", sched["next_from"], err)
	}
	if c, _ := body["check"].(map[string]any); c["ok"] != true || c["sandboxed"] != true || c["free"] != float64(5) {
		t.Errorf("check: %v", body["check"])
	}
	v, _ := body["verified"].(map[string]any)
	if tg, _ := v["target"].(map[string]any); tg["logline-20261120T023000Z"] == nil || tg["logline-20261119T023000Z"] != nil {
		t.Errorf("verified: %v", body["verified"])
	}
	// A check of another target is not shown.
	if err := install.WriteBackupCheck(p, sys, install.BackupCheck{Kind: "path", Location: "/elsewhere", Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	if _, body := call(t, env.admin, env.srv, "GET", "/api/backups", ""); body["check"] != nil {
		t.Errorf("another target's check: %v", body["check"])
	}
	// Without a timer there is no schedule.
	if err := os.Remove(filepath.Join(p.Units(), install.BackupTimer)); err != nil {
		t.Fatal(err)
	}
	if _, body := call(t, env.admin, env.srv, "GET", "/api/backups", ""); body["schedule"] != nil {
		t.Errorf("no timer: %v", body["schedule"])
	}
}
