// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/retention"
)

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"0.0.2-dev", "0.0.2", 0, true},
		{"0.0.2", "0.0.3-dev", -1, true},
		{"v1.2", "1.2.0", 0, true},
		{"26.8.34.13", "25.8.1.1", 1, true},
		{"26.8.34.13", "26.8.35.1", -1, true},
		{"dev", "0.1", 0, false},
		{"", "0.1", 0, false},
	} {
		got, ok := CompareVersions(c.a, c.b)
		if got != c.want || ok != c.ok {
			t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.want, c.ok)
		}
	}
}

// TestRehearsalUpgrade installs in a rehearsal root, upgrades it to
// another engine version and rolls back, checking the report, the
// backup, the kept binary, the record and the summary at each step.
func TestRehearsalUpgrade(t *testing.T) {
	root := t.TempDir()
	out := io.MultiWriter(&bytes.Buffer{}, testWriter{t})
	inst := New(Options{Root: root, Yes: true, Names: []string{"logs.example.test"}, Out: out, Profile: "small"}, "0.1.0")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := inst.Paths()
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}

	// Not installed: the check says so and nothing else.
	rep, _ := UpgradeCheck(context.Background(), Paths{Root: t.TempDir()}, sys, "0.2.0", false)
	if !rep.Failed() || len(rep) != 1 || rep[0].Name != "installed" {
		t.Errorf("check on an empty root: %+v", rep)
	}
	// A downgrade is refused, --force allows it with a warning.
	rep, rec := UpgradeCheck(context.Background(), p, sys, "0.0.9", false)
	if !rep.Failed() || rec.FromEngine != "0.1.0" || rec.ToEngine != "0.0.9" {
		t.Errorf("downgrade check: %+v, %+v", rep, rec)
	}
	if rep, _ := UpgradeCheck(context.Background(), p, sys, "0.0.9", true); rep.Failed() || !rep.Warned() {
		t.Errorf("forced downgrade check: %+v", rep)
	}
	rep, rec = UpgradeCheck(context.Background(), p, sys, "0.2.0", false)
	if rep.Failed() || rec.FromClickHouse != ClickHouseVersion || rec.ToVector != VectorVersion {
		t.Errorf("upgrade check: %+v, %+v", rep, rec)
	}
	// A retention past the maximum, as releases before 1.2.0 stored it,
	// is a warning of the check, not a refusal.
	policy := filepath.Join(p.EngineData(), retention.FileName)
	if err := os.MkdirAll(p.EngineData(), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(policy, []byte(`{"default_days": 0, "indexes": {"audit": 36500}}`), 0o640); err != nil {
		t.Fatal(err)
	}
	rep, _ = UpgradeCheck(context.Background(), p, sys, "0.2.0", false)
	warned := false
	for _, c := range rep {
		if c.Name == "retention maximum" {
			warned = c.Status == health.Warn && strings.Contains(c.Message, "audit") && strings.Contains(c.Message, "forever")
		}
	}
	if rep.Failed() || !warned {
		t.Errorf("check with a retention past the maximum: %+v", rep)
	}
	if err := os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	if err := Upgrade(context.Background(), UpgradeOptions{Root: root, Yes: false, In: strings.NewReader("n\n"), Out: out}, "0.2.0"); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Errorf("a no should cancel: %v", err)
	}
	// Mark the engine binary so the rollback's copy can be told apart.
	os.WriteFile(p.Engine(), []byte("ENGINE 0.1.0"), 0o755)

	// --yes alone upgrades: there is no agreement to accept since 1.9.0,
	// and none is recorded.
	if err := Upgrade(context.Background(), UpgradeOptions{Root: root, Yes: true, Out: out}, "0.2.0"); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if exists(filepath.Join(p.EngineData(), "license-acceptance.json")) || exists(p.License()) {
		t.Error("the upgrade wrote a license or an agreement record")
	}
	rec, err := ReadUpgradeRecord(p)
	if err != nil || rec.Outcome != "ok" || rec.FromEngine != "0.1.0" || rec.ToEngine != "0.2.0" || rec.Backup == "" || rec.PreviousBinary != p.PreviousEngine() {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	if b, _ := os.ReadFile(p.PreviousEngine()); string(b) != "ENGINE 0.1.0" {
		t.Errorf("the kept binary = %q", b)
	}
	if b, _ := os.ReadFile(p.Engine()); string(b) == "ENGINE 0.1.0" {
		t.Error("the engine binary was not replaced")
	}
	if !strings.HasPrefix(filepath.Base(rec.Backup), PreUpgradePrefix+"-") {
		t.Errorf("backup = %s", rec.Backup)
	}
	if _, err := os.Stat(rec.Backup); err != nil {
		t.Errorf("backup archive: %v", err)
	}
	list, _ := ListBackups(p, "")
	found := false
	for _, b := range list {
		found = found || b.Name == strings.TrimSuffix(filepath.Base(rec.Backup), ".tar.gz")
	}
	if !found {
		t.Errorf("the pre-upgrade backup is not listed: %+v", list)
	}
	var st State
	readJSON(p.State(), &st)
	if st.EngineVersion != "0.2.0" || len(st.Names) != 1 || st.Names[0] != "logs.example.test" {
		t.Errorf("state after upgrade: %+v", st)
	}
	sum, _ := os.ReadFile(p.InstallSummary())
	if !strings.Contains(string(sum), `"command": "upgrade"`) || !strings.Contains(string(sum), `"upgrade": true`) || !strings.Contains(string(sum), `"previous_version": "0.1.0"`) {
		t.Errorf("summary: %s", sum)
	}
	log, _ := os.ReadFile(p.InstallLog())
	if !strings.Contains(string(log), "==== logline upgrade ") {
		t.Errorf("install.log has no upgrade header")
	}
	// The same version again: nothing moves, and it is allowed; a script
	// written for 1.8 passes --accept-license, which is taken and ignored.
	if err := Upgrade(context.Background(), UpgradeOptions{Root: root, Yes: true, NoBackup: true, AcceptLicense: true, Out: out}, "0.2.0"); err != nil {
		t.Fatalf("same-version upgrade: %v", err)
	}
	if rec, _ := ReadUpgradeRecord(p); rec.Backup != "" || rec.FromEngine != "0.2.0" {
		t.Errorf("record after the same-version run: %+v", rec)
	}

	// Rollback: the kept binary comes back; in a rehearsal the previous
	// version's install is only announced.
	os.WriteFile(p.PreviousEngine(), []byte("ENGINE 0.1.0"), 0o755)
	if err := Rollback(context.Background(), UpgradeOptions{Root: root, Yes: true, Out: out}); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if b, _ := os.ReadFile(p.Engine()); string(b) != "ENGINE 0.1.0" {
		t.Errorf("after rollback the engine binary = %q", b)
	}
	if rec, _ := ReadUpgradeRecord(p); rec.Outcome != "rolled-back" {
		t.Errorf("record after rollback: %+v", rec)
	}
	if err := Rollback(context.Background(), UpgradeOptions{Root: root, Yes: true, Out: out}); err == nil || !strings.Contains(err.Error(), "rolled back already") {
		t.Errorf("second rollback: %v", err)
	}
	ch, vec, ok := ArtifactsFor("amd64", "25.3.1.1", "0.50.0")
	if !ok || ch.SHA512 != "" || !strings.Contains(ch.URL, "v25.3.1.1-lts/clickhouse-common-static-25.3.1.1-amd64.tgz") || !strings.Contains(vec.Name, "vector-0.50.0-x86_64") {
		t.Errorf("ArtifactsFor: %+v %+v", ch, vec)
	}
}
