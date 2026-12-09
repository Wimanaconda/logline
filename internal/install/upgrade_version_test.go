// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/state"
)

// standInVersions makes binaryVersion answer from versions by path for
// the test, rehearsal or not.
func standInVersions(t *testing.T, versions map[string]string) {
	t.Helper()
	old := binaryVersion
	binaryVersion = func(_ context.Context, path string, _ bool) string { return versions[path] }
	t.Cleanup(func() { binaryVersion = old })
}

func status(r health.Report, name string) health.Status {
	for _, c := range r {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

// TestUpgradeComesFromTheKeptBinary: on a host whose engine binary was
// replaced by hand after the install, the upgrade records the version
// the binary reports, says that install.json records another, and the
// rollback's check goes back to the binary's version (#361, item 4).
func TestUpgradeComesFromTheKeptBinary(t *testing.T) {
	root := t.TempDir()
	inst := New(Options{Root: root, Yes: true, Names: []string{"logs.example.test"}, Out: io.Discard, Profile: "small"}, "0.1.0")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := inst.Paths()
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	standInVersions(t, map[string]string{p.Engine(): "0.1.5-dev", p.PreviousEngine(): "0.1.5-dev"})

	rep, rec := UpgradeCheck(context.Background(), p, sys, "0.2.0", false)
	if rep.Failed() || status(rep, "engine binary") != health.Warn || rec.FromEngine != "0.1.5-dev" || rec.FromEngineRecorded != "0.1.0" {
		t.Fatalf("check: %+v %+v", rep, rec)
	}
	if msg := message(rep, "engine binary"); !strings.Contains(msg, "reports 0.1.5-dev") || !strings.Contains(msg, "records 0.1.0") {
		t.Errorf("engine binary: %q", msg)
	}
	if msg := message(rep, "engine"); msg != "0.1.5-dev -> 0.2.0" {
		t.Errorf("engine: %q", msg)
	}
	if err := Upgrade(context.Background(), UpgradeOptions{Root: root, Yes: true, NoBackup: true, Out: io.Discard}, "0.2.0"); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	got, err := ReadUpgradeRecord(p)
	if err != nil || got.FromEngine != "0.1.5-dev" || got.FromEngineRecorded != "0.1.0" {
		t.Fatalf("record: %+v %v", got, err)
	}
	// The binary agrees with the record now: no warning, and the
	// rollback is held to the binary's version.
	rep, rec = RollbackCheck(context.Background(), UpgradeOptions{Root: root, Expect: "0.1.5-dev"})
	if rep.Failed() || status(rep, "previous version") != "" || rec.FromEngine != "0.1.5-dev" {
		t.Errorf("rollback check: %+v %+v", rep, rec)
	}
	if rep, _ := RollbackCheck(context.Background(), UpgradeOptions{Root: root, Expect: "0.1.0"}); !rep.Failed() || !strings.Contains(message(rep, "version"), "goes back to 0.1.5-dev, not 0.1.0") {
		t.Errorf("rollback held to install.json's version: %+v", rep)
	}
}

// TestRollbackOfAnOldRecord: an upgrade.json written before the fix
// names install.json's version; the rollback's check takes the kept
// binary's word, says so, and the rollback records it (#361, item 4).
func TestRollbackOfAnOldRecord(t *testing.T) {
	root := t.TempDir()
	inst := New(Options{Root: root, Yes: true, Names: []string{"logs.example.test"}, Out: io.Discard, Profile: "small"}, "1.4.1")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := inst.Paths()
	if err := os.WriteFile(p.PreviousEngine(), []byte("ENGINE 1.4.0-dev"), 0o755); err != nil {
		t.Fatal(err)
	}
	// As 1.4.0 wrote it, without from_engine_recorded.
	old := `{"at": "2026-11-18T10:00:00Z", "from_engine": "1.3.0", "to_engine": "1.4.1", "from_clickhouse": "` + ClickHouseVersion + `", "to_clickhouse": "` + ClickHouseVersion +
		`", "from_vector": "` + VectorVersion + `", "to_vector": "` + VectorVersion + `", "previous_binary": "` + strings.ReplaceAll(p.PreviousEngine(), `\`, `\\`) + `", "outcome": "ok"}`
	if err := os.WriteFile(p.UpgradeRecord(), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	standInVersions(t, map[string]string{p.PreviousEngine(): "1.4.0-dev"})

	rep, rec := RollbackCheck(context.Background(), UpgradeOptions{Root: root})
	if rep.Failed() || status(rep, "previous version") != health.Warn || rec.FromEngine != "1.4.0-dev" || rec.FromEngineRecorded != "1.3.0" {
		t.Fatalf("check: %+v %+v", rep, rec)
	}
	if msg := message(rep, "last upgrade"); !strings.Contains(msg, "goes back to 1.4.0-dev") {
		t.Errorf("last upgrade: %q", msg)
	}
	// The page's confirm names what the check said; the label of the
	// record is refused.
	if rep, _ := RollbackCheck(context.Background(), UpgradeOptions{Root: root, Expect: "1.3.0"}); !rep.Failed() {
		t.Errorf("the record's label passed: %+v", rep)
	}
	var out bytes.Buffer
	if err := Rollback(context.Background(), UpgradeOptions{Root: root, Yes: true, Expect: "1.4.0-dev", Out: &out}); err != nil {
		t.Fatalf("rollback: %v\n%s", err, out.String())
	}
	got, err := ReadUpgradeRecord(p)
	if err != nil || got.Outcome != "rolled-back" || got.FromEngine != "1.4.0-dev" || got.FromEngineRecorded != "1.3.0" {
		t.Errorf("record after the rollback: %+v %v", got, err)
	}
	if !strings.Contains(out.String(), "Rolled back to engine 1.4.0-dev") {
		t.Errorf("summary:\n%s", out.String())
	}
	// The history keeps the corrected line, and an old reader still
	// reads the record (the new field is optional).
	if h, _ := ReadUpgradeHistory(p, 1); len(h) != 1 || h[0].FromEngine != "1.4.0-dev" {
		t.Errorf("history: %+v", h)
	}
	data, _ := os.ReadFile(p.UpgradeRecord())
	var plain map[string]any
	if json.Unmarshal(data, &plain) != nil || plain["from_engine"] != "1.4.0-dev" {
		t.Errorf("upgrade.json: %s", data)
	}
}

// TestRolledBackRecord: after a rollback the node's record is the
// engine's own when the engine recorded itself since the install began,
// and the kept binary's version otherwise; never the upgrade's label
// over the engine's report (#361, item 5).
func TestRolledBackRecord(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	self := cluster.Node{Name: "i", Roles: []cluster.Role{cluster.RoleEngine, cluster.RoleIngest}}
	rec := UpgradeRecord{FromEngine: "1.4.0-dev", FromClickHouse: "26.3.1.1", FromVector: "0.50.0"}
	since := time.Now().UTC().Add(-10 * time.Second)
	log := &Log{Out: io.Discard}
	read := func() cluster.NodeVersions {
		vs, err := cluster.ReadNodeVersions(st)
		if err != nil {
			t.Fatal(err)
		}
		return vs["i"]
	}

	// The engine started again during the install and recorded itself.
	engine := cluster.NodeVersions{Node: "i", Engine: "1.4.0-dev", ClickHouse: "26.3.1.1", Vector: "0.50.0", Roles: self.Roles, Seen: time.Now().UTC(), Via: "engine"}
	if _, err := cluster.WriteNodeVersions(st, engine); err != nil {
		t.Fatal(err)
	}
	recordRolledBack(st, self, UpgradeRecord{FromEngine: "1.3.0"}, since, log)
	if got := read(); got.Engine != "1.4.0-dev" || got.Via != "engine" {
		t.Errorf("the engine's own record was written over: %+v", got)
	}

	// The engine's record is from before the rollback (it has not
	// started yet): the rollback writes the version it put back.
	engine.Seen = since.Add(-time.Minute)
	engine.Engine = "1.4.1"
	if _, err := cluster.WriteNodeVersions(st, engine); err != nil {
		t.Fatal(err)
	}
	recordRolledBack(st, self, rec, since, log)
	if got := read(); got.Engine != "1.4.0-dev" || got.Via != "upgrade" || got.Vector != "0.50.0" {
		t.Errorf("after the rollback: %+v", got)
	}
}

// TestStaleVersionCount: three versions counted on a record that a
// rollback wrote seconds ago, before the node's engine reported, or on
// one long unrefreshed, say the count may be stale and to ask again
// (#361, item 5).
func TestStaleVersionCount(t *testing.T) {
	f := upgradeLab(t, "b")
	for _, n := range []string{"w", "a", "c"} {
		r := f.Versions[n]
		r.Engine = "1.4.1"
		f.Versions[n] = r
	}
	r := f.Versions["i"]
	r.Engine, r.Via, r.Seen = "1.3.0", "upgrade", f.Now.Add(-20*time.Second)
	f.Versions["i"] = r
	rep := clusterRefusals(f, "1.4.0", "1.4.2", true)
	msg := message(rep, "cluster versions")
	if status(rep, "cluster versions") != health.Fail || !strings.Contains(msg, "three versions") || !strings.Contains(msg, "the count may be stale: i's record (1.3.0) was written by its upgrade or rollback 20s ago") {
		t.Fatalf("versions: %q", msg)
	}
	for _, c := range rep {
		if c.Name == "cluster versions" && !strings.HasPrefix(c.Fix, "ask again in a minute") {
			t.Errorf("fix: %q", c.Fix)
		}
	}

	// The engine's own report, fresh: no doubt raised.
	r.Via = "engine"
	f.Versions["i"] = r
	if msg := message(clusterRefusals(f, "1.4.0", "1.4.2", true), "cluster versions"); strings.Contains(msg, "stale") {
		t.Errorf("an engine's fresh record called stale: %q", msg)
	}
	// A record nobody refreshed for an hour.
	r.Seen = f.Now.Add(-time.Hour)
	f.Versions["i"] = r
	if msg := message(clusterRefusals(f, "1.4.0", "1.4.2", true), "cluster versions"); !strings.Contains(msg, "i's record (1.3.0) is 1h0m0s old") {
		t.Errorf("an old record: %q", msg)
	}
	// The witness's records are written by its upgrade or its timer and
	// never by an engine: not doubted for that.
	if got := unconfirmedRecords(f.Loc, map[string]cluster.NodeVersions{"w": {Node: "w", Engine: "1.4.1", Via: "upgrade", Seen: f.Now}}, "b", f.Now); len(got) != 0 {
		t.Errorf("the witness doubted: %v", got)
	}
}
