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

	"github.com/Wimanaconda/logline/internal/secrets"
)

// TestRestoreKeepingTheSystemConfig is the restore the root helper runs
// (F-417-6, D417-25): from an archive whose /etc/logline carries what an
// engine that made it could have put there (an engine.env line that
// would run a program as root), the events and the engine's state come
// back, and /etc/logline is byte for byte what it was before the
// restore, its later changes included; the output says so and gives the
// command for root. The full restore of the same archive is refused, as
// before (D417-15).
func TestRestoreKeepingTheSystemConfig(t *testing.T) {
	_, p := rehearsalInstall(t)
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one", "event two")
	var out bytes.Buffer
	sys := &Sys{Log: &Log{Out: io.MultiWriter(&out, testWriter{t})}, Rehearsal: true}
	ctx := context.Background()

	env := readFile(t, p.EngineEnv())
	writeFile(t, p.EngineEnv(), env+"LD_PRELOAD=/var/lib/logline/engine/evil.so\n")
	engineBefore := treeSums(t, p.EngineData())
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Actor: "tester", Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	// After the backup: root fixes engine.env and changes /etc/logline;
	// the engine's state and the events move on.
	writeFile(t, p.EngineEnv(), env)
	writeFile(t, filepath.Join(p.Etc(), "engine.local.env"), "LOGLINE_SEARCH_MAX_THREADS=3\n")
	etcBefore := treeSums(t, p.Etc())
	writeFile(t, filepath.Join(p.EngineData(), "users.json"), "[]\n")
	fake.tables["logline.events"] = []string{"later"}

	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Version: "test"}); err == nil || !strings.Contains(err.Error(), "LD_PRELOAD") {
		t.Fatalf("the full restore of an archive with LD_PRELOAD in engine.env: %v", err)
	}
	out.Reset()
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Version: "test", KeepSystemConfig: true, DryRun: true}); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if !strings.Contains(out.String(), "sudo logline restore --no-clickhouse "+res.Name) || strings.Contains(out.String(), "would write this version's") {
		t.Errorf("the dry run's words:\n%s", out.String())
	}
	out.Reset()
	m, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Version: "test", KeepSystemConfig: true})
	if err != nil {
		t.Fatalf("restore keeping the system configuration: %v", err)
	}
	if got := treeSums(t, p.Etc()); !sameSums(etcBefore, got, nil) {
		t.Fatalf("/etc/logline changed:\n%v\n%v", etcBefore, got)
	}
	if strings.Contains(readFile(t, p.EngineEnv()), "LD_PRELOAD") {
		t.Fatal("the archive's engine.env came back")
	}
	if got := treeSums(t, p.EngineData()); !sameSums(engineBefore, got, map[string]bool{"audit/audit.jsonl": true}) {
		t.Fatalf("the engine's state was not restored:\n%v\n%v", engineBefore, got)
	}
	if ev := strings.Join(fake.tables["logline.events"], "|"); ev != "event one|event two" {
		t.Fatalf("events: %s", ev)
	}
	for _, want := range []string{"the system configuration was left as it is", SystemConfigCommand(m.Name, false), "was left as it is: this host's configuration"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, out.String())
		}
	}
	if exists(p.Etc()+".restore") || exists(p.Etc()+".pre-restore") {
		t.Error("a staging copy of /etc/logline was made")
	}
	if audit := readFile(t, p.AuditFile()); !strings.Contains(audit, `"system_config":false`) {
		t.Errorf("the audit line does not say the system configuration was kept:\n%s", audit)
	}
}

// TestRestoreKeepingTheSystemConfigNeedsTheSameMasterKey: a backup taken
// under another master key is refused by the helper's restore before
// anything changes, naming the command for root; the full restore from
// the shell takes it and brings its key back.
func TestRestoreKeepingTheSystemConfigNeedsTheSameMasterKey(t *testing.T) {
	_, p := rehearsalInstall(t)
	_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	oldKey := readFile(t, p.MasterKey())
	if err := os.Chmod(p.MasterKey(), 0o600); err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.MasterKey(), secrets.Encode(secrets.Generate()))
	etcBefore, engineBefore := treeSums(t, p.Etc()), treeSums(t, p.EngineData())
	_, err = Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Version: "test", KeepSystemConfig: true})
	if err == nil || !strings.Contains(err.Error(), "another master key") || !strings.Contains(err.Error(), "sudo logline restore "+res.Name) {
		t.Fatalf("another master key: %v", err)
	}
	if !sameSums(etcBefore, treeSums(t, p.Etc()), nil) || !sameSums(engineBefore, treeSums(t, p.EngineData()), nil) {
		t.Fatal("the refused restore changed files")
	}
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Version: "test"}); err != nil {
		t.Fatalf("the full restore: %v", err)
	}
	if readFile(t, p.MasterKey()) != oldKey {
		t.Fatal("the full restore did not bring the backup's master key back")
	}
}

// TestRestoreChecksTheBackupsConfigurationBeforeTheSwap: the full
// restore reads the archive's install.json before anything changes, so
// one that does not read stops it with the files as they were, rather
// than a warning after the swap.
func TestRestoreChecksTheBackupsConfigurationBeforeTheSwap(t *testing.T) {
	_, p := rehearsalInstall(t)
	_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	good := readFile(t, p.State())
	writeFile(t, p.State(), "{not json")
	res, err := Backup(ctx, p, sys, BackupOptions{Client: client, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, p.State(), good)
	etcBefore, engineBefore := treeSums(t, p.Etc()), treeSums(t, p.EngineData())
	_, err = Restore(ctx, p, sys, RestoreOptions{Source: res.Name, Client: client, Version: "test"})
	if err == nil || !strings.Contains(err.Error(), "install.json does not read") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("an archive whose install.json does not read: %v", err)
	}
	if !sameSums(etcBefore, treeSums(t, p.Etc()), nil) || !sameSums(engineBefore, treeSums(t, p.EngineData()), map[string]bool{"audit/audit.jsonl": true}) {
		t.Fatal("the refused restore changed files")
	}
	// The refused restore took its pre-restore copy; the next one, in the
	// same second, would want the same name.
	dropPreRestore(t, p)
	// The same archive restores through the helper: its install.json is
	// never read there.
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, Client: client, Version: "test", KeepSystemConfig: true}); err != nil {
		t.Fatalf("keeping the system configuration: %v", err)
	}
	if readFile(t, p.State()) != good {
		t.Fatal("install.json changed")
	}
}

// dropPreRestore removes the pre-restore copies on the host.
func dropPreRestore(t *testing.T, p Paths) {
	t.Helper()
	list, err := filepath.Glob(filepath.Join(p.Backups(), PreRestorePrefix+"-*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
}
