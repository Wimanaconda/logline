// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnitFiles compares every unit the installer writes with its golden
// file in testdata/units (go test -run TestUnitFiles -update rewrites
// them), and checks the sandbox lines #414 relies on: the system call
// filter and socket families on the engine, Vector and ClickHouse, no
// writable and executable memory for the engine and Vector but not for
// ClickHouse, which compiles expressions, the engine's MemoryHigh, and
// the helper's read-only system with its capabilities.
func TestUnitFiles(t *testing.T) {
	p := Paths{Root: "/"}
	units := map[string]string{
		EngineUnit:     EngineUnitFile(p),
		VectorUnit:     VectorUnitFile(p),
		ClickHouseUnit: ClickHouseUnitFile(p),
		HelperUnit:     HelperUnitFile(p),
		BackupUnit:     BackupUnitFile(p, DefaultBackupKeep),
		BackupTimer:    BackupTimerFile(DefaultBackupTime),
		KeeperUnit:     KeeperUnitFile(p),
	}
	for name, body := range units {
		golden := filepath.Join("testdata", "units", name)
		if *updateGolden {
			if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%v (go test -run TestUnitFiles -update writes it)", err)
		}
		if strings.ReplaceAll(string(want), "\r\n", "\n") != body {
			t.Errorf("%s differs from %s; -update rewrites it, then read the diff", name, golden)
		}
	}
	has := func(unit, line string, want bool) {
		t.Helper()
		if got := strings.Contains(units[unit], "\n"+line+"\n"); got != want {
			t.Errorf("%s: %q present %v, want %v", unit, line, got, want)
		}
	}
	for _, u := range []string{EngineUnit, VectorUnit, ClickHouseUnit, HelperUnit} {
		has(u, "SystemCallFilter=@system-service", true)
		has(u, "SystemCallErrorNumber=EPERM", true)
		has(u, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", true)
	}
	has(EngineUnit, "MemoryDenyWriteExecute=true", true)
	has(VectorUnit, "MemoryDenyWriteExecute=true", true)
	has(HelperUnit, "MemoryDenyWriteExecute=true", true)
	has(ClickHouseUnit, "MemoryDenyWriteExecute=true", false)
	has(EngineUnit, "MemoryHigh="+EngineMemoryHigh, true)
	has(ClickHouseUnit, "MemoryHigh="+EngineMemoryHigh, false)
	has(HelperUnit, "ProtectSystem=full", true)
	has(HelperUnit, "ReadWritePaths=/etc/logline -/etc/systemd/system", true)
	has(HelperUnit, "CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_KILL CAP_SETUID CAP_SETGID CAP_NET_BIND_SERVICE", true)
}

// TestBackupTargetDropIn: a path target opens its directory to the
// nightly backup's sandbox; another kind, or none, removes the drop-in.
func TestBackupTargetDropIn(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	sys := &Sys{Log: &Log{Out: discard{}}, Rehearsal: true}
	if changed, err := writeBackupTargetDropIn(p, sys); err != nil || changed || exists(p.BackupTargetDropIn()) {
		t.Fatalf("no target: %v %v", changed, err)
	}
	writeFile(t, p.BackupTargetFile(), `{"type":"path","path":"/mnt/backups/log-01","clickhouse":true}`)
	if changed, err := writeBackupTargetDropIn(p, sys); err != nil || !changed {
		t.Fatalf("a path target: %v %v", changed, err)
	}
	if got := readFile(t, p.BackupTargetDropIn()); !strings.Contains(got, "\n[Service]\nReadWritePaths=-/mnt/backups/log-01\n") {
		t.Errorf("drop-in: %q", got)
	}
	if changed, err := writeBackupTargetDropIn(p, sys); err != nil || changed {
		t.Errorf("the same target again: %v %v", changed, err)
	}
	writeFile(t, p.BackupTargetFile(), `{"type":"s3","bucket":"b","clickhouse":true}`)
	if changed, err := writeBackupTargetDropIn(p, sys); err != nil || !changed || exists(p.BackupTargetDropIn()) {
		t.Errorf("an s3 target: %v %v", changed, err)
	}
}
