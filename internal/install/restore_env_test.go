// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestProcessEnvName(t *testing.T) {
	for name, want := range map[string]bool{
		"LOGLINE_ADDR": true, "LOGLINE_UPDATE_CHECK": true, "HTTPS_PROXY": true, "no_proxy": true,
		"SSL_CERT_FILE": true, "TZ": true, "GOMEMLIMIT": true,
		"LD_PRELOAD": false, "LD_LIBRARY_PATH": false, "PATH": false, "GCONV_PATH": false,
		"BASH_ENV": false, "GODEBUG": false, "HOME": false, "logline_addr": false,
	} {
		if got := ProcessEnvName(name); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

func TestRestoredEnvProblems(t *testing.T) {
	env := strings.Join([]string{
		"# Written by `logline install`",
		"LOGLINE_ADDR=0.0.0.0:443",
		"LOGLINE_VECTOR_BINARY=/opt/logline/bin/vector",
		"#LD_PRELOAD=/tmp/off.so",
		"export LD_PRELOAD=/var/lib/logline/engine/x.so",
		"PATH=/var/lib/logline/engine/bin:/usr/bin",
		"LOGLINE_UPDATE_CHECK=off",
	}, "\n")
	got := restoredEnvProblems(env, "/opt/logline/bin/vector")
	if strings.Join(got, "|") != "LD_PRELOAD|PATH" {
		t.Errorf("problems: %q", got)
	}
	got = restoredEnvProblems("LOGLINE_VECTOR_BINARY=\"/var/lib/logline/engine/v\"\n", "/opt/logline/bin/vector")
	if len(got) != 1 || !strings.Contains(got[0], "/var/lib/logline/engine/v") {
		t.Errorf("another Vector: %q", got)
	}
}

// TestRestoreRefusesForeignEnv: a backup whose engine.env carries a line
// the installer never writes, which every command root runs would take
// into its environment, is refused before anything changes, unless root
// restores it with --allow-executable-config; an operator's own Logline
// setting restores as before.
func TestRestoreRefusesForeignEnv(t *testing.T) {
	_, p := rehearsalInstall(t)
	_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	orig, err := os.ReadFile(p.EngineEnv())
	if err != nil {
		t.Fatal(err)
	}
	backupWith := func(day int, extra string) string {
		t.Helper()
		writeFile(t, p.EngineEnv(), string(orig)+extra)
		r, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Now: func() time.Time { return time.Date(2026, 11, day, 2, 30, 0, 0, time.UTC) }})
		if err != nil {
			t.Fatal(err)
		}
		return r.Name
	}
	own := backupWith(3, "LOGLINE_UPDATE_CHECK=off\n")
	bad := backupWith(4, "LD_PRELOAD=/var/lib/logline/engine/x.so\n")
	writeFile(t, p.EngineEnv(), string(orig))
	before := treeSums(t, p.Etc())
	for _, dry := range []bool{true, false} {
		_, err := Restore(ctx, p, sys, RestoreOptions{Source: bad, DryRun: dry, ClickHouse: true, Client: client, Version: "test"})
		if err == nil || !strings.Contains(err.Error(), "LD_PRELOAD") || !strings.Contains(err.Error(), "--allow-executable-config") {
			t.Fatalf("dry run %v: %v", dry, err)
		}
	}
	if after := treeSums(t, p.Etc()); len(after) != len(before) {
		t.Errorf("the refused restore changed /etc/logline: %d entries, %d before", len(after), len(before))
	}
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: bad, DryRun: true, ClickHouse: true, Client: client, Version: "test", AllowExecutableConfig: true}); err != nil {
		t.Errorf("with --allow-executable-config: %v", err)
	}
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: own, ClickHouse: true, Client: client, Version: "test"}); err != nil {
		t.Fatalf("an operator's own setting: %v", err)
	}
	if env, _ := os.ReadFile(p.EngineEnv()); !strings.Contains(string(env), "LOGLINE_UPDATE_CHECK=off") {
		t.Error("the operator's own line did not come back with the restore")
	}
}
