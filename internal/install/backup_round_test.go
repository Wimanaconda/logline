// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
)

// TestBackupTargetDropInQuoting: a directory with a space or a quote
// mark is one quoted ReadWritePaths= entry and a % is doubled in the
// unit file (not on systemd-run's command line), the way systemd reads
// a value; the rules are 1.5.2's. One a unit cannot name removes the
// drop-in, is an error, and is refused by backup target set.
func TestBackupTargetDropInQuoting(t *testing.T) {
	for dir, want := range map[string]string{
		"/mnt/backups/log-01":      "-/mnt/backups/log-01",
		"/mnt/my backups":          `"-/mnt/my backups"`,
		"/mnt/a  b/c d":            `"-/mnt/a  b/c d"`,
		"/srv/bob's share":         `"-/srv/bob's share"`,
		"/srv/100%":                "-/srv/100%%",
		"/srv/50% off/x":           `"-/srv/50%% off/x"`,
		"/mnt/backups/./log-01/":   "-/mnt/backups/log-01",
		"/mnt/données":             "-/mnt/données",
		"/mnt/sauvegardes/journal": "-/mnt/sauvegardes/journal",
	} {
		got, err := readWritePathsEntry(dir, true)
		if err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", dir, got, err, want)
		}
	}
	if got, _ := readWritePathsEntry("/srv/50% off", false); got != `"-/srv/50% off"` {
		t.Errorf("for systemd-run: %q", got)
	}
	for _, dir := range []string{"relative/dir", `/mnt/say "hi"`, `/mnt/back\slash`, "/mnt/new\nline", "/mnt/tab\there", "/mnt/\xff"} {
		if got, err := readWritePathsEntry(dir, true); err == nil {
			t.Errorf("%q: %q was accepted", dir, got)
		}
	}
	// The sandbox's private directories are no target.
	for _, dir := range []string{"/tmp/backups", "/var/tmp", "/dev/shm/x", "/proc/1"} {
		if err := CheckBackupTargetPath(dir); err == nil || !strings.Contains(err.Error(), "private") {
			t.Errorf("%s: %v", dir, err)
		}
	}
	for _, dir := range []string{"/mnt/my backups", "/srv/tmp", "/home/backups", "/tmpfoo"} {
		if err := CheckBackupTargetPath(dir); err != nil {
			t.Errorf("%s: %v", dir, err)
		}
	}

	p := Paths{Root: t.TempDir()}
	sys := &Sys{Log: &Log{Out: discard{}}, Rehearsal: true}
	target := func(tg BackupTarget) {
		t.Helper()
		tg.ClickHouse = true
		data, err := json.Marshal(tg)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, p.BackupTargetFile(), string(data))
	}
	target(BackupTarget{Type: TargetPath, Path: "/mnt/my backups", MountPoint: true})
	if changed, err := writeBackupTargetDropIn(p, sys); err != nil || !changed {
		t.Fatalf("a path with a space: %v %v", changed, err)
	}
	got := readFile(t, p.BackupTargetDropIn())
	if !strings.Contains(got, "\n[Service]\nReadWritePaths=\"-/mnt/my backups\"\n") || !strings.Contains(got, "[Unit]\nAfter=remote-fs.target mnt-my\\x20backups.mount\n") {
		t.Errorf("drop-in: %q", got)
	}
	if why := BackupDropInCurrent(p); why != "" {
		t.Errorf("current: %s", why)
	}
	// Under a home directory, which ProtectHome hides: read-only there.
	target(BackupTarget{Type: TargetPath, Path: "/home/backups"})
	if _, err := writeBackupTargetDropIn(p, sys); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, p.BackupTargetDropIn()); !strings.Contains(got, "ProtectHome=read-only\n") || strings.Contains(got, ".mount") {
		t.Errorf("drop-in under /home: %q", got)
	}
	// A target set before that a unit cannot name: the drop-in goes,
	// and the error says why; doctor says so too.
	target(BackupTarget{Type: TargetPath, Path: `/mnt/say "hi"`})
	if changed, err := writeBackupTargetDropIn(p, sys); err == nil || !changed || exists(p.BackupTargetDropIn()) {
		t.Errorf("a path with a double quote: %v %v", changed, err)
	}
	if changed, err := writeBackupTargetDropIn(p, sys); err == nil || changed {
		t.Errorf("the same again: %v %v", changed, err)
	}
	if why := BackupDropInCurrent(p); why == "" {
		t.Error("doctor did not see the path a unit cannot name")
	}
	if _, err := (&BackupTarget{Type: TargetPath, Path: `/mnt/say "hi"`}).Check(p); err == nil || !strings.Contains(err.Error(), "nightly backup") {
		t.Errorf("set with a double quote: %v", err)
	}
	if _, err := (&BackupTarget{Type: TargetPath, Path: "/tmp/backups"}).Check(p); err == nil {
		t.Error("set under /tmp was accepted")
	}
	// none and clear remove the drop-in.
	target(BackupTarget{Type: TargetPath, Path: "/mnt/backups"})
	if err := ApplyBackupTargetDropIn(context.Background(), p, sys); err != nil || !exists(p.BackupTargetDropIn()) {
		t.Fatalf("set: %v", err)
	}
	if err := DeclineBackupTarget(p, sys); err != nil {
		t.Fatal(err)
	}
	if err := ApplyBackupTargetDropIn(context.Background(), p, sys); err != nil || exists(p.BackupTargetDropIn()) {
		t.Errorf("none: %v, drop-in left %v", err, exists(p.BackupTargetDropIn()))
	}
	target(BackupTarget{Type: TargetPath, Path: "/mnt/backups"})
	if err := ApplyBackupTargetDropIn(context.Background(), p, sys); err != nil || !exists(p.BackupTargetDropIn()) {
		t.Fatalf("set again: %v", err)
	}
	if err := RemoveBackupTarget(p); err != nil {
		t.Fatal(err)
	}
	if err := ApplyBackupTargetDropIn(context.Background(), p, sys); err != nil || exists(p.BackupTargetDropIn()) {
		t.Errorf("clear: %v, drop-in left %v", err, exists(p.BackupTargetDropIn()))
	}
}

// TestBackupSandboxProps: the check's transient unit gets the nightly
// unit's sandbox (not how it starts, what it runs, its priority or its
// accounting) and the drop-in the target would get, in systemd-run's
// form; the command runs the installed binary with the arguments after
// "--".
func TestBackupSandboxProps(t *testing.T) {
	p := Paths{Root: "/"}
	props := backupSandboxProps(p, &BackupTarget{Type: TargetPath, Path: "/srv/50% off", MountPoint: true})
	joined := "\n" + strings.Join(props, "\n") + "\n"
	for _, want := range []string{"ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true", "ReadWritePaths=/var/lib/logline", "UMask=0077",
		"Environment=" + BackupSandboxEnv + "=1", "NoNewPrivileges=true", `ReadWritePaths="-/srv/50% off"`} {
		if !strings.Contains(joined, "\n"+want+"\n") {
			t.Errorf("missing %s in %q", want, props)
		}
	}
	for _, not := range []string{"ExecStart=", "Type=", "Nice=", "IOSchedulingClass=", "CPUAccounting=", "After=", "%%"} {
		if strings.Contains(joined, not) {
			t.Errorf("%s in %q", not, props)
		}
	}
	// No target, or one not on this host: the unit's sandbox alone.
	for _, tg := range []*BackupTarget{nil, {Type: TargetS3, Bucket: "b"}} {
		if got := backupSandboxProps(p, tg); strings.Contains(strings.Join(got, "\n"), "-/") {
			t.Errorf("%+v: %q", tg, got)
		}
	}
	cmd := sandboxCommand(p, &BackupTarget{Type: TargetPath, Path: "/mnt/my backups"}, "backup", "target", "test", "--here", "--json")
	line := strings.Join(cmd, " ")
	if !strings.HasPrefix(line, "--wait --pipe --collect --quiet --unit logline-backup-check-") ||
		!strings.HasSuffix(line, "-- /usr/local/bin/logline backup target test --here --json") ||
		!strings.Contains(line, `--property=ReadWritePaths="-/mnt/my backups"`) {
		t.Errorf("command: %q", cmd)
	}
	if got := MountUnitName("/mnt/my backups"); got != `mnt-my\x20backups.mount` {
		t.Errorf("mount unit: %s", got)
	}
	if got := MountUnitName("/srv/.hidden/a-b"); got != `srv-.hidden-a\x2db.mount` {
		t.Errorf("mount unit: %s", got)
	}
	if got := MountUnitName("/.snap"); got != `\x2esnap.mount` {
		t.Errorf("mount unit: %s", got)
	}
}

// TestBackupAccessCheck: "backup target access" reports the last check
// recorded for the target set now: nothing yet, a failure with its
// reason (a warning, which the built-in alert follows), or the probe
// that worked with the space there; a path the sandbox cannot use, or a
// drop-in that does not match, is a warning whatever the record says.
func TestBackupAccessCheck(t *testing.T) {
	_, p := rehearsalInstall(t)
	sys := &Sys{Log: &Log{Out: discard{}}, Rehearsal: true}
	dir := filepath.Join(t.TempDir(), "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	access := func() *health.Check {
		c := &checker{p: p, sys: sys}
		c.backupAccess(context.Background(), now)
		for _, x := range c.r {
			if x.Name == "backup target access" {
				return &x
			}
		}
		return nil
	}
	if ck := access(); ck != nil {
		t.Errorf("no target: %+v", ck)
	}
	tg := BackupTarget{Type: TargetPath, Path: dir, ClickHouse: true}
	if err := WriteBackupTarget(p, sys, tg, MasterKey(p)); err != nil {
		t.Fatal(err)
	}
	if err := ApplyBackupTargetDropIn(context.Background(), p, sys); err != nil {
		t.Fatal(err)
	}
	if ck := access(); ck == nil || ck.Status != health.OK || !strings.Contains(ck.Message, "not checked") {
		t.Errorf("not checked yet: %+v", ck)
	}
	if err := WriteBackupCheck(p, sys, BackupCheck{Time: now.Add(-2 * time.Hour), Kind: TargetPath, Location: dir, Error: "in the nightly backup's sandbox: read-only file system", Sandboxed: true, Via: "engine"}); err != nil {
		t.Fatal(err)
	}
	if ck := access(); ck == nil || ck.Status != health.Warn || !strings.Contains(ck.Message, "read-only file system") || !strings.Contains(ck.Message, "2h00m ago") {
		t.Errorf("failed: %+v", ck)
	}
	if err := WriteBackupCheck(p, sys, BackupCheck{Time: now.Add(-time.Hour), Kind: TargetPath, Location: dir, OK: true, Sandboxed: true, Via: "cli", Free: 3 << 30, Total: 10 << 30}); err != nil {
		t.Fatal(err)
	}
	if ck := access(); ck == nil || ck.Status != health.OK || !strings.Contains(ck.Message, "sandbox wrote") || !strings.Contains(ck.Message, "free of") {
		t.Errorf("worked: %+v", ck)
	}
	// A record of another target is not this one's.
	if err := WriteBackupCheck(p, sys, BackupCheck{Kind: TargetPath, Location: "/elsewhere", Error: "boom"}); err != nil {
		t.Fatal(err)
	}
	if ck := access(); ck == nil || ck.Status != health.OK {
		t.Errorf("another target's record: %+v", ck)
	}
	// The drop-in gone: a warning even with a good record.
	os.Remove(p.BackupTargetDropIn())
	if ck := access(); ck == nil || ck.Status != health.Warn || !strings.Contains(ck.Message, "missing") {
		t.Errorf("no drop-in: %+v", ck)
	}
}

// TestProbeHere: the probe where the process runs, with the file
// system's space for a directory; a directory that went away says the
// share is probably not mounted, naming its mount unit.
func TestProbeHere(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "share")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tg := &BackupTarget{Type: TargetPath, Path: dir}
	if res := ProbeHere(context.Background(), tg); !res.OK {
		t.Fatalf("probe: %+v", res)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("the probe left %v", entries)
	}
	tg.MountPoint = true
	os.Remove(dir)
	if res := ProbeHere(context.Background(), tg); res.OK || !strings.Contains(res.Error, "not mounted") {
		t.Errorf("gone: %+v", res)
	}
	// A read-only file system's error says how to check it.
	err := readOnlyTarget("/mnt/x", &os.PathError{Op: "open", Path: "/mnt/x/a", Err: errReadOnlyFS})
	if !errors.Is(err, errReadOnlyFS) || !strings.Contains(err.Error(), "/mnt/x") {
		t.Errorf("read-only: %v", err)
	}
}

// TestBackupSchedule: the timer names the chosen time, install.json
// keeps it for the next install, a bad time is refused, and the next
// window is tonight or tomorrow.
func TestBackupSchedule(t *testing.T) {
	_, p := rehearsalInstall(t)
	sys := &Sys{Log: &Log{Out: discard{}}, Rehearsal: true}
	if got := UnitBackupSchedule(p); got != DefaultBackupTime {
		t.Errorf("installed: %q", got)
	}
	for _, bad := range []string{"24:00", "2:30", "02:60", "02:30:00", "noon", ""} {
		if err := SetBackupSchedule(context.Background(), p, sys, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := SetBackupSchedule(context.Background(), p, sys, "23:15"); err != nil {
		t.Fatal(err)
	}
	if got := UnitBackupSchedule(p); got != "23:15" {
		t.Errorf("after the change: %q", got)
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil || st.BackupAt != "23:15" {
		t.Errorf("install.json: %q %v", st.BackupAt, err)
	}
	again := New(Options{Root: p.Root, Yes: true, Out: testWriter{t}, Profile: "small"}, "test")
	if err := again.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := UnitBackupSchedule(p); got != "23:15" {
		t.Errorf("after a re-run of the installer: %q", got)
	}
	now := time.Date(2026, 11, 20, 22, 0, 0, 0, time.Local)
	from, to := NextBackupWindow("23:15", now)
	if from.Day() != 20 || from.Hour() != 23 || to.Sub(from) != BackupTimerDelay {
		t.Errorf("tonight: %v %v", from, to)
	}
	if from, _ := NextBackupWindow("02:30", now); from.Day() != 21 || from.Hour() != 2 {
		t.Errorf("tomorrow: %v", from)
	}
}

// TestBackupStatusLastOutcomes: the status carries the last backup that
// worked and the last failure (a copy that did not reach the target is
// one) whatever ran last.
func TestBackupStatusLastOutcomes(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	if err := os.MkdirAll(p.Data(), 0o700); err != nil {
		t.Fatal(err)
	}
	sys := &Sys{Log: &Log{Out: discard{}}, Rehearsal: true}
	t0 := time.Date(2026, 11, 18, 2, 30, 0, 0, time.UTC)
	write := func(st BackupStatus) BackupStatus {
		t.Helper()
		if err := writeBackupStatus(p, sys, st); err != nil {
			t.Fatal(err)
		}
		got, err := ReadBackupStatus(p)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	got := write(BackupStatus{Time: t0, OK: true, Name: "logline-a", ClickHouse: true})
	if got.LastOKName != "logline-a" || !got.LastFailure.IsZero() {
		t.Errorf("first: %+v", got)
	}
	got = write(BackupStatus{Time: t0.Add(24 * time.Hour), OK: false, Error: "ClickHouse: down"})
	if got.LastOKName != "logline-a" || got.LastFailureError != "ClickHouse: down" {
		t.Errorf("a failure: %+v", got)
	}
	got = write(BackupStatus{Time: t0.Add(48 * time.Hour), OK: true, Name: "logline-c", Copy: "/mnt/b", CopyError: "read-only file system"})
	if got.LastOKName != "logline-c" || !strings.Contains(got.LastFailureError, "the copy to /mnt/b failed: read-only file system") {
		t.Errorf("a failed copy: %+v", got)
	}
	got = write(BackupStatus{Time: t0.Add(72 * time.Hour), OK: true, Name: "logline-d"})
	if got.LastOKName != "logline-d" || !got.LastFailure.Equal(t0.Add(48*time.Hour)) {
		t.Errorf("then one that worked: %+v", got)
	}
}

// TestVerifyBackup: a backup on the host verifies, the outcome is kept
// for the page, and a damaged archive does not verify.
func TestVerifyBackup(t *testing.T) {
	_, p := rehearsalInstall(t)
	sys := &Sys{Log: &Log{Out: discard{}}, Rehearsal: true}
	res, err := Backup(context.Background(), p, sys, BackupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(p, sys, res.Name); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := RecordVerification(p, sys, res.Name, "", nil); err != nil {
		t.Fatal(err)
	}
	if v := ReadBackupVerifications(p); !v.Host[res.Name].OK || len(v.Target) != 0 {
		t.Errorf("record: %+v", v)
	}
	if _, err := VerifyBackup(p, sys, "../etc/passwd"); err == nil {
		t.Error("a name that is not a backup's was taken")
	}
	data, _ := os.ReadFile(res.Archive)
	data[len(data)/2] ^= 0xff
	if err := os.WriteFile(res.Archive, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = VerifyBackup(p, sys, res.Name)
	if err == nil {
		t.Fatal("a damaged archive verified")
	}
	if err := RecordVerification(p, sys, res.Name, "", err); err != nil {
		t.Fatal(err)
	}
	if v := ReadBackupVerifications(p); v.Host[res.Name].OK || v.Host[res.Name].Error == "" {
		t.Errorf("record of the failure: %+v", v)
	}
}

// TestVerifyRemoteBackup, for each kind of target: the copy reads back
// completely, the archive and every object of the ClickHouse part, and
// an object changed at the target is caught.
func TestVerifyRemoteBackup(t *testing.T) {
	for kind, make := range fixtures(t) {
		t.Run(kind, func(t *testing.T) {
			_, p := rehearsalInstall(t)
			fx := make()
			_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one", "event two")
			sys := &Sys{Log: &Log{Out: discard{}}, Rehearsal: true}
			if err := WriteBackupTarget(p, sys, fx.target, MasterKey(p)); err != nil {
				t.Fatal(err)
			}
			tg, err := ReadBackupTarget(p, MasterKey(p))
			if err != nil {
				t.Fatal(err)
			}
			res, err := Backup(context.Background(), p, sys, BackupOptions{ClickHouse: true, Client: client, Target: tg})
			if err != nil || res.Copy == nil || res.Copy.Error != "" {
				t.Fatalf("backup: %v %+v", err, res.Copy)
			}
			if _, err := VerifyRemoteBackup(context.Background(), sys.Log, tg, res.Name); err != nil {
				t.Fatalf("verify: %v", err)
			}
			key := res.Name + "/clickhouse/data/logline/events/rows.json"
			fx.tamper(key, []byte("not the rows"))
			if _, err := VerifyRemoteBackup(context.Background(), sys.Log, tg, res.Name); err == nil || !strings.Contains(err.Error(), "rows.json") {
				t.Errorf("a changed object: %v", err)
			}
		})
	}
}
