// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/s3/s3test"
	"github.com/Wimanaconda/logline/internal/sftp/sftptest"
)

// targetFixture is one kind of backup target under test, with the hooks
// the test needs to look at and disturb what the target holds.
type targetFixture struct {
	target   BackupTarget
	location string
	sealed   string          // a JSON field that must be sealed on disk, "" when the kind has no secret
	secret   string          // the clear value that must not appear on disk
	keys     func() []string // every stored object, relative to the root, sorted
	object   func(string) []byte
	tamper   func(string, []byte)
	refuse   func(bool)
	refused  string // a substring of the copy's error while refused
	missing  string // a substring of the error for an object the target lacks
	badInput BackupTarget
}

func fixtures(t *testing.T) map[string]func() targetFixture {
	return map[string]func() targetFixture{
		TargetS3: func() targetFixture {
			store := s3test.New(t, "AKTEST", "secret-for-the-test", "eu-central-1", "logline-backups")
			rel := func(k string) string { return strings.TrimPrefix(k, "hosts/one/") }
			return targetFixture{
				target:   BackupTarget{Type: TargetS3, Endpoint: store.URL, Region: store.Region, Bucket: store.Bucket, Prefix: "/hosts/one/", AccessKey: store.AccessKey, SecretKey: store.SecretKey, ClickHouse: true},
				location: "s3://logline-backups/hosts/one",
				sealed:   `"secret_key": "enc:v1:`,
				secret:   store.SecretKey,
				keys: func() []string {
					var out []string
					for _, k := range store.Keys() {
						out = append(out, rel(k))
					}
					return out
				},
				object: func(k string) []byte { return store.Objects()["hosts/one/"+k] },
				tamper: func(k string, data []byte) { store.Put("hosts/one/"+k, data) },
				refuse: func(on bool) {
					if on {
						store.Refuse = "AccessDenied"
					} else {
						store.Refuse = ""
					}
				},
				refused:  "AccessDenied",
				missing:  "NoSuchKey",
				badInput: BackupTarget{Type: TargetS3, Bucket: "B"},
			}
		},
		TargetPath: func() targetFixture {
			dir := filepath.Join(t.TempDir(), "mnt", "backups")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			keys := func() []string {
				var out []string
				filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
					if err == nil && d.Type().IsRegular() {
						r, _ := filepath.Rel(dir, p)
						out = append(out, filepath.ToSlash(r))
					}
					return nil
				})
				sort.Strings(out)
				return out
			}
			return targetFixture{
				target:   BackupTarget{Type: TargetPath, Path: dir, ClickHouse: true},
				location: dir,
				keys:     keys,
				object: func(k string) []byte {
					data, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(k)))
					return data
				},
				tamper: func(k string, data []byte) { os.WriteFile(filepath.Join(dir, filepath.FromSlash(k)), data, 0o600) },
				refuse: func(on bool) {
					// The share goes away: the directory is renamed off.
					if on {
						os.Rename(dir, dir+".unmounted")
					} else {
						os.Rename(dir+".unmounted", dir)
					}
				},
				refused:  "is the share mounted",
				missing:  "not found",
				badInput: BackupTarget{Type: TargetPath, Path: "relative/dir"},
			}
		},
		TargetSFTP: func() targetFixture {
			srv := sftptest.New(t, "backup", "pw-for-the-test", nil)
			cfg := srv.Config()
			const root = "/srv/backups/hosts/one"
			keys := func() []string {
				var out []string
				for _, p := range srv.Paths() {
					if rel, ok := strings.CutPrefix(p, root+"/"); ok {
						out = append(out, rel)
					}
				}
				return out
			}
			return targetFixture{
				target:   BackupTarget{Type: TargetSFTP, Host: cfg.Host, Port: cfg.Port, User: cfg.User, Password: cfg.Password, HostKey: cfg.HostKey, Path: root, ClickHouse: true},
				location: "sftp://backup@" + cfg.Addr() + root,
				sealed:   `"password": "enc:v1:`,
				secret:   cfg.Password,
				keys:     keys,
				object:   func(k string) []byte { return srv.Files()[root+"/"+k] },
				tamper:   func(k string, data []byte) { srv.Put(root+"/"+k, data) },
				refuse:   srv.SetRefuse,
				refused:  "permission denied",
				missing:  "not found",
				badInput: BackupTarget{Type: TargetSFTP, Host: cfg.Host, User: "backup", Path: root},
			}
		},
	}
}

// TestBackupCopy, for each kind of target: a bad target is not stored
// and a good one is, with its secret sealed; a backup is copied (the
// archive and every file of the ClickHouse part), retention removes the
// copies it prunes, the target lists, a backup gone from the host comes
// back from the target and restores, a damaged copy is caught on the
// way back, and a target that refuses leaves the backup on the host
// standing with the error recorded for doctor.
func TestBackupCopy(t *testing.T) {
	for kind, make := range fixtures(t) {
		t.Run(kind, func(t *testing.T) {
			_, p := rehearsalInstall(t)
			runBackupCopy(t, p, make())
		})
	}
}

func runBackupCopy(t *testing.T, p Paths, fx targetFixture) {
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one", "event two")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	key := MasterKey(p)
	ctx := context.Background()

	// The target file: secrets are sealed on disk and opened on read.
	if err := WriteBackupTarget(p, sys, fx.badInput, key); err == nil {
		t.Error("a bad target was stored")
	}
	if err := WriteBackupTarget(p, sys, fx.target, key); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p.BackupTargetFile())
	if key != nil && fx.sealed != "" && (!strings.Contains(string(raw), fx.sealed) || strings.Contains(string(raw), fx.secret)) {
		t.Errorf("the secret is not sealed on disk: %s", raw)
	}
	got, err := ReadBackupTarget(p, key)
	if err != nil || got == nil || got.Location() != fx.location {
		t.Fatalf("read back: %+v %v", got, err)
	}
	if got.Type == TargetS3 && (got.SecretKey != fx.secret || got.Prefix != "hosts/one") {
		t.Fatalf("read back: %+v", got)
	}
	if got.Type == TargetSFTP && got.Password != fx.secret {
		t.Fatalf("read back: %+v", got)
	}
	if err := got.Probe(ctx); err != nil {
		t.Errorf("probe: %v", err)
	}
	if len(fx.keys()) != 0 {
		t.Errorf("the probe left %v", fx.keys())
	}

	// A backup is copied: the archive and the two files of the part.
	base := time.Date(2026, 11, 1, 2, 30, 0, 0, time.UTC)
	at := func(d int) func() time.Time {
		return func() time.Time { return base.Add(time.Duration(d) * 24 * time.Hour) }
	}
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 2, Now: at(0)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Copy == nil || res.Copy.Error != "" || res.Copy.Objects != 3 || res.Copy.Location != fx.location {
		t.Fatalf("copy: %+v", res.Copy)
	}
	want := []string{res.Name + "/clickhouse/.backup", res.Name + "/clickhouse/data/logline/events/rows.json", res.Name + ".tar.gz"}
	sort.Strings(want)
	if strings.Join(fx.keys(), ",") != strings.Join(want, ",") {
		t.Errorf("stored %v, want %v", fx.keys(), want)
	}
	if data, _ := os.ReadFile(res.Archive); string(data) != string(fx.object(res.Name+".tar.gz")) {
		t.Error("the archive at the target differs from the one on the host")
	}
	st, _ := ReadBackupStatus(p)
	if !st.OK || !st.Copied || st.Copy != res.Copy.Location || st.CopyError != "" {
		t.Errorf("status: %+v", st)
	}
	audit, _ := os.ReadFile(p.AuditFile())
	if !strings.Contains(string(audit), `"copied":true`) || !strings.Contains(string(audit), `"copy_objects":3`) {
		t.Errorf("audit: %s", audit)
	}
	backupCheck := func(now time.Time) health.Check {
		c := &checker{p: p, sys: sys}
		c.backup(now)
		for _, x := range c.r {
			if x.Name == "backup" {
				return x
			}
		}
		t.Fatalf("no backup check in %+v", c.r)
		return health.Check{}
	}
	if ck := backupCheck(base.Add(time.Hour)); ck.Status != health.OK || !strings.Contains(ck.Message, "copied to "+fx.location) {
		t.Errorf("doctor: %+v", ck)
	}

	// Two more complete copies with keep 2. The target keeps two; the
	// host, once the copy worked, keeps the current chain alone, so the
	// first backup goes from the host after the second and from the
	// target after the third.
	second, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 2, Full: true, Now: at(1)})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Pruned) != 1 || second.Pruned[0] != res.Name {
		t.Fatalf("pruned %v on the host after the second", second.Pruned)
	}
	if len(fx.object(res.Name+".tar.gz")) == 0 {
		t.Fatal("the target lost the first backup while it still keeps two")
	}
	third, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 2, Full: true, Now: at(2)})
	if err != nil {
		t.Fatal(err)
	}
	if len(third.Pruned) != 1 || third.Pruned[0] != second.Name {
		t.Fatalf("pruned %v on the host after the third", third.Pruned)
	}
	for _, k := range fx.keys() {
		if strings.Contains(k, res.Name) {
			t.Errorf("the pruned backup's copy %s is still there", k)
		}
	}
	if !exists(third.Archive) || exists(second.Archive) {
		t.Fatal("the host does not hold the newest backup alone")
	}
	list, err := ListRemoteBackups(ctx, got)
	if err != nil || len(list) != 2 || list[0].Name != third.Name || list[1].Name != second.Name || !list[0].ClickHouse || list[0].PartFiles != 2 || list[0].Size != third.Size {
		t.Errorf("remote list: %+v %v", list, err)
	}

	// The host loses the third backup; it comes back from the target,
	// byte for byte, and restores.
	sums := treeSums(t, filepath.Join(p.ClickHouseBackups(), third.Name))
	os.Remove(third.Archive)
	os.RemoveAll(filepath.Join(p.ClickHouseBackups(), third.Name))
	archive, err := FetchRemoteBackup(ctx, p, sys, got, third.Name)
	if err != nil || archive != third.Archive {
		t.Fatalf("fetch: %s %v", archive, err)
	}
	if back := treeSums(t, filepath.Join(p.ClickHouseBackups(), third.Name)); len(back) != len(sums) {
		t.Errorf("fetched part: %v, want %v", back, sums)
	} else {
		for k, v := range sums {
			if back[k] != v {
				t.Errorf("fetched %s differs", k)
			}
		}
	}
	if _, err := FetchRemoteBackup(ctx, p, sys, got, "nope"); err == nil || !strings.Contains(err.Error(), "not a backup name") {
		t.Errorf("bad name: %v", err)
	}
	if _, err := FetchRemoteBackup(ctx, p, sys, got, "logline-20200101T000000Z"); err == nil || !strings.Contains(err.Error(), fx.missing) {
		t.Errorf("missing at the target: %v", err)
	}
	fake.tables["logline.events"] = nil
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: third.Name, FromRemote: true, Target: got, ClickHouse: true, Client: client, Actor: "test"}); err != nil {
		t.Fatalf("restore from remote: %v", err)
	}
	if rows := fake.tables["logline.events"]; len(rows) != 2 {
		t.Errorf("events after the restore: %v", rows)
	}

	// A damaged copy is caught on the way back.
	os.Remove(third.Archive)
	os.RemoveAll(filepath.Join(p.ClickHouseBackups(), third.Name))
	fx.tamper(third.Name+"/clickhouse/.backup", []byte("<tampered/>"))
	if _, err := FetchRemoteBackup(ctx, p, sys, got, third.Name); err == nil || !strings.Contains(err.Error(), "checksum does not match") {
		t.Errorf("tampered part: %v", err)
	}
	if exists(filepath.Join(p.ClickHouseBackups(), third.Name)) {
		t.Error("a part that did not verify was left on the disk")
	}

	// The copy of an increment is its own files; fetching it brings the
	// chain it rests on, and the restore has all three rows.
	fx.tamper(third.Name+"/clickhouse/.backup", fx.object(second.Name+"/clickhouse/.backup")) // the same bytes: the tamper undone
	if _, err := FetchRemoteBackup(ctx, p, sys, got, third.Name); err != nil {
		t.Fatalf("fetch after the tamper was undone: %v", err)
	}
	fake.tables["logline.events"] = append(fake.tables["logline.events"], "event three")
	fourth, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 2, Now: at(3)})
	if err != nil {
		t.Fatal(err)
	}
	if fourth.Base != third.Name || fourth.Copy == nil || fourth.Copy.Error != "" || fourth.Copy.Objects != 3 {
		t.Fatalf("increment: base %q copy %+v", fourth.Base, fourth.Copy)
	}
	if len(fourth.Pruned) != 0 {
		t.Fatalf("pruned %v, the chain the newest backup rests on", fourth.Pruned)
	}
	list, err = ListRemoteBackups(ctx, got)
	if err != nil || len(list) != 2 || list[0].Name != fourth.Name || list[1].Name != third.Name {
		t.Errorf("remote list: %+v %v", list, err)
	}
	// Retention at the target keeps the chain too: with keep 1 the
	// fifth stays with the third and fourth it rests on.
	fifth, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 1, Now: at(4)})
	if err != nil {
		t.Fatal(err)
	}
	if fifth.Base != fourth.Name || len(fifth.Pruned) != 0 {
		t.Fatalf("fifth: base %q pruned %v", fifth.Base, fifth.Pruned)
	}
	list, err = ListRemoteBackups(ctx, got)
	if err != nil || len(list) != 3 {
		t.Errorf("remote list after keep 1: %+v %v", list, err)
	}
	os.Remove(fifth.Archive)
	os.RemoveAll(filepath.Join(p.ClickHouseBackups(), fifth.Name))
	removeRemote(ctx, sys.Log, mustOpen(t, got), got, fifth.Name)
	for _, n := range []string{third.Name, fourth.Name} {
		os.Remove(filepath.Join(p.Backups(), n+".tar.gz"))
		os.RemoveAll(filepath.Join(p.ClickHouseBackups(), n))
	}
	fake.tables["logline.events"] = nil
	for _, n := range listArchives(p.Backups(), PreRestorePrefix, false) {
		os.Remove(filepath.Join(p.Backups(), n+".tar.gz")) // the earlier restore's, named to the second
	}
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: fourth.Name, FromRemote: true, Target: got, ClickHouse: true, Client: client, Actor: "test"}); err != nil {
		t.Fatalf("restore an increment from remote: %v", err)
	}
	if rows := fake.tables["logline.events"]; len(rows) != 3 {
		t.Errorf("events after the chain restore: %v", rows)
	}
	for _, n := range []string{third.Name, fourth.Name} {
		if !exists(filepath.Join(p.Backups(), n+".tar.gz")) || !exists(filepath.Join(p.ClickHouseBackups(), n)) {
			t.Errorf("%s was not fetched with the chain", n)
		}
	}

	// --local-only skips the copy and says so; a target that refuses
	// leaves the backup on the host standing, with the error recorded for
	// doctor, and the host then keeps the count, not just the chain.
	local, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, LocalOnly: true, Now: at(5)})
	if err != nil || local.Copy == nil || !local.Copy.Skipped {
		t.Errorf("local only: %+v %v", local.Copy, err)
	}
	fx.refuse(true)
	failed, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 2, Full: true, Now: at(6)})
	if err != nil || failed.Copy == nil || !strings.Contains(failed.Copy.Error, fx.refused) || !exists(failed.Archive) {
		t.Fatalf("refused copy: %+v %v", failed.Copy, err)
	}
	// Keep 2 holds this complete copy and the --local-only increment,
	// whose chain (third, fourth) stays with it: four, where the
	// current-chain rule after a working copy would have left one.
	if n := len(listArchives(p.Backups(), BackupPrefix, false)); n != 4 || len(failed.Pruned) != 0 {
		t.Errorf("%d backups on the host after a refused copy with keep 2, pruned %v", n, failed.Pruned)
	}
	fx.refuse(false)
	st, _ = ReadBackupStatus(p)
	if !st.OK || st.Copied || !strings.Contains(st.CopyError, fx.refused) {
		t.Errorf("status after the refused copy: %+v", st)
	}
	if ck := backupCheck(base.Add(6*24*time.Hour + time.Hour)); ck.Status != health.Warn || !strings.Contains(ck.Message, "copy to "+fx.location+" failed") {
		t.Errorf("doctor after the refused copy: %+v", ck)
	}
	if ck := targetCheck(t, p, sys); ck.Status != health.OK || !strings.Contains(ck.Message, "copied to "+fx.location) {
		t.Errorf("doctor's target check: %+v", ck)
	}
	// The next night's increment rests on the backup whose copy failed:
	// that one is copied first, so the chain at the target is whole.
	repair, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 2, Now: at(7)})
	if err != nil || repair.Base != failed.Name || repair.Copy == nil || repair.Copy.Error != "" || repair.Copy.Objects != 6 {
		t.Fatalf("the copy after a failed night: base %q copy %+v %v", repair.Base, repair.Copy, err)
	}
	if len(fx.object(failed.Name+".tar.gz")) == 0 || len(fx.object(failed.Name+"/clickhouse/.backup")) == 0 {
		t.Error("the backup whose copy failed was not copied with the increment resting on it")
	}
	// The Health page's index: every backup on the host with its chain,
	// and copied set for the two the last night put at the target.
	idx, err := ReadBackupIndex(p)
	if err != nil || idx.Target != fx.target.Type || idx.Location != fx.location {
		t.Fatalf("index: %+v %v", idx, err)
	}
	byName := map[string]BackupIndexEntry{}
	for _, e := range idx.Backups {
		byName[e.Name] = e
	}
	if e := byName[repair.Name]; !e.Copied || !e.ClickHouse || e.Base != failed.Name || strings.Join(e.Chain, ",") != failed.Name {
		t.Errorf("index entry for the repair night: %+v", e)
	}
	if e := byName[failed.Name]; !e.Copied || e.Base != "" {
		t.Errorf("index entry for the failed night: %+v", e)
	}
	if e := byName[local.Name]; e.Copied {
		t.Errorf("a --local-only backup is marked copied: %+v", e)
	}
	if err := RemoveBackupTarget(p); err != nil {
		t.Error(err)
	}
	if got, err := ReadBackupTarget(p, key); err != nil || got != nil {
		t.Errorf("after clearing: %+v %v", got, err)
	}
}

// mustOpen opens the target's store for a test's own housekeeping.
func mustOpen(t *testing.T, target *BackupTarget) store {
	t.Helper()
	s, err := target.open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// targetCheck runs doctor's backup target check.
func targetCheck(t *testing.T, p Paths, sys *Sys) health.Check {
	t.Helper()
	c := &checker{p: p, sys: sys}
	c.backupTarget()
	for _, x := range c.r {
		if x.Name == "backup target" {
			return x
		}
	}
	t.Fatalf("no backup target check in %+v", c.r)
	return health.Check{}
}

// TestBackupTargetChoice: doctor warns while backups stay on the host
// alone, and stops once a target is set or the choice is recorded.
func TestBackupTargetChoice(t *testing.T) {
	_, p := rehearsalInstall(t)
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	if ck := targetCheck(t, p, sys); ck.Status != health.Warn || !strings.Contains(ck.Message, "this host alone") || !strings.Contains(ck.Fix, "backup target none") {
		t.Fatalf("no target: %+v", ck)
	}
	if err := DeclineBackupTarget(p, sys); err != nil {
		t.Fatal(err)
	}
	if ck := targetCheck(t, p, sys); ck.Status != health.OK || !strings.Contains(ck.Message, "as chosen") {
		t.Fatalf("declined: %+v", ck)
	}
	if got, err := ReadBackupTarget(p, nil); err != nil || got != nil {
		t.Fatalf("a declined target reads as %+v %v", got, err)
	}
	if kind, _, err := BackupTargetSummary(p); kind != TargetNone || err != nil {
		t.Fatalf("summary: %q %v", kind, err)
	}
	dir := t.TempDir()
	if err := WriteBackupTarget(p, sys, BackupTarget{Type: TargetPath, Path: dir, ClickHouse: true}, nil); err != nil {
		t.Fatal(err)
	}
	if ck := targetCheck(t, p, sys); ck.Status != health.OK || !strings.Contains(ck.Message, dir) {
		t.Fatalf("set: %+v", ck)
	}
	if kind, loc, _ := BackupTargetSummary(p); kind != TargetPath || loc != dir {
		t.Fatalf("summary: %q %q", kind, loc)
	}
	if err := RemoveBackupTarget(p); err != nil {
		t.Fatal(err)
	}
	if ck := targetCheck(t, p, sys); ck.Status != health.Warn {
		t.Fatalf("cleared: %+v", ck)
	}
	// The index records the target's state for the page.
	if err := WriteBackupIndex(p, sys); err != nil {
		t.Fatal(err)
	}
	if idx, err := ReadBackupIndex(p); err != nil || idx.Target != "" || len(idx.Backups) != 0 {
		t.Fatalf("index without a target: %+v %v", idx, err)
	}
	if err := DeclineBackupTarget(p, sys); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupIndex(p, sys); err != nil {
		t.Fatal(err)
	}
	if idx, _ := ReadBackupIndex(p); idx.Target != TargetNone {
		t.Fatalf("index with the target declined: %+v", idx)
	}
}

// TestBackupTargetCheck: a path target inside what the backups protect
// is refused; one elsewhere is accepted, and a mount point that loses
// its mount is noticed before a copy lands on the disk under it.
func TestBackupTargetCheck(t *testing.T) {
	_, p := rehearsalInstall(t)
	inside := &BackupTarget{Type: TargetPath, Path: filepath.Join(p.Data(), "copies")}
	os.MkdirAll(inside.Path, 0o700)
	if _, err := inside.Check(p); err == nil || !strings.Contains(err.Error(), "inside") {
		t.Errorf("a path inside the data directory: %v", err)
	}
	etc := &BackupTarget{Type: TargetPath, Path: p.Etc()}
	if _, err := etc.Check(p); err == nil {
		t.Error("the configuration directory was accepted as a target")
	}
	// Where ClickHouse's or the engine's user writes, or root starts
	// programs from.
	for _, dir := range []string{p.ClickHouseLogs(), p.Run(), p.OptBin(), p.Cache()} {
		os.MkdirAll(dir, 0o700)
		if _, err := (&BackupTarget{Type: TargetPath, Path: dir}).Check(p); err == nil || !strings.Contains(err.Error(), "Logline itself uses") {
			t.Errorf("%s accepted as a target: %v", dir, err)
		}
	}
	dir := t.TempDir()
	outside := &BackupTarget{Type: TargetPath, Path: dir}
	if _, err := outside.Check(p); err != nil {
		t.Errorf("a directory elsewhere: %v", err)
	}
	if err := outside.Validate(); err != nil {
		t.Error(err)
	}
	if (&BackupTarget{Type: TargetPath, Path: filepath.Join(dir, "missing")}).Validate() == nil {
		t.Error("a missing directory validated")
	}
	s3 := &BackupTarget{Type: TargetS3, Bucket: "b"}
	if w, err := s3.Check(p); err != nil || w != nil {
		t.Errorf("Check on an s3 target: %v %v", w, err)
	}
	// A mount point that is a plain directory now: the device of the
	// directory and of its parent are the same.
	gone := &BackupTarget{Type: TargetPath, Path: dir, MountPoint: true}
	if _, err := DeviceOf(dir); err == nil {
		if _, err := gone.open(); err == nil || !strings.Contains(err.Error(), "nothing is mounted") {
			t.Errorf("an unmounted mount point: %v", err)
		}
	}
	os.RemoveAll(dir)
	if _, err := outside.open(); err == nil || !strings.Contains(err.Error(), "is the share mounted") {
		t.Errorf("a directory that is gone: %v", err)
	}
	if (&BackupTarget{Type: "ftp"}).Validate() == nil {
		t.Error("an unknown kind validated")
	}
	sftp := &BackupTarget{Type: TargetSFTP, Host: "h", User: "u", Password: "p", Path: "backups"}
	if err := sftp.Validate(); err != nil {
		t.Errorf("an sftp target without a host key must validate (the key is pinned by set): %v", err)
	}
	if sftp.Location() != "sftp://u@h/~/backups" {
		t.Errorf("location %q", sftp.Location())
	}
	sftp.Port, sftp.Path = 2222, "/srv/b"
	if sftp.Location() != "sftp://u@h:2222/srv/b" {
		t.Errorf("location %q", sftp.Location())
	}
}
