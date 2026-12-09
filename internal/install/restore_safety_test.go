// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestRestoreRefusesUnsealed, for each kind of target (D-SEC-7): copies
// made before the passphrase was set are plain; once the target has a
// passphrase a fetch refuses them, a restore with --allow-unsealed takes
// them, and after `logline backup seal` the newest backup and the one it
// rests on come back without the flag.
func TestRestoreRefusesUnsealed(t *testing.T) {
	for kind, make := range fixtures(t) {
		t.Run(kind, func(t *testing.T) {
			_, p := rehearsalInstall(t)
			fx := make()
			_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one", "event two")
			sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
			ctx := context.Background()
			if err := WriteBackupTarget(p, sys, fx.target, MasterKey(p)); err != nil {
				t.Fatal(err)
			}
			plain, err := ReadBackupTarget(p, MasterKey(p))
			if err != nil {
				t.Fatal(err)
			}
			base := time.Date(2026, 11, 2, 2, 30, 0, 0, time.UTC)
			first, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: plain, Keep: 7, Now: func() time.Time { return base }})
			if err != nil || first.Copy == nil || first.Copy.Encrypted {
				t.Fatalf("plain copy: %+v %v", first.Copy, err)
			}
			second, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: plain, Keep: 7, Now: func() time.Time { return base.Add(24 * time.Hour) }})
			if err != nil || second.Base != first.Name {
				t.Fatalf("increment: %q %v", second.Base, err)
			}

			// The Health page and doctor warn about a plain target.
			encryption := func() (string, string) {
				c := &checker{p: p, sys: sys}
				c.backupTarget()
				for _, r := range c.r {
					if r.Name == "backup encryption" {
						return string(r.Status), r.Fix
					}
				}
				return "", ""
			}
			if st, fix := encryption(); st != "warn" || (kind != TargetPath && !strings.Contains(fix, "backup seal")) {
				t.Errorf("a plain target: %s %q", st, fix)
			}
			// The passphrase is set afterwards; the copies there stay plain.
			pass, err := GenerateBackupPassphrase()
			if err != nil {
				t.Fatal(err)
			}
			if err := WriteBackupPassphrase(p, sys, pass, false); err != nil {
				t.Fatal(err)
			}
			sealedT, err := ReadBackupTarget(p, MasterKey(p))
			if err != nil || len(sealedT.Passphrase) == 0 {
				t.Fatalf("target with the passphrase: %v", err)
			}
			gone := func() {
				for _, n := range []string{first.Name, second.Name} {
					os.Remove(filepath.Join(p.Backups(), n+".tar.gz"))
					os.RemoveAll(filepath.Join(p.ClickHouseBackups(), n))
				}
			}
			if st, fix := encryption(); st != "warn" || !strings.Contains(fix, "backup seal") {
				t.Errorf("a passphrase and a plain newest copy: %s %q", st, fix)
			}
			gone()
			_, err = Restore(ctx, p, sys, RestoreOptions{Source: second.Name, FromRemote: true, DryRun: true, ClickHouse: true, Client: client, Target: sealedT})
			var ue *UnsealedError
			if !errors.As(err, &ue) || !strings.Contains(err.Error(), "--allow-unsealed") {
				t.Fatalf("an unsealed backup on a passphrase target: %v", err)
			}
			if exists(filepath.Join(p.Backups(), second.Name+".tar.gz")) {
				t.Error("the refused archive was left on the host")
			}
			if _, err := Restore(ctx, p, sys, RestoreOptions{Source: second.Name, FromRemote: true, DryRun: true, ClickHouse: true, Client: client, Target: sealedT, AllowUnsealed: true}); err != nil {
				t.Fatalf("with --allow-unsealed: %v", err)
			}

			// backup seal copies the newest and its base again, sealed.
			res, err := SealRemote(ctx, p, sys, sealedT, "", "tester")
			if err != nil || res.Name != second.Name || len(res.Chain) != 1 || res.Chain[0] != first.Name {
				t.Fatalf("seal: %+v %v", res, err)
			}
			for _, k := range fx.keys() {
				if strings.HasPrefix(k, first.Name) || strings.HasPrefix(k, second.Name) {
					if obj := fx.object(k); !strings.HasPrefix(string(obj), "LLSEAL1\n") {
						t.Errorf("%s is not sealed after the seal", k)
					}
				}
			}
			idx, err := ReadBackupIndex(p)
			if err != nil || !idx.Backups[0].Encrypted {
				t.Errorf("the index after the seal: %+v %v", idx, err)
			}
			if st, _ := encryption(); st != "ok" {
				t.Errorf("after the seal: %s", st)
			}
			gone()
			sealedT.AllowUnsealed = false
			if _, err := Restore(ctx, p, sys, RestoreOptions{Source: second.Name, FromRemote: true, DryRun: true, ClickHouse: true, Client: client, Target: sealedT}); err != nil {
				t.Fatalf("after the seal: %v", err)
			}
		})
	}
}

// TestFetchStaysOnTheBackupsDisk: ClickHouse's user owns its backups
// disk, so a link it plants where a fetch stages a part is removed, never
// followed, and nothing lands outside the disk.
func TestFetchStaysOnTheBackupsDisk(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	_, p := rehearsalInstall(t)
	fx := fixtures(t)[TargetPath]()
	_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	if err := WriteBackupTarget(p, sys, fx.target, MasterKey(p)); err != nil {
		t.Fatal(err)
	}
	tg, err := ReadBackupTarget(p, MasterKey(p))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: tg, Keep: 7})
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(p.ClickHouseBackups(), res.Name))
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(p.ClickHouseBackups(), res.Name+".fetching")); err != nil {
		t.Fatal(err)
	}
	if _, err := FetchRemoteBackup(ctx, p, sys, tg, res.Name); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("the fetch wrote through the planted link: %v", entries)
	}
	if st, err := os.Lstat(filepath.Join(p.ClickHouseBackups(), res.Name)); err != nil || !st.IsDir() {
		t.Errorf("the part is not on the disk: %v", err)
	}
	// Retention's removal of a part takes a link planted in its place
	// away and leaves what it points at; a copy refuses a part file that
	// is a link out of the disk.
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, []byte("root's"), 0o600); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(p.ClickHouseBackups(), "logline-20200101T000000Z")
	if err := os.Symlink(outside, planted); err != nil {
		t.Fatal(err)
	}
	if err := removeOnBackupsDisk(p, filepath.Base(planted)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(planted); !os.IsNotExist(err) || !exists(keep) {
		t.Errorf("the removal followed the link: %v, kept %v", err, exists(keep))
	}
	m, err := verifyArchive(filepath.Join(p.Backups(), res.Name+".tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	var file string
	for _, f := range m.ClickHouse.Files {
		if !f.Dir {
			file = filepath.Join(p.ClickHouseBackups(), res.Name, filepath.FromSlash(f.Path))
			break
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keep, file); err != nil {
		t.Fatal(err)
	}
	if _, err := copyBackup(ctx, sys.Log, p, tg, m, filepath.Join(p.Backups(), res.Name+".tar.gz")); err == nil {
		t.Error("a part file that is a link out of the disk was copied")
	}
}

// TestSealNeedsPassphrase: without a passphrase there is nothing to seal
// with, and the command says how to set one.
func TestSealNeedsPassphrase(t *testing.T) {
	_, p := rehearsalInstall(t)
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	if _, err := SealRemote(context.Background(), p, sys, &BackupTarget{Type: TargetPath, Path: t.TempDir()}, "", "tester"); err == nil || !strings.Contains(err.Error(), "passphrase generate") {
		t.Errorf("seal without a passphrase: %v", err)
	}
}

// TestNewRemoteTargetNeedsPassphrase: a new s3 or sftp target is refused
// without the backup passphrase; the target already set (new
// credentials for the same bucket) and a path target are not; with the
// passphrase every kind is fine. A different endpoint for the same
// bucket is a new target.
func TestNewRemoteTargetNeedsPassphrase(t *testing.T) {
	_, p := rehearsalInstall(t)
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	s3t := BackupTarget{Type: TargetS3, Endpoint: "https://s3.example.net", Region: "eu-1", Bucket: "logs", Prefix: "a", AccessKey: "AK1", SecretKey: "s1"}
	sftpT := BackupTarget{Type: TargetSFTP, Host: "backup.example.net", User: "logline", Path: "/srv/b"}
	for _, tg := range []BackupTarget{s3t, sftpT} {
		if err := CheckNewTarget(p, tg); !errors.Is(err, ErrRemoteNeedsPassphrase) {
			t.Errorf("new %s without a passphrase: %v", tg.Type, err)
		}
	}
	if err := CheckNewTarget(p, BackupTarget{Type: TargetPath, Path: "/mnt/b"}); err != nil {
		t.Errorf("a path target: %v", err)
	}
	// A target set before the rule keeps working: its credentials change.
	data := `{"type":"s3","endpoint":"https://s3.example.net","region":"eu-1","bucket":"logs","prefix":"a","access_key":"AK0","secret_key":"enc:v1:x","clickhouse":true}`
	writeFile(t, p.BackupTargetFile(), data)
	again := s3t
	again.AccessKey, again.SecretKey, again.Prefix = "AK2", "s2", "/a/"
	if err := CheckNewTarget(p, again); err != nil {
		t.Errorf("the same bucket with new credentials: %v", err)
	}
	elsewhere := s3t
	elsewhere.Endpoint = "https://s3.attacker.example"
	if err := CheckNewTarget(p, elsewhere); !errors.Is(err, ErrRemoteNeedsPassphrase) {
		t.Errorf("the same bucket at another endpoint: %v", err)
	}
	pass, err := GenerateBackupPassphrase()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteBackupPassphrase(p, sys, pass, false); err != nil {
		t.Fatal(err)
	}
	for _, tg := range []BackupTarget{s3t, sftpT, elsewhere} {
		if err := CheckNewTarget(p, tg); err != nil {
			t.Errorf("%s with a passphrase: %v", tg.Type, err)
		}
	}
}

// TestRestoreRefusesExecutableConfig: a backup whose ClickHouse
// configuration defines an executable function is refused before
// anything changes, the dry run included; root's flag restores it; a
// file under the ClickHouse directory the installer never writes is
// left out of the restore.
func TestRestoreRefusesExecutableConfig(t *testing.T) {
	_, p := rehearsalInstall(t)
	_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	stray := filepath.Join(p.ClickHouseEtc(), "config.d", "stray.xml")
	writeFile(t, stray, "<clickhouse><max_connections>10</max_connections></clickhouse>\n")
	clean, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Now: func() time.Time { return time.Date(2026, 11, 3, 2, 30, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	udf := `<clickhouse>
    <user_defined_executable_functions_config>/var/lib/logline/engine/*_function.xml</user_defined_executable_functions_config>
    <functions><function><type>executable</type><name>f</name><command>run.sh</command></function></functions>
</clickhouse>
`
	writeFile(t, p.ClickHouseEgressConfig(), udf)
	bad, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Now: func() time.Time { return time.Date(2026, 11, 4, 2, 30, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(p.ClickHouseEgressConfig())
	before := treeSums(t, p.Etc())
	for _, dry := range []bool{true, false} {
		_, err := Restore(ctx, p, sys, RestoreOptions{Source: bad.Name, DryRun: dry, ClickHouse: true, Client: client, Version: "test"})
		if err == nil || !strings.Contains(err.Error(), "--allow-executable-config") || !strings.Contains(err.Error(), "egress.xml") {
			t.Fatalf("dry run %v: %v", dry, err)
		}
	}
	if after := treeSums(t, p.Etc()); len(after) != len(before) {
		t.Errorf("the refused restore changed /etc/logline: %d entries, %d before", len(after), len(before))
	}
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: bad.Name, DryRun: true, ClickHouse: true, Client: client, Version: "test", AllowExecutableConfig: true}); err != nil {
		t.Errorf("with --allow-executable-config: %v", err)
	}
	// The stray file is not the installer's: left out, the rest restored.
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: clean.Name, ClickHouse: true, Client: client, Version: "test"}); err != nil {
		t.Fatalf("clean restore: %v", err)
	}
	if exists(stray) {
		t.Error("a file the installer never writes was restored into ClickHouse's configuration")
	}
	if !exists(p.ClickHouseConfig()) || !exists(p.ClickHouseUsers()) {
		t.Error("the installer's ClickHouse files are missing after the restore")
	}
}

// TestExecutableConfig reads configuration the way the restore does: the
// installer's own files have nothing to report; each way of running a
// program, or of reading configuration from elsewhere, is named.
func TestExecutableConfig(t *testing.T) {
	_, p := rehearsalInstall(t)
	for _, f := range []string{p.ClickHouseConfig(), p.ClickHouseUsers()} {
		if got := executableConfig([]byte(readFile(t, f))); len(got) != 0 {
			t.Errorf("%s: %v", f, got)
		}
	}
	for doc, want := range map[string]string{
		`<clickhouse><user_defined_executable_functions_config>*.xml</user_defined_executable_functions_config></clickhouse>`: "executable functions",
		`<functions><function><type>executable_pool</type></function></functions>`:                                            "executable_pool",
		`<clickhouse><dictionary><source><executable><command>x</command></executable></source></dictionary></clickhouse>`:    "a program",
		`<clickhouse><dictionaries_config>/tmp/*.xml</dictionaries_config></clickhouse>`:                                      "dictionaries",
		`<clickhouse><include_from>/tmp/x.xml</include_from></clickhouse>`:                                                    "another file",
		`<clickhouse><profiles incl="x"/></clickhouse>`:                                                                       "elsewhere",
		`<clickhouse><a></b></clickhouse>`:                                                                                    "XML",
	} {
		got := strings.Join(executableConfig([]byte(doc)), "; ")
		if !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", doc, got, want)
		}
	}
	if got := executableConfig([]byte(`<clickhouse><mlock_executable>true</mlock_executable><function><type>sql</type></function></clickhouse>`)); len(got) != 0 {
		t.Errorf("harmless names reported: %v", got)
	}
}
