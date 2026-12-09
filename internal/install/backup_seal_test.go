// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/backup"
)

// TestBackupCopyEncrypted, for each kind of target: with a backup
// passphrase every object at the target is sealed (the archive, the
// part's files and its metadata), none of the install's secrets or
// events show there, the archive on the host leaves the passphrase out,
// retention still finds what an increment rests on, and a fresh host
// fetches the backup back with the passphrase and not without it.
func TestBackupCopyEncrypted(t *testing.T) {
	for kind, make := range fixtures(t) {
		t.Run(kind, func(t *testing.T) {
			_, p := rehearsalInstall(t)
			fx := make()
			_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one", "event two")
			sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
			ctx := context.Background()
			pass, err := GenerateBackupPassphrase()
			if err != nil {
				t.Fatal(err)
			}
			if err := WriteBackupPassphrase(p, sys, pass, false); err != nil {
				t.Fatal(err)
			}
			if err := WriteBackupPassphrase(p, sys, pass, false); err == nil {
				t.Error("a second passphrase replaced the first without --replace")
			}
			if err := WriteBackupTarget(p, sys, fx.target, MasterKey(p)); err != nil {
				t.Fatal(err)
			}
			got, err := ReadBackupTarget(p, MasterKey(p))
			if err != nil || !bytes.Equal(got.Passphrase, pass) {
				t.Fatalf("the target does not carry the passphrase: %v", err)
			}
			raw, _ := os.ReadFile(p.BackupTargetFile())
			if bytes.Contains(raw, pass) {
				t.Error("the passphrase is in the target's file")
			}

			base := time.Date(2026, 11, 2, 2, 30, 0, 0, time.UTC)
			first, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 7, Now: func() time.Time { return base }})
			if err != nil {
				t.Fatal(err)
			}
			if first.Copy == nil || first.Copy.Error != "" || !first.Copy.Encrypted || first.Copy.Objects != 3 {
				t.Fatalf("copy: %+v", first.Copy)
			}
			idx, err := ReadBackupIndex(p)
			if err != nil || !idx.Encrypted || len(idx.Backups) != 1 || !idx.Backups[0].Copied || !idx.Backups[0].Encrypted {
				t.Errorf("the index does not say the copy is encrypted: %+v %v", idx, err)
			}
			c := &checker{p: p, sys: sys}
			c.backupTarget()
			if n := len(c.r); n != 2 || c.r[1].Name != "backup encryption" || c.r[1].Status != "ok" {
				t.Errorf("doctor with a passphrase: %+v", c.r)
			}
			m, err := verifyArchive(first.Archive)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range m.Files {
				if f.Path == "etc/"+backupPassphraseName {
					t.Error("the archive carries the backup passphrase")
				}
			}
			masterKey, _ := os.ReadFile(p.MasterKey())
			for _, k := range fx.keys() {
				obj := fx.object(k)
				if !bytes.HasPrefix(obj, []byte("LLSEAL1\n")) {
					t.Errorf("%s is not sealed (%q...)", k, obj[:min(len(obj), 12)])
				}
				for _, secret := range [][]byte{bytes.TrimSpace(masterKey), []byte("event one"), pass} {
					if len(secret) > 0 && bytes.Contains(obj, secret) {
						t.Errorf("%s shows %q", k, secret[:min(len(secret), 12)])
					}
				}
			}
			// An increment: its base is found through its sealed metadata.
			second, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Target: got, Keep: 7, Now: func() time.Time { return base.Add(24 * time.Hour) }})
			if err != nil || second.Base != first.Name {
				t.Fatalf("increment: base %q, %v", second.Base, err)
			}
			s, err := got.open()
			if err != nil {
				t.Fatal(err)
			}
			if b := remoteBase(ctx, s, got, second.Name); b != first.Name {
				t.Errorf("the increment's base read %q at the target", b)
			}
			s.Close()

			// A fresh host: without the passphrase, with a wrong one, with it.
			_, p2 := rehearsalInstall(t)
			if err := WriteBackupTarget(p2, sys, fx.target, MasterKey(p2)); err != nil {
				t.Fatal(err)
			}
			t2, err := ReadBackupTarget(p2, MasterKey(p2))
			if err != nil || t2.Passphrase != nil {
				t.Fatalf("fresh host's target: %v", err)
			}
			c = &checker{p: p2, sys: sys}
			c.backupTarget()
			if n := len(c.r); n != 2 || c.r[1].Name != "backup encryption" || c.r[1].Status != "warn" {
				t.Errorf("doctor without a passphrase: %+v", c.r)
			}
			if _, err := FetchRemoteBackup(ctx, p2, sys, t2, second.Name); !errors.Is(err, backup.ErrNoPassphrase) {
				t.Errorf("fetch without the passphrase: %v", err)
			}
			os.Remove(filepath.Join(p2.Backups(), second.Name+".tar.gz"))
			t2.Passphrase = []byte("not-the-passphrase-at-all")
			if _, err := FetchRemoteBackup(ctx, p2, sys, t2, second.Name); !errors.Is(err, backup.ErrSealOpen) {
				t.Errorf("fetch with a wrong passphrase: %v", err)
			}
			os.Remove(filepath.Join(p2.Backups(), second.Name+".tar.gz"))
			t2.Passphrase = pass
			archive, err := FetchRemoteBackup(ctx, p2, sys, t2, second.Name)
			if err != nil {
				t.Fatalf("fetch with the passphrase: %v", err)
			}
			if _, err := verifyArchive(archive); err != nil {
				t.Errorf("the fetched archive: %v", err)
			}
			rows, err := os.ReadFile(filepath.Join(p2.ClickHouseBackups(), m.ClickHouse.Backup, "data", "logline", "events", "rows.json"))
			if err != nil || !strings.Contains(string(rows), "event one") {
				t.Errorf("the chain's complete copy came back as %q, %v", rows, err)
			}
		})
	}
}
