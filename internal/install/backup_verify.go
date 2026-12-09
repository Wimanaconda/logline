// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/backup"
)

// `logline backup verify [--remote] <name>` (the Backups page's Verify):
// a backup read back completely, writing nothing. On the host the
// archive and every file of its ClickHouse part are checked against the
// manifest, and for an increment every backup it rests on, as a
// restore's dry run does before it changes anything; at the target the
// archive and every object of the part are read back (opened with the
// passphrase when sealed) and their checksums compared, and the chain's
// archives looked for. Every backup is verified once when it is made;
// this is the later check that it still reads. The outcome is kept in
// backup-verify.json for the Backups page.

// VerifyRecord is one verification's outcome.
type VerifyRecord struct {
	Time  time.Time `json:"time"`
	OK    bool      `json:"ok"`
	Error string    `json:"error,omitempty"`
	// Location is the target the copy was read from (a target record
	// counts only while that target is the host's); "" on the host.
	Location string `json:"location,omitempty"`
}

// BackupVerifications is backup-verify.json: the last verification of
// each backup, on the host and at the target.
type BackupVerifications struct {
	Host   map[string]VerifyRecord `json:"host"`
	Target map[string]VerifyRecord `json:"target"`
}

// verifyKeep bounds the records kept of each place.
const verifyKeep = 200

// BackupVerifyFile is the record's path, beside the backup status.
func (p Paths) BackupVerifyFile() string { return filepath.Join(p.Data(), "backup-verify.json") }

// ReadBackupVerifications reads the records; empty maps before the first.
func ReadBackupVerifications(p Paths) BackupVerifications {
	var v BackupVerifications
	_ = readJSON(p.BackupVerifyFile(), &v) // best effort: no record reads as none
	if v.Host == nil {
		v.Host = map[string]VerifyRecord{}
	}
	if v.Target == nil {
		v.Target = map[string]VerifyRecord{}
	}
	return v
}

// RecordVerification keeps a verification's outcome, 0640 for the
// engine's group: location is the target's for a copy read there, ""
// for a backup on this host. Failures to write are the caller's to log.
func RecordVerification(p Paths, sys *Sys, name, location string, err error) error {
	v := ReadBackupVerifications(p)
	m := v.Host
	if location != "" {
		m = v.Target
	}
	m[name] = VerifyRecord{Time: time.Now().UTC(), OK: err == nil, Error: errString(err), Location: location}
	for _, mm := range []map[string]VerifyRecord{v.Host, v.Target} {
		if len(mm) <= verifyKeep {
			continue
		}
		names := make([]string, 0, len(mm))
		for n := range mm {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool { return mm[names[i]].Time.After(mm[names[j]].Time) })
		for _, n := range names[verifyKeep:] {
			delete(mm, n)
		}
	}
	data, merr := json.MarshalIndent(v, "", "  ")
	if merr != nil {
		return merr
	}
	quiet := &Sys{Log: &Log{}, Rehearsal: sys.Rehearsal}
	return quiet.WriteFile(p.BackupVerifyFile(), append(data, '\n'), 0o640, "", EngineUser)
}

// VerifyBackup reads a backup on the host back completely: the archive
// (root-owned, every entry against the manifest), the ClickHouse part's
// files, and every backup an increment rests on.
func VerifyBackup(p Paths, sys *Sys, name string) (*backup.Manifest, error) {
	if !backupNameRE.MatchString(name) {
		return nil, fmt.Errorf("%q is not a backup's name; `logline backup list` shows them", name)
	}
	log := sys.Log
	archive := filepath.Join(p.Backups(), name+".tar.gz")
	af, err := openArchive(archive, sys.Rehearsal)
	if err != nil {
		return nil, err
	}
	defer af.Close()
	m, err := backup.Verify(bufio.NewReaderSize(af, 1<<20), backupTrees)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Host(archive), err)
	}
	if err := checkTrees(m); err != nil {
		return m, err
	}
	log.Infof("%s: %d entries, every checksum matches", p.Host(archive), len(m.Files))
	if m.ClickHouse == nil {
		log.Infof("%s has no ClickHouse part (files only)", name)
		return m, nil
	}
	if !backupNameRE.MatchString(m.ClickHouse.Backup) {
		return m, fmt.Errorf("the manifest names an unexpected ClickHouse part %q", m.ClickHouse.Backup)
	}
	dir := filepath.Join(p.ClickHouseBackups(), m.ClickHouse.Backup)
	if !exists(dir) {
		return m, fmt.Errorf("the ClickHouse part %s is missing", p.Host(dir))
	}
	if err := backup.VerifyTree(dir, m.ClickHouse.Files); err != nil {
		return m, fmt.Errorf("the ClickHouse part %s: %w", p.Host(dir), err)
	}
	log.Infof("ClickHouse part %s: %d files, every checksum matches", p.Host(dir), len(m.ClickHouse.Files))
	return m, verifyChain(p, log, m)
}

// VerifyRemoteBackup reads a backup's copy at the target back
// completely without writing it anywhere: the archive through the
// manifest's checks, every object of the ClickHouse part against the
// manifest's checksum, and the archive of every backup it rests on
// present. A plain object on a target with a passphrase fails, as a
// restore from there would.
func VerifyRemoteBackup(ctx context.Context, log *Log, t *BackupTarget, name string) (*backup.Manifest, error) {
	if !backupNameRE.MatchString(name) {
		return nil, fmt.Errorf("%q is not a backup's name; `logline backup list --remote` shows them", name)
	}
	s, err := t.open()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	rc, err := getObject(ctx, s, t, archiveKey(name))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", archiveKey(name), err)
	}
	m, err := backup.Verify(bufio.NewReaderSize(rc, 1<<20), backupTrees)
	rc.Close()
	if err != nil {
		return nil, fmt.Errorf("%s at %s: %w", archiveKey(name), t.Location(), err)
	}
	if err := checkTrees(m); err != nil {
		return m, err
	}
	log.Infof("%s at %s: %d entries, every checksum matches", archiveKey(name), t.Location(), len(m.Files))
	if m.ClickHouse == nil || !t.ClickHouse {
		log.Infof("no ClickHouse part to read at the target (files only, or the target copies the archive alone)")
		return m, nil
	}
	var files []backup.File
	for _, f := range m.ClickHouse.Files {
		if !f.Dir {
			files = append(files, f)
		}
	}
	var bytes atomic.Int64
	err = parallel(ctx, len(files), transferWorkers, func(i int) error {
		f := files[i]
		key := partKey(name, f.Path)
		rc, err := getObject(ctx, s, t, key)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		defer rc.Close()
		h := sha256.New()
		n, err := io.Copy(h, rc)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
			return fmt.Errorf("%s does not match the manifest (%d bytes read, %d expected, or another checksum)", key, n, f.Size)
		}
		bytes.Add(n)
		return nil
	})
	if err != nil {
		return m, err
	}
	log.Infof("ClickHouse part at %s: %d objects, %s, every checksum matches", t.Location(), len(files), Human(bytes.Load()))
	for _, link := range m.ClickHouse.Chain {
		if !backupNameRE.MatchString(link) {
			return m, fmt.Errorf("the manifest names an unexpected base %q", link)
		}
		if _, err := s.Head(ctx, archiveKey(link)); err != nil {
			if errors.Is(err, errStoreNotFound) {
				return m, fmt.Errorf("%s rests on %s, which is not at %s", name, link, t.Location())
			}
			return m, fmt.Errorf("%s, which %s rests on: %w", link, name, err)
		}
	}
	if n := len(m.ClickHouse.Chain); n > 0 {
		log.Infof("the %d backups %s rests on are at the target (`logline backup verify --remote` each reads them back too)", n, name)
	}
	return m, nil
}
