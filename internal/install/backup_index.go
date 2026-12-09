// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// The Health page's window onto the backups. The backups directory and
// the target file are root's alone, so root writes this index after
// every backup, fetch and target change, readable by the engine's group
// like backup-status.json, and the engine serves it as /api/backups.

// BackupIndex is backup-index.json.
type BackupIndex struct {
	Time time.Time `json:"time"`
	// Target is "" while none is set, TargetNone when the operator chose
	// to keep backups on this host, else the kind; Location is where the
	// copies go.
	Target   string `json:"target"`
	Location string `json:"location,omitempty"`
	// Encrypted says the host has a backup passphrase, so copies to the
	// target are sealed with it from the next backup on.
	Encrypted bool               `json:"encrypted"`
	Backups   []BackupIndexEntry `json:"backups"`
}

// BackupIndexEntry is one backup on this host, newest first.
type BackupIndexEntry struct {
	Name       string    `json:"name"`
	Time       time.Time `json:"time"`
	Size       int64     `json:"size"`
	ClickHouse bool      `json:"clickhouse"`
	Base       string    `json:"base,omitempty"`
	Chain      []string  `json:"chain,omitempty"`
	// Copied says a copy of it reached the target, by this host's own
	// record: set when its copy worked and carried over since.
	Copied bool `json:"copied,omitempty"`
	// Encrypted says that copy was sealed with the backup passphrase.
	Encrypted bool `json:"encrypted,omitempty"`
}

// BackupIndexFile is the index's path, next to the status file.
func (p Paths) BackupIndexFile() string { return filepath.Join(p.Data(), "backup-index.json") }

// ReadBackupIndex reads the index; os.ErrNotExist before the first write.
func ReadBackupIndex(p Paths) (BackupIndex, error) {
	var idx BackupIndex
	err := readJSON(p.BackupIndexFile(), &idx)
	return idx, err
}

// WriteBackupIndex lists the backups directory and the target's state
// into the index, marking the named backups copied along with those the
// previous index already had as copied. Errors are the caller's to log:
// the index is a convenience for the page, never a reason to fail a
// backup.
func WriteBackupIndex(p Paths, sys *Sys, copied ...string) error {
	wasCopied, wasEncrypted := map[string]bool{}, map[string]bool{}
	if prev, err := ReadBackupIndex(p); err == nil {
		for _, e := range prev.Backups {
			if e.Copied {
				wasCopied[e.Name] = true
				wasEncrypted[e.Name] = e.Encrypted
			}
		}
	}
	// The copies made just now were sealed when the host had the
	// passphrase, as it has now.
	encrypted := HasBackupPassphrase(p)
	for _, n := range copied {
		wasCopied[n] = true
		wasEncrypted[n] = encrypted
	}
	idx := BackupIndex{Time: time.Now().UTC(), Backups: []BackupIndexEntry{}}
	kind, location, err := BackupTargetSummary(p)
	if err != nil {
		return err
	}
	idx.Target, idx.Location, idx.Encrypted = kind, location, encrypted
	list, err := ListBackups(p, "")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	base := map[string]string{}
	for _, b := range list {
		base[b.Name] = b.Base
	}
	for _, b := range list {
		e := BackupIndexEntry{Name: b.Name, Time: b.Time, Size: b.Size, ClickHouse: b.ClickHouse, Base: b.Base, Copied: wasCopied[b.Name], Encrypted: wasEncrypted[b.Name]}
		// The chain, root first, by following each base's base; a base
		// that is gone from the disk ends it, which the restore reports.
		var chain []string
		for link := b.Base; link != "" && len(chain) < 64; link = base[link] {
			chain = append([]string{link}, chain...)
		}
		e.Chain = chain
		idx.Backups = append(idx.Backups, e)
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	quiet := &Sys{Log: &Log{}, Rehearsal: sys.Rehearsal}
	return quiet.WriteFile(p.BackupIndexFile(), append(data, '\n'), 0o640, "", EngineUser)
}
