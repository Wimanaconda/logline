// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The backup passphrase (docs/BACKUP.md, "Encryption"): a file root keeps
// apart from the master key, which every copy to a backup target is
// sealed with. No archive carries it, a restore keeps the host's, and a
// lost passphrase is a lost backup.

const backupPassphraseName = "backup-passphrase"

// BackupPassphraseMin is the shortest passphrase taken.
const BackupPassphraseMin = 16

// BackupPassphrase is the passphrase file under /etc/logline (root 0600).
func (p Paths) BackupPassphrase() string { return filepath.Join(p.Etc(), backupPassphraseName) }

// ReadBackupPassphrase reads the host's passphrase; nil without one.
func ReadBackupPassphrase(p Paths) ([]byte, error) {
	data, err := os.ReadFile(p.BackupPassphrase())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("the backup passphrase: %w", err)
	}
	return ParseBackupPassphrase(data)
}

// ParseBackupPassphrase is a passphrase file's content without its line
// ending, refused when it is shorter than BackupPassphraseMin.
func ParseBackupPassphrase(data []byte) ([]byte, error) {
	pass := bytes.TrimRight(data, "\r\n")
	if len(pass) < BackupPassphraseMin {
		return nil, fmt.Errorf("the backup passphrase is %d characters; it needs %d at least", len(pass), BackupPassphraseMin)
	}
	return pass, nil
}

// HasBackupPassphrase says whether the host has a passphrase file; it
// does not read it, so the engine's Health page can ask.
func HasBackupPassphrase(p Paths) bool {
	_, err := os.Stat(p.BackupPassphrase())
	return err == nil
}

// GenerateBackupPassphrase is a new random passphrase: 32 characters from
// an alphabet without look-alikes, in groups of four, about 160 bits.
func GenerateBackupPassphrase() ([]byte, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789" // no i, l, o, 0, 1
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	var b strings.Builder
	for i, r := range raw {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(alphabet[int(r)%len(alphabet)])
	}
	return []byte(b.String()), nil
}

// WriteBackupPassphrase stores the passphrase, root 0600. Replacing one
// is refused unless replace says so: the copies at the target made with
// the old one open only with it.
func WriteBackupPassphrase(p Paths, sys *Sys, pass []byte, replace bool) error {
	if _, err := ParseBackupPassphrase(pass); err != nil {
		return err
	}
	if exists(p.BackupPassphrase()) && !replace {
		return fmt.Errorf("%s exists; the copies at the target made with it open only with it, so keep it, or pass --replace knowing the older copies need the old one", p.Host(p.BackupPassphrase()))
	}
	return sys.WriteFile(p.BackupPassphrase(), append(bytes.TrimRight(pass, "\r\n"), '\n'), 0o600, "", "")
}
