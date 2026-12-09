// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Wimanaconda/logline/internal/backup"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// A restore the root helper starts (the Backups page, an operations job)
// keeps the system configuration (F-417-6, D417-25): the engine may set
// the backup target and the passphrase, so an archive that reaches the
// helper may be one the engine made, and what it carries in /etc/logline
// (install.json, engine.env, the TLS keys, the master key, ClickHouse's
// users and configuration) is what root runs on. Such a restore puts
// back the events and the engine's own state, which the engine's user
// could have written anyway, and says how to bring the rest back from
// the host's shell, where root decides.

// keptNote says that the system configuration was (done) or will be
// left as it is, and the command that brings the backup's back.
func keptNote(p Paths, name string, fromRemote, done bool) string {
	what := "this restore leaves the system configuration as it is"
	if done {
		what = "the system configuration was left as it is"
	}
	return fmt.Sprintf("%s: %s (install.json, engine.env, the TLS keys, the master key, ClickHouse's users) and the units are this host's, not the backup's; a restore started through the root helper brings back the events and the engine's own state only. To bring the backup's system configuration back too, run on the host, as root, once you have checked this backup is one you trust: %s",
		what, p.Host(p.Etc()), SystemConfigCommand(name, fromRemote))
}

// sameMasterKey refuses a restore that keeps the system configuration
// when the backup was taken under another master key: the engine's
// sealed secrets (HEC tokens, SMTP, identity providers, webhooks) would
// not open with this host's, and the engine would come up without them.
// The manifest's checksum is compared with this host's key; nothing of
// the archive's /etc/logline is read. A backup without a master key in
// it (older ones) is taken as it is.
func sameMasterKey(p Paths, m *backup.Manifest, fromRemote bool) error {
	rel, err := filepath.Rel(p.Etc(), p.MasterKey())
	if err != nil {
		return err
	}
	entry := systemConfigTree + "/" + filepath.ToSlash(rel)
	want := ""
	for _, f := range m.Files {
		if f.Path == entry && !f.Dir {
			want = f.SHA256
		}
	}
	if want == "" {
		return nil
	}
	// Root's own file in root's /etc/logline.
	have, err := os.ReadFile(p.MasterKey()) // #nosec G304 -- the master key in root's /etc/logline
	if err != nil {
		return fmt.Errorf("cannot read this host's master key %s: %w", p.Host(p.MasterKey()), err)
	}
	sum := sha256.Sum256(have)
	if hex.EncodeToString(sum[:]) == want {
		return nil
	}
	return fmt.Errorf("%s was taken under another master key than this host's (another install, or before the key was replaced): restoring the engine's state alone would leave the secrets it sealed unreadable, so nothing was changed. A restore started through the root helper leaves %s as it is; restore this backup from the host's shell instead, as root, once you have checked it is one you trust: %s",
		m.Name, p.Host(p.Etc()), restoreCommand(m.Name, fromRemote))
}

// restoreCommand is the full restore of a backup from the host's shell.
func restoreCommand(name string, fromRemote bool) string {
	if fromRemote {
		return "sudo logline restore --from-remote " + name
	}
	return "sudo logline restore " + name
}

// checkStagedConfig reads what the configuration step after the swap
// reads, in the staged /etc/logline, before anything changes: its
// install.json must read and the passwords in it open with its master
// key. Before, a backup whose install.json did not read was swapped in
// and the step only warned after it (F-417-6). A backup without a master
// key is let through as before: the step after the swap says so.
func checkStagedConfig(p Paths, staged string) error {
	in := func(path string) (string, error) {
		rel, err := filepath.Rel(p.Etc(), path)
		if err != nil {
			return "", err
		}
		return filepath.Join(staged, rel), nil
	}
	statePath, err := in(p.State())
	if err != nil {
		return err
	}
	var st State
	if err := readJSON(statePath, &st); err != nil {
		return fmt.Errorf("the backup's install.json does not read: %w", err)
	}
	keyPath, err := in(p.MasterKey())
	if err != nil {
		return err
	}
	var key secrets.Key
	if exists(keyPath) {
		if key, err = secrets.Load(keyPath); err != nil {
			return fmt.Errorf("the backup's master key: %w", err)
		}
	}
	if err := openPasswords(p, key, &st); err != nil {
		return fmt.Errorf("the backup: %w", err)
	}
	return nil
}
