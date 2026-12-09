// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Wimanaconda/logline/internal/auth"
)

// D-SEC-7: copies that leave the host are encrypted. A new target off
// the host (s3, sftp) needs the backup passphrase first; a target set
// before 1.6.0 without one keeps working, with a warning on the Health
// page and in doctor, and `logline backup seal` copies the newest backup
// there again, sealed, once a passphrase is set.

// ErrRemoteNeedsPassphrase is the refusal of a new target off the host
// while the host has no backup passphrase.
var ErrRemoteNeedsPassphrase = errors.New("a backup target off this host (s3, sftp) needs a backup passphrase first, so the copies there are encrypted: `sudo logline backup passphrase generate` (keep a copy of it apart from this host; a lost passphrase is a lost backup), then set the target")

// remoteTarget says whether a target's copies leave the host.
func remoteTarget(kind string) bool { return kind == TargetS3 || kind == TargetSFTP }

// CheckNewTarget refuses a target off the host while the host has no
// backup passphrase, unless it is the target already set (the same
// store, place and account, say with a new secret): that one was set
// before the rule and keeps working. A path target, on this host, is
// not concerned.
func CheckNewTarget(p Paths, t BackupTarget) error {
	if !remoteTarget(t.Type) || HasBackupPassphrase(p) {
		return nil
	}
	var cur BackupTarget
	if err := readJSON(p.BackupTargetFile(), &cur); err == nil {
		if cur.Type == "" {
			cur.Type = TargetS3
		}
		if sameTarget(cur, t) {
			return nil
		}
	}
	return ErrRemoteNeedsPassphrase
}

// sameTarget says whether two targets are the same store and place,
// whatever their credentials (a new access key is the same bucket): an
// endpoint or a host that differs is another target, even for the same
// bucket or path.
func sameTarget(a, b BackupTarget) bool {
	trim := func(s string) string { return strings.Trim(s, "/") }
	port := func(n int) int {
		if n == 0 {
			return 22
		}
		return n
	}
	if a.Type != b.Type {
		return false
	}
	switch a.Type {
	case TargetS3:
		return a.Endpoint == b.Endpoint && a.Region == b.Region && a.Bucket == b.Bucket && trim(a.Prefix) == trim(b.Prefix)
	case TargetSFTP:
		return strings.EqualFold(a.Host, b.Host) && port(a.Port) == port(b.Port) && a.User == b.User && a.Path == b.Path
	}
	return false
}

// SealResult says what `logline backup seal` copied.
type SealResult struct {
	Name     string   `json:"name"`
	Chain    []string `json:"chain,omitempty"`
	Location string   `json:"location"`
	Objects  int      `json:"objects"`
	Bytes    int64    `json:"bytes"`
}

// SealRemote copies a backup on this host to the target again, sealed
// with the backup passphrase, with every backup its ClickHouse part rests
// on, replacing the copies there: after it, that backup restores from
// the target without --allow-unsealed. name "" is the newest nightly
// backup on the host.
func SealRemote(ctx context.Context, p Paths, sys *Sys, t *BackupTarget, name, actor string) (res SealResult, err error) {
	log := sys.Log
	if t == nil {
		return res, errors.New("no backup target is set; `logline backup target set` names one")
	}
	if len(t.Passphrase) == 0 {
		return res, errors.New("this host has no backup passphrase: `sudo logline backup passphrase generate` sets one, then `logline backup seal` copies the newest backup sealed")
	}
	unlock, err := lockFile(p.BackupLock())
	if err != nil {
		return res, err
	}
	defer unlock()
	if name == "" {
		list, err := ListBackups(p, "")
		if err != nil {
			return res, err
		}
		for _, b := range list {
			if strings.HasPrefix(b.Name, BackupPrefix+"-") {
				name = b.Name
				break
			}
		}
		if name == "" {
			return res, errors.New("no backup on this host to seal; `sudo logline backup` takes one, and copies it sealed")
		}
	}
	if !backupNameRE.MatchString(name) {
		return res, fmt.Errorf("%q is not a backup's name; `logline backup list` shows them", name)
	}
	res = SealResult{Name: name, Location: t.Location()}
	defer func() {
		auditRoot(p, sys, auth.AuditEvent{Event: "backup.seal", Actor: actor, Via: "cli", Target: name, OK: err == nil, Error: errString(err),
			Details: map[string]any{"location": res.Location, "chain": res.Chain, "objects": res.Objects}})
	}()
	archive := filepath.Join(p.Backups(), name+".tar.gz")
	m, err := verifyArchive(archive)
	if err != nil {
		return res, fmt.Errorf("%s: %w", p.Host(archive), err)
	}
	if m.ClickHouse != nil {
		res.Chain = append(res.Chain, m.ClickHouse.Chain...)
	}
	// The links first: an increment at the target is only as good as its
	// chain there.
	for _, n := range append(append([]string(nil), res.Chain...), name) {
		if !backupNameRE.MatchString(n) {
			return res, fmt.Errorf("the manifest names an unexpected base %q", n)
		}
		a := filepath.Join(p.Backups(), n+".tar.gz")
		lm, err := verifyArchive(a)
		if err != nil {
			return res, fmt.Errorf("%s, to seal with %s: %w", n, name, err)
		}
		log.Step("Sealing " + n + " at " + res.Location)
		cp, err := copyBackup(ctx, log, p, t, lm, a)
		res.Objects += cp.Objects
		res.Bytes += cp.Bytes
		if err != nil {
			return res, fmt.Errorf("%s: %w", n, err)
		}
	}
	if err := WriteBackupIndex(p, sys, append(append([]string(nil), res.Chain...), name)...); err != nil {
		log.Warnf("the backup index for the Health page: %v", err)
	}
	return res, nil
}
