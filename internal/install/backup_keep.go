// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"

	"github.com/Wimanaconda/logline/internal/auth"
)

// MaxBackupKeep bounds how many nightly backups the host keeps: a year
// of nights.
const MaxBackupKeep = 365

// SetBackupKeep changes how many nightly backups this host keeps
// (`logline backup keep N`, the Backups page): install.json records it,
// so an upgrade or a re-run of the installer keeps it, and the nightly
// unit passes it to `logline backup --keep`. The unit is rewritten and
// systemd told; the next nightly run removes what is past the count.
func SetBackupKeep(ctx context.Context, p Paths, sys *Sys, keep int) error {
	if keep < 1 || keep > MaxBackupKeep {
		return fmt.Errorf("keep 1 to %d nightly backups", MaxBackupKeep)
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return fmt.Errorf("no install found at %s: %w", p.Host(p.State()), err)
	}
	// The passwords stay sealed as they were read: only the count moves.
	st.BackupKeep = keep
	data, err := marshalIndent(st)
	if err != nil {
		return err
	}
	if err := sys.WriteFile(p.State(), data, 0o600, "", ""); err != nil {
		return err
	}
	if err := sys.WriteFile(p.Unit(BackupUnit), []byte(BackupUnitFile(p, keep)), 0o644, "", ""); err != nil {
		return err
	}
	if sys.Rehearsal {
		return nil
	}
	return sys.Systemctl(ctx, "daemon-reload")
}

var unitKeepRE = regexp.MustCompile(`backup --scheduled --keep (\d+)`)

// UnitBackupKeep is the count the nightly unit passes on, read from the
// unit file, which anyone may read (install.json is root's): what the
// Backups page shows. 0 when the unit is not there.
func UnitBackupKeep(p Paths) int {
	data, err := os.ReadFile(p.Unit(BackupUnit))
	if err != nil {
		return 0
	}
	m := unitKeepRE.FindSubmatch(data)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(string(m[1])) // cannot fail: the pattern matched digits
	return n
}

// AuditRootEvent appends an event to the engine's audit log from a root
// command, as AuditRoot does, with the outcome and details the caller
// gives (the jobs the Settings pages run through the helper record
// their end with it).
func AuditRootEvent(p Paths, sys *Sys, ev auth.AuditEvent) { auditRoot(p, sys, ev) }
