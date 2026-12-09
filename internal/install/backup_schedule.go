// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"time"
)

// DefaultBackupTime is when the nightly backup starts, local time, plus
// the timer's random delay of up to BackupTimerDelay.
const DefaultBackupTime = "02:30"

// BackupTimerDelay is the timer's RandomizedDelaySec: many hosts do not
// back up at the same minute.
const BackupTimerDelay = 30 * time.Minute

var backupTimeRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// ValidBackupTime says whether at is a time of day as HH:MM, 24-hour.
func ValidBackupTime(at string) bool { return backupTimeRE.MatchString(at) }

// backupAt is the nightly backup's time: the previous install's choice,
// else the default.
func (i *Installer) backupAt() string {
	if !ValidBackupTime(i.state.BackupAt) {
		i.state.BackupAt = ""
		return DefaultBackupTime
	}
	return i.state.BackupAt
}

// SetBackupSchedule changes the nightly backup's time of day (`logline
// backup schedule HH:MM`, the Backups page): install.json records it, so
// an upgrade or a re-run of the installer keeps it, and the timer is
// rewritten and restarted, which schedules its next run anew.
func SetBackupSchedule(ctx context.Context, p Paths, sys *Sys, at string) error {
	if !ValidBackupTime(at) {
		return fmt.Errorf("%q: the time is HH:MM, 24-hour, local time, such as 02:30", at)
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return fmt.Errorf("no install found at %s: %w", p.Host(p.State()), err)
	}
	st.BackupAt = at
	if at == DefaultBackupTime {
		st.BackupAt = ""
	}
	data, err := marshalIndent(st)
	if err != nil {
		return err
	}
	if err := sys.WriteFile(p.State(), data, 0o600, "", ""); err != nil {
		return err
	}
	if err := sys.WriteFile(p.Unit(BackupTimer), []byte(BackupTimerFile(at)), 0o644, "", ""); err != nil {
		return err
	}
	if sys.Rehearsal {
		return nil
	}
	if err := sys.Systemctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	if out, _ := sys.Quiet(ctx, "systemctl", "is-enabled", BackupTimer); out != "enabled" { // best effort: a disabled timer stays as the operator left it
		return nil
	}
	return sys.Systemctl(ctx, "restart", BackupTimer)
}

var timerAtRE = regexp.MustCompile(`(?m)^OnCalendar=\*-\*-\* (\d\d:\d\d):00$`)

// UnitBackupSchedule is the time the timer file names (anyone may read
// it; install.json is root's): what the Backups page shows. "" when the
// timer is not there or names something else.
func UnitBackupSchedule(p Paths) string {
	data, err := os.ReadFile(p.Unit(BackupTimer))
	if err != nil {
		return ""
	}
	if m := timerAtRE.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

// NextBackupWindow is when the next nightly run starts at the earliest
// and at the latest, in the host's time zone, after now.
func NextBackupWindow(at string, now time.Time) (from, to time.Time) {
	if !ValidBackupTime(at) {
		at = DefaultBackupTime
	}
	var h, m int
	fmt.Sscanf(at, "%d:%d", &h, &m) // cannot fail: the pattern matched two numbers
	local := now.Local()
	from = time.Date(local.Year(), local.Month(), local.Day(), h, m, 0, 0, time.Local)
	if !from.After(local) {
		from = time.Date(local.Year(), local.Month(), local.Day()+1, h, m, 0, 0, time.Local)
	}
	return from, from.Add(BackupTimerDelay)
}
