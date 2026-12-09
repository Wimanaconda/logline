// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/state"
)

// backup is the freshness check, shared by doctor and the Health page:
// it reads backup-status.json, which the engine's group can read.
func (c *checker) backup(now time.Time) {
	if c.leader != "" && c.self != "" && c.leader != c.self {
		what := "leads the cluster and takes the nightly backup"
		if c.shard != 0 {
			what = fmt.Sprintf("takes the nightly backup of shard %d", c.shard)
		}
		c.r.Add("backup", health.OK, "node "+c.leader+" "+what+"; its doctor shows the last one", "")
		return
	}
	fix := "sudo logline backup; journalctl -u " + BackupUnit + " shows the nightly runs"
	st, err := ReadBackupStatus(c.p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if installedWithin(c.p, now, BackupStaleAfter) {
			c.r.Add("backup", health.OK, "no backup yet; the nightly timer takes the first one", "")
			return
		}
		c.r.Add("backup", health.Warn, "no backup has been taken", fix)
	case err != nil:
		c.r.Add("backup", health.Warn, "cannot read "+c.p.Host(c.p.BackupStatus())+": "+err.Error(), "")
	case !st.OK:
		c.r.Add("backup", health.Warn, fmt.Sprintf("the last backup, %s ago, failed: %s", age(now.Sub(st.Time)), st.Error), fix)
	case st.CopyError != "":
		c.r.Add("backup", health.Warn, fmt.Sprintf("the last backup, %s ago, worked on this host but its copy to %s failed: %s", age(now.Sub(st.Time)), orDash(st.Copy), st.CopyError), "sudo logline backup target test, then sudo logline backup")
	case now.Sub(st.Time) > BackupStaleAfter:
		c.r.Add("backup", health.Warn, fmt.Sprintf("the last backup is %s old (%s)", age(now.Sub(st.Time)), st.Name), fix)
	case st.LastFull.IsZero() && installedWithin(c.p, now, BackupStaleAfter):
		// A files-only run by hand on a new host, before the nightly timer
		// has taken its first backup with the events table: not stale yet
		// (#456).
		c.r.Add("backup", health.OK, fmt.Sprintf("%s, %s ago, files only; the nightly timer takes the first backup with the events table", st.Name, age(now.Sub(st.Time))), "")
	case st.LastFull.IsZero() || now.Sub(st.LastFull) > BackupStaleAfter:
		last := "has never been backed up"
		if !st.LastFull.IsZero() {
			last = "was last backed up " + age(now.Sub(st.LastFull)) + " ago (" + st.LastFullName + ")"
		}
		c.r.Add("backup", health.Warn, fmt.Sprintf("the last backup, %s ago, was files only; the events table %s", age(now.Sub(st.Time)), last), "sudo logline backup (without --no-clickhouse)")
	case !st.ClickHouse:
		c.r.Add("backup", health.OK, fmt.Sprintf("%s, %s ago, files only; the events table %s ago (%s)", st.Name, age(now.Sub(st.Time)), age(now.Sub(st.LastFull)), st.LastFullName), "")
	default:
		copied := ""
		if st.Copied {
			copied = ", copied to " + st.Copy
		}
		c.r.Add("backup", health.OK, fmt.Sprintf("%s, %s ago, %s, events table included%s", st.Name, age(now.Sub(st.Time)), Human(st.Size), copied), "")
	}
}

// installedWithin says the host was installed less than d ago. The CA is
// generated once, at the first install: a stable "installed at".
func installedWithin(p Paths, now time.Time, d time.Duration) bool {
	ca, err := os.Stat(p.CACert())
	return err == nil && now.Sub(ca.ModTime()) < d
}

// backupTarget warns while backups stay on this host alone: a lost disk
// or host takes them too. A target set, or `backup target none` saying
// the choice is deliberate, is the ok line. The file is root's; where it
// cannot be read (the engine's Health page) the check says nothing.
func (c *checker) backupTarget() {
	if IngestNode(c.p) {
		c.r.Add("backup target", health.OK, "this node holds no events and its state is the cluster's; a new bundle rebuilds it", "")
		return
	}
	kind, location, err := BackupTargetSummary(c.p)
	if errors.Is(err, os.ErrPermission) {
		// The engine's Health page: the index root writes after every
		// target change says the same.
		idx, ierr := ReadBackupIndex(c.p)
		if ierr != nil {
			return
		}
		kind, location, err = idx.Target, idx.Location, nil
	}
	switch {
	case err != nil:
		c.r.Add("backup target", health.Warn, "cannot read "+c.p.Host(c.p.BackupTargetFile())+": "+err.Error(), "sudo logline backup target")
	case kind == "":
		c.r.Add("backup target", health.Warn, "backups stay on this host alone; a lost disk or host takes them too", "sudo logline backup target set --path DIR | --bucket B ... | --host H ... (docs/BACKUP.md), or sudo logline backup target none to keep them here on purpose")
	case kind == TargetNone:
		c.r.Add("backup target", health.OK, "backups stay on this host, as chosen (logline backup target none)", "")
	default:
		c.r.Add("backup target", health.OK, "every backup is copied to "+location, "")
		switch {
		case !HasBackupPassphrase(c.p) && remoteTarget(kind):
			// D-SEC-7: a target off the host set before 1.6.0 keeps
			// working without one, and this says why it should not.
			c.r.Add("backup encryption", health.Warn, "the copies at "+location+" are not encrypted: whoever reads the target reads every secret of this install, and whoever can write it can leave a backup there for a restore to take",
				"sudo logline backup passphrase generate (keep a copy of it apart from this host: a lost passphrase is a lost backup), then sudo logline backup seal")
		case !HasBackupPassphrase(c.p):
			c.r.Add("backup encryption", health.Warn, "the copies at "+location+" are not encrypted: whoever reads the target reads every secret of this install",
				"sudo logline backup passphrase generate, then keep a copy of it apart from this host (a lost passphrase is a lost backup)")
		case newestCopyPlain(c.p) != "":
			c.r.Add("backup encryption", health.Warn, "the backup passphrase is set, but the newest copy at "+location+", "+newestCopyPlain(c.p)+", was made before it and is not encrypted; a restore from the target refuses it without --allow-unsealed",
				"sudo logline backup seal (or wait for the next nightly backup, whose copy is encrypted)")
		default:
			c.r.Add("backup encryption", health.OK, "the copies are encrypted with the backup passphrase; a lost passphrase is a lost backup, so keep a copy apart from this host", "")
		}
	}
}

// backupAccess is whether the nightly backup can reach the target from
// inside its sandbox ("backup target access"): doctor, as root, checks
// a directory on this host there and then; otherwise the last check
// recorded (by a test, a manual backup, doctor or the engine's
// twice-daily check through the helper) is reported. A path the sandbox
// cannot name, or a drop-in that does not match the target, is a
// warning whatever the record says.
func (c *checker) backupAccess(ctx context.Context, now time.Time) {
	if IngestNode(c.p) {
		return
	}
	kind, location, err := BackupTargetSummary(c.p)
	if errors.Is(err, os.ErrPermission) {
		idx, ierr := ReadBackupIndex(c.p)
		if ierr != nil {
			return
		}
		kind, location, err = idx.Target, idx.Location, nil
	}
	if err != nil || (kind != TargetPath && !remoteTarget(kind)) {
		return
	}
	const name = "backup target access"
	fix := "Settings, Backups, Test the target, or sudo logline backup target test (docs/BACKUP.md, \"The nightly backup's sandbox\")"
	if kind == TargetPath {
		if err := CheckBackupTargetPath(location); err != nil {
			c.r.Add(name, health.Warn, location+": "+err.Error(), "sudo logline backup target set --path DIR with another directory")
			return
		}
		if t := readTargetFile(c.p); t != nil {
			// Root can read the target, so the drop-in can be compared.
			if why := BackupDropInCurrent(c.p); why != "" {
				c.r.Add(name, health.Warn, why, "sudo logline backup target test (it writes the drop-in, then checks the target in the same sandbox)")
				return
			}
			if SandboxAvailable(c.sys) && !InBackupUnit() {
				cctx, cancel := context.WithTimeout(ctx, time.Minute)
				defer cancel()
				if _, err := CheckBackupTarget(cctx, c.p, &Sys{Log: &Log{Out: io.Discard}}, "doctor"); err != nil {
					c.r.Add(name, health.Warn, "cannot check the target: "+err.Error(), fix)
					return
				}
			}
		}
	}
	rec, err := ReadBackupCheck(c.p)
	switch {
	case errors.Is(err, os.ErrNotExist), err == nil && rec.Location != location:
		c.r.Add(name, health.OK, "not checked in the nightly backup's sandbox yet; the engine checks it twice a day, or test it now", "")
	case err != nil:
		c.r.Add(name, health.Warn, "cannot read "+c.p.Host(c.p.BackupCheckFile())+": "+err.Error(), "")
	case !rec.OK:
		where := "inside the nightly backup's sandbox"
		if !rec.Sandboxed {
			where = "as root"
		}
		c.r.Add(name, health.Warn, fmt.Sprintf("the nightly backup cannot use %s: the check %s ago (%s, %s) failed: %s", location, age(now.Sub(rec.Time)), rec.Via, where, rec.Error), fix)
	default:
		msg := fmt.Sprintf("the nightly backup's sandbox wrote, read back and removed a probe at %s %s ago", location, age(now.Sub(rec.Time)))
		if !rec.Sandboxed {
			msg = fmt.Sprintf("a probe at %s worked %s ago (as root: no sandbox could run for the check)", location, age(now.Sub(rec.Time)))
		}
		if rec.Total > 0 {
			msg += fmt.Sprintf("; %s free of %s there", Human(rec.Free), Human(rec.Total))
		}
		c.r.Add(name, health.OK, msg, "")
	}
}

// newestCopyPlain names the newest backup whose copy reached the target,
// when that copy was not sealed; "" otherwise, or without the index.
func newestCopyPlain(p Paths) string {
	idx, err := ReadBackupIndex(p)
	if err != nil {
		return ""
	}
	for _, b := range idx.Backups {
		if b.Copied {
			if b.Encrypted {
				return ""
			}
			return b.Name
		}
	}
	return ""
}

// backupTimer warns when the nightly timer is not enabled.
func (c *checker) backupTimer(ctx context.Context) {
	if c.sys.Rehearsal {
		return
	}
	out, _ := c.sys.Quiet(ctx, "systemctl", "is-enabled", BackupTimer) // best effort: systemctl failing and a missing unit both read as not enabled
	if out != "enabled" {
		if out == "" {
			out = "not installed"
		}
		c.r.Add("backup timer", health.Warn, BackupTimer+" is "+out+": no nightly backups", "systemctl enable --now "+BackupTimer+", or re-run logline install")
	}
}

// backupArchive, run by doctor as root, reads the latest archive back
// and checks every checksum, so a restore is known to work rather than
// assumed. The ClickHouse part is checked for presence; `logline restore
// --dry-run` checksums it too.
func (c *checker) backupArchive() {
	st, err := ReadBackupStatus(c.p)
	if err != nil || !st.OK || st.Archive == "" {
		return
	}
	if _, err := os.Stat(st.Archive); err != nil {
		c.r.Add("backup archive", health.Warn, "the latest archive is gone: "+err.Error(), "sudo logline backup")
		return
	}
	m, err := verifyArchive(st.Archive)
	if err != nil {
		if os.IsPermission(err) {
			return
		}
		c.r.Add("backup archive", health.Fail, st.Name+" does not verify: "+err.Error(), "sudo logline backup takes a new one; keep the damaged file for a bug report")
		return
	}
	msg := fmt.Sprintf("%s verifies (%d entries)", m.Name, len(m.Files))
	if m.ClickHouse != nil {
		if !exists(c.p.ClickHouseBackups() + string(os.PathSeparator) + m.ClickHouse.Backup) {
			c.r.Add("backup archive", health.Warn, m.Name+": its ClickHouse part is missing from "+c.p.Host(c.p.ClickHouseBackups()), "sudo logline backup")
			return
		}
		for _, link := range m.ClickHouse.Chain {
			if !exists(c.p.ClickHouseBackups() + string(os.PathSeparator) + link) {
				c.r.Add("backup archive", health.Warn, fmt.Sprintf("%s rests on %s, whose ClickHouse part is missing from %s", m.Name, link, c.p.Host(c.p.ClickHouseBackups())), "sudo logline backup --full")
				return
			}
		}
		msg += "; ClickHouse part present"
		if n := len(m.ClickHouse.Chain); n > 0 {
			msg += fmt.Sprintf(" (an increment; the %d backups it rests on are present)", n)
		}
	}
	c.r.Add("backup archive", health.OK, msg, "")
}

// age formats a duration the way people say it.
func age(d time.Duration) string {
	switch {
	case d < 0:
		return "0m"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	default:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
}

// shardBackups is the leader's view of the nightly backups on a cluster
// of shards: every shard's last one, from the store, recent and whole.
func (c *checker) shardBackups(st state.Store, loc cluster.Local, now time.Time) {
	got, err := cluster.ReadShardBackups(st, loc.Shards())
	if err != nil {
		c.r.Add("backup shards", health.Warn, "cannot read the shards' backup records: "+err.Error(), "")
		return
	}
	have := map[int]cluster.ShardBackup{}
	for _, b := range got {
		have[b.Shard] = b
	}
	var bad, good []string
	for _, s := range loc.Shards() {
		b, ok := have[s]
		switch {
		case !ok:
			bad = append(bad, fmt.Sprintf("shard %d: none recorded yet", s))
		case !b.OK:
			bad = append(bad, fmt.Sprintf("shard %d: the last, on %s %s ago, failed: %s", s, b.Node, age(now.Sub(b.Time)), b.Error))
		case now.Sub(b.Time) > BackupStaleAfter:
			bad = append(bad, fmt.Sprintf("shard %d: the last is %s old (%s on %s)", s, age(now.Sub(b.Time)), b.Name, b.Node))
		case b.CopyError != "":
			bad = append(bad, fmt.Sprintf("shard %d: %s on %s worked, its copy to %s failed: %s", s, b.Name, b.Node, orDash(b.Copy), b.CopyError))
		default:
			good = append(good, fmt.Sprintf("shard %d: %s on %s, %s ago", s, b.Name, b.Node, age(now.Sub(b.Time))))
		}
	}
	if len(bad) > 0 {
		c.r.Add("backup shards", health.Warn, strings.Join(bad, "; "), "the nightly timer on each shard's backup node takes it (`logline cluster status` names the node); `sudo logline backup` there takes one now")
		return
	}
	c.r.Add("backup shards", health.OK, strings.Join(good, "; "), "")
}
