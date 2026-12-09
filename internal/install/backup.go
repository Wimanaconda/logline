// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/backup"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/geoip"
)

// Backups: `logline backup` archives /etc/logline and the engine's data
// directory into one root-only tarball under /var/lib/logline/backups and
// has ClickHouse write the events table to its backups disk with
// `BACKUP TABLE ... TO Disk('backups', name)`; the archive's manifest
// carries checksums of both. `logline restore` verifies all of it before
// it changes anything, keeps a pre-restore copy of the files, restores the
// table next to the live one and swaps it in, then swaps the files in and
// restarts the services. Both run as root and are audited.

// Backup names: a prefix and a UTC timestamp, so they sort by time.
const (
	BackupPrefix     = "logline"
	PreRestorePrefix = "pre-restore"
	backupStamp      = "20060102T150405Z"
	// BackupStaleAfter is when the freshness check starts to warn: a
	// nightly backup plus the timer's random delay and some slack.
	BackupStaleAfter = 36 * time.Hour
	// DefaultBackupKeep is how many nightly backups retention keeps.
	DefaultBackupKeep = 7
	// BackupFullEvery is how old a chain's complete copy may be before
	// the nightly backup takes a new complete copy instead of an
	// increment on the chain.
	BackupFullEvery = 7 * 24 * time.Hour
	// preRestoreKeep is how many pre-restore copies are kept.
	preRestoreKeep = 3
)

var (
	backupNameRE = regexp.MustCompile(`^(logline|pre-restore|pre-upgrade)-\d{8}T\d{6}Z$`)
	identRE      = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	backupIDRE   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// baseBackupRE finds the base in the .backup file ClickHouse writes
	// into an increment, for the listing.
	baseBackupRE = regexp.MustCompile(`<base_backup>Disk\('` + ClickHouseBackupDisk + `', '([A-Za-z0-9_-]+)'\)</base_backup>`)
)

// backupTrees are the top-level names inside an archive.
var backupTrees = []string{"etc", "engine"}

// The backup passphrase is never archived: a backup that carried it would
// open itself (docs/BACKUP.md, "Encryption").
func (p Paths) trees() []backup.Tree {
	return []backup.Tree{{Name: "etc", Dir: p.Etc(), Exclude: []string{backupPassphraseName}}, {Name: "engine", Dir: p.EngineData(), Exclude: []string{geoip.UploadsDir}}}
}

func (p Paths) treeDir(name string) string {
	if name == "etc" {
		return p.Etc()
	}
	return p.EngineData()
}

// BackupOptions drive one backup.
type BackupOptions struct {
	To         string     // directory for the archive; default Paths.Backups()
	Keep       int        // archives of this kind to keep in that directory; 0 keeps all
	ClickHouse bool       // also back up the events table
	Client     *ch.Client // nil: opened from engine.env (not in a rehearsal)
	Prefix     string     // BackupPrefix unless set
	Actor      string     // who asked, for the audit line
	Via        string     // cli or timer
	Version    string     // engine version, recorded in the manifest
	Now        func() time.Time
	// LocalOnly skips the copy to the backup target when one is set.
	LocalOnly bool
	// Full takes a complete copy of the events table even when the
	// newest backup could serve as the base of an increment.
	Full bool
	// Target is where the copy goes; nil reads the host's target
	// (backup_remote.go), none in a rehearsal.
	Target *BackupTarget
	// skipMissing leaves out a tree whose directory is gone: the
	// pre-restore copy of a host whose data directory was lost.
	skipMissing bool
}

// BackupResult says what one backup produced.
type BackupResult struct {
	Name       string        `json:"name"`
	Archive    string        `json:"archive"`
	Size       int64         `json:"size"`
	Files      int           `json:"files"`
	Skipped    []string      `json:"skipped,omitempty"`
	ClickHouse bool          `json:"clickhouse"`
	Rows       int64         `json:"rows"`
	Pruned     []string      `json:"pruned,omitempty"`
	Duration   time.Duration `json:"duration"`
	// Base is the backup this one's ClickHouse part is an increment on;
	// "" for a complete copy. Chain is every backup it rests on.
	Base  string   `json:"base,omitempty"`
	Chain []string `json:"chain,omitempty"`
	// Copy is what the copy to the backup target did, when one is set.
	Copy *BackupCopy `json:"copy,omitempty"`
}

// BackupStatus is backup-status.json, written after every scheduled or
// manual backup and read by the freshness check. It carries no secrets
// and is readable by the engine's group.
type BackupStatus struct {
	Time       time.Time `json:"time"`
	OK         bool      `json:"ok"`
	Name       string    `json:"name,omitempty"`
	Archive    string    `json:"archive,omitempty"`
	Size       int64     `json:"size,omitempty"`
	ClickHouse bool      `json:"clickhouse"`
	Rows       int64     `json:"rows,omitempty"`
	Base       string    `json:"base,omitempty"` // the ClickHouse part is an increment on this backup
	DurationMS int64     `json:"duration_ms"`
	Error      string    `json:"error,omitempty"`
	// Copy is the backup target (s3://bucket/prefix) when one is set;
	// Copied says the copy worked, CopyError why it did not. A backup
	// run with --local-only has the target and neither.
	Copy      string `json:"copy,omitempty"`
	Copied    bool   `json:"copied,omitempty"`
	CopyError string `json:"copy_error,omitempty"`
	// LastFull is the last backup that worked and had the events table,
	// carried over by runs that failed or were files only.
	LastFull     time.Time `json:"last_full,omitempty"`
	LastFullName string    `json:"last_full_name,omitempty"`
	// LastOK is the last backup that worked, LastFailure the last that
	// failed or whose copy did not reach the target, with its reason:
	// carried over, so the Backups page shows both whatever ran last.
	LastOK           time.Time `json:"last_ok,omitempty"`
	LastOKName       string    `json:"last_ok_name,omitempty"`
	LastFailure      time.Time `json:"last_failure,omitempty"`
	LastFailureError string    `json:"last_failure_error,omitempty"`
}

// InstalledBackupKeep is the retention the install chose (install.json),
// or the default.
func InstalledBackupKeep(p Paths) int {
	var st State
	if err := readJSON(p.State(), &st); err == nil && st.BackupKeep > 0 {
		return st.BackupKeep
	}
	return DefaultBackupKeep
}

// ReadBackupStatus reads the last backup's outcome.
func ReadBackupStatus(p Paths) (BackupStatus, error) {
	var st BackupStatus
	err := readJSON(p.BackupStatus(), &st)
	return st, err
}

// Backup takes one backup. It needs root on a real host; in a rehearsal
// it archives the files under the rehearsal root and leaves ClickHouse
// out unless a client is given.
func Backup(ctx context.Context, p Paths, sys *Sys, opt BackupOptions) (BackupResult, error) {
	if err := sys.Dir(p.Backups(), 0o700, "", ""); err != nil {
		return BackupResult{}, err
	}
	unlock, err := lockFile(p.BackupLock())
	if err != nil {
		return BackupResult{}, err
	}
	defer unlock()
	return backupLocked(ctx, p, sys, opt)
}

func backupLocked(ctx context.Context, p Paths, sys *Sys, opt BackupOptions) (res BackupResult, err error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Prefix == "" {
		opt.Prefix = BackupPrefix
	}
	if opt.Via == "" {
		opt.Via = "cli"
	}
	start := opt.Now().UTC()
	log := sys.Log
	defer func() {
		res.Duration = time.Since(start)
		if opt.Prefix != BackupPrefix {
			return // the pre-restore copy is reported by the restore
		}
		st := BackupStatus{Time: start, OK: err == nil, Name: res.Name, ClickHouse: res.ClickHouse, Rows: res.Rows, Base: res.Base, DurationMS: res.Duration.Milliseconds()}
		details := map[string]any{"name": res.Name, "clickhouse": res.ClickHouse, "duration_ms": st.DurationMS}
		if res.Base != "" {
			details["base"] = res.Base
		}
		if err == nil {
			st.Archive, st.Size = res.Archive, res.Size
			details["archive"], details["size"], details["files"], details["rows"] = res.Archive, res.Size, res.Files, res.Rows
			if len(res.Pruned) > 0 {
				details["pruned"] = res.Pruned
			}
			if res.Copy != nil {
				st.Copy, st.Copied, st.CopyError = res.Copy.Location, res.Copy.Error == "" && !res.Copy.Skipped, res.Copy.Error
				details["copy"] = res.Copy.Location
				details["copied"] = st.Copied
				if st.Copied {
					details["copy_objects"], details["copy_bytes"] = res.Copy.Objects, res.Copy.Bytes
				}
				if res.Copy.Error != "" {
					details["copy_error"] = res.Copy.Error
				}
			}
		} else {
			st.Error = err.Error()
		}
		if werr := writeBackupStatus(p, sys, st); werr != nil {
			log.Warnf("cannot write %s: %v", p.Host(p.BackupStatus()), werr)
		}
		if !sys.Rehearsal && (st.ClickHouse || !st.OK) {
			recordShardBackup(ctx, p, log, opt.Client, st)
		}
		auditRoot(p, sys, auth.AuditEvent{Event: "backup.run", Actor: opt.Actor, Via: opt.Via, Target: res.Name, OK: err == nil, Error: errString(err), Details: details})
	}()

	to := opt.To
	if to == "" {
		to = p.Backups()
	}
	to, err = filepath.Abs(to)
	if err != nil {
		return res, err
	}
	if err := backupDir(sys, to); err != nil {
		return res, err
	}
	res.Name = opt.Prefix + "-" + start.Format(backupStamp)
	res.Archive = filepath.Join(to, res.Name+".tar.gz")
	if exists(res.Archive) {
		return res, fmt.Errorf("%s already exists; wait a second and run again", res.Archive)
	}
	host, _ := os.Hostname() // best effort: the manifest records "" for a host without a name
	m := &backup.Manifest{Name: res.Name, Created: start, Host: host, EngineVersion: opt.Version}
	if loc, ok, cerr := LoadCluster(p); cerr == nil && ok {
		m.Node, m.Cluster = loc.This, loc.Name
		if self := loc.Self(); self != nil && self.Has(cluster.RoleData) {
			m.Shard = self.Shard
		}
	}
	phase := backupPhases(p, sys, opt)

	if opt.ClickHouse {
		phase("ClickHouse backup")
		client := opt.Client
		if client == nil && !sys.Rehearsal {
			if client, err = installedClient(p); err != nil {
				return res, err
			}
		}
		if client == nil {
			log.Infof("rehearsal: the events table is not backed up")
		} else {
			base, chain := chooseBase(p, sys, opt, start)
			part, err := backupClickHouse(ctx, sys, p, client, res.Name, base)
			if err != nil {
				return res, fmt.Errorf("ClickHouse: %w", err)
			}
			part.Base, part.Chain = base, chain
			m.ClickHouse = part
			res.ClickHouse, res.Rows, res.Base, res.Chain = true, part.Rows, base, chain
		}
	}
	keepCH := false
	defer func() {
		if err != nil && m.ClickHouse != nil && !keepCH {
			dir := filepath.Join(p.ClickHouseBackups(), res.Name)
			if rerr := removeOnBackupsDisk(p, res.Name); rerr != nil {
				log.Warnf("cannot remove the ClickHouse part %s of the failed backup: %v", p.Host(dir), rerr)
			}
		}
	}()

	phase("Archiving the files")
	// On the clickhouse backend the documents live in ClickHouse; the
	// data directory gets a current copy first, so the archive holds the
	// state whatever the backend.
	if err := mirrorState(ctx, p, sys, opt.Client); err != nil {
		return res, fmt.Errorf("state: %w", err)
	}
	var trees []backup.Tree
	for _, t := range p.trees() {
		if opt.skipMissing && !exists(t.Dir) {
			log.Warnf("%s is missing; left out", p.Host(t.Dir))
			continue
		}
		trees = append(trees, t)
		log.Infof("archiving %s", p.Host(t.Dir))
	}
	if err := writeArchive(res.Archive, m, trees); err != nil {
		return res, err
	}
	if err := sys.Chown(res.Archive, "", ""); err != nil {
		os.Remove(res.Archive)
		return res, err
	}
	// Read it back: a backup that does not verify is not a backup.
	phase("Verifying the archive")
	if _, err := verifyArchive(res.Archive); err != nil {
		os.Remove(res.Archive)
		return res, fmt.Errorf("the new archive does not verify: %w", err)
	}
	keepCH = true
	if st, err := os.Stat(res.Archive); err == nil {
		res.Size = st.Size()
	}
	res.Files, res.Skipped = len(m.Files), m.Skipped
	for _, s := range m.Skipped {
		log.Warnf("not a regular file or directory, left out: %s", s)
	}
	log.Infof("wrote %s (%s, %d entries), verified", p.Host(res.Archive), Human(res.Size), res.Files)

	// The copy off the host: a failure here is reported, in the status
	// and the audit line, and does not undo the backup on this host.
	var copied []string // what reached the target tonight, for the index
	defer func() {
		if ierr := WriteBackupIndex(p, sys, copied...); ierr != nil {
			log.Warnf("the backup index for the Health page: %v", ierr)
		}
	}()
	target := opt.Target
	if target == nil && !sys.Rehearsal && opt.Prefix == BackupPrefix && opt.To == "" {
		t, terr := ReadBackupTarget(p, MasterKey(p))
		if terr != nil {
			log.Warnf("%v; the backup stays on this host", terr)
			res.Copy = &BackupCopy{Error: terr.Error()}
		}
		target = t
	}
	if target != nil {
		if opt.LocalOnly {
			res.Copy = &BackupCopy{Location: target.Location(), Skipped: true}
			log.Infof("--local-only: not copied to %s", target.Location())
		} else {
			phase("Copy to " + target.Location())
			cp, cerr := copyBackup(ctx, log, p, target, m, res.Archive)
			if cerr == nil {
				copied = append(copied, res.Name)
			}
			if cerr == nil && m.ClickHouse != nil && len(m.ClickHouse.Chain) > 0 {
				var links []string
				links, cerr = copyChain(ctx, log, p, target, m.ClickHouse.Chain, &cp)
				copied = append(copied, links...)
			}
			if cerr != nil {
				cp.Error = cerr.Error()
				log.Warnf("the copy to %s failed: %v; the backup on this host stands", target.Location(), cerr)
			}
			res.Copy = &cp
		}
	}

	// The days of exported indexes leave as Parquet (D133-4): after the
	// copy, whatever became of it, on the node that backs up the shard.
	if target != nil && !opt.LocalOnly && opt.Prefix == BackupPrefix && !sys.Rehearsal {
		RunExport(ctx, log, p, sys, opt.Client, target) // reported in the log and the export status
	}

	if opt.Keep > 0 {
		phase("Retention")
		if target != nil && res.Copy != nil && res.Copy.Error == "" && !res.Copy.Skipped {
			// The target keeps the count; this host keeps the current
			// chain, the one the newest backup of the events table rests
			// on, so the disk holds one copy of the table rather than two.
			keep := currentChain(p, sys, to)
			log.Infof("retention: %s keeps %d; this host keeps the current chain (%d)", target.Location(), opt.Keep, keep)
			res.Pruned = pruneBackups(p, sys, to, opt.Prefix, keep)
			pruneRemoteKeep(ctx, log, target, opt.Keep)
		} else {
			// No target, or the night's copy did not happen: the host
			// keeps the count, so nothing is lost while the target is
			// unreachable, and the copies of what it removes go too.
			res.Pruned = pruneBackups(p, sys, to, opt.Prefix, opt.Keep)
			if target != nil && !opt.LocalOnly {
				pruneRemote(ctx, log, target, res.Pruned)
			}
		}
	}
	return res, nil
}

// backupPhases numbers a nightly-kind backup's phases on the terminal
// ("==> [2/5] Archiving the files"), so the Backups page's job panel and
// the nightly unit's journal show how far a backup is; the phases are
// counted from what this run will do. A pre-restore or pre-upgrade copy
// keeps its phases to install.log, inside the restore's or upgrade's own
// numbered steps.
func backupPhases(p Paths, sys *Sys, opt BackupOptions) func(string) {
	if opt.Prefix != BackupPrefix {
		return sys.Log.Phase
	}
	total := 2 // archive, verify
	if opt.ClickHouse {
		total++
	}
	copies := opt.Target != nil
	if !copies && !sys.Rehearsal && opt.To == "" {
		kind, _, _ := BackupTargetSummary(p) // best effort: a target that cannot be read is reported when the copy reads it
		copies = kind == TargetS3 || kind == TargetPath || kind == TargetSFTP
	}
	if copies && !opt.LocalOnly {
		total++ // the copy
	}
	if opt.Keep > 0 {
		total++
	}
	n := 0
	return func(name string) {
		if n < total {
			n++
		}
		sys.Log.Step(fmt.Sprintf("[%d/%d] %s", n, total, name))
	}
}

// currentChain is how many of the newest nightly backups in dir make up
// the chain the newest backup of the events table rests on: that backup,
// everything back to its complete copy, and any later files-only
// backups. At least one.
func currentChain(p Paths, sys *Sys, dir string) int {
	names := listArchives(dir, BackupPrefix, !sys.Rehearsal)
	for i := len(names) - 1; i >= 0; i-- {
		if !exists(filepath.Join(p.ClickHouseBackups(), names[i])) {
			continue
		}
		root := names[i]
		if m, err := verifyArchive(filepath.Join(dir, names[i]+".tar.gz")); err == nil && m.ClickHouse != nil && len(m.ClickHouse.Chain) > 0 {
			root = m.ClickHouse.Chain[0]
		}
		for j := i; j >= 0; j-- {
			if names[j] == root {
				return len(names) - j
			}
		}
		return len(names) - i
	}
	return 1
}

// backupDir makes sure an archive directory exists and is not open to
// other users: the default one is repaired to root 0700, another one
// given with --to is created 0700 or, if it exists, warned about.
func backupDir(sys *Sys, dir string) error {
	st, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return sys.Dir(dir, 0o700, "", "")
	}
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st.Mode().Perm()&0o077 != 0 && !sys.Rehearsal {
		sys.Log.Warnf("%s is mode %04o; the archive itself is root 0600, but consider chmod 0700 on the directory", dir, st.Mode().Perm())
	}
	return nil
}

func writeArchive(path string, m *backup.Manifest, trees []backup.Tree) error {
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	_ = os.Remove(tmp)                                                   // best effort: a leftover of an interrupted run; O_EXCL below refuses one that stays
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the archive's temporary file beside it, O_EXCL
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(f, 1<<20)
	err = backup.Write(bw, m, trees)
	if err == nil {
		err = bw.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp, 0o600)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func verifyArchive(path string) (*backup.Manifest, error) {
	f, err := os.Open(path) // #nosec G304 -- a backup archive in the backup directory, or the one root names
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return backup.Verify(bufio.NewReaderSize(f, 1<<20), backupTrees)
}

// installedClient opens ClickHouse with the installed engine's settings.
func installedClient(p Paths) (*ch.Client, error) {
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w (run as root)", p.Host(p.EngineEnv()), err)
	}
	dsn := env["LOGLINE_CH_DSN"]
	if dsn == "" {
		return nil, fmt.Errorf("%s has no LOGLINE_CH_DSN", p.Host(p.EngineEnv()))
	}
	return ch.Open(dsn, "")
}

// chooseBase decides whether the night's ClickHouse backup is an
// increment and on what: the newest backup in the directory whose part
// is on the disk and whose archive verifies, unless the chain it belongs
// to rests on a complete copy older than BackupFullEvery, or --full was
// given, or this is not a nightly backup into the default directory
// (pre-restore and pre-upgrade copies, and --to backups, stay complete
// and independent). It returns the base's name and the chain the new
// backup will rest on, both empty for a complete copy.
func chooseBase(p Paths, sys *Sys, opt BackupOptions, now time.Time) (string, []string) {
	if opt.Full || opt.Prefix != BackupPrefix || opt.To != "" {
		return "", nil
	}
	names := listArchives(p.Backups(), BackupPrefix, !sys.Rehearsal)
	for i := len(names) - 1; i >= 0; i-- {
		n := names[i]
		if !exists(filepath.Join(p.ClickHouseBackups(), n)) {
			continue // files only, or its part is gone: not a base
		}
		m, err := verifyArchive(filepath.Join(p.Backups(), n+".tar.gz"))
		if err != nil {
			sys.Log.Warnf("%s does not verify (%v); taking a complete copy of the events table", n, err)
			return "", nil
		}
		if m.ClickHouse == nil || m.ClickHouse.Database != "logline" || m.ClickHouse.Table != "events" {
			continue
		}
		root := n
		if len(m.ClickHouse.Chain) > 0 {
			root = m.ClickHouse.Chain[0]
		}
		rootTime, err := time.Parse(backupStamp, root[strings.LastIndexByte(root, '-')+1:])
		if err != nil || now.Sub(rootTime) >= BackupFullEvery {
			sys.Log.Infof("the chain's complete copy %s is %s old; taking a new complete copy", root, age(now.Sub(rootTime)))
			return "", nil
		}
		for _, link := range m.ClickHouse.Chain {
			if !exists(filepath.Join(p.ClickHouseBackups(), link)) {
				sys.Log.Warnf("%s rests on %s, whose part is gone; taking a complete copy of the events table", n, link)
				return "", nil
			}
		}
		return n, append(append([]string(nil), m.ClickHouse.Chain...), n)
	}
	return "", nil
}

// backupClickHouse has ClickHouse write the events table to its backups
// disk, as an increment on base when one is named, waits for it, and
// checksums what it wrote.
func backupClickHouse(ctx context.Context, sys *Sys, p Paths, client *ch.Client, name, base string) (*backup.ClickHouse, error) {
	part := &backup.ClickHouse{Disk: ClickHouseBackupDisk, Backup: name, Database: "logline", Table: "events"}
	table := fmt.Sprintf("`%s`.`%s`", part.Database, part.Table)
	res, err := client.Query(ctx, "SELECT count() FROM "+table)
	if err != nil {
		return nil, err
	}
	if len(res.Rows) > 0 && len(res.Rows[0]) > 0 {
		part.Rows = toInt(res.Rows[0][0])
	}
	// best effort: a table whose engine cannot be read is recorded as plain; the restore reads the host's form again
	if eng, err := client.Query(ctx, fmt.Sprintf("SELECT engine FROM system.tables WHERE database = '%s' AND name = '%s'", part.Database, part.Table)); err == nil && len(eng.Rows) > 0 && len(eng.Rows[0]) > 0 {
		part.Replicated = strings.HasPrefix(fmt.Sprint(eng.Rows[0][0]), "Replicated")
	}
	sql := fmt.Sprintf("BACKUP TABLE %s TO Disk('%s', '%s')", table, part.Disk, name)
	if base != "" {
		if !backupNameRE.MatchString(base) {
			return nil, fmt.Errorf("%q is not a backup name", base)
		}
		sql += fmt.Sprintf(" SETTINGS base_backup = Disk('%s', '%s')", part.Disk, base)
		sys.Log.Infof("%s (%d rows, an increment on %s)", sql, part.Rows, base)
	} else {
		sys.Log.Infof("%s (%d rows, a complete copy)", sql, part.Rows)
	}
	id, err := startBackupOp(ctx, client, sql+" ASYNC")
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(p.ClickHouseBackups(), name)
	if err := waitBackupOp(ctx, sys.Log, client, id, "BACKUP_CREATED"); err != nil {
		if rerr := removeOnBackupsDisk(p, name); rerr != nil {
			sys.Log.Warnf("cannot remove the incomplete ClickHouse backup %s: %v", p.Host(dir), rerr)
		}
		return nil, err
	}
	if part.Files, err = backup.HashTree(dir); err != nil {
		return nil, fmt.Errorf("checksumming %s: %w", p.Host(dir), err)
	}
	if len(part.Files) == 0 {
		return nil, fmt.Errorf("ClickHouse reported the backup created but %s is empty", p.Host(dir))
	}
	sys.Log.Infof("ClickHouse backup %s: %d files", p.Host(dir), len(part.Files))
	return part, nil
}

// NightlyBackupNode says which node takes the nightly backup of this
// node's events: on a cluster with more than one data node the leader
// (docs/CLUSTER.md), so the replicated table is backed up once a night
// rather than once per node; on a cluster of shards the node that backs
// up this node's shard (the leader for its own, the node it recorded for
// the others, cluster.BackupNode). A node whose lease has lapsed takes
// it anyway. mine is true where this host should back up, always on a
// single host.
func NightlyBackupNode(ctx context.Context, p Paths, client *ch.Client) (node string, mine bool, err error) {
	loc, ok, err := LoadCluster(p)
	if err != nil || !ok || len(loc.With(cluster.RoleData)) < 2 {
		return "", true, err
	}
	st, _, err := OpenState(ctx, p, client)
	if err != nil {
		return "", true, err
	}
	defer st.Close()
	holder, valid, err := (&cluster.Lease{Store: st}).Holder()
	if err != nil || !valid {
		return loc.This, true, err
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleData) || !loc.Sharded() {
		return holder, holder == loc.This, nil
	}
	node, err = cluster.BackupNode(st, loc.Membership, holder, self.Shard, time.Now())
	return node, node == loc.This, err
}

// recordShardBackup records a backup in the cluster's store as its
// shard's last, on a data node of a cluster of shards, so the leader's
// doctor, the Cluster page and `cluster status` name every shard's
// backup. Best effort: the backup stands either way.
func recordShardBackup(ctx context.Context, p Paths, log *Log, client *ch.Client, st BackupStatus) {
	loc, ok, err := LoadCluster(p)
	if err != nil || !ok {
		return
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleData) || !loc.Sharded() {
		return
	}
	if client == nil {
		if client, err = installedClient(p); err != nil {
			log.Warnf("not recorded as shard %d's backup: %v", self.Shard, err)
			return
		}
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	store, _, err := OpenState(rctx, p, client)
	if err != nil {
		log.Warnf("not recorded as shard %d's backup: %v", self.Shard, err)
		return
	}
	defer store.Close()
	b := cluster.ShardBackup{Shard: self.Shard, Node: loc.This, Name: st.Name, Time: st.Time, OK: st.OK, ClickHouse: st.ClickHouse, Size: st.Size,
		Copy: st.Copy, Copied: st.Copied, CopyError: st.CopyError, Error: st.Error}
	if err := cluster.WriteShardBackup(store, b); err != nil {
		log.Warnf("not recorded as shard %d's backup: %v", self.Shard, err)
		return
	}
	log.Infof("recorded as shard %d's last backup in the cluster's store", self.Shard)
}

// startBackupOp runs an ASYNC BACKUP or RESTORE and returns its id.
func startBackupOp(ctx context.Context, client *ch.Client, sql string) (string, error) {
	res, err := client.Query(ctx, sql)
	if err != nil {
		return "", err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) == 0 {
		return "", errors.New("no operation id in the reply")
	}
	id := fmt.Sprint(res.Rows[0][0])
	if !backupIDRE.MatchString(id) {
		return "", fmt.Errorf("unexpected operation id %q", id)
	}
	return id, nil
}

// waitBackupOp polls system.backups until the operation finishes.
func waitBackupOp(ctx context.Context, log *Log, client *ch.Client, id, done string) error {
	last := time.Now()
	for {
		res, err := client.Query(ctx, fmt.Sprintf("SELECT status, error FROM system.backups WHERE id = '%s'", id))
		if err != nil {
			return err
		}
		if len(res.Rows) == 0 || len(res.Rows[0]) < 2 {
			return fmt.Errorf("operation %s is not in system.backups", id)
		}
		status, msg := fmt.Sprint(res.Rows[0][0]), fmt.Sprint(res.Rows[0][1])
		switch {
		case status == done:
			return nil
		case strings.HasSuffix(status, "_FAILED") || strings.HasSuffix(status, "_CANCELLED"):
			return fmt.Errorf("%s: %s", strings.ToLower(status), msg)
		}
		if time.Since(last) > 30*time.Second {
			log.Infof("still %s", strings.ToLower(status))
			last = time.Now()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// pruneBackups keeps the newest keep archives with the prefix in dir and
// removes the rest, with their ClickHouse parts, except a backup that a
// kept one rests on: an increment restores only with its whole chain,
// so the chain stays as long as any backup on it is kept. Only
// root-owned archives count, so a file planted before the directory
// became root-only cannot push real backups out.
func pruneBackups(p Paths, sys *Sys, dir, prefix string, keep int) []string {
	names := listArchives(dir, prefix, !sys.Rehearsal)
	var pruned []string
	if len(names) > keep {
		needed := map[string]string{} // base -> the kept backup resting on it
		if prefix == BackupPrefix {
			for _, kept := range names[len(names)-keep:] {
				m, err := verifyArchive(filepath.Join(dir, kept+".tar.gz"))
				if err != nil || m.ClickHouse == nil {
					continue // best effort: a damaged kept archive is doctor's finding; its bases are then pruned with the rest
				}
				for _, link := range m.ClickHouse.Chain {
					if _, ok := needed[link]; !ok {
						needed[link] = kept
					}
				}
			}
		}
		for _, n := range names[:len(names)-keep] {
			if by, ok := needed[n]; ok {
				sys.Log.Infof("retention: kept %s, which %s rests on", n, by)
				continue
			}
			if err := os.Remove(filepath.Join(dir, n+".tar.gz")); err != nil {
				sys.Log.Warnf("retention: %v", err)
				continue
			}
			if rerr := removeOnBackupsDisk(p, n); rerr != nil {
				sys.Log.Warnf("retention: the ClickHouse part of %s: %v", n, rerr)
			}
			pruned = append(pruned, n)
			sys.Log.Infof("retention: removed %s", n)
		}
	}
	return pruned
}

// listArchives returns backup names with the prefix in dir, oldest first;
// with rootOwned, only archives only root could have written.
func listArchives(dir, prefix string, rootOwned bool) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		n, ok := strings.CutSuffix(e.Name(), ".tar.gz")
		if !ok || !e.Type().IsRegular() || !strings.HasPrefix(n, prefix+"-") || !backupNameRE.MatchString(n) {
			continue
		}
		if rootOwned {
			if info, err := e.Info(); err != nil || rootOnly(info) != nil {
				continue
			}
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// BackupInfo is one archive as `logline backup list` shows it.
type BackupInfo struct {
	Name       string    `json:"name"`
	Archive    string    `json:"archive"`
	Size       int64     `json:"size"`
	Time       time.Time `json:"time"`
	ClickHouse bool      `json:"clickhouse"`     // its ClickHouse part is on the disk
	Base       string    `json:"base,omitempty"` // the part is an increment on this backup
}

// partBase reads the base backup's name from the .backup file ClickHouse
// wrote into a part; "" for a complete copy or when it cannot be read.
func partBase(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, ".backup")) // #nosec G304 -- the .backup marker of a backup directory
	if err != nil {
		return "" // best effort: the listing says nothing about a base it cannot read
	}
	if m := baseBackupRE.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

// ListBackups lists the archives in dir (default Paths.Backups()), newest first.
func ListBackups(p Paths, dir string) ([]BackupInfo, error) {
	if dir == "" {
		dir = p.Backups()
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	var out []BackupInfo
	for _, prefix := range []string{BackupPrefix, PreRestorePrefix, PreUpgradePrefix} {
		for _, n := range listArchives(dir, prefix, false) {
			path := filepath.Join(dir, n+".tar.gz")
			st, err := os.Stat(path)
			if err != nil {
				continue
			}
			stamp := n[strings.LastIndexByte(n, '-')+1:]
			t, _ := time.Parse(backupStamp, stamp) // best effort: backupNameRE allows digits that are not a date; such a name lists with a zero time
			info := BackupInfo{Name: n, Archive: path, Size: st.Size(), Time: t}
			if part := filepath.Join(p.ClickHouseBackups(), n); exists(part) {
				info.ClickHouse, info.Base = true, partBase(part)
			}
			out = append(out, info)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Time.After(out[b].Time) })
	return out, nil
}

func writeBackupStatus(p Paths, sys *Sys, st BackupStatus) error {
	prev, perr := ReadBackupStatus(p)
	if st.OK && st.ClickHouse {
		st.LastFull, st.LastFullName = st.Time, st.Name
	} else if perr == nil {
		st.LastFull, st.LastFullName = prev.LastFull, prev.LastFullName
	}
	if perr == nil {
		st.LastOK, st.LastOKName, st.LastFailure, st.LastFailureError = prev.LastOK, prev.LastOKName, prev.LastFailure, prev.LastFailureError
	}
	switch {
	case !st.OK:
		st.LastFailure, st.LastFailureError = st.Time, st.Error
	case st.CopyError != "":
		st.LastOK, st.LastOKName = st.Time, st.Name
		st.LastFailure, st.LastFailureError = st.Time, "the copy to "+orDash(st.Copy)+" failed: "+st.CopyError
	default:
		st.LastOK, st.LastOKName = st.Time, st.Name
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	quiet := &Sys{Log: &Log{}, Rehearsal: sys.Rehearsal}
	return quiet.WriteFile(p.BackupStatus(), append(data, '\n'), 0o640, "", EngineUser)
}

// auditRoot appends to the engine's audit log from a root command. The
// audit directory and file belong to the engine's user, so they are
// opened without following symlinks and chowned through the open file:
// root never writes or chowns whatever a symlink planted there points at.
func auditRoot(p Paths, sys *Sys, ev auth.AuditEvent) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}
	ev.Time = ev.Time.UTC()
	line, err := json.Marshal(ev)
	if err != nil {
		sys.Log.Warnf("audit: %v", err)
		return
	}
	uid, gid := -1, -1
	if !sys.Rehearsal {
		if uid, gid, err = ids(EngineUser, VectorUser); err != nil {
			uid, gid = -1, -1
		}
	}
	file := p.AuditFile()
	if err := appendNoFollow(filepath.Dir(filepath.Dir(file)), filepath.Base(filepath.Dir(file)), filepath.Base(file), append(line, '\n'), 0o640, uid, gid); err != nil {
		sys.Log.Warnf("audit: %v", err)
	}
}

// AuditRoot records a simple successful root action in the audit log.
func AuditRoot(p Paths, sys *Sys, event, actor, target string) {
	auditRoot(p, sys, auth.AuditEvent{Event: event, Actor: actor, Via: "cli", Target: target, OK: true})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
