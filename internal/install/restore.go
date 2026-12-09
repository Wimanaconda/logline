// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/backup"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/schema"
)

// RestoreOptions drive one restore.
type RestoreOptions struct {
	Source     string     // a backup name in Paths.Backups(), or a path to an archive
	DryRun     bool       // verify everything, change nothing
	ClickHouse bool       // restore the events table when the backup has it
	Client     *ch.Client // nil: opened from engine.env (not in a rehearsal)
	Actor      string
	Version    string
	// FromRemote fetches Source, a backup name, from the backup target
	// first (Target, or the host's); the parts already on the host are
	// used as they are.
	FromRemote bool
	Target     *BackupTarget
	// Passphrase opens a backup the target holds encrypted, on a host
	// without the passphrase file (a fresh one); nil uses the host's.
	Passphrase []byte
	// Confirm, when set, is asked once everything has verified and before
	// anything changes; false cancels.
	Confirm func(m *backup.Manifest) bool
	// AllowUnsealed takes objects the target holds in the clear although
	// it has a passphrase (a backup made before the passphrase was set);
	// AllowExecutableConfig restores ClickHouse configuration that runs
	// programs. Both are the CLI's alone, for root on the host (D-SEC-7):
	// the Settings page's steps never pass them.
	AllowUnsealed         bool
	AllowExecutableConfig bool
	// KeepSystemConfig restores the events and the engine's own state
	// (/var/lib/logline/engine) alone and leaves the system configuration
	// (/etc/logline: install.json, engine.env, the TLS keys, the master
	// key, ClickHouse's users) and the units as they are, reading nothing
	// of the archive's /etc/logline but the checksums. It is what the root
	// helper's restore runs (the Backups page, an operations job): the
	// engine may have set the target and the passphrase the archive came
	// through, so root takes from it only what the engine's own user could
	// have written anyway (F-417-6, D417-25). `sudo logline restore` from
	// the host's shell, without it, restores everything.
	KeepSystemConfig bool
}

// systemConfigTree is the archive's tree for /etc/logline.
const systemConfigTree = "etc"

// SystemConfigCommand is the command, for root on the host, that brings
// a backup's system configuration back after a restore that kept this
// host's: the files again, the events left as the first restore made
// them (a second restore of the table would replace the copy it kept of
// the events before it).
func SystemConfigCommand(name string, fromRemote bool) string {
	flags := " --no-clickhouse"
	if fromRemote {
		flags = " --from-remote" + flags
	}
	return "sudo logline restore" + flags + " " + name
}

// ResolveArchive turns a backup name or a path into an archive path.
func ResolveArchive(p Paths, src string) string {
	if src == "" {
		return ""
	}
	if !strings.ContainsAny(src, `/\`) {
		if !strings.HasSuffix(src, ".tar.gz") {
			src += ".tar.gz"
		}
		return filepath.Join(p.Backups(), src)
	}
	if abs, err := filepath.Abs(src); err == nil {
		return abs
	}
	return src
}

// Restore puts a backup back. In order: check the archive file, verify
// the archive and the ClickHouse part completely, ask, take a pre-restore
// copy of the current files, extract into staging directories (checking
// every hash again), restore the events table next to the live one, stop
// the engine and Vector, swap the staged directories into place (keeping
// the live audit log), write this version's configuration for this host
// over the restored files (#267), exchange the restored table with the
// live one (kept as events_pre_restore), restart the services and run
// doctor.
// Nothing changes before the confirmation; a failure before the file
// swap leaves the files and the live table as they were.
func Restore(ctx context.Context, p Paths, sys *Sys, opt RestoreOptions) (m *backup.Manifest, err error) {
	log := sys.Log
	if opt.FromRemote {
		t := opt.Target
		if t == nil {
			var terr error
			if t, terr = ReadBackupTarget(p, MasterKey(p)); terr != nil {
				return nil, terr
			}
			if t == nil {
				return nil, errors.New("no backup target is set; `logline backup target set` names one")
			}
		}
		if len(opt.Passphrase) > 0 {
			t.Passphrase = opt.Passphrase
		}
		t.AllowUnsealed = opt.AllowUnsealed
		log.Step("Fetching " + opt.Source + " from " + t.Location())
		if _, err := FetchRemoteBackup(ctx, p, sys, t, opt.Source); err != nil {
			return nil, err
		}
	}
	archive := ResolveArchive(p, opt.Source)
	if archive == "" {
		return nil, errors.New("which backup? `logline backup list` shows them")
	}
	// One open file for every pass: whatever happens to the name later,
	// what was checked is what gets restored.
	af, err := openArchive(archive, sys.Rehearsal)
	if err != nil {
		return nil, err
	}
	defer af.Close()

	log.Step("Verifying " + archive)
	if m, err = backup.Verify(bufio.NewReaderSize(af, 1<<20), backupTrees); err != nil {
		return nil, err
	}
	if err := checkTrees(m); err != nil {
		return m, err
	}
	// The trees this restore puts back: without the system configuration
	// when it keeps this host's, whose files are then never read.
	trees := m.Trees
	var leftOut []string
	if opt.KeepSystemConfig {
		trees = nil
		for _, t := range m.Trees {
			if t != systemConfigTree {
				trees = append(trees, t)
			}
		}
		if err := sameMasterKey(p, m, opt.FromRemote); err != nil {
			return m, err
		}
	} else {
		if leftOut, err = checkRestoredConfig(af, m, p, log, opt.AllowExecutableConfig); err != nil {
			return m, err
		}
		if err := checkRestoredEnv(af, m, p, log, opt.AllowExecutableConfig); err != nil {
			return m, err
		}
	}
	log.Infof("%s: created %s on %s by engine %s; %d entries, every checksum matches", m.Name, m.Created.Format(time.RFC3339), orDash(m.Host), orDash(m.EngineVersion), len(m.Files))
	if opt.KeepSystemConfig {
		log.Infof("%s", keptNote(p, m.Name, opt.FromRemote, false))
	}
	if m.Cluster != "" {
		log.Infof("taken on node %s of cluster %s; the cluster's own files in it (cluster.json, cluster.xml, ClickHouse's certificate) are not restored", m.Node, m.Cluster)
	}
	thisNode, hostInCluster, err := LoadCluster(p)
	if err != nil {
		return m, err
	}
	hostReplicated := hostInCluster && thisNode.Self() != nil && thisNode.Self().Has(cluster.RoleData)
	withCH := opt.ClickHouse && m.ClickHouse != nil
	if withCH && hostReplicated && m.Shard != 0 && thisNode.Self().Shard != m.Shard {
		// A shard's backup holds that shard's events; on another shard
		// they would sit where the hash does not send their hosts.
		return m, fmt.Errorf("%s holds the events of shard %d and this node is on shard %d; restore it on a node of shard %d, or with --no-clickhouse for the files alone", m.Name, m.Shard, thisNode.Self().Shard, m.Shard)
	}
	if withCH {
		if !identRE.MatchString(m.ClickHouse.Database) || !identRE.MatchString(m.ClickHouse.Table) || m.ClickHouse.Disk != ClickHouseBackupDisk || !backupNameRE.MatchString(m.ClickHouse.Backup) {
			return m, fmt.Errorf("the manifest names an unexpected ClickHouse table or disk")
		}
		dir := filepath.Join(p.ClickHouseBackups(), m.ClickHouse.Backup)
		if !exists(dir) {
			return m, fmt.Errorf("the ClickHouse part %s is missing; `logline restore --no-clickhouse` restores the files only", p.Host(dir))
		}
		if err := backup.VerifyTree(dir, m.ClickHouse.Files); err != nil {
			return m, fmt.Errorf("the ClickHouse part %s: %w", p.Host(dir), err)
		}
		log.Infof("ClickHouse part %s: %d files, every checksum matches; %d rows when it was taken", p.Host(dir), len(m.ClickHouse.Files), m.ClickHouse.Rows)
		if err := verifyChain(p, log, m); err != nil {
			return m, err
		}
	} else if m.ClickHouse == nil {
		log.Infof("this backup has no ClickHouse part; the events table is left as it is")
	} else {
		log.Infof("--no-clickhouse: the events table is left as it is")
	}
	if opt.DryRun {
		if !opt.KeepSystemConfig {
			taken := ""
			if m.EngineVersion != "" && m.EngineVersion != opt.Version {
				taken = fmt.Sprintf(" the archive was taken by engine %s;", m.EngineVersion)
			}
			log.Infof("after the swap the restore would write this version's (%s) configuration for this host:%s users.xml, engine.env and install.json are derived again for this host's RAM, keeping engine.local.env and the restored passwords", opt.Version, taken)
		}
		log.Infof("dry run: nothing was changed")
		return m, nil
	}
	if opt.Confirm != nil && !opt.Confirm(m) {
		return m, errors.New("cancelled")
	}

	if err := sys.Dir(p.Backups(), 0o700, "", ""); err != nil {
		return m, err
	}
	unlock, err := lockFile(p.BackupLock())
	if err != nil {
		return m, err
	}
	defer unlock()

	var safety BackupResult
	swapped, stopped := false, false
	defer func() {
		if err != nil && stopped && !swapped {
			// Nothing was swapped in: bring the old configuration back up.
			if serr := sys.Systemctl(context.WithoutCancel(ctx), "start", VectorUnit, EngineUnit); serr != nil {
				log.Warnf("starting the services again: %v", serr)
			}
		}
		details := map[string]any{"archive": archive, "clickhouse": withCH, "pre_restore": safety.Name, "system_config": !opt.KeepSystemConfig}
		auditRoot(p, sys, auth.AuditEvent{Event: "backup.restore", Actor: opt.Actor, Via: "cli", Target: m.Name, OK: err == nil, Error: errString(err), Details: details})
		if err != nil && !swapped && safety.Name != "" {
			log.Infof("the files were not changed; the pre-restore copy %s is in %s", safety.Name, p.Host(p.Backups()))
		}
	}()

	log.Step("Pre-restore copy of the current files")
	safety, err = backupLocked(ctx, p, sys, BackupOptions{Prefix: PreRestorePrefix, Actor: opt.Actor, Version: opt.Version, skipMissing: true})
	if err != nil {
		return m, fmt.Errorf("pre-restore copy: %w", err)
	}
	pruneBackups(p, sys, p.Backups(), PreRestorePrefix, preRestoreKeep)

	log.Step("Staging the files")
	staging := map[string]string{}
	for _, t := range trees {
		dir := p.treeDir(t) + ".restore"
		if err := os.RemoveAll(dir); err != nil {
			return m, err
		}
		if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
			return m, err
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return m, err
		}
		staging[t] = dir
	}
	defer func() {
		for _, dir := range staging {
			if rerr := os.RemoveAll(dir); rerr != nil {
				log.Warnf("cannot remove the staging directory %s: %v", p.Host(dir), rerr)
			}
		}
	}()
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return m, err
	}
	if err := backup.Extract(bufio.NewReaderSize(af, 1<<20), m, staging, restoreChown(sys)); err != nil {
		return m, err
	}
	log.Infof("%d entries staged and checked again", len(m.Files))
	if err := dropStaged(staging["etc"], leftOut); err != nil {
		return m, err
	}
	if dir, ok := staging[systemConfigTree]; ok {
		// What the configuration step reads after the swap is read now,
		// from the copy just checked again, so a backup it cannot use
		// stops the restore here, with nothing changed.
		if err := checkStagedConfig(p, dir); err != nil {
			return m, fmt.Errorf("%w; nothing was changed", err)
		}
	}

	// The events table is restored under a scratch name first, while the
	// live one keeps serving: a failure here changes nothing.
	var client *ch.Client
	if withCH {
		log.Step("ClickHouse: restoring the events table next to the live one")
		client = opt.Client
		if client == nil && !sys.Rehearsal {
			if client, err = installedClient(p); err != nil {
				return m, err
			}
		}
		if client == nil {
			log.Infof("skipped (rehearsal)")
		} else {
			if !hostReplicated {
				// best effort: a host whose system.replicas cannot be read restores as the plain host it looks like
				if _, ok, rerr := ReadReplica(ctx, client, m.ClickHouse.Database, m.ClickHouse.Table); rerr == nil && ok {
					hostReplicated = true
				}
			}
			if err := stageClickHouse(ctx, log, client, m.ClickHouse, hostReplicated); err != nil {
				return m, fmt.Errorf("ClickHouse: %w (nothing was changed)", err)
			}
		}
	}

	log.Step("Stopping the engine and Vector")
	if !sys.Rehearsal {
		if err := sys.Systemctl(ctx, "stop", EngineUnit, VectorUnit); err != nil {
			dropScratch(log, client, m.ClickHouse)
			return m, err
		}
		stopped = true
	} else {
		log.Infof("skipped (rehearsal)")
	}

	log.Step("Swapping in the restored files")
	undoKeep, err := keepClusterFiles(p, staging["etc"])
	if err != nil {
		undoKeep()
		dropScratch(log, client, m.ClickHouse)
		return m, fmt.Errorf("%w (the files and the events table were not changed)", err)
	}
	if err := swapTrees(p, staging, trees); err != nil {
		undoKeep()
		dropScratch(log, client, m.ClickHouse)
		return m, fmt.Errorf("%w (the files and the events table were not changed)", err)
	}
	swapped = true
	for _, t := range trees {
		log.Infof("%s restored", p.Host(p.treeDir(t)))
	}
	if _, ok := staging["engine"]; ok {
		log.Infof("the audit log was kept as it was, not rolled back")
	}

	// From here on the restore is committed: finish it even on Ctrl-C.
	ctx = context.WithoutCancel(ctx)
	// The archive brought its release's /etc/logline with it: the search
	// profile in users.xml, the limits in engine.env and install.json
	// are the ones that release wrote, for the host it was taken on.
	// This version's are written now, for this host's RAM and its own
	// membership (a cluster node's listen addresses and account
	// networks, or loopback alone), keeping the restored passwords and
	// the operator's engine.local.env, as `logline tune` would (#267).
	// ClickHouse restarts below, so it starts on them.
	log.Step("Configuration for this version and this host")
	if opt.KeepSystemConfig {
		log.Infof("%s was left as it is: this host's configuration, not the backup's", p.Host(p.Etc()))
	} else if cerr := configureRestored(ctx, p, sys, log, opt.Version); cerr != nil {
		log.Warnf("%v; `sudo logline tune` writes this version's search profile and limits, and `logline install` (a re-run) rewrites everything", cerr)
	} else if hostInCluster {
		log.Infof("config.xml, users.xml and engine.env written for node %s", thisNode.This)
	} else {
		log.Infof("config.xml, users.xml and engine.env written for a single host")
	}
	var chErr error
	if withCH && client != nil {
		log.Step("ClickHouse: swapping the restored table in")
		if chErr = swapClickHouse(ctx, log, client, m.ClickHouse, hostReplicated); chErr != nil {
			log.Warnf("%v; the files are restored but the events table is the old one", chErr)
		}
	}

	if opt.KeepSystemConfig {
		// Said again last, where the page's output ends.
		defer log.Infof("%s", keptNote(p, m.Name, opt.FromRemote, true))
	}

	log.Step("Starting the services")
	if sys.Rehearsal {
		log.Infof("skipped (rehearsal)")
		if chErr != nil {
			return m, fmt.Errorf("ClickHouse: %w", chErr)
		}
		return m, nil
	}
	// ClickHouse restarts too: users.xml and config.xml may have changed
	// (not when the restore kept this host's).
	if !opt.KeepSystemConfig {
		if err := sys.Systemctl(ctx, "restart", ClickHouseUnit); err != nil {
			log.Warnf("restarting ClickHouse: %v", err)
		}
	}
	if c, cerr := installedClient(p); cerr == nil {
		waitClickHouse(ctx, c, 90*time.Second)
		if withCH && chErr == nil {
			log.Step("ClickHouse: bringing the restored table to this version's schema")
			reconcileRestored(ctx, log, c, m.ClickHouse.Database)
		}
	}
	// The restored engine.env may name the clickhouse backend: the
	// documents just put back as files are then loaded into ClickHouse,
	// so the engine starts on what was restored.
	if perr := pushState(ctx, p, sys, opt.Client); perr != nil {
		log.Warnf("state: %v; the restored documents are in %s, and `logline store migrate clickhouse` (engine stopped) loads them", perr, p.Host(p.EngineData()))
	}
	if err := sys.Systemctl(ctx, "restart", HelperUnit, VectorUnit, EngineUnit); err != nil {
		return m, err
	}
	time.Sleep(3 * time.Second)
	log.Step("Doctor")
	rep := Doctor(ctx, p, sys)
	rep.Print(log.Out)
	if chErr != nil {
		return m, fmt.Errorf("files restored, but the events table was not: %w", chErr)
	}
	if rep.Failed() {
		return m, errors.New("restored, but doctor reports failures (see above)")
	}
	return m, nil
}

// verifyChain checks every backup an increment rests on: its archive is
// here and verifies, and its ClickHouse part is on the disk and matches
// that archive's manifest. ClickHouse reads the base parts during the
// restore, so a damaged link would surface late and in its words.
func verifyChain(p Paths, log *Log, m *backup.Manifest) error {
	if len(m.ClickHouse.Chain) == 0 {
		return nil
	}
	log.Infof("%s is an increment on %s; checking the %d backups it rests on", m.Name, m.ClickHouse.Base, len(m.ClickHouse.Chain))
	for _, link := range m.ClickHouse.Chain {
		if !backupNameRE.MatchString(link) {
			return fmt.Errorf("the manifest names an unexpected base %q", link)
		}
		dir := filepath.Join(p.ClickHouseBackups(), link)
		if !exists(dir) {
			return fmt.Errorf("%s rests on %s, whose ClickHouse part %s is missing; `logline restore --from-remote` fetches the whole chain from the backup target, `--no-clickhouse` restores the files only", m.Name, link, p.Host(dir))
		}
		archive := filepath.Join(p.Backups(), link+".tar.gz")
		lm, err := verifyArchive(archive)
		if err != nil {
			return fmt.Errorf("%s rests on %s, whose archive %s is needed to check its part: %w", m.Name, link, p.Host(archive), err)
		}
		if lm.ClickHouse == nil || lm.ClickHouse.Backup != link {
			return fmt.Errorf("%s rests on %s, whose archive has no ClickHouse part", m.Name, link)
		}
		if err := backup.VerifyTree(dir, lm.ClickHouse.Files); err != nil {
			return fmt.Errorf("the ClickHouse part %s of %s, which %s rests on: %w", p.Host(dir), link, m.Name, err)
		}
		log.Infof("  %s: %d files, every checksum matches", link, len(lm.ClickHouse.Files))
	}
	return nil
}

// openArchive opens a backup archive without following a symlink and
// checks, on the open file, that only root could have written it.
func openArchive(path string, rehearsal bool) (*os.File, error) {
	lst, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (symlinks are not followed)", path)
	}
	f, err := os.Open(path) // #nosec G304 -- the archive root restores, checked above to be a regular file
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && !os.SameFile(lst, st) {
		err = fmt.Errorf("%s changed while it was opened", path)
	}
	if err == nil && !rehearsal {
		if why := rootOnly(st); why != nil {
			err = fmt.Errorf("refusing %s: %v; a backup must be root-owned and not writable by others", path, why)
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// checkTrees makes sure the manifest names only the trees a backup may
// hold, each once, and that every entry belongs to one of them.
func checkTrees(m *backup.Manifest) error {
	ok := map[string]bool{}
	for _, t := range backupTrees {
		ok[t] = true
	}
	listed := map[string]bool{}
	for _, t := range m.Trees {
		if !ok[t] || listed[t] {
			return fmt.Errorf("the manifest lists an unexpected tree %q", t)
		}
		listed[t] = true
	}
	for _, f := range m.Files {
		t, _, _ := strings.Cut(f.Path, "/")
		if !listed[t] {
			return fmt.Errorf("%s is outside the trees the manifest lists", f.Path)
		}
	}
	for _, t := range m.Trees {
		found := false
		for _, f := range m.Files {
			if f.Path == t && f.Dir {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("the archive lacks the top directory of %q", t)
		}
	}
	return nil
}

// restoreChown applies owners from the manifest, limited to the
// platform's own accounts; anything else becomes root.
func restoreChown(sys *Sys) func(path, owner, group string) error {
	known := map[string]bool{EngineUser: true, VectorUser: true, ClickHouseUser: true}
	return func(path, owner, group string) error {
		if !known[owner] {
			owner = ""
		}
		if !known[group] {
			group = ""
		}
		return sys.Chown(path, owner, group)
	}
}

// swapTrees renames each live directory aside, moves its staged copy
// into place and only then removes the old one. A failure part way puts
// back what was already moved.
func swapTrees(p Paths, staging map[string]string, trees []string) error {
	type move struct{ live, old string }
	var done []move
	// Undoing a failed swap is best effort: the swap's own error is the
	// one reported, and the .pre-restore copy stays if a step fails.
	undo := func() {
		for j := len(done) - 1; j >= 0; j-- {
			_ = os.RemoveAll(done[j].live)           // best effort: see above
			_ = os.Rename(done[j].old, done[j].live) // best effort: see above
		}
	}
	for _, t := range trees {
		live := p.treeDir(t)
		old := live + ".pre-restore"
		if err := os.RemoveAll(old); err != nil {
			undo()
			return err
		}
		if exists(live) {
			if err := os.Rename(live, old); err != nil {
				undo()
				return err
			}
		}
		if err := os.Rename(staging[t], live); err != nil {
			_ = os.Rename(old, live) // best effort: as above
			undo()
			return err
		}
		done = append(done, move{live, old})
	}
	// The audit log is a record, not state: keep the live one rather
	// than roll it back. A rename moves the entry itself, never through it.
	if contains(trees, "engine") {
		live, old := p.AuditDir(), filepath.Join(p.EngineData()+".pre-restore", filepath.Base(p.AuditDir()))
		if st, err := os.Lstat(old); err == nil && st.IsDir() {
			if err := os.RemoveAll(live); err == nil {
				_ = os.Rename(old, live) // best effort: if it fails the restored copy's audit log stays in place
			}
		}
	}
	for _, d := range done {
		_ = os.RemoveAll(d.old) // best effort: a .pre-restore directory left behind is removed by the next restore
	}
	return nil
}

// clusterFiles are the paths under /etc/logline that belong to the host,
// not to a backup: the membership, the join marker, ClickHouse's
// cluster.xml and its certificate (docs/CLUSTER.md), and the backup
// passphrase, which no archive carries (docs/BACKUP.md, "Encryption").
func clusterFiles(p Paths) []string {
	var out []string
	for _, path := range []string{p.ClusterState(), p.ClusterJoining(), p.ClickHouseClusterConfig(), p.ClickHouseTLS(), p.BackupPassphrase()} {
		if rel, err := filepath.Rel(p.Etc(), path); err == nil {
			out = append(out, rel)
		}
	}
	return out
}

// keepClusterFiles makes the staged /etc/logline carry this host's
// cluster files rather than the backup's: the backup's copies are
// removed from the staging directory and the host's own moved into it,
// so the swap puts them back where they were. A host that is not in a
// cluster ends up without any, whatever the backup held. undo moves them
// back when the swap does not happen.
func keepClusterFiles(p Paths, staging string) (undo func(), err error) {
	var moved [][2]string // staging path, live path
	undo = func() {
		for i := len(moved) - 1; i >= 0; i-- {
			_ = os.Rename(moved[i][0], moved[i][1]) // best effort: the host's copy is in the staging directory, which the failed restore names
		}
	}
	if staging == "" {
		return undo, nil
	}
	for _, rel := range clusterFiles(p) {
		staged, live := filepath.Join(staging, rel), filepath.Join(p.Etc(), rel)
		if err := os.RemoveAll(staged); err != nil {
			return undo, err
		}
		if !exists(live) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
			return undo, err
		}
		if err := os.Rename(live, staged); err != nil {
			return undo, err
		}
		moved = append(moved, [2]string{staged, live})
	}
	return undo, nil
}

// configureRestored writes this version's configuration over the files
// an archive brought back, from the restored install.json: the
// installer's ClickHouse and engine configuration steps with the
// recorded address and ports, as `logline tune` runs them
// (Installer.Configure), with the restore's log and Sys so a rehearsal
// stays one. The listen addresses and the accounts' networks come from
// this host's own membership, not the backup's.
func configureRestored(ctx context.Context, p Paths, sys *Sys, log *Log, version string) error {
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return fmt.Errorf("%s: %w", p.Host(p.State()), err)
	}
	inst := New(Options{Root: p.Root, Addr: st.Addr, Names: st.Names, HECPort: st.HECPort, SyslogPort: st.SyslogPort,
		Yes: true, Out: log.Out, Command: "restore", TuneOnly: true}, version)
	inst.log, inst.sys = log, sys
	return inst.Configure(ctx)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// PreRestoreTable is where restore leaves the events table it replaced,
// so a restore can be undone; dropping it frees the disk.
const PreRestoreTable = "events_pre_restore"

// stageClickHouse restores the table under a scratch name next to the
// live one. Where the backup or the host is a replica the scratch table
// is created first in the live table's form (its engine, keys, codecs
// and storage policy) and the backup restored into it whatever form its
// table had: a cluster's backup onto a single host, a single host's onto
// a cluster node, and on a cluster node a scratch table whose partitions
// the live one can take (swapClickHouse).
func stageClickHouse(ctx context.Context, log *Log, client *ch.Client, part *backup.ClickHouse, hostReplicated bool) error {
	db, table := part.Database, part.Table
	live := fmt.Sprintf("`%s`.`%s`", db, table)
	scratch := fmt.Sprintf("`%s`.`%s_restore`", db, table)
	for _, stmt := range []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", db),
		"DROP TABLE IF EXISTS " + scratch + " SYNC",
	} {
		if err := client.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	restore := fmt.Sprintf("RESTORE TABLE %s AS %s FROM Disk('%s', '%s')", live, scratch, part.Disk, part.Backup)
	if part.Replicated || hostReplicated {
		create := fmt.Sprintf("CREATE TABLE %s AS %s", scratch, live)
		if !tableExists(ctx, client, db, table) {
			create = schema.TableStatement(db, table+"_restore", hostReplicated)
		}
		form := "plain"
		if hostReplicated {
			form = "replicated"
		}
		log.Infof("the scratch table is created %s, as this host has it, and the backup restored into it", form)
		if err := client.Exec(ctx, create); err != nil {
			return err
		}
		restore += " SETTINGS allow_different_table_def = 1"
	}
	log.Infof("%s", restore)
	id, err := startBackupOp(ctx, client, restore+" ASYNC")
	if err != nil {
		return err
	}
	if err := waitBackupOp(ctx, log, client, id, "RESTORED"); err != nil {
		if derr := client.Exec(context.WithoutCancel(ctx), "DROP TABLE IF EXISTS "+scratch+" SYNC"); derr != nil {
			log.Warnf("cannot drop the scratch table %s: %v", scratch, derr)
		}
		return err
	}
	if res, err := client.Query(ctx, "SELECT count() FROM "+scratch); err == nil && len(res.Rows) > 0 && len(res.Rows[0]) > 0 {
		log.Infof("%v rows restored (%d when the backup was taken)", res.Rows[0][0], part.Rows)
	}
	return nil
}

// reconcileRestored brings a restored events table to this version's
// skip indexes and codecs, as an upgrade does to the live one: a backup
// brings the table back as the version that took it made it, and a
// backup from before 1.2.0 has neither the n-gram index nor the codecs.
// The index build runs over the restored events in the background;
// doctor shows it under "events schema". A failure is a warning: the
// restore itself is done, and a re-run of the installer applies them.
func reconcileRestored(ctx context.Context, log *Log, client *ch.Client, db string) {
	applied, err := schema.Reconcile(ctx, client, db)
	if err != nil {
		log.Warnf("schema: %v; sudo logline install (a re-run) brings the restored table to this version's skip indexes and codecs", err)
		return
	}
	for _, s := range applied {
		log.Infof("schema: %s", s)
	}
	if len(applied) == 0 {
		log.Infof("the restored events table has this version's skip indexes and codecs")
		return
	}
	log.Infof("the index build runs over the restored events in the background; searches are correct meanwhile and logline doctor shows it")
}

// tableExists says whether db.table is there.
func tableExists(ctx context.Context, client *ch.Client, db, table string) bool {
	res, err := client.Query(ctx, fmt.Sprintf("SELECT count() FROM system.tables WHERE database = '%s' AND name = '%s'", db, table))
	return err == nil && len(res.Rows) > 0 && len(res.Rows[0]) > 0 && toInt(res.Rows[0][0]) != 0
}

// swapClickHouse exchanges the restored table with the live one and keeps
// the replaced one as events_pre_restore (replacing an older one). On a
// replica the tables are not exchanged, which would part the live table
// from its twin: the live table takes the scratch table's partitions
// (ALTER TABLE ... REPLACE PARTITION ... FROM), which replicates to the
// other data node, drops the partitions the backup does not have, and
// what it replaced is kept on this node in a plain table.
func swapClickHouse(ctx context.Context, log *Log, client *ch.Client, part *backup.ClickHouse, hostReplicated bool) error {
	db, table := part.Database, part.Table
	live := fmt.Sprintf("`%s`.`%s`", db, table)
	scratch := fmt.Sprintf("`%s`.`%s_restore`", db, table)
	kept := fmt.Sprintf("`%s`.`%s`", db, PreRestoreTable)
	if !tableExists(ctx, client, db, table) {
		return client.Exec(ctx, "RENAME TABLE "+scratch+" TO "+live)
	}
	if hostReplicated {
		return swapPartitions(ctx, log, client, db, live, scratch, kept)
	}
	if err := client.Exec(ctx, "EXCHANGE TABLES "+live+" AND "+scratch); err != nil {
		return err
	}
	log.Infof("the restored table is live; the replaced one is kept as %s (logline restore --drop-replaced frees its disk)", kept)
	if err := client.Exec(ctx, "DROP TABLE IF EXISTS "+kept+" SYNC"); err != nil {
		return err
	}
	return client.Exec(ctx, "RENAME TABLE "+scratch+" TO "+kept)
}

var partitionIDRE = regexp.MustCompile(`^[0-9A-Za-z_-]+$`)

// swapPartitions is swapClickHouse on a replica: kept takes every
// partition the live table has, the live table replaces its partitions
// from the scratch one and drops those the backup lacks, and the scratch
// table goes.
func swapPartitions(ctx context.Context, log *Log, client *ch.Client, db, live, scratch, kept string) error {
	table := strings.Trim(strings.TrimPrefix(live, fmt.Sprintf("`%s`.", db)), "`")
	policy := ""
	// best effort: a storage policy that cannot be read is the default one
	if res, err := client.Query(ctx, fmt.Sprintf("SELECT storage_policy FROM system.tables WHERE database = '%s' AND name = '%s'", db, table)); err == nil && len(res.Rows) > 0 && len(res.Rows[0]) > 0 {
		if s := fmt.Sprint(res.Rows[0][0]); s != "" && s != "default" && identRE.MatchString(s) {
			policy = " SETTINGS storage_policy = '" + s + "'"
		}
	}
	create := fmt.Sprintf("CREATE TABLE %s AS %s ENGINE = MergeTree %s %s%s", kept, live, schema.PartitionBy, schema.OrderBy, policy)
	for _, stmt := range []string{"DROP TABLE IF EXISTS " + kept + " SYNC", create} {
		if err := client.Exec(ctx, stmt); err != nil {
			return err
		}
	}
	had, err := partitions(ctx, client, db, table)
	if err != nil {
		return err
	}
	have, err := partitions(ctx, client, db, table+"_restore")
	if err != nil {
		return err
	}
	for _, id := range had {
		if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s ATTACH PARTITION ID '%s' FROM %s", kept, id, live)); err != nil {
			return fmt.Errorf("keeping partition %s: %w", id, err)
		}
	}
	for _, id := range have {
		if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s REPLACE PARTITION ID '%s' FROM %s", live, id, scratch)); err != nil {
			return fmt.Errorf("partition %s: %w", id, err)
		}
	}
	dropped := 0
	for _, id := range had {
		if !contains(have, id) {
			if err := client.Exec(ctx, fmt.Sprintf("ALTER TABLE %s DROP PARTITION ID '%s'", live, id)); err != nil {
				return fmt.Errorf("dropping partition %s: %w", id, err)
			}
			dropped++
		}
	}
	log.Infof("%d partitions replaced and %d dropped; the other replicas follow; the replaced events are kept on this node as %s (logline restore --drop-replaced frees its disk)", len(have), dropped, kept)
	return client.Exec(ctx, "DROP TABLE IF EXISTS "+scratch+" SYNC")
}

// partitions lists a table's active partition ids.
func partitions(ctx context.Context, client *ch.Client, db, table string) ([]string, error) {
	res, err := client.Query(ctx, fmt.Sprintf("SELECT DISTINCT partition_id FROM system.parts WHERE database = '%s' AND table = '%s' AND active ORDER BY partition_id", db, table))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range res.Rows {
		if len(r) == 0 {
			continue
		}
		id := fmt.Sprint(r[0])
		if !partitionIDRE.MatchString(id) {
			return nil, fmt.Errorf("partition id %q is not one this restore handles", id)
		}
		out = append(out, id)
	}
	return out, nil
}

// DropReplaced drops the events table the last restore replaced.
func DropReplaced(ctx context.Context, p Paths, client *ch.Client) error {
	if client == nil {
		var err error
		if client, err = installedClient(p); err != nil {
			return err
		}
	}
	return client.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS `logline`.`%s` SYNC", PreRestoreTable))
}

// dropScratch removes the staged table after a restore gave up. A table
// that cannot be dropped holds disk; the warning says which.
func dropScratch(log *Log, client *ch.Client, part *backup.ClickHouse) {
	if client == nil || part == nil {
		return
	}
	scratch := fmt.Sprintf("`%s`.`%s_restore`", part.Database, part.Table)
	if err := client.Exec(context.Background(), "DROP TABLE IF EXISTS "+scratch+" SYNC"); err != nil {
		log.Warnf("cannot drop the scratch table %s: %v", scratch, err)
	}
}

func waitClickHouse(ctx context.Context, client *ch.Client, d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, err := client.Ping(pctx)
		cancel()
		if err == nil || ctx.Err() != nil {
			return
		}
		time.Sleep(time.Second)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
