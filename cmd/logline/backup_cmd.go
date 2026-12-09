// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/backup"
	"github.com/Wimanaconda/logline/internal/install"
)

// backupCmd runs `logline backup` and `logline backup list`.
func backupCmd(args []string) (err error) {
	if len(args) > 0 && args[0] == "list" {
		return backupListCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "target" {
		return backupTargetCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "passphrase" {
		return backupPassphraseCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "keep" {
		return backupKeepCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "seal" {
		return backupSealCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "schedule" {
		return backupScheduleCmd(args[1:])
	}
	if len(args) > 0 && args[0] == "verify" {
		return backupVerifyCmd(args[1:])
	}
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	to := fs.String("to", "", "directory for the archive (default /var/lib/logline/backups); the ClickHouse part stays on its disk")
	keep := fs.Int("keep", -1, "nightly archives to keep in that directory, oldest removed first (default: the install's setting, 7; 0 keeps all)")
	noCH := fs.Bool("no-clickhouse", false, "archive the files only, not the events table")
	localOnly := fs.Bool("local-only", false, "do not copy the backup to the backup target")
	full := fs.Bool("full", false, "a complete copy of the events table, not an increment on the newest backup")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	scheduled := fs.Bool("scheduled", false, "run by logline-backup.timer (recorded in the audit log)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q; usage: logline backup [--to DIR] [--keep N] [--no-clickhouse] [--full] [--local-only]", fs.Arg(0))
	}
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	// The nightly unit may write under /var/lib/logline alone, so its run
	// logs to the journal (journalctl -u logline-backup.service) and not
	// to install.log, which its sandbox keeps read-only.
	if !install.InBackupUnit() {
		sys.Log.Open(p.InstallLog(), "backup")
	}
	defer func() { sys.Log.Finish(err) }()
	if *keep < 0 {
		*keep = install.InstalledBackupKeep(p)
	}
	opt := install.BackupOptions{To: *to, Keep: *keep, ClickHouse: !*noCH, LocalOnly: *localOnly, Full: *full, Actor: actor(), Via: "cli", Version: version}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *scheduled {
		opt.Actor, opt.Via = install.BackupTimer, "timer"
		// On a cluster the leader takes the nightly backup (docs/CLUSTER.md).
		leader, mine, lerr := install.NightlyBackupNode(ctx, p, nil)
		switch {
		case lerr != nil:
			sys.Log.Warnf("cannot tell which node leads the cluster: %v; backing up on this node", lerr)
		case !mine:
			fmt.Printf("node %s takes the nightly backup of this node's events; nothing to do on this node\n", leader)
			return nil
		}
	}
	res, err := install.Backup(ctx, p, sys, opt)
	if err != nil {
		return fmt.Errorf("backup failed: %w", err)
	}
	if !*scheduled && res.Copy != nil && !res.Copy.Skipped {
		nightlyAccess(ctx, p, sys, !*asJSON)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	ch := "events table included, a complete copy"
	if res.Base != "" {
		ch = "events table included, an increment on " + res.Base
	}
	if !res.ClickHouse {
		ch = "files only"
	}
	fmt.Printf("%s  %s  %s, %s, %s\n", res.Name, res.Archive, install.Human(res.Size), ch, res.Duration.Round(time.Second))
	if cp := res.Copy; cp != nil {
		switch {
		case cp.Error != "":
			fmt.Printf("the copy to %s failed: %s (the backup on this host stands)\n", orLocal(cp.Location), cp.Error)
			return errors.New("the copy off the host failed")
		case cp.Skipped:
			fmt.Printf("not copied to %s (--local-only)\n", cp.Location)
		default:
			fmt.Printf("copied to %s: %d objects, %s\n", cp.Location, cp.Objects, install.Human(cp.Bytes))
		}
	}
	return nil
}

// backupSealCmd runs `logline backup seal [name]`: the newest backup (or
// the one named) copied to the target again, sealed with the backup
// passphrase, with every backup it rests on (docs/BACKUP.md,
// "Encryption").
func backupSealCmd(args []string) (err error) {
	fs := flag.NewFlagSet("backup seal", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return usageErr("usage: logline backup seal [backup name]; the newest backup when none is named")
	}
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	sys.Log.Open(p.InstallLog(), "backup seal")
	defer func() { sys.Log.Finish(err) }()
	t, err := install.ReadBackupTarget(p, install.MasterKey(p))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := install.SealRemote(ctx, p, sys, t, fs.Arg(0), actor())
	if err != nil {
		return fmt.Errorf("seal: %w", err)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	rests := ""
	if len(res.Chain) > 0 {
		rests = " with the " + strconv.Itoa(len(res.Chain)) + " backups it rests on"
	}
	fmt.Printf("%s%s copied to %s again, encrypted: %d objects, %s; it restores from there without --allow-unsealed\n", res.Name, rests, res.Location, res.Objects, install.Human(res.Bytes))
	return nil
}

// backupScheduleCmd is `logline backup schedule [HH:MM]`: when the
// nightly backup starts, local time, shown or changed (docs/BACKUP.md).
func backupScheduleCmd(args []string) error {
	fs := flag.NewFlagSet("backup schedule", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return usageErr("usage: logline backup schedule [HH:MM]")
	}
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	before := install.UnitBackupSchedule(p)
	if before == "" {
		before = install.DefaultBackupTime
	}
	if fs.NArg() == 0 {
		fmt.Printf("the nightly backup starts at %s local time, plus up to %d random minutes; `sudo logline backup schedule HH:MM` changes it\n", before, int(install.BackupTimerDelay.Minutes()))
		return nil
	}
	at := fs.Arg(0)
	if err := install.SetBackupSchedule(context.Background(), p, sys, at); err != nil {
		return err
	}
	install.AuditRoot(p, sys, "backup.schedule", actor(), at)
	from, _ := install.NextBackupWindow(at, time.Now())
	fmt.Printf("the nightly backup starts at %s local time (was %s), plus up to %d random minutes; the next run from %s\n", at, before, int(install.BackupTimerDelay.Minutes()), from.Format("2006-01-02 15:04 MST"))
	return nil
}

// backupVerifyCmd is `logline backup verify [--remote] <name>`: a backup
// read back completely, on the host or at the target, writing nothing
// but the record of the outcome the Backups page shows.
func backupVerifyCmd(args []string) (err error) {
	fs := flag.NewFlagSet("backup verify", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	remote := fs.Bool("remote", false, "read the copy at the backup target instead of the one on this host")
	var rest []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(rest) != 1 {
		return usageErr("usage: logline backup verify [--remote] <backup name>; `logline backup list [--remote]` shows the names")
	}
	name := strings.TrimSuffix(rest[0], ".tar.gz")
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	where := "" // the target's location for a copy read there
	if *remote {
		t, terr := install.ReadBackupTarget(p, install.MasterKey(p))
		if terr != nil {
			return terr
		}
		if t == nil {
			return fmt.Errorf("no backup target is set")
		}
		where = t.Location()
		_, err = install.VerifyRemoteBackup(ctx, sys.Log, t, name)
	} else {
		_, err = install.VerifyBackup(p, sys, name)
	}
	if ctx.Err() != nil {
		return err
	}
	if rerr := install.RecordVerification(p, sys, name, where, err); rerr != nil {
		sys.Log.Warnf("cannot record the outcome: %v", rerr)
	}
	install.AuditRootEvent(p, sys, auth.AuditEvent{Event: "backup.verify", Actor: actor(), Via: "cli", Target: name, OK: err == nil, Error: errorText(err),
		Details: map[string]any{"remote": *remote}})
	if err != nil {
		return fmt.Errorf("%s does not verify: %w", name, err)
	}
	if where == "" {
		where = "this host"
	}
	fmt.Printf("%s verifies at %s: every checksum matches; nothing was changed\n", name, where)
	return nil
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// nightlyAccess follows a manual backup's copy to a directory on this
// host with the same probe inside the nightly backup's sandbox, so a
// copy that works from a shell or the Backups page but would not at
// night says so now (and the Health page knows it). A warning only:
// this backup stands either way.
func nightlyAccess(ctx context.Context, p install.Paths, sys *install.Sys, say bool) {
	kind, _, err := install.BackupTargetSummary(p)
	if err != nil || kind != install.TargetPath || !install.SandboxAvailable(sys) || install.InBackupUnit() {
		return
	}
	c, err := install.CheckBackupTarget(ctx, p, sys, "backup")
	switch {
	case err != nil:
		sys.Log.Warnf("the nightly backup's access to the target was not checked: %v", err)
	case !c.OK:
		sys.Log.Warnf("this copy worked, but the nightly backup could not make it: in its sandbox, %s; `sudo logline backup target test` says more", c.Error)
	case say:
		fmt.Printf("the nightly backup's sandbox can write to %s too\n", c.Location)
	}
}

func orLocal(s string) string {
	if s == "" {
		return "the backup target"
	}
	return s
}

func backupListCmd(args []string) error {
	fs := flag.NewFlagSet("backup list", flag.ContinueOnError)
	root := fs.String("root", "/", "install root")
	dir := fs.String("to", "", "directory to list (default /var/lib/logline/backups)")
	remote := fs.Bool("remote", false, "list the backup target's bucket instead of this host")
	asJSON := fs.Bool("json", false, "print as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p, _, err := backupEnv(*root)
	if err != nil {
		return err
	}
	if *remote {
		return backupListRemote(p, *asJSON)
	}
	list, err := install.ListBackups(p, *dir)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}
	if len(list) == 0 {
		fmt.Println("no backups yet; `sudo logline backup` takes one")
		return nil
	}
	for _, b := range list {
		part := "files and events"
		if b.Base != "" {
			part += ", an increment on " + b.Base
		}
		if !b.ClickHouse {
			part = "files only"
		}
		fmt.Printf("%-30s  %s  %9s  %s\n", b.Name, b.Time.Local().Format("2006-01-02 15:04"), install.Human(b.Size), part)
	}
	return nil
}

func restoreCmd(args []string) (err error) {
	systemUmask() // as install: a strict shell umask must not reach the files it writes
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	dryRun := fs.Bool("dry-run", false, "verify the backup completely and change nothing")
	noCH := fs.Bool("no-clickhouse", false, "restore the files only; leave the events table as it is")
	fromRemote := fs.Bool("from-remote", false, "fetch the backup from the backup target first (a name, not a path)")
	passphraseFile := fs.String("passphrase-file", "", "with --from-remote: the backup passphrase, for copies the target holds encrypted (default: this host's; asked for when there is none)")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	dropReplaced := fs.Bool("drop-replaced", false, "drop the events table the last restore replaced (logline.events_pre_restore), then exit")
	allowUnsealed := fs.Bool("allow-unsealed", false, "with --from-remote: take a backup the target holds unencrypted although it has a passphrase (one you made before the passphrase was set); root on the host only")
	allowExec := fs.Bool("allow-executable-config", false, "restore ClickHouse configuration that runs programs (executable functions or dictionaries), which Logline never writes; root on the host only")
	keepSystem := fs.Bool("keep-system-config", false, "restore the events and the engine's own state only, leaving /etc/logline and the units as they are (what a restore from the Backups page runs)")
	// Flags may follow the backup name.
	var rest []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if *dropReplaced {
		p, sys, err := backupEnv(*root)
		if err != nil {
			return err
		}
		if sys.Rehearsal {
			return fmt.Errorf("--drop-replaced needs a real install")
		}
		if err := install.DropReplaced(context.Background(), p, nil); err != nil {
			return err
		}
		install.AuditRoot(p, sys, "backup.drop_replaced", actor(), install.PreRestoreTable)
		fmt.Println("dropped logline." + install.PreRestoreTable)
		return nil
	}
	if len(rest) != 1 {
		return fmt.Errorf("usage: logline restore [--dry-run] [--no-clickhouse] [--keep-system-config] [--from-remote [--passphrase-file F] [--allow-unsealed]] [--allow-executable-config] [--yes] <backup name or archive path>; `logline backup list` shows the names")
	}
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	if !*dryRun {
		sys.Log.Open(p.InstallLog(), "restore")
		defer func() { sys.Log.Finish(err) }()
	}
	if (*allowUnsealed || *allowExec) && !sys.Rehearsal && os.Geteuid() != 0 {
		return fmt.Errorf("--allow-unsealed and --allow-executable-config are for root on the host: sudo logline restore ...")
	}
	opt := install.RestoreOptions{Source: rest[0], DryRun: *dryRun, ClickHouse: !*noCH, FromRemote: *fromRemote, Actor: actor(), Version: version,
		AllowUnsealed: *allowUnsealed, AllowExecutableConfig: *allowExec, KeepSystemConfig: *keepSystem}
	if *passphraseFile != "" {
		if opt.Passphrase, err = readPassphraseFile(*passphraseFile); err != nil {
			return fmt.Errorf("--passphrase-file: %w", err)
		}
	}
	if !*yes && !*dryRun {
		opt.Confirm = func(m *backup.Manifest) bool {
			what := "the events table, "
			if m.ClickHouse == nil || *noCH {
				what = ""
			}
			if *keepSystem {
				fmt.Fprintf(os.Stderr, "\n  This replaces %s%s with the backup %s from %s, and leaves %s as it is.\n  The engine and Vector stop while it runs; a pre-restore copy of the current files is kept.\n  Proceed? [y/N] ",
					what, p.Host(p.EngineData()), m.Name, m.Created.Local().Format("2006-01-02 15:04"), p.Host(p.Etc()))
			} else {
				fmt.Fprintf(os.Stderr, "\n  This replaces %s%s and %s with the backup %s from %s.\n  The engine and Vector stop while it runs; a pre-restore copy of the current files is kept.\n  Proceed? [y/N] ",
					what, p.Host(p.Etc()), p.Host(p.EngineData()), m.Name, m.Created.Local().Format("2006-01-02 15:04"))
			}
			ans, _ := readLine(os.Stdin) // best effort: no answer (EOF or a read error) is a no
			ans = strings.ToLower(strings.TrimSpace(ans))
			return ans == "y" || ans == "yes"
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	m, err := install.Restore(ctx, p, sys, opt)
	if errors.Is(err, backup.ErrNoPassphrase) && opt.FromRemote && len(opt.Passphrase) == 0 {
		// The target's copies are encrypted and this host has no
		// passphrase: ask once (the fetch stopped before writing anything).
		pass, aerr := askPassphrase("The backup is encrypted. Backup passphrase: ")
		if aerr != nil {
			return fmt.Errorf("restore: %w (%v; --passphrase-file gives it)", err, aerr)
		}
		if opt.Passphrase, aerr = install.ParseBackupPassphrase(pass); aerr != nil {
			return fmt.Errorf("restore: %w", aerr)
		}
		m, err = install.Restore(ctx, p, sys, opt)
	}
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	if *dryRun {
		if !*fromRemote && m != nil {
			// A dry run reads the backup on the host back completely:
			// the Backups page shows it verified.
			if rerr := install.RecordVerification(p, sys, m.Name, "", nil); rerr != nil {
				sys.Log.Warnf("cannot record the verification: %v", rerr)
			}
		}
		fmt.Printf("%s verifies; nothing was changed\n", m.Name)
	} else if *keepSystem {
		fmt.Printf("restored %s: the events and the engine's state; %s was left as it is (%s brings the backup's back)\n", m.Name, p.Host(p.Etc()), install.SystemConfigCommand(m.Name, *fromRemote))
	} else {
		fmt.Printf("restored %s\n", m.Name)
	}
	return nil
}

// backupEnv checks privileges and returns the layout and a Sys that
// logs to stderr.
func backupEnv(root string) (install.Paths, *install.Sys, error) {
	p := install.Paths{Root: root}
	rehearsal := root != "/"
	if !rehearsal && os.Geteuid() != 0 {
		return p, nil, fmt.Errorf("backups hold secrets and are root-only: run with sudo")
	}
	if !p.Installed() {
		return p, nil, fmt.Errorf("no install found at %s", p.Host(p.State()))
	}
	return p, &install.Sys{Log: &install.Log{Out: os.Stderr}, Rehearsal: rehearsal}, nil
}

// backupKeepCmd is `logline backup keep [N]`: how many nightly backups
// this host keeps, shown or changed (docs/BACKUP.md).
func backupKeepCmd(args []string) error {
	fs := flag.NewFlagSet("backup keep", flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return usageErr("usage: logline backup keep [N]")
	}
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fmt.Printf("the nightly backup keeps %d archives on this host; `sudo logline backup keep N` changes it\n", install.InstalledBackupKeep(p))
		return nil
	}
	n, err := strconv.Atoi(fs.Arg(0))
	if err != nil {
		return usageErr("logline backup keep N: N is a whole number, 1 to %d", install.MaxBackupKeep)
	}
	before := install.InstalledBackupKeep(p)
	if err := install.SetBackupKeep(context.Background(), p, sys, n); err != nil {
		return err
	}
	install.AuditRoot(p, sys, "backup.keep", actor(), strconv.Itoa(n))
	fmt.Printf("the nightly backup keeps %d archives on this host (was %d); the next nightly run removes the oldest past that\n", n, before)
	return nil
}

// actor names who ran a command, for the audit log. A step the Settings
// pages run through the root helper names the account that asked for it
// (LOGLINE_ACTOR, set by the job runner, which only root starts).
func actor() string {
	if u := os.Getenv("LOGLINE_ACTOR"); u != "" && os.Geteuid() == 0 {
		return u
	}
	if u := os.Getenv("SUDO_USER"); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "cli"
}
