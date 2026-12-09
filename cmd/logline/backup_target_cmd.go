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
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// spaceNote is " (N free of M there)" for a probe that measured its
// file system, "" otherwise.
func spaceNote(r install.ProbeResult) string {
	if r.Total <= 0 {
		return ""
	}
	return fmt.Sprintf(" (%s free of %s there)", install.Human(r.Free), install.Human(r.Total))
}

// backupTargetProbeHere is `backup target test --here`: the probe where
// this process runs and nothing else, the stored target or, with a
// directory, that directory as a path target not stored yet. It is what
// the sandbox check runs inside the nightly backup's sandbox; with
// --json it prints the outcome as one line of JSON and exits 0, so the
// caller tells a failed probe from a check that did not run.
func backupTargetProbeHere(ctx context.Context, p install.Paths, key secrets.Key, dir string, asJSON bool) error {
	var res install.ProbeResult
	var t *install.BackupTarget
	var err error
	if dir != "" {
		t = &install.BackupTarget{Type: install.TargetPath, Path: dir}
		if err = t.Validate(); err == nil {
			_, err = t.Check(p)
		}
	} else if t, err = install.ReadBackupTarget(p, key); err == nil && t == nil {
		err = errors.New("no backup target is set")
	}
	if err != nil {
		res.Error = err.Error()
	} else {
		res = install.ProbeHere(ctx, t)
	}
	if asJSON {
		data, _ := json.Marshal(res) // cannot fail: strings, a bool and numbers
		fmt.Println(string(data))
		return nil
	}
	if !res.OK {
		return errors.New(res.Error)
	}
	fmt.Printf("%s answers here: a probe object was written, read back and removed%s\n", t.Location(), spaceNote(res))
	return nil
}

// backupTargetCmd runs `logline backup target [show|set|test|clear]`:
// where every backup is copied to. Three kinds: `s3`, an S3-compatible
// bucket; `path`, a directory on this host that is a mounted share or a
// second disk; `sftp`, a directory on another host. Secrets are never
// taken on the command line: LOGLINE_S3_SECRET_KEY or --secret-key-file
// for the bucket, --key-file or LOGLINE_SFTP_PASSWORD or
// --password-file for the other host.
func backupTargetCmd(args []string) error {
	sub := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("backup target "+sub, flag.ContinueOnError)
	root := fs.String("root", "/", "install root")
	asJSON := fs.Bool("json", false, "print as JSON")
	kind := fs.String("type", "", "s3, path or sftp; inferred from --bucket, --host or --path when left out (set)")
	bucket := fs.String("bucket", "", "s3: the bucket (set)")
	prefix := fs.String("prefix", "", "s3: a key prefix inside the bucket, such as hosts/log-01 (set)")
	endpoint := fs.String("endpoint", "", "s3: the store's URL, scheme and host, such as https://s3.eu-west-1.amazonaws.com or http://10.0.0.5:9000; empty for AWS in --region (set)")
	region := fs.String("region", "", "s3: the signing region; us-east-1 when empty (set)")
	accessKey := fs.String("access-key", "", "s3: the access key id (set)")
	secretFile := fs.String("secret-key-file", "", "s3: a file holding the secret key; otherwise LOGLINE_S3_SECRET_KEY (set)")
	dir := fs.String("path", "", "path: the directory on this host (a mount or a second disk); sftp: the directory on the other host (set)")
	host := fs.String("host", "", "sftp: the other host (set)")
	port := fs.Int("port", 0, "sftp: the port; 22 when left out (set)")
	userName := fs.String("user", "", "sftp: the account on the other host (set)")
	keyFile := fs.String("key-file", "", "sftp: the account's private key file (PEM, unencrypted); otherwise a password from LOGLINE_SFTP_PASSWORD or --password-file (set)")
	passwordFile := fs.String("password-file", "", "sftp: a file holding the account's password (set)")
	hostKey := fs.String("host-key", "", "sftp: the other host's key fingerprint, SHA256:..., as `set` without it prints after asking the host (set)")
	noCH := fs.Bool("no-clickhouse", false, "copy the archive only, not the ClickHouse part (set)")
	noTest := fs.Bool("no-test", false, "store the target without writing a probe object first (set)")
	testOnly := fs.Bool("test", false, "check the target as set would, in the nightly backup's sandbox too, and store nothing (set)")
	here := fs.Bool("here", false, "probe where this command runs and nothing else; what the sandbox check runs (test)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q; usage: logline backup target [show|set|test|none|clear]", fs.Arg(0))
	}
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	key := install.MasterKey(p)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch sub {
	case "show":
		t, err := install.ReadBackupTarget(p, key)
		if err != nil {
			return err
		}
		if t == nil {
			if kind, _, _ := install.BackupTargetSummary(p); kind == install.TargetNone { // best effort: the read above already reported an unreadable file
				if *asJSON {
					fmt.Println(`{"type":"none"}`)
					return nil
				}
				fmt.Println("no backup target, as chosen (logline backup target none): backups stay on this host; `logline backup target set` changes that")
				return nil
			}
			if *asJSON {
				fmt.Println("null")
				return nil
			}
			fmt.Println("no backup target: backups stay on this host, and doctor warns until `logline backup target set` names a bucket (--bucket), a directory on a mount or a second disk (--path), or another host (--host), or `logline backup target none` records the choice")
			return nil
		}
		return printTarget(t, *asJSON)
	case "set":
		t := install.BackupTarget{Type: *kind, Endpoint: *endpoint, Region: *region, Bucket: *bucket, Prefix: *prefix, AccessKey: *accessKey, Path: *dir, Host: *host, Port: *port, User: *userName, ClickHouse: !*noCH}
		if t.Type == "" {
			switch {
			case *bucket != "":
				t.Type = install.TargetS3
			case *host != "":
				t.Type = install.TargetSFTP
			case *dir != "":
				t.Type = install.TargetPath
			default:
				return usageErr("which kind of target? --bucket for an S3-compatible store, --path for a directory on this host, --host for another host over sftp")
			}
		}
		// D-SEC-7: copies off the host are encrypted from the start. A
		// test stores nothing, so it says so and goes on.
		if err := install.CheckNewTarget(p, t); err != nil {
			if !*testOnly {
				return err
			}
			fmt.Printf("note: saving this target will be refused until the host has a backup passphrase: %v\n", err)
		}
		switch t.Type {
		case install.TargetS3:
			secret, err := secretValue("LOGLINE_S3_SECRET_KEY", *secretFile)
			if err != nil {
				return err
			}
			if secret == "" {
				return fmt.Errorf("the secret key: set LOGLINE_S3_SECRET_KEY in the environment or give --secret-key-file; it is not taken on the command line")
			}
			t.SecretKey = secret
		case install.TargetSFTP:
			if *keyFile != "" {
				data, err := os.ReadFile(*keyFile)
				if err != nil {
					return err
				}
				t.PrivateKey = string(data)
			} else {
				pw, err := secretValue("LOGLINE_SFTP_PASSWORD", *passwordFile)
				if err != nil {
					return err
				}
				if pw == "" {
					return fmt.Errorf("how to sign in: --key-file with the account's private key, or a password in LOGLINE_SFTP_PASSWORD or --password-file; neither is taken on the command line")
				}
				t.Password = pw
			}
		}
		if err := t.Validate(); err != nil {
			return err
		}
		if t.Type == install.TargetSFTP {
			fp, presented, keyType, err := t.ScanHostKey(ctx)
			if err != nil {
				return fmt.Errorf("asking %s for its host key: %w", t.Host, err)
			}
			if *hostKey == "" {
				return fmt.Errorf("%s presents the %s host key %s; check it there (ssh-keygen -lf /etc/ssh/ssh_host_%s_key.pub) and run again with --host-key %s", t.Host, keyType, fp, keyTypeFile(keyType), fp)
			}
			if !strings.EqualFold(strings.TrimSpace(*hostKey), fp) {
				return fmt.Errorf("%s presents the %s host key %s, not %s; nothing stored", t.Host, keyType, fp, *hostKey)
			}
			t.HostKey = presented
		}
		warnings, err := t.Check(p)
		if err != nil {
			return err
		}
		for _, w := range warnings {
			sys.Log.Warnf("%s", w)
		}
		nothing := "nothing stored"
		check := install.BackupCheck{Kind: t.Type, Location: t.Location(), Via: "cli", OK: true}
		if *testOnly {
			nothing = "it was not stored"
		}
		if !*noTest || *testOnly {
			if err := t.Probe(ctx); err != nil {
				return fmt.Errorf("the target does not work, %s: %w", nothing, err)
			}
			fmt.Printf("%s answers: a probe object was written, read back and removed\n", t.Location())
			// A directory on this host is checked again where the nightly
			// backup runs: its sandbox opens the directory through a
			// drop-in, and a path it cannot write is refused here, not
			// found at night.
			if t.Type == install.TargetPath && install.SandboxAvailable(sys) && !install.InBackupUnit() {
				res := install.SandboxProbe(ctx, p, &t, true)
				check.Sandboxed, check.Free, check.Total = true, res.Free, res.Total
				if !res.OK {
					return fmt.Errorf("the nightly backup could not write there, %s: in its sandbox, %s", nothing, res.Error)
				}
				fmt.Printf("%s works from the nightly backup's sandbox too%s\n", t.Location(), spaceNote(res))
			}
		}
		if *testOnly {
			fmt.Printf("the target works; it was not stored (save it to use it)\n")
			return nil
		}
		if err := install.WriteBackupTarget(p, sys, t, key); err != nil {
			return err
		}
		install.AuditRoot(p, sys, "backup.target.set", actor(), t.Location())
		if !*noTest {
			if _, loc, err := install.BackupTargetSummary(p); err == nil {
				check.Location = loc
			}
			if err := install.WriteBackupCheck(p, sys, check); err != nil {
				sys.Log.Warnf("cannot record the check: %v", err)
			}
		}
		refreshBackupIndex(p, sys)
		fmt.Printf("backups are copied to %s from the next one on; `sudo logline backup` takes one now\n", t.Location())
		if install.HasBackupPassphrase(p) {
			fmt.Printf("the copies are encrypted with the backup passphrase (%s). %s\n", p.Host(p.BackupPassphrase()), lostPassphrase)
		} else {
			fmt.Printf("the copies are not encrypted: whoever reads the target reads every secret of this install. `sudo logline backup passphrase generate` sets a passphrase; a lost passphrase is then a lost backup.\n")
		}
		return nil
	case "test":
		if *here {
			return backupTargetProbeHere(ctx, p, key, *dir, *asJSON)
		}
		t, err := install.ReadBackupTarget(p, key)
		if err != nil {
			return err
		}
		if t == nil {
			return fmt.Errorf("no backup target is set")
		}
		// The drop-in first: a test also repairs it.
		if err := install.ApplyBackupTargetDropIn(ctx, p, sys); err != nil {
			sys.Log.Warnf("the nightly backup's drop-in (%s): %v", p.Host(p.BackupTargetDropIn()), err)
		}
		rec := install.BackupCheck{Kind: t.Type, Location: t.Location(), Via: "cli"}
		res := install.ProbeHere(ctx, t)
		if !res.OK {
			rec.Error = "as root: " + res.Error
		} else {
			fmt.Printf("%s answers: a probe object was written, read back and removed\n", t.Location())
		}
		if res.OK && install.SandboxAvailable(sys) && !install.InBackupUnit() {
			rec.Sandboxed = true
			if res = install.SandboxProbe(ctx, p, t, false); res.OK {
				fmt.Printf("the same from the nightly backup's sandbox: it works%s\n", spaceNote(res))
			} else {
				rec.Error = "in the nightly backup's sandbox: " + res.Error
			}
		}
		rec.OK, rec.Free, rec.Total = rec.Error == "", res.Free, res.Total
		if err := install.WriteBackupCheck(p, sys, rec); err != nil {
			sys.Log.Warnf("cannot record the check: %v", err)
		}
		if !rec.OK {
			return fmt.Errorf("%s: %s", t.Location(), rec.Error)
		}
		return nil
	case "none":
		if err := install.DeclineBackupTarget(p, sys); err != nil {
			return err
		}
		install.AuditRoot(p, sys, "backup.target.none", actor(), "")
		refreshBackupIndex(p, sys)
		fmt.Println("backups stay on this host, as chosen; doctor reports the choice instead of warning. `logline backup target set` changes it, `clear` forgets it")
		return nil
	case "clear":
		t, err := install.ReadBackupTarget(p, key)
		if err != nil && !*asJSON {
			sys.Log.Warnf("%v", err)
		}
		if err := install.RemoveBackupTarget(p); err != nil {
			return err
		}
		where := ""
		if t != nil {
			where = t.Location()
		}
		install.AuditRoot(p, sys, "backup.target.clear", actor(), where)
		refreshBackupIndex(p, sys)
		fmt.Println("no backup target: backups stay on this host; the copies already made are left where they are")
		return nil
	}
	return usageErr("unknown backup target subcommand %q: show, set, test, none or clear", sub)
}

// refreshBackupIndex rewrites the Health page's index after a target
// change, and the nightly backup's drop-in that lets it write to a path
// target; a failure is a warning, the change itself stands.
func refreshBackupIndex(p install.Paths, sys *install.Sys) {
	if err := install.WriteBackupIndex(p, sys); err != nil {
		sys.Log.Warnf("the backup index for the Health page: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := install.ApplyBackupTargetDropIn(ctx, p, sys); err != nil {
		sys.Log.Warnf("the nightly backup's access to the target (%s): %v; `sudo logline install` (a re-run) writes it", p.Host(p.BackupTargetDropIn()), err)
	}
}

// secretValue reads a secret from a file when one is named, else from
// the environment.
func secretValue(env, file string) (string, error) {
	if file != "" {
		data, err := os.ReadFile(file) // #nosec G304 -- the secret's file the administrator names
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(data)), nil
	}
	return os.Getenv(env), nil
}

// keyTypeFile maps an SSH key type to the name sshd's host key files use.
func keyTypeFile(keyType string) string {
	switch {
	case strings.HasPrefix(keyType, "ssh-ed25519"):
		return "ed25519"
	case strings.HasPrefix(keyType, "ecdsa"):
		return "ecdsa"
	case strings.HasPrefix(keyType, "ssh-rsa") || strings.HasPrefix(keyType, "rsa"):
		return "rsa"
	}
	return "*"
}

func printTarget(t *install.BackupTarget, asJSON bool) error {
	if asJSON {
		shown := *t
		shown.SecretKey, shown.PrivateKey, shown.Password = "", "", ""
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(shown) // #nosec G117 -- the access key id is not a secret; the secret key is sealed and redacted
	}
	part := "archive and ClickHouse part"
	if !t.ClickHouse {
		part = "archive only"
	}
	row := func(k, v string) { fmt.Printf("%-12s %s\n", k, v) }
	row("target", t.Location())
	row("type", t.Type)
	if len(t.Passphrase) > 0 {
		row("encryption", "the copies are encrypted with the backup passphrase")
	} else {
		row("encryption", "none: `sudo logline backup passphrase generate` sets a passphrase")
	}
	switch t.Type {
	case install.TargetS3:
		endpoint := t.Endpoint
		if endpoint == "" {
			endpoint = "AWS"
		}
		region := t.Region
		if region == "" {
			region = "us-east-1 (default)"
		}
		row("endpoint", endpoint)
		row("region", region)
		row("access key", t.AccessKey)
	case install.TargetPath:
		row("directory", t.Path)
	case install.TargetSFTP:
		row("host", t.Host)
		row("user", t.User)
		row("directory", t.Path)
		auth := "password"
		if t.PrivateKey != "" {
			auth = "private key"
		}
		row("sign-in", auth)
		if t.HostKey != "" {
			if fp := install.HostKeyFingerprint(t.HostKey); fp != "" {
				row("host key", fp)
			}
		}
	}
	row("copies", part)
	row("set", t.UpdatedAt.Local().Format("2006-01-02 15:04"))
	return nil
}

// backupListRemote lists the target.
func backupListRemote(p install.Paths, asJSON bool) error {
	t, err := install.ReadBackupTarget(p, install.MasterKey(p))
	if err != nil {
		return err
	}
	if t == nil {
		return fmt.Errorf("no backup target is set; `logline backup target set` names one")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	list, err := install.ListRemoteBackups(ctx, t)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}
	if len(list) == 0 {
		fmt.Printf("no backups in %s yet\n", t.Location())
		return nil
	}
	fmt.Printf("in %s:\n", t.Location())
	for _, b := range list {
		part := "files only"
		if b.ClickHouse {
			part = fmt.Sprintf("files and events (%d objects, %s)", b.PartFiles, install.Human(b.PartBytes))
		}
		fmt.Printf("%-30s  %s  %9s  %s\n", b.Name, b.Time.Local().Format("2006-01-02 15:04"), install.Human(b.Size), part)
	}
	return nil
}
