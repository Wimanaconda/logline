// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Wimanaconda/logline/internal/install"
)

// lostPassphrase is said wherever a passphrase is set or a target with
// one: the first sentence of docs/BACKUP.md, "Encryption".
const lostPassphrase = "A lost passphrase is a lost backup: keep a copy of it apart from this host (a password manager, a sealed envelope), since the copies at the target open with nothing else." // #nosec G101 -- a message to the operator, not a credential

// backupPassphraseCmd is `logline backup passphrase` (docs/BACKUP.md,
// "Encryption"): the passphrase every copy to the backup target is
// sealed with.
func backupPassphraseCmd(args []string) error {
	sub := "status"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		sub, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("backup passphrase "+sub, flag.ContinueOnError)
	root := fs.String("root", "/", "install root (anything but / is a rehearsal)")
	from := fs.String("from", "", "set: read the passphrase from this file (- for standard input)")
	replace := fs.Bool("replace", false, "generate, set: replace the passphrase there is; the copies made with it open only with it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	switch sub {
	case "status":
		kind, location, err := install.BackupTargetSummary(p)
		if err != nil {
			return err
		}
		switch {
		case install.HasBackupPassphrase(p):
			fmt.Printf("set (%s): copies to the backup target are encrypted with it\n", p.Host(p.BackupPassphrase()))
		case kind == "" || kind == install.TargetNone:
			fmt.Printf("not set; no backup target either, so nothing leaves this host\n")
		default:
			fmt.Printf("not set: the copies at %s are not encrypted; `sudo logline backup passphrase generate` sets one\n", location)
		}
		return nil
	case "generate", "set":
		var pass []byte
		if sub == "generate" {
			if pass, err = install.GenerateBackupPassphrase(); err != nil {
				return err
			}
		} else {
			switch *from {
			case "":
				return usageErr("backup passphrase set needs --from FILE (or - for standard input); `backup passphrase generate` makes one")
			case "-":
				pass, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
			default:
				pass, err = os.ReadFile(*from)
			}
			if err != nil {
				return err
			}
		}
		if err := install.WriteBackupPassphrase(p, sys, pass, *replace); err != nil {
			return err
		}
		install.AuditRoot(p, sys, "backup.passphrase."+sub, actor(), p.Host(p.BackupPassphrase()))
		refreshBackupIndex(p, sys)
		fmt.Printf("the backup passphrase is in %s (root 0600); copies to the backup target are encrypted with it from the next backup on\n", p.Host(p.BackupPassphrase()))
		fmt.Println(lostPassphrase)
		if sub == "generate" {
			fmt.Printf("`sudo cat %s` shows it, to copy it there.\n", p.Host(p.BackupPassphrase()))
		}
		return nil
	}
	return usageErr("backup passphrase: unknown subcommand %q (status, generate, set)", sub)
}

// readPassphraseFile is --passphrase-file's content, checked.
func readPassphraseFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the file root names with --passphrase-file
	if err != nil {
		return nil, err
	}
	return install.ParseBackupPassphrase(data)
}
