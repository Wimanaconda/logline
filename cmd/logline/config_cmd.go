// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/confgit"
)

// configCmd is `logline config log | diff | restore`: the configuration
// history kept in config.git under the data directory
// (docs/CONFIG-HISTORY.md).
func configCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("config needs a subcommand: log, diff, restore, remote")
	}
	fs := flag.NewFlagSet("config "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	n := fs.Int("n", 20, "log: how many commits")
	path := fs.String("path", "", "log, diff: only commits or changes touching this repository path (dashboards/, inputs/syslog.json)")
	users := fs.Bool("users", false, "restore: include the accounts in a whole restore")
	dryRun := fs.Bool("dry-run", false, "restore: show what would change and change nothing")
	yes := fs.Bool("yes", false, "restore: do not ask")
	acceptHostKey := fs.String("accept-host-key", "", "remote set: the SSH server's host key fingerprint (SHA256:...) to pin, as the first attempt printed it")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	ctx := context.Background()
	repo, err := openConfGit(ctx, *data)
	if err != nil {
		return err
	}
	switch args[0] {
	case "log":
		entries, err := repo.Log(ctx, *n, *path)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			fmt.Println("no commits yet")
			return nil
		}
		for _, e := range entries {
			files := make([]string, 0, len(e.Files))
			for _, f := range e.Files {
				files = append(files, f.Status+" "+f.Path)
			}
			fmt.Printf("%s  %s  %-12s %s\n", e.Short, e.At.Local().Format("2006-01-02 15:04:05"), e.Author, e.Subject)
			if e.RequestID != "" {
				fmt.Printf("%-7s request %s via %s\n", "", e.RequestID, e.Via)
			}
			if len(files) > 0 {
				fmt.Printf("%-7s %s\n", "", strings.Join(files, ", "))
			}
		}
		return nil
	case "diff":
		if len(rest) == 0 || len(rest) > 2 {
			return usageErr("usage: logline config diff <commit> [<commit>] [--path P]")
		}
		to := ""
		if len(rest) == 2 {
			to = rest[1]
		}
		diff, err := repo.Diff(ctx, rest[0], to, *path)
		if err != nil {
			return err
		}
		if strings.TrimSpace(diff) == "" {
			fmt.Println("no difference")
			return nil
		}
		fmt.Print(diff)
		return nil
	case "restore":
		if len(rest) == 0 {
			return usageErr("usage: logline config restore <commit> [path...] [--users] [--dry-run] [--yes]")
		}
		return configRestore(ctx, repo, *data, rest[0], rest[1:], *users, *dryRun, *yes)
	case "remote":
		return configRemote(ctx, repo, *data, rest, *acceptHostKey)
	}
	return fmt.Errorf("unknown config subcommand %q", args[0])
}

// configRemote is `logline config remote set <url> | show | rm`: the
// push-only mirror of the history.
func configRemote(ctx context.Context, repo *confgit.Repo, data string, rest []string, acceptHostKey string) error {
	if len(rest) == 0 {
		return usageErr("usage: logline config remote set <url> [--accept-host-key SHA256:...] | show | rm")
	}
	audit := auth.NewAudit(data)
	switch rest[0] {
	case "set":
		if len(rest) != 2 {
			return usageErr("usage: logline config remote set git@host:org/repo.git [--accept-host-key SHA256:...]")
		}
		st, err := repo.SetRemote(ctx, rest[1], acceptHostKey)
		var hk *confgit.HostKeyError
		if errors.As(err, &hk) {
			fmt.Printf("%s presents these host keys:\n", hk.Host)
			for _, k := range hk.Keys {
				fmt.Printf("  %-20s %s\n", k.Type, k.Fingerprint)
			}
			fmt.Println("check one against what the git server publishes, then run the command again with --accept-host-key <fingerprint>")
			if st.PublicKey != "" {
				fmt.Printf("the deploy key to add on the server with write access:\n  %s\n", st.PublicKey)
			}
			return errors.New("the host key is not confirmed; nothing was changed")
		}
		audit.Log(auth.AuditEvent{Event: "config.remote.update", Actor: "cli", Via: "cli", Target: rest[1], OK: err == nil, Error: errString(err)})
		if err != nil {
			return err
		}
		printRemote(st)
		if st.Error != "" {
			fmt.Println("the first push failed; once the deploy key is on the server the engine pushes on its own, or run `logline config remote set` again")
		}
		return nil
	case "show":
		st := repo.Remote()
		if st.URL == "" {
			fmt.Println("no remote is set; logline config remote set git@host:org/repo.git")
			if st.PublicKey != "" {
				fmt.Printf("deploy key: %s\n", st.PublicKey)
			}
			return nil
		}
		printRemote(st)
		return nil
	case "rm":
		url := repo.Remote().URL
		err := repo.RemoveRemote(ctx)
		audit.Log(auth.AuditEvent{Event: "config.remote.delete", Actor: "cli", Via: "cli", Target: url, OK: err == nil, Error: errString(err)})
		if err != nil {
			return err
		}
		fmt.Println("the remote is removed; the deploy key is kept for the next one")
		return nil
	}
	return fmt.Errorf("unknown remote subcommand %q", rest[0])
}

func printRemote(st confgit.RemoteStatus) {
	fmt.Printf("remote:      %s\n", st.URL)
	fmt.Printf("deploy key:  %s\n", st.PublicKey)
	if st.HostKey != "" {
		fmt.Printf("host key:    %s (pinned)\n", st.HostKey)
	}
	switch {
	case st.Diverged:
		fmt.Printf("state:       stopped: %s\n", st.Error)
	case st.Error != "":
		fmt.Printf("state:       the last push failed: %s\n", st.Error)
	case st.LastPush.IsZero():
		fmt.Println("state:       nothing pushed yet")
	default:
		fmt.Printf("last push:   %s (%s)\n", st.LastPush.Local().Format("2006-01-02 15:04:05"), st.Pushed[:12])
	}
}

// configRestore shows what a restore would change, asks, does it, and
// prints once what cannot be shown again: generated passwords and HEC
// token secrets.
func configRestore(ctx context.Context, repo *confgit.Repo, data, ref string, paths []string, users, dryRun, yes bool) error {
	all, err := openStores(data)
	if err != nil {
		return err
	}
	stores := all.confgitStores()
	opt := confgit.RestoreOptions{Ref: ref, Paths: paths, Users: users, DryRun: true, Actor: "cli"}
	plan, err := repo.Restore(ctx, stores, opt)
	if err != nil {
		return err
	}
	if len(plan.Changes) == 0 {
		fmt.Printf("nothing to restore: the configuration already matches %s\n", plan.Short)
		return nil
	}
	fmt.Printf("restoring to %s would change %d files:\n", plan.Short, len(plan.Changes))
	words := map[string]string{"A": "comes back", "M": "changes", "D": "is removed"}
	for _, c := range plan.Changes {
		fmt.Printf("  %s %-40s %s\n", c.Status, c.Path, words[c.Status])
	}
	if dryRun {
		return nil
	}
	if !yes {
		fmt.Print("restore? [y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n') // best effort: no answer is no
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Println("nothing changed")
			return nil
		}
	}
	opt.DryRun = false
	res, err := repo.Restore(ctx, stores, opt)
	audit := auth.NewAudit(data)
	target := ref
	details := map[string]any{"paths": paths, "users": users}
	if res != nil {
		target = res.Short
		details["changes"] = len(res.Changes)
	}
	audit.Log(auth.AuditEvent{Event: "config.restore", Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
	if err != nil {
		return err
	}
	if err := repo.CommitNow(ctx, confgit.Change{Event: "config.restore", Target: res.Short, Actor: "cli", Via: "cli", Note: res.Note()}); err != nil {
		fmt.Fprintf(os.Stderr, "warning: restored, but not committed to the configuration history: %v\n", err)
	}
	fmt.Printf("restored %d files to %s\n", len(res.Changes), res.Short)
	if len(res.NewPasswords) > 0 {
		names := make([]string, 0, len(res.NewPasswords))
		for n := range res.NewPasswords {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Println("accounts that came back are disabled, with a generated password (shown once) to change at first login:")
		for _, n := range names {
			fmt.Printf("  %-20s %s\n", n, res.NewPasswords[n])
		}
	}
	if len(res.NewTokens) > 0 {
		ids := make([]string, 0, len(res.NewTokens))
		for id := range res.NewTokens {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		fmt.Println("HEC tokens that came back have new secrets (shown once); senders need them:")
		for _, id := range ids {
			for name, secret := range res.NewTokens[id] {
				fmt.Printf("  input %s, token %s: %s\n", id, name, secret)
			}
		}
	}
	for _, w := range res.Warnings {
		fmt.Println("warning:", w)
	}
	if res.ApplyNeeded {
		fmt.Println("inputs or sourcetypes changed: run `logline vector apply` to update Vector")
	}
	if res.Retention {
		fmt.Println("the retention policy changed: the engine applies it to the events table within fifteen minutes; `logline retention apply` does it now")
	}
	return nil
}

// openConfGit opens the repository for a read; it fails when git is
// missing, since there is nothing to read then.
func openConfGit(ctx context.Context, data string) (*confgit.Repo, error) {
	repo, err := confgit.Open(ctx, confgit.Options{DataDir: data, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		return nil, fmt.Errorf("configuration history: %w", err)
	}
	if repo.Err() != nil {
		return nil, fmt.Errorf("configuration history: %w (apt install git)", repo.Err())
	}
	return repo, nil
}

// commitConfig commits a change made from the command line, as the
// server does after an API change. It never fails the command: the
// change is in the store already, and a commit that cannot be made is
// reported and picked up by the next one.
func commitConfig(data, event, target string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	repo, err := confgit.Open(ctx, confgit.Options{DataDir: data, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err == nil && repo.Err() != nil {
		err = repo.Err()
	}
	if err == nil {
		err = repo.CommitNow(ctx, confgit.Change{Event: event, Target: target, Actor: "cli", Via: "cli"})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: the change is saved but not committed to the configuration history: %v\n", err)
	}
}
