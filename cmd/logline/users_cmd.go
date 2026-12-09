// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Wimanaconda/logline/internal/auth"
)

// usersCmd manages local accounts from the terminal: the break-glass path
// when the web UI is unreachable or the only admin is locked out.
func usersCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("users needs a subcommand: list, add, passwd, role, indexes, enable, disable, rm, tokens")
	}
	fs := flag.NewFlagSet("users "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	role := fs.String("role", "user", "role for add: admin, power, user, readonly or a custom role")
	fromRole := fs.Bool("from-role", false, "indexes: go back to the role's index list")
	display := fs.String("display", "", "display name (add)")
	passwordStdin := fs.Bool("password-stdin", false, "read the password from stdin instead of generating one")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	store, err := openAuth(*data)
	if err != nil {
		return err
	}
	audit := auth.NewAudit(*data)
	arg := func(i int) string {
		if i < len(rest) {
			return rest[i]
		}
		return ""
	}
	record := func(event, target string, err error) {
		audit.Log(auth.AuditEvent{Event: event, Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err)})
		if err == nil {
			commitConfig(*data, event, target)
		}
	}
	switch args[0] {
	case "list":
		users := store.Users()
		if len(users) == 0 {
			fmt.Println("no users; `logline serve` creates the first admin on start")
			return nil
		}
		fmt.Printf("%-20s %-12s %-10s %-17s %-20s %s\n", "NAME", "ROLE", "STATUS", "LAST LOGIN", "INDEXES", "DISPLAY NAME")
		for _, u := range users {
			status := "active"
			if u.Disabled {
				status = "disabled"
			} else if u.MustChange {
				status = "must-change"
			}
			last := "never"
			if !u.LastLogin.IsZero() {
				last = u.LastLogin.Local().Format("2006-01-02 15:04")
			}
			indexes := "(role's)"
			if u.Indexes != nil {
				indexes = strings.Join(u.Indexes, ",")
				if indexes == "" {
					indexes = "(none)"
				}
			}
			fmt.Printf("%-20s %-12s %-10s %-17s %-20s %s\n", u.Name, u.Role, status, last, indexes, u.DisplayName)
		}
		return nil
	case "add":
		name := arg(0)
		if name == "" {
			return errors.New("usage: logline users add <name> [--role ROLE] [--display NAME] [--password-stdin]")
		}
		pw, generated, err := passwordFor(name, *passwordStdin)
		if err != nil {
			return err
		}
		u, err := store.CreateUser(name, *display, auth.Role(*role), pw, generated)
		record("user.create", name, err)
		if err != nil {
			return err
		}
		fmt.Printf("created %s (%s)\n", u.Name, u.Role)
		if generated {
			fmt.Printf("temporary password: %s\n(must be changed at first sign-in; not stored, not shown again)\n", pw)
		}
		return nil
	case "passwd":
		name := arg(0)
		if name == "" {
			return errors.New("usage: logline users passwd <name> [--password-stdin]")
		}
		pw, generated, err := passwordFor(name, *passwordStdin)
		if err != nil {
			return err
		}
		err = store.SetPassword(name, pw, generated)
		record("user.password.reset", name, err)
		if err != nil {
			return err
		}
		fmt.Printf("password set for %s; sessions ended\n", name)
		if generated {
			fmt.Printf("temporary password: %s\n(must be changed at first sign-in; not stored, not shown again)\n", pw)
		}
		return nil
	case "role":
		name, r := arg(0), auth.Role(arg(1))
		if name == "" || r == "" {
			return errors.New("usage: logline users role <name> <role>   (logline roles list lists them)")
		}
		_, err := store.UpdateUser(name, nil, &r, nil)
		record("user.update", name, err)
		if err != nil {
			return err
		}
		fmt.Printf("%s is now %s\n", name, r)
		return nil
	case "indexes":
		name := arg(0)
		if name == "" || (len(rest) < 2 && !*fromRole) {
			return errors.New("usage: logline users indexes <name> <pattern>...   or   logline users indexes <name> --from-role\n" +
				"patterns are index names with * as a wildcard; * is every ordinary index, _* the platform's own")
		}
		var list []string
		if !*fromRole {
			list = rest[1:]
		}
		u, err := store.SetUserIndexes(name, list)
		record("user.update", name, err)
		if err != nil {
			return err
		}
		if u.Indexes == nil {
			fmt.Printf("%s searches the indexes of the %s role\n", name, u.Role)
		} else {
			fmt.Printf("%s searches %s\n", name, strings.Join(u.Indexes, " "))
		}
		return nil
	case "enable", "disable":
		name := arg(0)
		if name == "" {
			return fmt.Errorf("usage: logline users %s <name>", args[0])
		}
		disabled := args[0] == "disable"
		_, err := store.UpdateUser(name, nil, nil, &disabled)
		record("user.update", name, err)
		if err != nil {
			return err
		}
		fmt.Printf("%s %sd\n", name, args[0])
		return nil
	case "rm":
		name := arg(0)
		if name == "" {
			return errors.New("usage: logline users rm <name>")
		}
		err := store.DeleteUser(name)
		record("user.delete", name, err)
		if err != nil {
			return err
		}
		fmt.Printf("removed %s\n", name)
		return nil
	case "tokens":
		tokens := store.Tokens(arg(0))
		if len(tokens) == 0 {
			fmt.Println("no tokens")
			return nil
		}
		fmt.Printf("%-14s %-16s %-24s %-7s %-17s %-17s %s\n", "ID", "USER", "NAME", "SCOPE", "EXPIRES", "LAST USED", "INDEXES, LIMITS")
		for _, t := range tokens {
			exp, last, idx := "never", "never", "the account's"
			if len(t.Indexes) > 0 {
				idx = strings.Join(t.Indexes, ",")
			}
			if len(t.Capabilities) > 0 {
				caps := make([]string, len(t.Capabilities))
				for i, c := range t.Capabilities {
					caps[i] = string(c)
				}
				idx += "; capabilities " + strings.Join(caps, ",")
			}
			if t.SavedSearch != "" {
				idx += "; saved search " + t.SavedSearch
			}
			if t.ReadsShared() {
				idx += "; shared results"
			} else {
				idx += "; no shared results"
			}
			if !t.ExpiresAt.IsZero() {
				exp = t.ExpiresAt.Local().Format("2006-01-02 15:04")
			}
			if !t.LastUsed.IsZero() {
				last = t.LastUsed.Local().Format("2006-01-02 15:04")
			}
			fmt.Printf("%-14s %-16s %-24s %-7s %-17s %-17s %s\n", t.ID, t.User, t.Name, t.Scope, exp, last, idx)
		}
		return nil
	}
	return usageErr("unknown users subcommand %q", args[0])
}

// passwordFor reads a password from stdin or generates a temporary one
// that must be changed at first sign-in.
func passwordFor(name string, fromStdin bool) (pw string, generated bool, err error) {
	if !fromStdin {
		pw, err = auth.RandomPassword()
		return pw, true, err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", false, err
	}
	pw = strings.TrimRight(line, "\r\n")
	if err := auth.CheckPassword(name, pw); err != nil {
		return "", false, err
	}
	return pw, false, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
