// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Wimanaconda/logline/internal/auth"
)

// rolesCmd manages roles from the terminal, as `users` manages accounts:
// for scripts, and for a host reached over SSH. It writes roles.json in
// the data directory, which a running engine picks up on its next request.
// The terminal acts as root on the host, so the rule that nobody grants
// more than they hold does not apply here; every change is audited with
// the actor "cli".
func rolesCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("roles needs a subcommand: list, capabilities, add, set, rm")
	}
	fs := flag.NewFlagSet("roles "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	caps := fs.String("caps", "", "capabilities, comma separated (add, set)")
	indexes := fs.String("indexes", "", "index patterns, comma separated; * every ordinary index, _* the platform's own (add, set)")
	desc := fs.String("description", "", "what the role is for (add, set)")
	exact := fs.Bool("exact-caps", false, "take --caps as written: services.control without operations.run or upgrades.run is otherwise read as before 1.6.0 and gets both (add, set)")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	store, err := openAuth(*data)
	if err != nil {
		return err
	}
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
		if err == nil {
			commitConfig(*data, event, target)
		}
	}
	name := ""
	if len(rest) > 0 {
		name = rest[0]
	}
	// A list written for 1.5 (D412-15): the terminal acts as root, so it
	// gets both capabilities split from services.control.
	readCaps := func() []auth.Capability {
		c := splitCaps(*caps)
		if *exact {
			return c
		}
		c, added := auth.ExpandServicesControl(c)
		if note := auth.ServicesControlNote(added, nil); note != "" {
			fmt.Fprintln(os.Stderr, "note: "+note)
		}
		return c
	}
	switch args[0] {
	case "list":
		fmt.Printf("%-14s %-8s %-8s %-16s %s\n", "ROLE", "BUILTIN", "ACCOUNTS", "INDEXES", "CAPABILITIES")
		counts := map[auth.Role]int{}
		for _, u := range store.Users() {
			counts[u.Role]++
		}
		for _, d := range store.Roles() {
			builtin := ""
			if d.Builtin {
				builtin = "yes"
			}
			idx := strings.Join(d.Indexes, ",")
			if idx == "" {
				idx = "(none)"
			}
			fmt.Printf("%-14s %-8s %-8d %-16s %s\n", d.Name, builtin, counts[d.Name], idx, capNames(d.Capabilities))
		}
		return nil
	case "capabilities":
		for _, c := range auth.Capabilities {
			note := ""
			if c.Reserved {
				note = " (reserved: not built yet)"
			}
			fmt.Printf("%-24s %s%s\n", c.Name, c.Description, note)
		}
		return nil
	case "add":
		if name == "" || !set["caps"] || !set["indexes"] {
			return fmt.Errorf("usage: logline roles add <name> --caps search,dashboards.read --indexes 'web,app-*' [--description TEXT]\n" +
				"`logline roles capabilities` lists the capabilities")
		}
		c := readCaps()
		d, err := store.CreateRole(auth.RoleDef{Name: auth.Role(name), Description: *desc, Capabilities: c, Indexes: splitList(*indexes)}, "cli")
		record("role.create", name, err, map[string]any{"capabilities": c, "indexes": splitList(*indexes)})
		if err != nil {
			return err
		}
		fmt.Printf("created %s: %s on %s\n", d.Name, capNames(d.Capabilities), strings.Join(d.Indexes, ","))
		return nil
	case "set":
		if name == "" || len(set) == 0 || (len(set) == 1 && set["data"]) {
			return fmt.Errorf("usage: logline roles set <name> [--caps LIST] [--indexes LIST] [--description TEXT]\n" +
				"an empty --indexes '' leaves the role no index; built-in roles take --indexes and --description only")
		}
		before, err := store.RoleDef(auth.Role(name))
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		var up auth.RoleUpdate
		details := map[string]any{"before": map[string]any{"capabilities": before.Capabilities, "indexes": before.Indexes}}
		if set["caps"] {
			c := readCaps()
			up.Capabilities, details["capabilities"] = &c, c
		}
		if set["indexes"] {
			i := splitList(*indexes)
			up.Indexes, details["indexes"] = &i, i
		}
		if set["description"] {
			up.Description = desc
		}
		d, err := store.UpdateRole(auth.Role(name), up, "cli")
		record("role.update", name, err, details)
		if err != nil {
			return err
		}
		fmt.Printf("%s: %s on %s\n", d.Name, capNames(d.Capabilities), strings.Join(d.Indexes, ","))
		return nil
	case "rm":
		if name == "" {
			return fmt.Errorf("usage: logline roles rm <name>")
		}
		err := store.DeleteRole(auth.Role(name))
		record("role.delete", name, err, nil)
		if err != nil {
			return err
		}
		fmt.Printf("removed %s\n", name)
		return nil
	}
	return usageErr("unknown roles subcommand %q", args[0])
}

// splitList splits a comma or space separated flag value; an empty value
// is an empty list, not nil.
func splitList(s string) []string {
	out := []string{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, f)
	}
	return out
}

func splitCaps(s string) []auth.Capability {
	var out []auth.Capability
	for _, c := range splitList(s) {
		out = append(out, auth.Capability(c))
	}
	return out
}

func capNames(caps []auth.Capability) string {
	names := make([]string, len(caps))
	for i, c := range caps {
		names[i] = string(c)
	}
	return strings.Join(names, " ")
}
