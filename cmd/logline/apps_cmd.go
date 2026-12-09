// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/auth"
)

// appsCmd lists, shows, installs and removes apps (docs/APPS.md):
//
//	logline apps list
//	logline apps show <name>
//	logline apps install <built-in name | file.json> [--unsigned]
//	logline apps remove <name>
//
// A file is a library envelope (signed, and reviewed by the library's
// staff when its meta says so) or a bare app document, which nobody
// reviewed and which installs only with --unsigned. The Apps page also
// installs from the library on logline.cloud.
func appsCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("apps needs a subcommand: list, show, install, remove")
	}
	fs := flag.NewFlagSet("apps "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	unsigned := fs.Bool("unsigned", false, "install a file that is not signed by the library (install)")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	all, err := openStores(*data)
	if err != nil {
		return err
	}
	m := all.apps
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
		if err == nil {
			commitConfig(*data, event, target)
		}
	}
	switch args[0] {
	case "list":
		list, err := m.List()
		if err != nil {
			return err
		}
		fmt.Printf("%-20s %-10s %-24s %-48s %s\n", "APP", "VERSION", "SOURCE", "REVIEW", "TITLE")
		for _, in := range list {
			fmt.Printf("%-20s %-10s %-24s %-48s %s\n", in.Name, in.Version, sourceText(in.Source), in.Source.Review(), in.Title)
		}
		builtin, _ := apps.Builtins() // best effort: listed as far as they read
		if len(builtin) > 0 {
			fmt.Println("\nBuilt in (logline apps install <name>):")
			for _, a := range builtin {
				fmt.Printf("  %-18s %-10s %s\n", a.Name, a.Version, a.Title)
			}
		}
		return nil
	case "show":
		if len(rest) != 1 {
			return usageErr("apps show <name>")
		}
		in, a, err := m.Get(rest[0])
		if err != nil {
			return err
		}
		fmt.Printf("%s %s: %s\n", in.Name, in.Version, in.Title)
		fmt.Printf("  source:     %s\n", sourceText(in.Source))
		fmt.Printf("  review:     %s\n", in.Source.Review())
		if in.Source.Kind == apps.FromLibrary {
			fmt.Printf("  library:    %s, version %d\n", in.Source.Item, in.Source.Library)
		}
		fmt.Printf("  installed:  %s by %s\n", in.InstalledAt.UTC().Format("2006-01-02 15:04 UTC"), in.InstalledBy)
		if hosts := a.Hosts(); len(hosts) > 0 {
			fmt.Printf("  talks to:   %s\n", strings.Join(hosts, ", "))
		}
		for _, c := range a.Connectors {
			fmt.Printf("  connector:  %s/%s (%s)\n", a.Name, c.Name, c.Title)
		}
		for _, o := range in.Objects {
			fmt.Printf("  %-11s %s\n", o.Kind+":", o.ID)
		}
		return nil
	case "install":
		if len(rest) != 1 {
			return usageErr("apps install <built-in name | file.json> [--unsigned]")
		}
		var a *apps.App
		var src apps.Source
		if b, ok := apps.Builtin(rest[0]); ok && !strings.HasSuffix(rest[0], ".json") {
			a, src = b, apps.Source{Kind: apps.FromBuiltin, Publisher: b.Publisher, Official: true}
		} else {
			raw, err := os.ReadFile(rest[0])
			if err != nil {
				return err
			}
			if a, src, err = readAppFile(raw, *unsigned); err != nil {
				return err
			}
		}
		if hosts := a.Hosts(); len(hosts) > 0 {
			fmt.Printf("%s %s connects to: %s\n", a.Title, a.Version, strings.Join(hosts, ", "))
		}
		fmt.Printf("%s %s: %s; %s\n", a.Title, a.Version, sourceText(src), src.Review())
		res, err := m.Install(a, src, "cli")
		event := "app.install"
		if res != nil && res.From != "" {
			event = "app.upgrade"
		}
		record(event, a.Name, err, map[string]any{"version": a.Version, "source": src})
		if err != nil {
			return err
		}
		printAppResult(res)
		return nil
	case "remove":
		if len(rest) != 1 {
			return usageErr("apps remove <name>")
		}
		res, err := m.Remove(rest[0])
		record("app.remove", rest[0], err, nil)
		if err != nil {
			return err
		}
		printAppResult(res)
		return nil
	}
	return usageErr("apps: list, show, install, remove")
}

// sourceText says where an app came from, as the Apps page does.
func sourceText(s apps.Source) string {
	switch s.Kind {
	case apps.FromBuiltin:
		return "built in"
	case apps.FromLibrary:
		if s.Official {
			return "library, official"
		}
		return "library, published by " + s.Publisher
	default:
		return "a file, not signed"
	}
}

func readAppFile(raw []byte, unsigned bool) (*apps.App, apps.Source, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, apps.Source{}, fmt.Errorf("the file is not JSON: %w", err)
	}
	if _, ok := probe["signature"]; ok {
		var env apps.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, apps.Source{}, err
		}
		data, err := env.Open()
		if err != nil {
			return nil, apps.Source{}, err
		}
		a, err := apps.Parse(data, version)
		return a, env.Source(), err
	}
	if !unsigned {
		return nil, apps.Source{}, errors.New("this app is not signed by the library, so nobody reviewed it; install it only if you trust where it came from, with --unsigned")
	}
	a, err := apps.Parse(raw, version)
	if err != nil {
		return nil, apps.Source{}, err
	}
	return a, apps.Source{Kind: apps.FromFile, Publisher: a.Publisher}, nil
}

func printAppResult(r *apps.Result) {
	if r.From != "" {
		fmt.Printf("%s: %s -> %s\n", r.App, r.From, r.Version)
	} else {
		fmt.Printf("%s %s\n", r.App, r.Version)
	}
	for _, x := range []struct {
		label string
		items []string
	}{{"created", r.Created}, {"updated", r.Updated}, {"adopted (already there, the same)", r.Adopted}, {"kept (changed since it was installed)", r.Kept}, {"removed", r.Removed}} {
		for _, it := range x.items {
			fmt.Printf("  %s: %s\n", x.label, it)
		}
	}
	for _, w := range r.Warnings {
		fmt.Println("  warning:", w)
	}
	if r.SourcetypesChanged() {
		fmt.Println("Apply the inputs (logline vector apply) so Vector parses with the sourcetypes as they are now.")
	}
}
