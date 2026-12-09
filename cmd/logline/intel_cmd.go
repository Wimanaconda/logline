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
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/intel"
)

// intelCmd shows and works the threat intelligence feeds from a shell,
// as the Threat Intel page does (docs/INTEL.md):
//
//	logline intel status [--json]
//	logline intel feeds [--json]
//	logline intel presets
//	logline intel add --preset <id> [--key-file f] | --url <url> [--format f] | --list <name> --file f
//	logline intel refresh <feed>|--all [--full]
//	logline intel enable|disable|remove <feed>
//	logline intel check <value>...
//	logline intel allow list|add <value> [--note n]|rm <value>
//	logline intel build
//
// On a cluster node the rows reach the other data nodes through the
// replicated tables, and each node makes its dictionaries when a search
// first needs them there.
func intelCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("intel needs a subcommand: status, feeds, presets, add, refresh, enable, disable, remove, check, allow, build")
	}
	sub := args[0]
	fs := flag.NewFlagSet("intel "+sub, flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	dsn := fs.String("dsn", defaultDSN(), "the engine's ClickHouse URL (default $LOGLINE_CH_DSN from engine.env)")
	db := fs.String("db", "logline", "ClickHouse database")
	asJSON := fs.Bool("json", false, "status, feeds, check: print as JSON")
	all := fs.Bool("all", false, "refresh: every enabled feed")
	full := fs.Bool("full", false, "refresh: read a TAXII collection from the start")
	preset := fs.String("preset", "", "add: a preset's id (logline intel presets)")
	keyFile := fs.String("key-file", "", "add: a file holding the preset's or URL's key")
	urlFlag := fs.String("url", "", "add: a feed's URL; {key} in it takes the key from --key-file")
	format := fs.String("format", "", "add: text, csv, json or stix; empty tells from the body")
	list := fs.String("list", "", "add: a list feed's name, its indicators from --file")
	file := fs.String("file", "", "add: the list's indicators, one per line, CSV, JSON or STIX")
	name := fs.String("name", "", "add: the feed's name")
	every := fs.Int("every", 3600, "add: seconds between refreshes, 0 on demand")
	confidence := fs.Int("confidence", 0, "add: the feed's confidence, 1 to 100")
	expire := fs.Int("expire-days", 0, "add: days an indicator lasts after the feed last listed it, 0 for ever")
	note := fs.String("note", "", "allow add: why the value is allowlisted")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	if sub == "presets" {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tPROVIDER\tKEY\tLICENSE")
		for _, p := range intel.Presets {
			key := "no"
			if p.NeedsKey {
				key = "yours"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.ID, p.Name, p.Provider, key, p.License)
		}
		return w.Flush()
	}
	stores, err := openStores(*data)
	if err != nil {
		return err
	}
	client, err := ch.Open(*dsn, *db)
	if err != nil {
		return err
	}
	m := &intel.Manager{State: stores.state, DB: *db, Key: masterKey, Nodes: func() []intel.Node { return []intel.Node{{Name: "local", Client: client}} }}
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	printJSON := func(v any) error {
		out, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}
	one := func(usage string) (string, error) {
		if len(rest) != 1 {
			return "", usageErr("%s", usage)
		}
		return rest[0], nil
	}
	switch sub {
	case "status":
		a, err := m.ActiveDoc()
		if err != nil {
			return err
		}
		set, err := m.Settings()
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(map[string]any{"active": a, "settings": set})
		}
		if a.Version == 0 {
			fmt.Println("No indicators are loaded; ioc fails until a feed holds some (logline intel add, or the Threat Intel page).")
			return nil
		}
		fmt.Printf("Build %d of %s: %d indicators from %d feeds", a.Version, a.BuiltAt.Format("2006-01-02 15:04 MST"), a.Rows, len(a.Feeds))
		if a.Allow > 0 {
			fmt.Printf(", %d allowlisted values", a.Allow)
		}
		fmt.Println()
		for _, t := range intel.Types {
			if a.ByType[t] > 0 {
				fmt.Printf("  %-7s %d\n", t, a.ByType[t])
			}
		}
		if a.Error != "" {
			fmt.Printf("The last build failed (%s): %s\n", a.ErrorAt.Format("2006-01-02 15:04"), a.Error)
		}
		fmt.Printf("Match fields: %s; events searches enriched: %v; the detection alerts from confidence %d.\n", strings.Join(set.MatchFields(), ", "), set.AutoOn(), set.MinConfidence)
		return nil
	case "feeds":
		feeds, err := m.Feeds()
		if err != nil {
			return err
		}
		if *asJSON {
			pub := make([]intel.Feed, 0, len(feeds))
			for _, f := range feeds {
				pub = append(pub, f.Public())
			}
			return printJSON(pub)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tNAME\tKIND\tSTATE\tINDICATORS\tLAST REFRESH\tERROR")
		for _, f := range feeds {
			last := "never"
			if !f.Status.LastRun.IsZero() {
				last = f.Status.LastRun.Format("2006-01-02 15:04")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", f.ID, f.Name, f.Kind, f.Status.State, f.Status.Count, last, f.Status.Error)
		}
		return w.Flush()
	case "add":
		secret := ""
		if *keyFile != "" {
			b, err := os.ReadFile(*keyFile)
			if err != nil {
				return err
			}
			secret = strings.TrimSpace(string(b))
		}
		var f intel.Feed
		switch {
		case *preset != "":
			p, ok := intel.PresetByID(*preset)
			if !ok {
				return usageErr("no preset %q (logline intel presets)", *preset)
			}
			f = intel.FromPreset(p)
			if p.NeedsKey {
				f.Auth.Secret = secret
			}
			fmt.Printf("%s, from %s, under: %s\n", p.Name, p.Provider, p.Terms)
		case *urlFlag != "":
			f = intel.Feed{Name: *name, Kind: intel.KindURL, URL: *urlFlag, Format: *format, Every: *every, Enabled: true}
			if f.Name == "" {
				f.Name = *urlFlag
			}
			if secret != "" {
				f.Auth = intel.Auth{Kind: "key", Secret: secret}
			}
		case *list != "":
			if *file == "" {
				return usageErr("intel add --list <name> --file <indicators>")
			}
			f = intel.Feed{Name: *list, Kind: intel.KindList, Enabled: true}
		default:
			return usageErr("intel add --preset <id> | --url <url> | --list <name> --file <f>")
		}
		if *confidence > 0 {
			f.Confidence = *confidence
		}
		if *expire > 0 {
			f.ExpireDays = *expire
		}
		made, err := m.Create(f, "cli")
		record("intel.feed.create", made.ID, err, map[string]any{"kind": f.Kind, "preset": f.Preset})
		if err != nil {
			return err
		}
		if f.Kind == intel.KindList {
			b, err := os.ReadFile(*file)
			if err != nil {
				return err
			}
			res, err := m.EditList(made.ID, intel.ListChange{Text: string(b), Format: *format})
			if err != nil {
				return err
			}
			fmt.Printf("%d indicators read, %d skipped.\n", res.Total, res.Skipped)
		}
		got, err := m.Refresh(ctx, made.ID, "cli", true)
		if err != nil {
			return fmt.Errorf("added %s, but its first refresh failed: %w", made.ID, err)
		}
		fmt.Printf("Added %s: %d indicators.\n", got.ID, got.Status.Count)
		return nil
	case "refresh":
		var ids []string
		if *all {
			feeds, err := m.Feeds()
			if err != nil {
				return err
			}
			for _, f := range feeds {
				if f.Enabled {
					ids = append(ids, f.ID)
				}
			}
		} else {
			id, err := one("intel refresh <feed> | --all [--full]")
			if err != nil {
				return err
			}
			ids = []string{id}
		}
		var errs []error
		for _, id := range ids {
			f, err := m.Refresh(ctx, id, "cli", *full)
			record("intel.feed.refresh", id, err, map[string]any{"full": *full})
			if err != nil {
				fmt.Printf("%s: %v\n", id, err)
				errs = append(errs, err)
				continue
			}
			last := f.History[len(f.History)-1]
			fmt.Printf("%s: %d indicators (%d added, %d removed) in %d ms.\n", id, f.Status.Count, last.Added, last.Removed, last.DurationMS)
		}
		return errors.Join(errs...)
	case "enable", "disable":
		id, err := one("intel " + sub + " <feed>")
		if err != nil {
			return err
		}
		on := sub == "enable"
		f, _, err := m.Update(id, intel.Change{Enabled: &on}, "cli")
		record("intel.feed.update", id, err, map[string]any{"enabled": on})
		if err != nil {
			return err
		}
		if on && f.Status.Batch == 0 {
			if _, err := m.Refresh(ctx, id, "cli", true); err != nil {
				return err
			}
		} else if _, err := m.Build(ctx, "cli", true); err != nil && !errors.Is(err, intel.ErrNone) {
			return err
		}
		fmt.Printf("%s is %sd.\n", f.Name, sub)
		return nil
	case "remove":
		id, err := one("intel remove <feed>")
		if err != nil {
			return err
		}
		err = m.Delete(ctx, id, "cli")
		record("intel.feed.delete", id, err, nil)
		if err != nil {
			return err
		}
		fmt.Printf("Removed %s and its indicators.\n", id)
		return nil
	case "check":
		if len(rest) == 0 {
			return usageErr("intel check <value>...")
		}
		vs, err := m.Check(ctx, rest)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(vs)
		}
		for _, v := range vs {
			switch {
			case !v.Valid:
				fmt.Printf("%s: not an address, network, domain, URL, hash or email address\n", v.Input)
			case v.Match != nil:
				fmt.Printf("%s: MATCH %s %s (%s), confidence %d, feeds %s", v.Input, v.Match.Type, v.Match.Value, v.How, v.Match.Confidence, strings.Join(v.Match.Feeds, ", "))
				if v.Match.Threat != "" {
					fmt.Printf(", %s", v.Match.Threat)
				}
				fmt.Println()
			case v.Allowed != nil:
				fmt.Printf("%s: allowlisted (%s)\n", v.Input, v.Allowed.Value)
			case len(v.Inactive) > 0:
				fmt.Printf("%s: listed by %s, but not matching (the feed is off, or the indicator expired)\n", v.Input, strings.Join(v.Inactive, ", "))
			default:
				fmt.Printf("%s: no match\n", v.Input)
			}
		}
		return nil
	case "allow":
		if len(rest) == 0 {
			return usageErr("intel allow list | add <value> [--note n] | rm <value>")
		}
		entries, err := m.Allowlist()
		if err != nil {
			return err
		}
		switch rest[0] {
		case "list":
			for _, a := range entries {
				fmt.Printf("%-40s %-7s %s\n", a.Value, a.Type, a.Note)
			}
			return nil
		case "add", "rm":
			if len(rest) != 2 {
				return usageErr("intel allow %s <value>", rest[0])
			}
			if rest[0] == "add" {
				entries = append(entries, intel.Allow{Value: rest[1], Note: *note})
			} else {
				_, v, ok := intel.Classify(rest[1])
				kept := entries[:0]
				for _, a := range entries {
					if !ok || a.Value != v {
						kept = append(kept, a)
					}
				}
				entries = kept
			}
			_, err := m.SetAllowlist(entries, "cli")
			record("intel.allowlist", rest[1], err, map[string]any{"change": rest[0]})
			if err != nil {
				return err
			}
			if _, err := m.Build(ctx, "cli", true); err != nil && !errors.Is(err, intel.ErrNone) {
				return err
			}
			fmt.Println("The allowlist is saved and the indicators built again.")
			return nil
		}
		return usageErr("intel allow list | add <value> | rm <value>")
	case "build":
		a, err := m.Build(ctx, "cli", true)
		record("intel.build", "", err, map[string]any{"version": a.Version})
		if errors.Is(err, intel.ErrNone) {
			fmt.Println("No feed holds indicators; nothing to build.")
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Printf("Build %d: %d indicators.\n", a.Version, a.Rows)
		return nil
	}
	return usageErr("intel: status, feeds, presets, add, refresh, enable, disable, remove, check, allow, build")
}
