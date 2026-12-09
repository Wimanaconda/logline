// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/retention"
)

// retentionCmd is how long each index keeps its events
// (docs/RETENTION.md): the policy file in the data directory, applied
// to the events table as its TTL.
func retentionCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("retention needs a subcommand: list, set, unset, apply, preview, export, exports, export-get")
	}
	switch args[0] {
	case "export", "exports", "export-get":
		return retentionExportCmd(args)
	}
	fs := flag.NewFlagSet("retention "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	dsn := fs.String("dsn", defaultDSN(), "the engine's ClickHouse URL (default $LOGLINE_CH_DSN from engine.env)")
	db := fs.String("db", "logline", "ClickHouse database")
	hot := fs.String("hot", "", "set: the hot window, days events stay on the host's own disks before the cold tier takes them (0 or never: they stay)")
	sourcetype := fs.String("sourcetype", "", "set, unset: a rule for this sourcetype's events within the index")
	host := fs.String("host", "", "set, unset: a rule for this host's events within the index")
	export := fs.Bool("export", false, "set: write the index's days to the backup target as Parquet before they leave the table")
	noExport := fs.Bool("no-export", false, "set: stop exporting the index")
	asJSON := fs.Bool("json", false, "preview: print as JSON")
	pos, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	store, err := openRetention(*data)
	if err != nil {
		return fmt.Errorf("retention policy: %w", err)
	}
	client, err := ch.Open(*dsn, *db)
	if err != nil {
		return err
	}
	rec := retention.New(store, client, *db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	rec.ColdVolume = func() string { return install.ColdVolume(install.Paths{Root: "/"}) }
	ctx, cancel := context.WithTimeout(context.Background(), retention.ApplyTimeout)
	defer cancel()
	switch args[0] {
	case "list":
		if len(pos) != 0 {
			return usageErr("usage: logline retention list")
		}
		return printRetention(rec.Status(ctx))
	case "set":
		if *sourcetype != "" || *host != "" {
			// A rule within an index (D133-1).
			if len(pos) != 2 || pos[0] == retention.Default || *hot != "" {
				return usageErr("usage: logline retention set <index> <days|forever> --sourcetype ST and/or --host H")
			}
			days, err := retention.ParseDays(pos[1])
			if err != nil {
				return err
			}
			r := retention.Rule{Index: pos[0], Sourcetype: *sourcetype, Host: *host, Days: days}
			p, err := store.SetRule(r)
			if err != nil {
				return err
			}
			fmt.Printf("%s keeps events %s (rules are read in order; the first that matches an event decides)\n", r.Describe(), retention.DaysText(days))
			fmt.Printf("policy: %s\n", describeAll(p))
			commitConfig(*data, "retention.update", pos[0])
			fmt.Println(savedNote)
			return nil
		}
		if *export || *noExport {
			// Export an index's expiring days (D133-3).
			if len(pos) != 1 || pos[0] == retention.Default || *hot != "" || (*export && *noExport) {
				return usageErr("usage: logline retention set <index> --export, or --no-export")
			}
			p, err := store.SetExport(pos[0], *export)
			if err != nil {
				return err
			}
			if *export {
				fmt.Printf("%s's days are written to the backup target as Parquet before they leave the table; the table keeps them %d days past their retention so the nightly backup can\n", pos[0], retention.ExportMarginDays)
			} else {
				fmt.Printf("%s is no longer exported; its days leave the table at its retention\n", pos[0])
			}
			fmt.Printf("policy: %s\n", describeAll(p))
			commitConfig(*data, "retention.update", pos[0])
			fmt.Println(savedNote)
			return nil
		}
		if len(pos) == 0 || len(pos) > 2 || (len(pos) == 1 && *hot == "") {
			return usageErr("usage: logline retention set <index|default> <days|forever> [--hot DAYS], or set <index|default> --hot DAYS")
		}
		var p retention.Policy
		if len(pos) == 2 {
			days, err := retention.ParseDays(pos[1])
			if err != nil {
				return err
			}
			if p, err = store.Set(pos[0], days); err != nil {
				return err
			}
			fmt.Printf("%s keeps events %s\n", pos[0], retention.DaysText(days))
		}
		if *hot != "" {
			days, err := retention.ParseDays(*hot)
			if err != nil {
				return err
			}
			if p, err = store.SetHot(pos[0], days); err != nil {
				return err
			}
			if days == 0 {
				fmt.Printf("%s stays on the host's own disks; it never moves to the cold tier\n", pos[0])
			} else {
				fmt.Printf("%s stays on the host's own disks for %s before the cold tier takes it\n", pos[0], retention.DaysText(days))
			}
			if install.ColdVolume(install.Paths{Root: "/"}) == "" {
				fmt.Println("(this host has no cold tier yet, so the hot window changes nothing until `logline storage add-tier`)")
			}
		}
		fmt.Printf("policy: %s\n", describeAll(p))
		commitConfig(*data, "retention.update", pos[0])
		fmt.Println(savedNote)
		return nil
	case "unset":
		if *sourcetype != "" || *host != "" {
			if len(pos) != 1 {
				return usageErr("usage: logline retention unset <index> --sourcetype ST and/or --host H")
			}
			r := retention.Rule{Index: pos[0], Sourcetype: *sourcetype, Host: *host}
			p, err := store.UnsetRule(r)
			if err != nil {
				return err
			}
			fmt.Printf("%s goes back to its index's retention, %s\n", r.Describe(), retention.DaysText(p.Days(pos[0])))
			fmt.Printf("policy: %s\n", describeAll(p))
			commitConfig(*data, "retention.update", pos[0])
			fmt.Println(savedNote)
			return nil
		}
		if len(pos) == 0 || len(pos) > 2 || (len(pos) == 2 && pos[1] != "hot") {
			return usageErr("usage: logline retention unset <index> (its retention and hot window), or unset <index> hot (its hot window alone)")
		}
		var p retention.Policy
		if len(pos) == 2 {
			if p, err = store.UnsetHot(pos[0]); err != nil {
				return err
			}
			fmt.Printf("%s goes back to the default hot window, %s\n", pos[0], retention.HotText(p.HotDays))
		} else {
			if p, err = store.Unset(pos[0]); err != nil {
				return err
			}
			fmt.Printf("%s goes back to the default, %s\n", pos[0], retention.DaysText(p.DefaultDays))
			if _, ok := p.Hot[pos[0]]; ok {
				if p, err = store.UnsetHot(pos[0]); err != nil {
					return err
				}
				fmt.Printf("and to the default hot window, %s\n", retention.HotText(p.HotDays))
			}
		}
		fmt.Printf("policy: %s\n", describeAll(p))
		commitConfig(*data, "retention.update", pos[0])
		fmt.Println(savedNote)
		return nil
	case "apply":
		if len(pos) != 0 {
			return usageErr("usage: logline retention apply")
		}
		return applyRetention(ctx, rec)
	case "preview":
		// What the policy removes, rule by rule (the Retention page shows
		// the same); it reads the events table and changes nothing.
		if len(pos) != 0 {
			return usageErr("usage: logline retention preview [--json]")
		}
		pol, err := store.Policy()
		if err != nil {
			return err
		}
		pv, err := retention.RunPreview(ctx, client, *db, previewTable(), pol)
		if err != nil {
			return fmt.Errorf("retention preview: %w", err)
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(pv)
		}
		fmt.Printf("policy: %s\n\n", describeAll(pol))
		pv.Print(os.Stdout)
		return nil
	}
	return usageErr("unknown retention subcommand %q", args[0])
}

// previewTable is the table the preview reads: the cluster's
// distributed table on a cluster node, so every shard is counted.
func previewTable() string {
	if loc, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err == nil && ok {
		return install.EventsTable(&loc)
	}
	return "events"
}

const savedNote = "saved; the running engine puts it on the events table within seconds and `logline retention list` says when it is done (a changed TTL on a large table takes minutes). Without the engine, `logline retention apply` does it."

// applyRetention puts the policy on the table now, waits for the
// ALTER, and says what the table carries.
func applyRetention(ctx context.Context, rec *retention.Reconciler) error {
	fmt.Println("putting the policy on the events table (a changed TTL on a large table takes minutes)...")
	st, err := rec.Apply(ctx)
	if err != nil {
		return fmt.Errorf("not applied to the events table: %w", err)
	}
	if st.TTL == "" {
		fmt.Println("the events table has no TTL: every index is kept until the disk fills")
	} else {
		fmt.Printf("the events table's TTL: %s\n", st.TTL)
	}
	return nil
}

// describeAll is the policy and its hot window in a sentence.
func describeAll(p retention.Policy) string {
	s := p.Describe()
	if hot := p.DescribeHot(); hot != "" {
		s += "; " + hot
	}
	return s
}

func printRetention(st retention.Status) error {
	if st.Error != "" && st.Policy.Indexes == nil {
		return fmt.Errorf("%s", st.Error)
	}
	p := st.Policy
	withHot := st.ColdVolume != "" || p.HotDays != 0 || len(p.Hot) > 0
	w := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	hotCol := func(index string) string {
		if !withHot {
			return ""
		}
		own, ok := p.Hot[index]
		switch {
		case index == "":
			return "\t" + retention.HotText(p.HotDays)
		case ok:
			return "\t" + retention.HotText(own)
		default:
			return "\t" + retention.HotText(p.HotDays) + " (default)"
		}
	}
	head := "INDEX\tKEEPS"
	if withHot {
		head += "\tON THE HOST'S DISKS"
	}
	fmt.Fprintln(w, head)
	fmt.Fprintf(w, "%s\t%s%s\n", "(default)", retention.DaysText(p.DefaultDays), hotCol(""))
	names := map[string]bool{}
	for n := range p.Indexes {
		names[n] = true
	}
	for n := range p.Hot {
		names[n] = true
	}
	var sorted []string
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		keeps := retention.DaysText(p.Days(n))
		if _, ok := p.Indexes[n]; !ok {
			keeps += " (default)"
		}
		fmt.Fprintf(w, "%s\t%s%s\n", n, keeps, hotCol(n))
	}
	w.Flush() // cannot fail: stdout
	if len(p.Rules) > 0 {
		fmt.Println("\nrules, in order (the first that matches an event decides):")
		rw := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
		fmt.Fprintln(rw, "INDEX\tSOURCETYPE\tHOST\tKEEPS")
		for _, r := range p.Rules {
			fmt.Fprintf(rw, "%s\t%s\t%s\t%s\n", r.Index, dashIfEmpty(r.Sourcetype), dashIfEmpty(r.Host), retention.DaysText(r.Days))
		}
		rw.Flush() // cannot fail: stdout
	}
	switch {
	case st.ColdVolume != "" && p.EffectiveHot() > 0:
		fmt.Printf("\ncold tier: volume %s takes a day's parts once every index in them is past its hot window\n", st.ColdVolume)
	case st.ColdVolume != "" && p.Moves():
		fmt.Printf("\ncold tier: volume %s; an index that never moves keeps every day it has events in on the host's disks, so little or nothing moves\n", st.ColdVolume)
	case st.ColdVolume != "":
		fmt.Printf("\ncold tier: volume %s takes nothing until a hot window is set (logline retention set default --hot DAYS)\n", st.ColdVolume)
	case withHot:
		fmt.Println("\nno cold tier on this host: the hot window changes nothing until `logline storage add-tier`")
	}
	switch {
	case st.Error != "":
		fmt.Printf("\nthe events table could not be read: %s\n", st.Error)
	case st.Applying:
		fmt.Printf("\napplying since %s ago (a changed TTL on a large table takes minutes); the table carries: %s\n", ageText(st.State.StartedAt), orNone(st.TableTTL))
	case st.State.Error != "":
		fmt.Printf("\nnot applied: %s (the engine retries every fifteen minutes; logline retention apply does it now)\n", st.State.Error)
	case st.InSync && st.TableTTL == "":
		fmt.Printf("\napplied %s ago; the events table has no TTL (everything is kept)\n", ageText(st.State.AppliedAt))
	case st.InSync:
		fmt.Printf("\napplied %s ago; the events table's TTL: %s\n", ageText(st.State.AppliedAt), st.TableTTL)
	default:
		fmt.Printf("\nnot applied to the events table yet (it carries: %s); the engine applies a change within fifteen minutes, logline retention apply does it now\n", orNone(st.TableTTL))
	}
	if st.Mutations > 0 {
		fmt.Printf("%d TTL mutation%s still removing expired events\n", st.Mutations, plural(st.Mutations))
	}
	if st.State.DropParts {
		fmt.Println("one retention for everything: a day is dropped whole once all of it has expired (ttl_only_drop_parts), not rewritten as it expires")
	}
	return nil
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "no TTL"
	}
	return s
}

func ageText(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return time.Since(t).Round(time.Second).String()
}

// retentionExportCmd runs, lists and fetches the exports of expiring
// events (docs/RETENTION.md, "Exporting expiring events"): root's, as
// the backup target and its passphrase are.
func retentionExportCmd(args []string) error {
	fs := flag.NewFlagSet("retention "+args[0], flag.ContinueOnError)
	root := fs.String("root", "/", "install root (a rehearsal directory for tests)")
	out := fs.String("o", "", "export-get: the Parquet file to write (default <index>-<day>.parquet here)")
	pos, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	p, sys, err := backupEnv(*root)
	if err != nil {
		return err
	}
	t, err := install.ReadBackupTarget(p, install.MasterKey(p))
	if err != nil {
		return err
	}
	if t == nil {
		return fmt.Errorf("no backup target is set; exports go to the backup target (`logline backup target set`)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	switch args[0] {
	case "export":
		if len(pos) != 0 {
			return usageErr("usage: logline retention export")
		}
		st, ran := install.RunExport(ctx, sys.Log, p, sys, nil, t)
		if !ran {
			fmt.Println("nothing to export: the policy exports no index (logline retention set <index> --export)")
			return nil
		}
		if st.Error != "" {
			return fmt.Errorf("the export failed: %s", st.Error)
		}
		fmt.Printf("%d day%s exported to %s\n", len(st.Exported), plural(len(st.Exported)), st.Location)
		return nil
	case "exports":
		if len(pos) > 1 {
			return usageErr("usage: logline retention exports [index]")
		}
		index := ""
		if len(pos) == 1 {
			index = pos[0]
		}
		list, err := install.ListExports(ctx, t, index)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Printf("no exports on %s\n", t.Location())
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
		fmt.Fprintln(w, "INDEX\tDAY\tSHARD\tSIZE\tKEY")
		for _, e := range list {
			shard := "-"
			if e.Shard > 0 {
				shard = fmt.Sprint(e.Shard)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", e.Index, e.Day, shard, install.Human(e.Size), e.Key)
		}
		return w.Flush()
	case "export-get":
		if len(pos) != 2 {
			return usageErr("usage: logline retention export-get <index> <YYYY-MM-DD> [-o FILE.parquet]")
		}
		path := *out
		if path == "" {
			path = pos[0] + "-" + pos[1] + ".parquet"
		}
		files, err := install.FetchExport(ctx, t, pos[0], pos[1], path)
		for _, f := range files {
			fmt.Printf("wrote %s\n", f)
		}
		if err != nil {
			return err
		}
		fmt.Printf("read it with: /opt/logline/bin/clickhouse local -q \"SELECT count() FROM file('%s')\"\n", files[0])
		return nil
	}
	return usageErr("unknown retention subcommand %q", args[0])
}
