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
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/summary"
)

// summariesCmd keeps the summaries from a shell, as the Summaries page
// does (docs/SUMMARIES.md):
//
//	logline summaries list [--json]
//	logline summaries show <name> [--json]
//	logline summaries check --query '<search>' --span 5m
//	logline summaries create --name <name> --query '<search>' --span 5m [--backfill-days 90] [--retention-days 400] [--look-back-minutes 60] [--shared] [--rollup] [--owner admin]
//	logline summaries backfill <name> --days 30 | backfill <name> --cancel
//	logline summaries pause|resume <name>
//	logline summaries rebuild|rm <name> --yes
//	logline summaries fill
//
// The fills (the roll-ups and the backfills' steps) run in the engine on
// the cluster's leader; `fill` runs one round of them here. A summary
// made here compiles under its owner's search-time fields and the field
// extractions; one that uses a lookup is made from the page or the API.
func summariesCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("summaries needs a subcommand: list, show, check, create, backfill, pause, resume, rebuild, rm, fill")
	}
	sub := args[0]
	fs := flag.NewFlagSet("summaries "+sub, flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	dsn := fs.String("dsn", defaultDSN(), "the engine's ClickHouse URL (default $LOGLINE_CH_DSN from engine.env)")
	db := fs.String("db", "logline", "ClickHouse database")
	asJSON := fs.Bool("json", false, "list, show: print as JSON")
	name := fs.String("name", "", "create: the summary's name, which `| from summary=<name>` reads")
	query := fs.String("query", "", "check, create: the search, ending with stats or timechart")
	span := fs.String("span", "", "check, create: the summary's bucket (1m, 5m, 10m, 15m, 30m, 1h, 2h, 1d)")
	backfillDays := fs.Int("backfill-days", 0, "create: fill this many days back")
	retentionDays := fs.Int("retention-days", summary.DefaultRetentionDays, "create: keep the buckets this many days, 0 for ever")
	shared := fs.Bool("shared", false, "create: everyone who reads its indexes reads it")
	rollup := fs.Bool("rollup", false, "create: fill each closed bucket instead of with a materialized view")
	lookBack := fs.Int("look-back-minutes", -1, fmt.Sprintf("create: how far back the buckets a roll-up or a backfill filled take late events, in minutes (0 none; default %d)", summary.DefaultLookBackMinutes))
	owner := fs.String("owner", "admin", "create: the account that owns it, whose fields the search compiles under")
	days := fs.Int("days", 0, "backfill: how far back, in days")
	cancelFill := fs.Bool("cancel", false, "backfill: stop the running backfill")
	yes := fs.Bool("yes", false, "rebuild, rm: do it (without it, say what it would do)")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	stores, err := openStores(*data)
	if err != nil {
		return err
	}
	client, err := ch.Open(*dsn, *db)
	if err != nil {
		return err
	}
	options := func(user string) plan.Options {
		o := plan.Options{Database: *db}
		sts, err := stores.inputs.Sourcetypes()
		if err != nil {
			return o
		}
		if xs, err := stores.extractions.List(); err == nil && len(xs) > 0 {
			var roles []string
			if u, err := stores.auth.User(user); err == nil {
				roles = append(roles, string(u.Role))
				for _, r := range u.Roles {
					roles = append(roles, string(r))
				}
			}
			sts = extract.Merge(sts, xs, func(x *extract.Extraction) bool { return x.Applies(roles, false) })
		}
		o.SearchTime = search.SearchTimeDefs(sts)
		return o
	}
	// The macros expand as the engine expands them: a summary keeps its
	// search with them expanded, and a rebuild expands it again.
	spl.SetMacroExpander(macro.OpenStore(stores.state).Expand)
	m := &summary.Manager{State: stores.state, Database: *db, Client: client, Options: options}
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: "cli", Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	printJSON := func(v any) error {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	byName := func() (*summary.Summary, error) {
		if len(rest) != 1 {
			return nil, usageErr("summaries %s needs a summary's name", sub)
		}
		all, err := m.List()
		if err != nil {
			return nil, err
		}
		for _, s := range all {
			if s.Name == rest[0] || s.ID == rest[0] {
				return s, nil
			}
		}
		return nil, fmt.Errorf("no summary named %s", rest[0])
	}
	switch sub {
	case "list":
		all, err := m.List()
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(all)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tSPAN\tMODE\tSTATE\tCOVERS FROM\tBACKFILL\tHITS\tOWNER")
		now := time.Now()
		for _, s := range all {
			from := "-"
			if c := s.ReadCovered(now); len(c) > 0 {
				from = c[0].From.UTC().Format("2006-01-02 15:04")
			}
			bf := "-"
			if b := s.Backfill; b != nil {
				bf = b.State
				if b.State == summary.BackfillRunning && b.Total() > 0 {
					bf = fmt.Sprintf("%d%%", b.Filled*100/b.Total())
				}
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n", s.Name, s.Span, s.Mode, s.State, from, bf, s.Hits, s.Owner)
		}
		return w.Flush()
	case "show":
		s, err := byName()
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(s)
		}
		fmt.Printf("%s (%s)\n  search:    %s\n  span:      %s, %s (%s)\n  indexes:   %s\n  state:     %s\n  owner:     %s, shared %t\n  retention: %d days\n  hits:      %d\n",
			s.Name, s.ID, s.Query, s.Span, s.Kind, s.Mode, strings.Join(s.Indexes, ", "), s.State, s.Owner, s.Shared, s.RetentionDays, s.Hits)
		if l := s.LookBack(); l > 0 && s.Mode == summary.ModeRollup {
			fmt.Printf("  late:      events up to %s late are added to the buckets rolled up\n", l)
		} else if l > 0 {
			fmt.Printf("  late:      events up to %s late are added to the buckets backfilled; the view counts the rest as they arrive\n", l)
		} else {
			fmt.Println("  late:      none: a bucket rolled up or backfilled is read once")
		}
		for _, r := range s.Covered {
			to := "now"
			if !r.Open() {
				to = r.To.UTC().Format(time.RFC3339)
			}
			fmt.Printf("  covers:    %s to %s\n", r.From.UTC().Format(time.RFC3339), to)
		}
		if b := s.Backfill; b != nil {
			fmt.Printf("  backfill:  %s, %s to %s, %d of %d s\n", b.State, b.From.UTC().Format(time.RFC3339), b.To.UTC().Format(time.RFC3339), b.Filled, b.Total())
		}
		if m.Stale(s) {
			fmt.Println("  stale:     its search compiles differently now; rebuild it")
		}
		return nil
	case "check":
		sh, err := m.Check(summary.Request{Query: *query, Span: *span}, *owner)
		if err != nil {
			return err
		}
		mode := "view: a materialized view fills it as events arrive"
		if !sh.Viewable {
			mode = "rollup: each bucket is filled once it closes, since " + sh.Why
		}
		fmt.Printf("kind:    %s by %s\nindexes: %s\nmode:    %s\nstates:  %d\n", sh.Kind, strings.Join(sh.By, ", "), strings.Join(sh.Indexes, ", "), mode, len(sh.States))
		return nil
	case "create":
		req := summary.Request{Name: *name, Query: *query, Span: *span, BackfillDays: *backfillDays, RetentionDays: *retentionDays, Shared: *shared, From: "cli"}
		if *rollup {
			req.Mode = summary.ModeRollup
		}
		if *lookBack >= 0 {
			req.LookBackMinutes = lookBack
		}
		s, err := m.Create(ctx, req, *owner, "cli")
		record("summary.create", *name, err, map[string]any{"query": *query, "span": *span, "backfill_days": *backfillDays})
		if err != nil {
			return err
		}
		fmt.Printf("made %s (%s, %s); the engine fills it", s.Name, s.ID, s.Mode)
		if s.Backfill != nil {
			fmt.Printf(" and backfills it from %s", s.Backfill.From.UTC().Format("2006-01-02"))
		}
		fmt.Println()
		return nil
	case "backfill":
		s, err := byName()
		if err != nil {
			return err
		}
		if *cancelFill {
			_, err = m.CancelBackfill(s.ID, "cli")
			record("summary.cancel-backfill", s.Name, err, nil)
			return err
		}
		_, err = m.StartBackfill(s.ID, *days, "cli")
		record("summary.backfill", s.Name, err, map[string]any{"days": *days})
		if err == nil {
			fmt.Printf("backfilling %s %d days back; the engine runs it\n", s.Name, *days)
		}
		return err
	case "pause", "resume":
		s, err := byName()
		if err != nil {
			return err
		}
		if sub == "pause" {
			_, err = m.Pause(ctx, s.ID, "cli")
		} else {
			_, err = m.Resume(ctx, s.ID, "cli")
		}
		record("summary."+sub, s.Name, err, nil)
		return err
	case "rebuild", "rm":
		s, err := byName()
		if err != nil {
			return err
		}
		if !*yes {
			what := "drop its table and fill it again from now, and backfill it again"
			if sub == "rm" {
				what = "drop its table and its record; searches read the events again"
			}
			fmt.Printf("%s %s would %s. Run it again with --yes.\n", sub, s.Name, what)
			return nil
		}
		if sub == "rebuild" {
			// The owner's access now decides the indexes the search may
			// name, as on the page.
			allow := func(indexes []string) error {
				a, err := stores.auth.Access(s.Owner)
				if err != nil {
					return fmt.Errorf("the summary's owner %s cannot be read: %w", s.Owner, err)
				}
				for _, ix := range indexes {
					if !auth.IndexAllowed(a.Indexes, ix) {
						return fmt.Errorf("its owner %s may not read the index %s the search names", s.Owner, ix)
					}
				}
				return nil
			}
			_, err = m.Rebuild(ctx, s.ID, "cli", allow)
			record("summary.rebuild", s.Name, err, nil)
		} else {
			_, err = m.Delete(ctx, s.ID)
			record("summary.delete", s.Name, err, map[string]any{"query": s.Query})
		}
		return err
	case "fill":
		m.Tick(ctx)
		all, err := m.List()
		if err != nil {
			return err
		}
		names := make([]string, 0, len(all))
		for _, s := range all {
			if s.Backfill != nil && s.Backfill.State == summary.BackfillRunning {
				names = append(names, s.Name)
			}
		}
		sort.Strings(names)
		if len(names) > 0 {
			fmt.Printf("still backfilling: %s\n", strings.Join(slices.Compact(names), ", "))
		}
		return nil
	}
	return errors.New("unknown summaries subcommand " + sub)
}
