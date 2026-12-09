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
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/baseline"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/search"
)

// baselinesCmd keeps the Unusual activity alerts from a shell, on the
// same state store the engine serves (docs/BASELINES.md, "Command line"):
//
//	logline baselines list [--json]
//	logline baselines show <id> [--json]
//	logline baselines create --title t --query q --by f[,f] [--mode band|new|rare] [--metric count|dc|sum|avg] [--metric-field f]
//	                         [--field f] [--span 1h] [--season auto] [--weeks 4] [--lookback-days 30] [--sensitivity medium]
//	                         [--threshold n] [--direction both|up|down] [--severity medium] [--throttle 3600] [--off] [--as account]
//	logline baselines enable|disable <id>
//	logline baselines build <id>
//	logline baselines entities <id> [--state ready|warming|suppressed|reset] [--q text] [--limit 50] [--json]
//	logline baselines suppress <id> <entity>... [--note text] [--hours n]
//	logline baselines unsuppress|reset <id> <entity>...
//	logline baselines remove <id>
//
// An entity of several fields is their values joined by commas, in the
// order of the rule's fields. Changes are made as --as (default "cli")
// and audited.
func baselinesCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("baselines needs a subcommand: list, show, create, enable, disable, build, entities, suppress, unsuppress, reset, remove")
	}
	sub := args[0]
	fs := flag.NewFlagSet("baselines "+sub, flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	dsn := fs.String("dsn", defaultDSN(), "the engine's ClickHouse URL (default $LOGLINE_CH_DSN from engine.env)")
	db := fs.String("db", "logline", "ClickHouse database")
	asJSON := fs.Bool("json", false, "list, show, entities: print as JSON")
	as := fs.String("as", "cli", "the account changes are made as, and create's owner")
	title := fs.String("title", "", "create: the alert's title")
	query := fs.String("query", "", "create: what to watch, search terms and streaming commands")
	by := fs.String("by", "", "create: the entity's fields, comma-separated")
	mode := fs.String("mode", "band", "create: band, new or rare")
	metric := fs.String("metric", "count", "create: count, dc, sum or avg")
	metricField := fs.String("metric-field", "", "create: the field dc, sum or avg read")
	field := fs.String("field", "", "create: new and rare's value field")
	span := fs.String("span", "", "create: the bucket, 5m to 1d (1h)")
	season := fs.String("season", "", "create: auto, week, day or none")
	weeks := fs.Int("weeks", 0, "create: weeks of history (4)")
	lookback := fs.Int("lookback-days", 0, "create: new and rare's look-back in days (30)")
	sensitivity := fs.String("sensitivity", "medium", "create: low, medium or high")
	threshold := fs.Float64("threshold", 0, "create: spreads from the expected value, over the sensitivity's")
	direction := fs.String("direction", "", "create: both, up or down")
	severity := fs.String("severity", "medium", "create: the alert's severity")
	throttle := fs.Int("throttle", 3600, "create: seconds an entity is held after it fired")
	off := fs.Bool("off", false, "create: keep it off (no build, no runs)")
	state := fs.String("state", "", "entities: ready, warming, suppressed or reset")
	q := fs.String("q", "", "entities: a part of the entity")
	limit := fs.Int("limit", 50, "entities: at most this many")
	note := fs.String("note", "", "suppress: why")
	hours := fs.Int("hours", 0, "suppress: for this many hours, 0 for good")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	all, err := openStores(*data)
	if err != nil {
		return err
	}
	m := &baseline.Manager{State: all.state, Saved: all.saved, DB: *db}
	audit := auth.NewAudit(*data)
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: *as, Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
	}
	printJSON := func(v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	id := func() (baseline.Rule, error) {
		if len(rest) == 0 {
			return baseline.Rule{}, usageErr("baselines %s needs an alert's id", sub)
		}
		return m.Get(rest[0])
	}
	refs := func(r baseline.Rule) ([]baseline.EntityRef, error) {
		if len(rest) < 2 {
			return nil, usageErr("baselines %s needs an alert's id and entities", sub)
		}
		var out []baseline.EntityRef
		for _, e := range rest[1:] {
			vals := strings.Split(e, ",")
			if len(vals) != len(r.By) {
				return nil, usageErr("%q: an entity of %s is %d values joined by commas", e, strings.Join(r.By, ", "), len(r.By))
			}
			out = append(out, baseline.EntityRef{Key: baseline.Key(vals)})
		}
		return out, nil
	}
	client := func() (*ch.Client, error) { return ch.Open(*dsn, *db) }
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	switch sub {
	case "list":
		rules, err := m.List()
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(rules)
		}
		if len(rules) == 0 {
			fmt.Println("No Unusual activity alert yet.")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tON\tKIND\tWATCHES\tBUILD\tENTITIES\tBUILT")
		for _, r := range rules {
			built := "never"
			if !r.Status.BuiltAt.IsZero() {
				built = r.Status.BuiltAt.Format(time.RFC3339)
			}
			fmt.Fprintf(w, "%s\t%v\t%s\t%s\t%d\t%d of %d\t%s\n", r.ID, r.Enabled, r.Mode, r.Describe(), r.Status.Build, r.Status.Entities, r.Status.Seen, built)
		}
		return w.Flush()
	case "show":
		r, err := id()
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(r)
		}
		set := r.Settings()
		fmt.Printf("%s (%s)\n  watches   %s\n  search    %s\n  alert     %s\n", r.Title, r.ID, r.Describe(), r.Query, r.AlertQuery())
		fmt.Printf("  thresholds %s: %g spreads, at least %g, warm-up %s, up to %d entities\n", r.Sensitivity, set.Threshold, set.MinVolume, set.Warmup, set.MaxEntities)
		fmt.Printf("  build     %d of %s, %d rows, %d entities of %d\n", r.Status.Build, r.Status.BuildEnd.Format(time.RFC3339), r.Status.Rows, r.Status.Entities, r.Status.Seen)
		if r.Status.Error != "" {
			fmt.Printf("  error     %s\n", r.Status.Error)
		}
		fmt.Printf("  suppressed %d, reset %d\n", len(r.Suppressed), len(r.Resets))
		return nil
	case "create":
		rule := baseline.Rule{Title: *title, Query: *query, Mode: *mode, Metric: *metric, MetricField: *metricField, Field: *field, Span: *span, Season: *season,
			Weeks: *weeks, LookbackDays: *lookback, Sensitivity: *sensitivity, Threshold: *threshold, Direction: *direction, Severity: *severity, ThrottleS: *throttle, Enabled: !*off}
		for _, f := range strings.Split(*by, ",") {
			if f = strings.TrimSpace(f); f != "" {
				rule.By = append(rule.By, f)
			}
		}
		r, err := m.Create(rule, *as)
		record("baseline.create", r.ID, err, map[string]any{"title": *title, "mode": *mode, "query": *query})
		if err != nil {
			return err
		}
		fmt.Printf("Created %s, running as the saved alert %s once built; `logline baselines build %s` builds it now, or the engine's leader does within a few minutes.\n", r.ID, baseline.SearchID(r.ID), r.ID)
		return nil
	case "enable", "disable":
		r, err := id()
		if err != nil {
			return err
		}
		r, err = m.SetEnabled(r.ID, sub == "enable", *as)
		record("baseline.update", r.ID, err, map[string]any{"enabled": sub == "enable"})
		if err != nil {
			return err
		}
		fmt.Printf("%s is %sd.\n", r.ID, sub)
		return nil
	case "build":
		r, err := id()
		if err != nil {
			return err
		}
		if _, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err == nil && ok {
			return errors.New("on a cluster node the leader builds across the shards: press Build now on the Unusual activity page, or POST /api/baselines/<id>/build")
		}
		c, err := client()
		if err != nil {
			return err
		}
		access, err := all.auth.Access(r.Owner)
		if err != nil && r.Owner != saved.SystemOwner {
			return fmt.Errorf("the alert's owner %s: %w", r.Owner, err)
		}
		if r.Owner == saved.SystemOwner {
			access.Indexes = auth.EveryIndex()
		}
		m.Nodes = func() []baseline.Node { return []baseline.Node{{Name: "local", Client: c}} }
		m.Plan = func(ctx context.Context, owner, query string, earliest, latest time.Time) (baseline.Planned, error) {
			p, err := search.Plan(ctx, searchClient(c), query, search.Options{Database: *db, Earliest: strconv.FormatInt(earliest.Unix(), 10), Latest: strconv.FormatInt(latest.Unix(), 10),
				Now: latest, Indexes: access.Indexes, SearchTime: cliSearchTime()})
			if err != nil {
				return baseline.Planned{}, err
			}
			return baseline.Planned{SQL: p.SQL, Client: c}, nil
		}
		m.Audit = func(by, event, target string, err error, details map[string]any) { record(event, target, err, details) }
		start := time.Now()
		r, err = m.Build(ctx, r.ID, *as)
		if err != nil {
			return err
		}
		fmt.Printf("Built %s, build %d: %d rows, %d entities of %d, in %s.\n", r.ID, r.Status.Build, r.Status.Rows, r.Status.Entities, r.Status.Seen, time.Since(start).Round(time.Millisecond))
		return nil
	case "entities":
		r, err := id()
		if err != nil {
			return err
		}
		c, err := client()
		if err != nil {
			return err
		}
		page, err := m.Entities(ctx, c, r.ID, baseline.EntityQuery{Q: *q, State: *state, Limit: *limit})
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(page)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ENTITY\tSTATE\tSAMPLES\tTOTAL\tFIRST SEEN\tLAST SEEN")
		for _, e := range page.Entities {
			fmt.Fprintf(w, "%s\t%s\t%d\t%g\t%s\t%s\n", e.Label, e.State, e.Samples, e.Total, e.FirstSeen.Format(time.RFC3339), e.LastSeen.Format(time.RFC3339))
		}
		fmt.Fprintf(w, "%d of %d\n", len(page.Entities), page.Total)
		return w.Flush()
	case "suppress", "unsuppress", "reset":
		r, err := id()
		if err != nil {
			return err
		}
		ents, err := refs(r)
		if err != nil {
			return err
		}
		var n int
		switch sub {
		case "suppress":
			var until time.Time
			if *hours > 0 {
				until = time.Now().UTC().Add(time.Duration(*hours) * time.Hour)
			}
			_, n, err = m.Suppress(r.ID, ents, *note, until, *as)
		case "unsuppress":
			keys := make([]string, len(ents))
			for i, e := range ents {
				keys[i] = e.Key
			}
			_, n, err = m.Unsuppress(r.ID, keys, *as)
		case "reset":
			_, n, err = m.ResetEntities(r.ID, ents, *as)
		}
		record("baseline."+sub, r.ID, err, map[string]any{"count": n, "note": *note})
		if err != nil {
			return err
		}
		fmt.Printf("%d %s of %s: %sed.\n", n, map[bool]string{true: "entity", false: "entities"}[n == 1], r.ID, strings.TrimSuffix(sub, "e"))
		if sub == "reset" {
			fmt.Println("The next build leaves their history out; the leader builds it within a few minutes.")
		}
		return nil
	case "remove":
		r, err := id()
		if err != nil {
			return err
		}
		c, err := client()
		if err != nil {
			return err
		}
		plan, err := m.PlanDelete(ctx, c, r.ID, nil)
		if err != nil {
			return err
		}
		if err := m.Delete(r.ID, *as, c); err != nil {
			return err
		}
		for {
			p := m.Progress(r.ID)
			if p == nil || p.State != "running" {
				if p != nil && p.Error != "" {
					record("baseline.delete", r.ID, errors.New(p.Error), nil)
					return errors.New(p.Error)
				}
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		record("baseline.delete", r.ID, nil, map[string]any{"builds": plan.Builds, "rows": plan.Rows})
		fmt.Printf("Removed %s, its saved alert and %d builds (%d rows).\n", r.ID, len(plan.Builds), plan.Rows)
		return nil
	}
	return usageErr("unknown baselines subcommand %q", sub)
}
