// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/guard"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/state"
)

// storageGuardCmd is `logline storage guard`: resource protection
// (docs/RESOURCE-PROTECTION.md) from the host. The settings are the
// tenant's document in the state store; the status and the history
// are what the engines write; a roll-off and a resume are requests the
// node's engine takes within seconds, so the guard that measures is
// the one that acts.
func storageGuardCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("storage guard needs a subcommand: status, set, preview, rolloff, resume, history")
	}
	fs := flag.NewFlagSet("storage guard "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "the engine's data directory")
	dsn := fs.String("dsn", defaultDSN(), "the engine's ClickHouse URL (default $LOGLINE_CH_DSN from engine.env)")
	db := fs.String("db", "logline", "ClickHouse database")
	asJSON := fs.Bool("json", false, "status, preview, history: print as JSON")
	nodeFlag := fs.String("node", "", "the node to act on or show (default: this one)")
	fsFlag := fs.String("fs", "", "preview, rolloff: the filesystem (its key from status; default the fullest that holds events)")
	target := fs.Float64("target", 0, "preview, rolloff: the share used to reach, in percent (default the resume point)")
	yes := fs.Bool("yes", false, "rolloff: do not ask")
	limit := fs.Int("limit", 50, "history: how many lines")
	diskAction := fs.String("disk-action", "", "set: halt or rolloff")
	memAction := fs.String("memory-action", "", "set: halt or shed")
	disk := fs.String("disk", "", "set: the disk thresholds as warn/critical/resume, e.g. 80/90/85")
	mem := fs.String("memory", "", "set: the memory thresholds as warn/critical/resume, e.g. 85/95/90")
	early := fs.Int("early", -1, "set: critical early when a disk past its warning is full within this many minutes (0: off)")
	minDays := fs.Int("min-days", 0, "set: the days back every index keeps through a roll-off")
	indexDays := fs.String("index-min-days", "", "set: per index, e.g. web=30,audit=365 (index=0 removes one)")
	protected := fs.String("protected", "", "set: the indexes a roll-off never takes, comma-separated (\"none\" for none)")
	off := fs.Bool("off", false, "set: watch only; nothing is done at critical")
	on := fs.Bool("on", false, "set: act at critical again")
	pos, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("storage guard %s takes no positional arguments", args[0])
	}
	st, err := openState(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	node := *nodeFlag
	if node == "" {
		if loc, ok, err := install.LoadCluster(install.Paths{Root: "/"}); err == nil && ok {
			node = loc.This
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	switch args[0] {
	case "status":
		return guardStatus(os.Stdout, st, node, *asJSON)
	case "history":
		list, err := guard.History(st, *limit)
		if err != nil {
			return err
		}
		if *asJSON {
			return printGuardJSON(list)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "WHEN\tNODE\tEVENT\tBY\tDETAIL")
		for _, e := range list {
			by := e.By
			if by == "" {
				by = "guard"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", e.At.Local().Format("2006-01-02 15:04:05"), e.Node, e.Event, by, e.Detail)
		}
		return tw.Flush()
	case "set":
		s, ver, err := guard.ReadSettings(st)
		if err != nil {
			return err
		}
		before := s.Normalized().Describe()
		if *diskAction != "" {
			s.DiskAction = *diskAction
		}
		if *memAction != "" {
			s.MemoryAction = *memAction
		}
		if *disk != "" {
			if s.Disk, err = parseThresholds(*disk); err != nil {
				return usageErr("--disk: %v", err)
			}
		}
		if *mem != "" {
			if s.Memory, err = parseThresholds(*mem); err != nil {
				return usageErr("--memory: %v", err)
			}
		}
		if *early >= 0 {
			s.EarlyMinutes = *early
		}
		if *minDays > 0 {
			s.MinDays = *minDays
		}
		if *indexDays != "" {
			if s.IndexMinDays == nil {
				s.IndexMinDays = map[string]int{}
			}
			for _, kv := range strings.Split(*indexDays, ",") {
				k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
				n, err := strconv.Atoi(v)
				if !ok || err != nil || n < 0 {
					return usageErr("--index-min-days: %q is not index=days", kv)
				}
				if n == 0 {
					delete(s.IndexMinDays, k)
				} else {
					s.IndexMinDays[k] = n
				}
			}
		}
		if *protected != "" {
			s.Protected = []string{}
			if *protected != "none" {
				for _, ix := range strings.Split(*protected, ",") {
					if ix = strings.TrimSpace(ix); ix != "" {
						s.Protected = append(s.Protected, ix)
					}
				}
			}
		}
		switch {
		case *off && *on:
			return usageErr("--off and --on together")
		case *off:
			s.Off = true
		case *on:
			s.Off = false
		}
		if s.Normalized().Describe() == before {
			// Nothing asked to change: show the settings, write nothing.
			fmt.Println("resource protection:", before)
			return nil
		}
		s.UpdatedAt, s.UpdatedBy = time.Now().UTC(), actor()
		err = guard.SaveSettings(st, s, ver)
		guardAudit(*data, "guard.update", guard.SettingsDoc, err, map[string]any{"settings": s.Normalized().Describe(), "before": before})
		if err != nil {
			return err
		}
		if err := guard.AppendHistory(st, node, guard.Entry{Event: "settings", By: actor() + " (cli)", Detail: s.Normalized().Describe()}); err != nil {
			fmt.Fprintln(os.Stderr, "the history was not written:", err)
		}
		fmt.Println("resource protection:", s.Normalized().Describe())
		fmt.Println("every engine acts on it within seconds")
		return nil
	case "preview", "rolloff":
		gs, ok, err := guard.ReadNodeStatus(st, node)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("the engine has not reported this node's resources yet; is it running?")
		}
		r, err := pickFS(gs, *fsFlag)
		if err != nil {
			return err
		}
		s, _, err := guard.ReadSettings(st)
		if err != nil {
			return err
		}
		goal := *target
		if goal <= 0 {
			goal = s.Disk.Resume
		}
		client, err := ch.Open(*dsn, *db)
		if err != nil {
			return err
		}
		p := &guard.Planner{Client: client, DB: *db, ColdVolume: install.ColdVolume(install.Paths{Root: "/"})}
		pl, err := p.Plan(ctx, r.FS(), s, goal)
		if err != nil {
			return err
		}
		if *asJSON && args[0] == "preview" {
			return printGuardJSON(pl)
		}
		printPlan(os.Stdout, pl)
		if args[0] == "preview" || len(pl.Steps) == 0 {
			return nil
		}
		if time.Since(gs.Checked) > guard.StaleAfter {
			return fmt.Errorf("the engine on node %s has not reported since %s; it runs the roll-off, so start it first", gs.Node, gs.Checked.Format(time.RFC3339))
		}
		if !*yes {
			fmt.Printf("Delete these %d day(s) of events, oldest first? This cannot be undone. Type yes: ", len(pl.Steps))
			var answer string
			fmt.Scanln(&answer) // best effort: no answer is no
			if answer != "yes" {
				return errors.New("nothing was done")
			}
		}
		err = guard.Ask(st, node, guard.Request{Action: guard.RequestRollOff, FS: r.ID, TargetPct: goal, By: actor()})
		guardAudit(*data, "guard.rolloff.start", r.Name, err, map[string]any{"fs": r.ID, "target_pct": goal, "plan": pl.Summary(), "node": gs.Node})
		if err != nil {
			return err
		}
		fmt.Printf("asked the engine on node %s to roll off; following it (Ctrl-C leaves it running)\n", gs.Node)
		return followRollOff(ctx, st, node, gs)
	case "resume":
		gs, ok, err := guard.ReadNodeStatus(st, node)
		if err != nil {
			return err
		}
		if !ok || time.Since(gs.Checked) > guard.StaleAfter {
			return errors.New("the engine is not reporting; it lifts the halt itself when it runs and there is room")
		}
		if !gs.Halted && !gs.Shedding {
			fmt.Println("nothing is halted on node", gs.Node)
			return nil
		}
		err = guard.Ask(st, node, guard.Request{Action: guard.RequestResume, By: actor()})
		guardAudit(*data, "guard.resume.now", gs.Node, err, map[string]any{"node": gs.Node})
		if err != nil {
			return err
		}
		for i := 0; i < 15; i++ {
			time.Sleep(2 * time.Second)
			now, _, _ := guard.ReadNodeStatus(st, node) // best effort: a read that fails is tried again on the next turn
			if now.Checked.After(gs.Checked) && !now.Halted && !now.Shedding {
				fmt.Println("resumed: node", gs.Node, "takes new events again")
				return nil
			}
		}
		hist, _ := guard.History(st, 5) // best effort: the reason the request was refused
		for _, e := range hist {
			if e.Event == "request-refused" && e.Node == gs.Node {
				return errors.New(e.Detail)
			}
		}
		return errors.New("the engine has not lifted the halt; `logline storage guard status` says why (there is no room until every resource is below critical)")
	}
	return usageErr("unknown storage guard subcommand %q (status, set, preview, rolloff, resume, history)", args[0])
}

func guardAudit(data, event, target string, err error, details map[string]any) {
	auth.NewAudit(data).Log(auth.AuditEvent{Event: event, Actor: actor(), Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
	if err == nil && event == "guard.update" {
		commitConfig(data, event, target)
	}
}

func parseThresholds(s string) (guard.Thresholds, error) {
	parts := strings.Split(s, "/")
	if len(parts) != 3 {
		return guard.Thresholds{}, errors.New("warn/critical/resume, e.g. 80/90/85")
	}
	var v [3]float64
	for i, p := range parts {
		f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(p, "%")), 64)
		if err != nil {
			return guard.Thresholds{}, fmt.Errorf("%q is not a percentage", p)
		}
		v[i] = f
	}
	return guard.Thresholds{Warn: v[0], Critical: v[1], Resume: v[2]}, nil
}

func pickFS(gs guard.Status, key string) (guard.Resource, error) {
	var best *guard.Resource
	for i := range gs.Resources {
		r := &gs.Resources[i]
		if r.Kind != guard.KindDisk || r.EventsBytes == 0 || key != "" && r.ID != key && r.Name != key {
			continue
		}
		if best == nil || r.Pct > best.Pct {
			best = r
		}
	}
	if best == nil {
		if key != "" {
			return guard.Resource{}, fmt.Errorf("no filesystem %q with events on node %s (see logline storage guard status)", key, gs.Node)
		}
		return guard.Resource{}, fmt.Errorf("no filesystem on node %s holds events", gs.Node)
	}
	return *best, nil
}

func guardStatus(w io.Writer, st state.Store, node string, asJSON bool) error {
	s, _, err := guard.ReadSettings(st)
	if err != nil {
		return err
	}
	nodes, err := guard.Nodes(st)
	if err != nil {
		return err
	}
	if asJSON {
		return printGuardJSON(map[string]any{"settings": s, "nodes": nodes})
	}
	fmt.Fprintln(w, "settings:", s.Describe())
	if len(nodes) == 0 {
		fmt.Fprintln(w, "no engine has reported yet")
		return nil
	}
	for _, gs := range nodes {
		if node != "" && len(nodes) > 1 && gs.Node != node && !strings.EqualFold(node, "all") {
			// The other nodes in a line each.
			_, level, msg, _ := install.GuardCheck(gs, time.Now())
			fmt.Fprintf(w, "\nnode %s: %s, %s\n", gs.Node, level, msg)
			continue
		}
		name, level, msg, fix := install.GuardCheck(gs, time.Now())
		fmt.Fprintf(w, "\nnode %s (checked %s): %s %s: %s\n", gs.Node, gs.Checked.Local().Format("15:04:05"), strings.ToUpper(string(level)), name, msg)
		if fix != "" && level != "ok" {
			fmt.Fprintln(w, "  ->", fix)
		}
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  KEY\tRESOURCE\tUSED\tFREE\tLEVEL\tHOLDS")
		for _, r := range gs.Resources {
			var what []string
			for _, u := range r.Uses {
				// Two paths can hold the same thing (two backup disks): once each.
				if !slices.Contains(what, u.What) {
					what = append(what, u.What)
				}
			}
			level := string(r.Level)
			if r.Grace {
				level += " (watched only)"
			}
			fmt.Fprintf(tw, "  %s\t%s\t%.1f%%\t%s\t%s\t%s\n", r.ID, r.Name, r.Pct, guard.Human(r.Free), level, strings.Join(what, ", "))
		}
		tw.Flush() // best effort: stdout
		for _, h := range gs.Held {
			fmt.Fprintln(w, "  held:", h)
		}
		for _, x := range gs.Grace {
			fmt.Fprintf(w, "  watched only since %s: %s was at %.1f%% when resource protection first started here; it is guarded once back at its resume point, filling to full within the forecast's minutes, or once the settings are saved\n",
				x.Since.Local().Format("2006-01-02 15:04"), x.Name, x.Pct)
		}
		if gs.RollOff != nil {
			ro := gs.RollOff
			state := ro.Result
			if ro.Running {
				state = "running"
			}
			fmt.Fprintf(w, "  roll-off %s: %d day(s), %s freed %s\n", state, len(ro.Days), guard.Human(ro.Freed), ro.Error)
		}
	}
	return nil
}

func printPlan(w io.Writer, pl guard.Plan) {
	fmt.Fprintf(w, "filesystem %s: %s used of %s, target %g%% (%s to free)\n", pl.Mount, guard.Human(pl.Used), guard.Human(pl.Used+pl.Avail), pl.TargetPct, guard.Human(pl.Need))
	if len(pl.Steps) > 0 {
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "DAY\tACTION\tEVENTS\tFREES\tKEPT")
		for _, s := range pl.Steps {
			var kept []string
			for _, ix := range s.Indexes {
				if ix.Keep {
					kept = append(kept, ix.Index+" ("+ix.Why+")")
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", s.Day, s.Action, s.Rows, guard.Human(s.Bytes), strings.Join(kept, ", "))
		}
		tw.Flush() // best effort: stdout
	}
	for _, b := range pl.Blocked {
		fmt.Fprintln(w, "  kept:", b)
	}
	fmt.Fprintln(w, pl.Summary())
}

// followRollOff prints the roll-off's progress until it ends.
func followRollOff(ctx context.Context, st state.Store, node string, before guard.Status) error {
	started := false
	for i := 0; i < 600; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		gs, _, err := guard.ReadNodeStatus(st, node)
		if err != nil || gs.RollOff == nil {
			continue
		}
		ro := gs.RollOff
		if before.RollOff != nil && !ro.Started.After(before.RollOff.Started) {
			continue
		}
		if ro.Running {
			if !started {
				fmt.Println("rolling off...")
				started = true
			}
			continue
		}
		fmt.Printf("roll-off %s: %d day(s) (%s), %s freed\n", ro.Result, len(ro.Days), strings.Join(ro.Days, ", "), guard.Human(ro.Freed))
		if ro.Error != "" {
			return errors.New(ro.Error)
		}
		return nil
	}
	return errors.New("the roll-off is still running; `logline storage guard status` follows it")
}

func printGuardJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
