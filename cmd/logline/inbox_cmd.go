// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/inbox"
)

// inboxCmd works the alert inbox from a shell, on the same state store
// the engine serves (docs/INBOX.md, "From the command line"):
//
//	logline inbox list [--status open] [--severity high,critical] [--assignee me|none|<account>|role:<name>] [--rule <id>] [--q text] [--limit 50] [--json]
//	logline inbox show <n> [--json]
//	logline inbox assign <n> <account|role:name|none> [--as <account>]
//	logline inbox status <n> <new|in_progress|resolved|false_positive|benign> [--note text] [--as <account>]
//	logline inbox comment <n> <text> [--as <account>]
//	logline inbox tag <n> <tag>... [--remove] [--as <account>]
//	logline inbox snooze <n> <1h|4h|7d|off> [--as <account>]
//	logline inbox metrics [--days 30] [--json]
//	logline inbox cases [--json]
//	logline inbox export <case> [--format md|pdf] [--out file]
//	logline inbox settings [--retention-days N] [--case-retention-days N] [--max-open N] [--email on|off]
//	logline inbox sweep
//
// Changes are made as --as (default "cli") and audited; notifications
// are the engine's to send, so a change made here tells nobody.
func inboxCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("inbox needs a subcommand: list, show, assign, status, comment, tag, snooze, metrics, cases, export, settings, sweep")
	}
	fs := flag.NewFlagSet("inbox "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	asJSON := fs.Bool("json", false, "print as JSON")
	as := fs.String("as", "cli", "the account the change is made as")
	status := fs.String("status", "open", "list: statuses, comma-separated; open, closed and all stand for theirs")
	severity := fs.String("severity", "", "list: severities, comma-separated")
	assignee := fs.String("assignee", "", "list: an account, role:<name>, or none")
	rule := fs.String("rule", "", "list: a rule's saved search id")
	q := fs.String("q", "", "list: text to match")
	limit := fs.Int("limit", 50, "list: at most this many")
	note := fs.String("note", "", "status: the resolution note")
	remove := fs.Bool("remove", false, "tag: take the tags off")
	days := fs.Int("days", 30, "metrics: the window in days")
	format := fs.String("format", "md", "export: md or pdf")
	out := fs.String("out", "", "export: the file to write; standard output when empty")
	retention := fs.Int("retention-days", 0, "settings: keep closed items this many days")
	caseRetention := fs.Int("case-retention-days", 0, "settings: keep closed cases this many days")
	maxOpen := fs.Int("max-open", 0, "settings: the ceiling on open items")
	email := fs.String("email", "", "settings: on or off, notifications by email too")
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	all, err := openStores(*data)
	if err != nil {
		return err
	}
	in := inbox.Open(all.state)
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
	itemArg := func() (int64, error) {
		if len(rest) == 0 {
			return 0, usageErr("inbox %s needs an item number", args[0])
		}
		n, err := strconv.ParseInt(strings.TrimPrefix(rest[0], "#"), 10, 64)
		if err != nil {
			return 0, usageErr("%q is not an item number", rest[0])
		}
		return n, nil
	}
	change := func(c inbox.Change, what string) error {
		id, err := itemArg()
		if err != nil {
			return err
		}
		it, acts, err := in.Change(id, c, *as)
		record("inbox.change", fmt.Sprintf("#%d", id), err, map[string]any{"change": what})
		if err != nil {
			return err
		}
		if len(acts) == 0 {
			fmt.Printf("#%d was already so.\n", id)
			return nil
		}
		fmt.Printf("#%d %s: %s.\n", it.ID, it.RuleTitle, what)
		return nil
	}
	split := func(s string) []string {
		var out []string
		for _, x := range strings.Split(s, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	switch args[0] {
	case "list":
		items, err := in.Items()
		if err != nil {
			return err
		}
		f := inbox.Filter{Status: split(*status), Severity: split(*severity), Rule: split(*rule), Q: *q, Snoozed: "show"}
		if *assignee != "" {
			a := *assignee
			if a == "none" {
				a = ""
			}
			f.Assignee = []string{a}
		}
		page := inbox.Query(items, f, "priority", 0, *limit, time.Now())
		if *asJSON {
			return printJSON(page)
		}
		if len(page.Items) == 0 {
			fmt.Println("No item matches.")
			return nil
		}
		fmt.Printf("%-6s %-9s %-15s %-34s %-28s %6s  %s\n", "ITEM", "SEVERITY", "STATUS", "RULE", "ENTITY", "FIRED", "ASSIGNEE")
		for _, it := range page.Items {
			who := it.Assignee
			if who == "" {
				who = "-"
			}
			fmt.Printf("%-6s %-9s %-15s %-34s %-28s %6d  %s\n", fmt.Sprintf("#%d", it.ID), it.Severity, inbox.StatusText(it.Status), cutText(it.RuleTitle, 34), cutText(it.EntityLabel, 28), it.Count, who)
		}
		if page.Total > len(page.Items) {
			fmt.Printf("%d of %d; --limit shows more.\n", len(page.Items), page.Total)
		}
		return nil
	case "show":
		id, err := itemArg()
		if err != nil {
			return err
		}
		it, err := in.Item(id)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(it)
		}
		fmt.Printf("#%d %s\n", it.ID, it.RuleTitle)
		fmt.Printf("  rule      %s (%s)\n  entity    %s\n  severity  %s\n  status    %s\n  assignee  %s\n", it.Rule, it.Source, dashIfEmpty(it.EntityLabel), it.Severity, inbox.StatusText(it.Status), dashIfEmpty(it.Assignee))
		fmt.Printf("  seen      %s to %s, %d firings, %d events\n", it.FirstSeen.Format(time.RFC3339), it.LastSeen.Format(time.RFC3339), it.Count, it.Events)
		if it.Case > 0 {
			fmt.Printf("  case      C-%d\n", it.Case)
		}
		if it.Resolution != "" {
			fmt.Printf("  resolved  %s\n", it.Resolution)
		}
		for _, a := range it.Activity {
			fmt.Printf("  %s  %-8s %-10s %s%s\n", a.At.Format("2006-01-02 15:04"), dashIfEmpty(a.By), a.Kind, a.To, strings.TrimSpace(" "+a.Text))
		}
		return nil
	case "assign":
		if len(rest) != 2 {
			return usageErr("inbox assign <n> <account|role:name|none>")
		}
		who := rest[1]
		if who == "none" {
			who = ""
		}
		if who != "" && !strings.HasPrefix(who, "role:") {
			if _, err := all.auth.User(who); err != nil {
				return fmt.Errorf("no account named %q", who)
			}
		}
		return change(inbox.Change{Assignee: &who}, "assigned to "+dashIfEmpty(who))
	case "status":
		if len(rest) != 2 {
			return usageErr("inbox status <n> <status> [--note text]")
		}
		s := rest[1]
		c := inbox.Change{Status: &s}
		if *note != "" {
			c.Resolution = note
		}
		return change(c, "set to "+inbox.StatusText(s))
	case "comment":
		if len(rest) < 2 {
			return usageErr("inbox comment <n> <text>")
		}
		return change(inbox.Change{Comment: strings.Join(rest[1:], " ")}, "commented")
	case "tag":
		if len(rest) < 2 {
			return usageErr("inbox tag <n> <tag>... [--remove]")
		}
		if *remove {
			return change(inbox.Change{RemoveTags: rest[1:]}, "untagged "+strings.Join(rest[1:], ", "))
		}
		return change(inbox.Change{AddTags: rest[1:]}, "tagged "+strings.Join(rest[1:], ", "))
	case "snooze":
		if len(rest) != 2 {
			return usageErr("inbox snooze <n> <1h|4h|7d|off>")
		}
		until := time.Time{}
		if rest[1] != "off" {
			d, err := inbox.ParseSeen(rest[1])
			if err != nil {
				return err
			}
			until = time.Now().Add(d)
		}
		return change(inbox.Change{SnoozeUntil: &until}, "snoozed "+rest[1])
	case "metrics":
		items, err := in.Items()
		if err != nil {
			return err
		}
		cases, err := in.Cases()
		if err != nil {
			return err
		}
		m := inbox.Compute(items, cases, *days, time.Now())
		if *asJSON {
			return printJSON(m)
		}
		fmt.Printf("Over the last %d days: %d opened, %d closed (%d false positive, %d benign), %d firings.\n", m.Days, m.Created, m.Closed, m.FalsePositives, m.Benign, m.Firings)
		fmt.Printf("Open now: %d (critical %d, high %d, medium %d, low %d, info %d), %d unassigned, %d not acknowledged.\n", m.Open,
			m.OpenBySeverity["critical"], m.OpenBySeverity["high"], m.OpenBySeverity["medium"], m.OpenBySeverity["low"], m.OpenBySeverity["info"], m.Unassigned, m.Unacknowledged)
		fmt.Printf("Time to acknowledge: median %s; to resolve: median %s.\n", secs(m.Acknowledge.Median), secs(m.Resolve.Median))
		for _, r := range m.NoisyRules {
			fmt.Printf("Noisy: %s, %d firings, %.0f%% closed as nothing.\n", r.Title, r.Firings, r.NoiseRate*100)
		}
		return nil
	case "cases":
		cases, err := in.Cases()
		if err != nil {
			return err
		}
		if *asJSON {
			for i := range cases {
				cases[i] = cases[i].Summary()
			}
			return printJSON(cases)
		}
		if len(cases) == 0 {
			fmt.Println("No cases.")
			return nil
		}
		for _, c := range cases {
			fmt.Printf("C-%-4d %-9s %-12s %-14s %3d items  %s\n", c.ID, c.Severity, strings.ReplaceAll(c.Status, "_", " "), dashIfEmpty(c.Owner), len(c.Items), c.Title)
		}
		return nil
	case "export":
		if len(rest) != 1 {
			return usageErr("inbox export <case> [--format md|pdf] [--out file]")
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(strings.ToUpper(rest[0]), "C-"), 10, 64)
		if err != nil {
			return usageErr("%q is not a case number", rest[0])
		}
		c, err := in.Case(id)
		if err != nil {
			return err
		}
		host, _ := os.Hostname() // best effort: "" for a host without a name
		x := inbox.Export{Case: c, Host: host, By: *as, At: time.Now()}
		for _, iid := range c.Items {
			if it, err := in.Item(iid); err == nil {
				x.Items = append(x.Items, it.Summary())
			}
		}
		var b []byte
		switch *format {
		case "md":
			b = inbox.Markdown(x)
		case "pdf":
			b = inbox.PDF(x)
		default:
			return usageErr("--format is md or pdf")
		}
		record("case.export", fmt.Sprintf("C-%d", id), nil, map[string]any{"format": *format})
		if *out == "" {
			_, err := os.Stdout.Write(b)
			return err
		}
		if err := os.WriteFile(*out, b, 0o640); err != nil {
			return err
		}
		fmt.Printf("Wrote C-%d to %s.\n", id, *out)
		return nil
	case "settings":
		set, err := in.Settings()
		if err != nil {
			return err
		}
		changed := false
		if *retention > 0 {
			set.RetentionDays, changed = *retention, true
		}
		if *caseRetention > 0 {
			set.CaseRetentionDays, changed = *caseRetention, true
		}
		if *maxOpen > 0 {
			set.MaxOpen, changed = *maxOpen, true
		}
		switch *email {
		case "":
		case "on":
			set.Email, changed = true, true
		case "off":
			set.Email, changed = false, true
		default:
			return usageErr("--email is on or off")
		}
		if changed {
			set, err = in.SetSettings(set, *as)
			record("inbox.settings", "", err, map[string]any{"retention_days": set.RetentionDays, "case_retention_days": set.CaseRetentionDays, "max_open": set.MaxOpen, "email": set.Email})
			if err != nil {
				return err
			}
		}
		if *asJSON {
			return printJSON(set)
		}
		fmt.Printf("Closed items are kept %d days, closed cases %d days; at most %d open items; email notifications %s.\n", set.RetentionDays, set.CaseRetentionDays, set.MaxOpen, map[bool]string{true: "on", false: "off"}[set.Email])
		return nil
	case "sweep":
		gone, err := in.Sweep(time.Now())
		record("inbox.sweep", "", err, map[string]any{"items": len(gone.Items), "cases": len(gone.Cases)})
		if err != nil {
			return err
		}
		fmt.Printf("Removed %d closed items and %d closed cases past their retention.\n", len(gone.Items), len(gone.Cases))
		return nil
	}
	return usageErr("inbox: list, show, assign, status, comment, tag, snooze, metrics, cases, export, settings, sweep")
}

func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func secs(s float64) string {
	if s <= 0 {
		return "-"
	}
	return (time.Duration(s) * time.Second).String()
}
