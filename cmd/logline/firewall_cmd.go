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
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
)

// firewallCmd reads and changes who may connect to Logline's own
// listeners (docs/FIREWALL.md) from the host:
//
//	logline firewall show [--json]
//	logline firewall check <address> [--scope ui]
//	logline firewall allow <scope> <entry> [--note N] [--enforce]
//	logline firewall deny <scope> <entry> [--note N]
//	logline firewall remove <scope> <entry>
//	logline firewall mode <scope> off|monitor|enforce
//	logline firewall disable [--scope S]
//	logline firewall peers [--scope S] [--json]
//
// It writes through the state store as the other state commands do,
// with no trial and no check of the caller's address: the operator is
// on the host. `disable` is the break-glass: it works with the engine
// down, and every engine follows within ten seconds.
func firewallCmd(args []string) error {
	if len(args) == 0 {
		return usageErr("firewall needs a subcommand: show, check, allow, deny, remove, mode, disable, peers")
	}
	fs := flag.NewFlagSet("firewall "+args[0], flag.ContinueOnError)
	data := fs.String("data", defaultDataDir(), "data directory")
	scopeFlag := fs.String("scope", "", "check: the scope (default ui); disable: one scope (ui, agents, input:<id> or all), every scope when unset; peers: one scope")
	note := fs.String("note", "", "allow, deny: a note on the entry")
	enforce := fs.Bool("enforce", false, "allow: enforce the scope at once (a first allow list is otherwise monitored first)")
	asJSON := fs.Bool("json", false, "show, peers: print as JSON")
	pos, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	st, err := openState(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	audit := auth.NewAudit(*data)
	who := actor()
	record := func(event, target string, err error, details map[string]any) {
		audit.Log(auth.AuditEvent{Event: event, Actor: who, Via: "cli", Target: target, OK: err == nil, Error: errString(err), Details: details})
		if err == nil {
			commitConfig(*data, event, target)
		}
	}
	change := func(event, target string, fn func(map[string]firewall.Scope) error) (*firewall.Document, error) {
		before, after, err := firewall.Update(st, who, time.Now, func(scopes map[string]firewall.Scope) error {
			if err := fn(scopes); err != nil {
				return err
			}
			if event == "firewall.disable" {
				return nil // turning rules off never makes them invalid
			}
			return checkVectorScopes(st, scopes, target)
		})
		details := map[string]any{}
		if err == nil {
			changes := map[string]any{}
			for _, name := range firewall.Changed(before.Effective(time.Now()), after.Scopes) {
				changes[name] = map[string]any{"before": before.Effective(time.Now())[name], "after": after.Scopes[name]}
			}
			details["changes"] = changes
			if before.Trial != nil {
				details["trial_settled"] = true
			}
		}
		record(event, target, err, details)
		return after, err
	}
	switch args[0] {
	case "show":
		if len(pos) != 0 {
			return usageErr("usage: logline firewall show [--json]")
		}
		doc, _, err := firewall.Read(st)
		if err != nil {
			return err
		}
		if *asJSON {
			return firewallJSON(doc)
		}
		printFirewall(os.Stdout, doc, time.Now())
		return nil
	case "check":
		if len(pos) != 1 {
			return usageErr("usage: logline firewall check <address> [--scope ui|agents|input:<id>]")
		}
		scope := *scopeFlag
		if scope == "" {
			scope = firewall.ScopeUI
		}
		if err := firewall.ValidScope(scope); err != nil {
			return usageErr("%v", err)
		}
		a, err := netip.ParseAddr(pos[0])
		if err != nil {
			return usageErr("%q is not an address", pos[0])
		}
		g := hostGuard(st)
		v := g.Evaluate(scope, a)
		fmt.Printf("%s on %s: %s (%s)\n", a.Unmap(), scope, v.Action, verdictText(v))
		if e := firewall.Evaluate(firewall.Enforced(g.Scopes()), scope, a); e.Action != v.Action {
			fmt.Printf("enforced, the rules would say: %s (%s)\n", e.Action, verdictText(e))
		}
		if g.TrustedProxy(a) {
			fmt.Println("it is a trusted proxy: its requests are judged by the client they forward")
		}
		return nil
	case "allow", "deny", "remove":
		if len(pos) != 2 {
			return usageErr("usage: logline firewall %s <scope> <entry>", args[0])
		}
		scope := pos[0]
		if err := firewall.ValidScope(scope); err != nil {
			return usageErr("%v", err)
		}
		match, _, _, err := firewall.ParseEntry(pos[1])
		if err != nil {
			return err
		}
		var notes []string
		doc, err := change("firewall.update", scope, func(scopes map[string]firewall.Scope) error {
			s := scopes[scope]
			switch args[0] {
			case "allow":
				first := len(s.Allow) == 0
				s.Allow = upsert(s.Allow, firewall.Entry{Match: match, Note: *note})
				if *enforce {
					s.Mode, s.Disabled = firewall.Enforce, nil
				} else if first {
					s.Mode = firewall.Monitor
					notes = append(notes, "the first allow list of "+scope+" is monitored: refusals are counted and logged, nobody is refused; `logline firewall mode "+scope+" enforce` once the peers look right")
				}
			case "deny":
				s.Deny = upsert(s.Deny, firewall.Entry{Match: match, Note: *note})
				if s.ModeOf() == firewall.Off {
					notes = append(notes, scope+" is off, so the entry does nothing yet: `logline firewall mode "+scope+" enforce` (or monitor)")
				}
			case "remove":
				n := len(s.Allow) + len(s.Deny)
				s.Allow = slices.DeleteFunc(s.Allow, func(e firewall.Entry) bool { return e.Match == match })
				s.Deny = slices.DeleteFunc(s.Deny, func(e firewall.Entry) bool { return e.Match == match })
				if n == len(s.Allow)+len(s.Deny) {
					return fmt.Errorf("%s has no entry %s", scope, match)
				}
			}
			scopes[scope] = s
			return nil
		})
		if err != nil {
			return err
		}
		printScope(os.Stdout, scope, doc.Scopes[scope])
		for _, n := range notes {
			fmt.Println(n)
		}
		fmt.Println(firewallNote)
		return nil
	case "mode":
		if len(pos) != 2 {
			return usageErr("usage: logline firewall mode <scope> off|monitor|enforce")
		}
		scope, mode := pos[0], firewall.Mode(pos[1])
		if err := firewall.ValidScope(scope); err != nil {
			return usageErr("%v", err)
		}
		if mode != firewall.Off && mode != firewall.Monitor && mode != firewall.Enforce {
			return usageErr("the modes are off, monitor and enforce")
		}
		doc, err := change("firewall.update", scope, func(scopes map[string]firewall.Scope) error {
			s := scopes[scope]
			s.Mode, s.Disabled = mode, nil
			scopes[scope] = s
			return nil
		})
		if err != nil {
			return err
		}
		printScope(os.Stdout, scope, doc.Scopes[scope])
		fmt.Println(firewallNote)
		return nil
	case "disable":
		if len(pos) != 0 {
			return usageErr("usage: logline firewall disable [--scope ui|agents|input:<id>|all]")
		}
		var names []string
		if *scopeFlag != "" {
			if err := firewall.ValidScope(*scopeFlag); err != nil {
				return usageErr("%v", err)
			}
			names = []string{*scopeFlag}
		}
		var off []string
		target := *scopeFlag
		if target == "" {
			target = "every scope"
		}
		_, err := change("firewall.disable", target, func(scopes map[string]firewall.Scope) error {
			off = firewall.Disable(scopes, names, firewall.Disabled{By: who, At: time.Now().UTC(), Via: "cli"})
			return nil
		})
		if errors.Is(err, firewall.ErrInvalid) {
			// A document nobody can read (edited by hand): the engines
			// keep their last good rules until the store holds one they
			// can, so the break-glass replaces it with no rules and keeps
			// its bytes.
			rerr := firewall.Reset(st, who, time.Now())
			record("firewall.disable", "every scope", rerr, map[string]any{"invalid_document": err.Error(), "kept_as": firewall.InvalidCopy})
			if rerr != nil {
				return fmt.Errorf("%v; and replacing it failed: %w (set %s=off in /etc/logline/engine.env and restart the engine)", err, rerr, firewall.EnvVar)
			}
			fmt.Printf("%v\nReplaced it with no rules (every scope off); its contents are kept in the store as %s.\n", err, firewall.InvalidCopy)
			fmt.Println("Every engine follows within 10 seconds.")
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w (when the store cannot be written, set %s=off in /etc/logline/engine.env and restart the engine: it turns the rules off on this node alone)", err, firewall.EnvVar)
		}
		if len(off) == 0 {
			fmt.Println("Nothing to turn off: the scopes are off already.")
			return nil
		}
		fmt.Printf("Turned off: %s (TLS minimum back to 1.2, no connection limit; the entries are kept).\n", strings.Join(off, ", "))
		fmt.Println("Every engine follows within 10 seconds. Turn a scope on again with `logline firewall mode <scope> enforce` or on Settings, Firewall.")
		// The rules of Vector's inputs change with an apply (D-FW-16); the
		// break-glass applies at once on this node, and the record takes
		// the other nodes' Vector along.
		if touchesVector(st, off) {
			fmt.Println("Applying Vector's configuration on this node, so its inputs take the change now (other saved input changes go with it):")
			if err := vectorCmd([]string{"apply", "--data", *data}); err != nil {
				fmt.Fprintf(os.Stderr, "Vector's configuration was not applied: %v\nThe rules are off in the store; run `sudo logline vector apply` once the cause is fixed.\n", err)
			}
		}
		return nil
	case "peers":
		if len(pos) != 0 {
			return usageErr("usage: logline firewall peers [--scope S] [--json]")
		}
		files, err := firewall.ReadPeers(st)
		if err != nil {
			return err
		}
		merged := firewall.MergePeers(files, *scopeFlag, firewall.PeersWindow, time.Now())
		if *asJSON {
			return firewallJSON(map[string]any{"scopes": merged})
		}
		if len(merged) == 0 {
			fmt.Println("No peers recorded in the last day (each engine writes its own every 5 minutes).")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "SCOPE\tADDRESS\tCOUNT\tALLOWED\tREFUSED\tWOULD REFUSE\tLAST SEEN\tNODES")
		for _, scope := range slices.Sorted(maps.Keys(merged)) {
			for _, p := range merged[scope] {
				fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\t%s\t%s\n", scope, p.Address, p.Count, p.Allowed, p.Refused, p.WouldRefuse, p.Last.Local().Format("2006-01-02 15:04"), strings.Join(p.Nodes, ","))
			}
		}
		return tw.Flush()
	}
	return usageErr("firewall: show, check, allow, deny, remove, mode, disable, peers")
}

const firewallNote = "Saved. Every engine reads the rules within 10 seconds; the rules of syslog, tcp, udp and http inputs reach Vector with the next apply (Inputs page, or `logline vector apply`)."

// vectorInputs are the inputs whose listener is Vector's, by id; nil
// when the inputs cannot be read (the render checks the rules again).
func vectorInputs(st state.Store) map[string]ingest.Input {
	s := ingest.NewStoreOn(st)
	s.Key = masterKey
	inputs, err := s.Inputs()
	if err != nil {
		return nil
	}
	out := map[string]ingest.Input{}
	for _, in := range inputs {
		if firewall.VectorType(string(in.Type)) {
			out[in.ID] = in
		}
	}
	return out
}

// checkVectorScopes refuses rules a Vector input's listener cannot hold
// (D-FW-17), as the API does; only the scope being changed is checked,
// so an older rule does not block an unrelated change.
func checkVectorScopes(st state.Store, scopes map[string]firewall.Scope, scope string) error {
	id, ok := firewall.IsInput(scope)
	if !ok {
		return nil
	}
	in, found := vectorInputs(st)[id]
	if !found {
		return nil
	}
	return firewall.CheckVectorScope(scope, scopes[scope], string(in.Type), in.Protocol)
}

// touchesVector says turning off scopes changes what Vector's inputs
// run: all, or a Vector input's scope.
func touchesVector(st state.Store, scopes []string) bool {
	var vin map[string]ingest.Input
	for _, s := range scopes {
		if s == firewall.ScopeAll {
			return true
		}
		if id, ok := firewall.IsInput(s); ok {
			if vin == nil {
				vin = vectorInputs(st)
			}
			if _, ok := vin[id]; ok {
				return true
			}
		}
	}
	return false
}

// upsert adds an entry, or updates the note of the one with its match.
func upsert(list []firewall.Entry, e firewall.Entry) []firewall.Entry {
	for i := range list {
		if list[i].Match == e.Match {
			if e.Note != "" {
				list[i].Note = e.Note
			}
			return list
		}
	}
	return append(list, e)
}

// hostGuard is a guard over the store as an engine would run it, for
// `check`: the trusted proxies from sso.json and the names looked up
// now.
func hostGuard(st state.Store) *firewall.Guard {
	var sso struct {
		TrustedProxies []string `json:"trusted_proxies"`
	}
	_ = state.Get(st, "sso.json", &sso) // best effort: without it no proxy is trusted
	g := firewall.New(firewall.Options{State: st, ReadOnly: true, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Proxies: func() []string { return sso.TrustedProxies }})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	g.Load(ctx)
	return g
}

func verdictText(v firewall.Verdict) string {
	if v.Entry != nil {
		return v.Reason + ": " + v.Entry.Match
	}
	return v.Reason
}

func firewallJSON(v any) error {
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}

func printFirewall(w io.Writer, d *firewall.Document, now time.Time) {
	if len(d.Scopes) == 0 {
		fmt.Fprintln(w, "No rules: every scope is off and everyone who reaches the host gets in (docs/FIREWALL.md).")
		return
	}
	fmt.Fprintf(w, "version %d", d.Version)
	if d.UpdatedBy != "" {
		fmt.Fprintf(w, ", changed by %s at %s", d.UpdatedBy, d.Updated.Local().Format("2006-01-02 15:04"))
	}
	fmt.Fprintln(w)
	switch d.TrialAt(now) {
	case firewall.TrialRunning:
		fmt.Fprintf(w, "on trial until %s (by %s): unconfirmed, the rules go back then\n", d.Trial.Until.Local().Format("15:04:05"), d.Trial.By)
	case firewall.TrialExpired:
		fmt.Fprintf(w, "a trial ended unconfirmed at %s; the previous rules are in force\n", d.Trial.Until.Local().Format("15:04:05"))
	}
	scopes := d.Effective(now)
	names := make([]string, 0, len(scopes))
	for n := range scopes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		printScope(w, n, scopes[n])
	}
}

func printScope(w io.Writer, name string, s firewall.Scope) {
	line := fmt.Sprintf("%s: %s", name, s.ModeOf())
	if s.TLSMin != "" {
		line += ", TLS " + s.TLSMin + " minimum"
	}
	if s.MaxConnections > 0 {
		line += fmt.Sprintf(", at most %d connections", s.MaxConnections)
	}
	if s.Disabled != nil {
		line += fmt.Sprintf(" (turned off by %s at %s)", s.Disabled.By, s.Disabled.At.Local().Format("2006-01-02 15:04"))
	}
	fmt.Fprintln(w, line)
	for _, l := range []struct {
		what string
		list []firewall.Entry
	}{{"allow", s.Allow}, {"deny", s.Deny}} {
		for _, e := range l.list {
			if e.Note != "" {
				fmt.Fprintf(w, "  %s %s  # %s\n", l.what, e.Match, e.Note)
			} else {
				fmt.Fprintf(w, "  %s %s\n", l.what, e.Match)
			}
		}
	}
}

// restoreFirewallHost writes firewall.json as a commit of the
// configuration history has it, from the host: no trial and no
// self-check.
func restoreFirewallHost(st state.Store, data []byte) error {
	doc, err := firewall.Parse(data)
	if err != nil {
		return err
	}
	_, _, err = firewall.Update(st, actor(), time.Now, func(scopes map[string]firewall.Scope) error {
		for k := range scopes {
			delete(scopes, k)
		}
		for k, v := range doc.Scopes {
			scopes[k] = v
		}
		return nil
	})
	return err
}
