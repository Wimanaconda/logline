// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/state"
)

// FirewallInput is what the firewall's checks read (docs/FIREWALL.md,
// docs/HEALTH.md): the rules in the store, this node's view of them
// (live on the Health page, from its peers file in a shell), every
// node's peers, and the main listener's address and TLS.
type FirewallInput struct {
	// Doc is the store's document; DocErr why it could not be read.
	Doc    *firewall.Document
	DocErr error
	// Status is this node's view: nil when unknown (the engine never
	// wrote one).
	Status *firewall.Status
	// Peers are every node's peers files.
	Peers []firewall.PeersFile
	// Addr is the main listener's address and TLS whether it serves TLS.
	Addr string
	TLS  bool
	// Off is LOGLINE_FIREWALL=off on this node, as engine.env says.
	Off bool
	// Cache is the cached copy's path, for the message when the store is
	// down.
	Cache string
	Now   time.Time
	// Vector is this node's Vector side of the rules, from the engine's
	// live view on the Health page; nil in a shell's doctor.
	Vector *VectorFirewall
}

// VectorFirewall is how the rules of Vector's inputs stand on a node
// (docs/FIREWALL.md, "Vector's inputs").
type VectorFirewall struct {
	Node string
	// Pending are the scopes of the inputs whose rules in the store
	// differ from the rules this node's Vector runs: saved, not applied.
	Pending []string
	// Error is why the rules cannot be rendered for Vector (an apply is
	// refused until it is fixed).
	Error string
	// Running is the digest of the rules this node's Vector runs, and
	// Record the one of the cluster's last apply with RecordAt its time
	// ("" without a record, or one from before the firewall).
	Running, Record string
	RecordAt        time.Time
}

// FirewallChecks are the firewall's health checks.
func FirewallChecks(in FirewallInput) health.Report {
	c := &checker{}
	c.firewall(in)
	return c.r
}

// firewallFromHost gathers the checks' input from a shell: the store,
// engine.env and this node's peers file.
func (c *checker) firewallFromHost(st state.Store, storeErr error, env map[string]string, now time.Time) {
	in := FirewallInput{Off: strings.EqualFold(env[firewall.EnvVar], "off"), Addr: env["LOGLINE_ADDR"],
		TLS: env["LOGLINE_TLS_CERT"] != "" || env["LOGLINE_ACME_DOMAINS"] != "", Cache: filepath.Join(c.p.EngineData(), firewall.CacheFile), Now: now}
	if storeErr != nil {
		in.DocErr = storeErr
	} else {
		in.Doc, _, in.DocErr = firewall.Read(st)
		if files, err := firewall.ReadPeers(st); err == nil {
			in.Peers = files
			node := "local"
			if loc, ok, err := LoadCluster(c.p); err == nil && ok {
				node = loc.This
			}
			for _, f := range files {
				if f.Node == node && f.Status != nil {
					in.Status = f.Status
				}
			}
		}
	}
	c.firewall(in)
}

func (c *checker) firewall(in FirewallInput) {
	const name = "firewall"
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	st := in.Status
	switch {
	case st != nil && !st.Loaded && st.Error != "":
		c.r.Add(name+" store", health.Fail, "no rules are in force on "+st.Node+": the store cannot be read and there is no cached copy ("+st.Error+"); every address gets in", "bring the state store back (logline doctor's state store check); the engine reads the rules every 10 seconds")
		return
	case st != nil && st.CacheInUse:
		c.r.Add(name+" store", health.Fail, st.Node+" enforces its cached copy of the rules: the store cannot be read ("+st.Error+")", "bring the state store back; changes made meanwhile on other nodes do not reach this one until it does")
	case in.DocErr != nil && in.Doc == nil:
		msg := "the rules cannot be read from the store: " + in.DocErr.Error()
		if in.Cache != "" {
			msg += "; the engine enforces its last good rules, or the cached copy " + in.Cache + " after a restart"
		}
		c.r.Add(name+" store", health.Fail, msg, "bring the state store back")
		return
	case st != nil && st.Error != "":
		c.r.Add(name+" store", health.Warn, st.Node+" cannot read the rules from the store ("+st.Error+"); its last good rules stay in force", "bring the state store back")
	}
	doc := in.Doc
	if doc == nil {
		doc = &firewall.Document{}
	}
	scopes := doc.Effective(in.Now)
	var on []string
	for _, s := range sortedNames(scopes) {
		if m := scopes[s].ModeOf(); m != firewall.Off {
			on = append(on, fmt.Sprintf("%s %s", s, m))
		}
	}
	if len(on) == 0 {
		c.r.Add(name, health.OK, "no rules in force: every scope is off (Settings, Firewall)", "")
	} else {
		c.r.Add(name, health.OK, "in force: "+strings.Join(on, ", "), "")
	}

	switch doc.TrialAt(in.Now) {
	case firewall.TrialRunning:
		c.r.Add("firewall trial", health.Warn, fmt.Sprintf("a change to the UI's rules by %s is on trial until %s; without a confirm it reverts", orSomeone(doc.Trial.By), doc.Trial.Until.UTC().Format(time.RFC3339)), "confirm it on Settings, Firewall from a browser the new rules let in")
	case firewall.TrialExpired:
		c.r.Add("firewall trial", health.Warn, fmt.Sprintf("a change by %s was not confirmed by %s; the previous rules are in force and the document is written back at the next read", orSomeone(doc.Trial.By), doc.Trial.Until.UTC().Format(time.RFC3339)), "")
	}

	var disabled []string
	for _, s := range sortedNames(doc.Scopes) {
		if d := doc.Scopes[s].Disabled; d != nil && doc.Scopes[s].ModeOf() == firewall.Off {
			disabled = append(disabled, fmt.Sprintf("%s by %s at %s", s, orSomeone(d.By), d.At.UTC().Format(time.RFC3339)))
		}
	}
	if len(disabled) > 0 {
		c.r.Add("firewall disabled", health.Warn, "turned off from the host: "+strings.Join(disabled, "; "), "set each scope's mode again on Settings, Firewall, or `logline firewall mode <scope> enforce`")
	}
	off := in.Off || (st != nil && st.Off)
	if off {
		node := "this node"
		if st != nil {
			node = st.Node
		}
		c.r.Add("firewall disabled", health.Warn, firewall.EnvVar+"=off is set on "+node+": the rules are counted there and nothing is refused", "remove the line from /etc/logline/engine.env and restart the engine once the store can be written")
	}

	// Monitor mode: whom it would have refused in the last day.
	var watched []string
	var would int64
	merged := firewall.MergePeers(in.Peers, "", firewall.PeersWindow, in.Now)
	for _, s := range sortedNames(scopes) {
		if scopes[s].ModeOf() != firewall.Monitor {
			continue
		}
		var n int64
		addrs := 0
		for _, p := range merged[s] {
			if p.WouldRefuse > 0 {
				n += p.WouldRefuse
				addrs++
			}
		}
		if n > 0 {
			would += n
			watched = append(watched, fmt.Sprintf("%s %d from %d addresses", s, n, addrs))
		}
	}
	if would > 0 {
		c.r.Add("firewall monitor", health.OK, "in monitor, the rules would have refused in the last day: "+strings.Join(watched, "; "), "")
	}

	if st != nil {
		var failing []string
		for _, n := range sortedNames(st.Names) {
			if e := st.Names[n].Error; e != "" {
				failing = append(failing, n+" ("+e+")")
			}
		}
		if len(failing) > 0 {
			c.r.Add("firewall names", health.Warn, "DNS names in the rules that do not resolve on "+st.Node+": "+strings.Join(failing, ", ")+"; each keeps its last good answer, and one that never resolved matches nothing", "check the names and this host's resolver")
		}
	}

	if v := in.Vector; v != nil {
		const vname = "firewall vector"
		switch {
		case v.Error != "":
			c.r.Add(vname, health.Warn, "the rules of Vector's inputs cannot be written for Vector: "+v.Error+"; no apply goes through until they can, and Vector keeps the configuration it runs", "change the rule on Settings, Firewall or with `logline firewall`, then apply")
		case len(v.Pending) > 0 && in.Now.Sub(doc.Updated) > time.Hour:
			c.r.Add(vname, health.Warn, fmt.Sprintf("rules saved at %s for %s are not applied: Vector on %s still runs the rules before them", doc.Updated.UTC().Format(time.RFC3339), strings.Join(v.Pending, ", "), v.Node), "Apply on the Inputs page, or `logline vector apply`")
		}
		// A follower takes an apply within ten seconds; a minute gives it
		// room before the check says it did not.
		if v.Record != "" && v.Running != v.Record && in.Now.Sub(v.RecordAt) > time.Minute {
			c.r.Add(vname+" follow", health.Warn, "Vector on "+v.Node+" runs other firewall rules than the cluster's last apply ("+v.RecordAt.UTC().Format(time.RFC3339)+")", "the engine brings it in step within 10 seconds; when it stays, the engine's log says why (Vector may have refused the configuration)")
		}
	}

	if in.Addr != "" && !in.TLS && !loopbackAddr(in.Addr) && len(scopes[firewall.ScopeUI].Allow) == 0 {
		c.r.Add("firewall listener", health.Warn, "the UI listens on "+in.Addr+" without TLS and the ui scope has no allow list: anyone who reaches the host can try to sign in, in the clear", "serve TLS (logline install does), or add an allow list on Settings, Firewall")
	}
}

func orSomeone(by string) string {
	if by == "" {
		return "someone"
	}
	return by
}

func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// loopbackAddr says a listen address is on loopback only.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && a.IsLoopback()
}
