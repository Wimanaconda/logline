// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"net/netip"
	"time"
)

// Sets are what the named sets and the DNS names stand for when rules
// are compiled: the cluster's node addresses, the trusted proxies and
// each name's last good answer. A name with no answer matches nothing.
type Sets struct {
	Cluster        []netip.Addr
	TrustedProxies []netip.Prefix
	Names          map[string][]netip.Addr
}

// PrivateNets are @private: RFC 1918, the shared address space of
// carrier-grade NAT, and IPv6 unique local addresses.
var PrivateNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// Matcher is one entry and the networks it stands for.
type Matcher struct {
	Entry    Entry
	Prefixes []netip.Prefix
}

// CompiledScope is a scope ready to evaluate. #402 renders Vector's
// rules from the same prefixes.
type CompiledScope struct {
	Name           string
	Mode           Mode
	Allow          []Matcher
	Deny           []Matcher
	TLSMin         string
	MaxConnections int
}

// CompileScopes turns scopes into matchers with the sets resolved.
func CompileScopes(scopes map[string]Scope, sets Sets) map[string]*CompiledScope {
	out := make(map[string]*CompiledScope, len(scopes))
	for name, s := range scopes {
		out[name] = &CompiledScope{
			Name: name, Mode: s.ModeOf(), TLSMin: s.TLSMinOf(), MaxConnections: s.MaxConnections,
			Allow: compileEntries(s.Allow, sets), Deny: compileEntries(s.Deny, sets),
		}
	}
	return out
}

func compileEntries(list []Entry, sets Sets) []Matcher {
	out := make([]Matcher, 0, len(list))
	for _, e := range list {
		m, kind, p, err := ParseEntry(e.Match)
		if err != nil {
			continue // cannot happen for a normalized document; an entry that does not parse matches nothing
		}
		mt := Matcher{Entry: e}
		switch kind {
		case KindAddr, KindPrefix:
			mt.Prefixes = []netip.Prefix{p}
		case KindName:
			for _, a := range sets.Names[m] {
				a = a.Unmap()
				mt.Prefixes = append(mt.Prefixes, netip.PrefixFrom(a, a.BitLen()))
			}
		case KindSet:
			switch m {
			case SetPrivate:
				mt.Prefixes = PrivateNets
			case SetCluster:
				for _, a := range sets.Cluster {
					a = a.Unmap()
					mt.Prefixes = append(mt.Prefixes, netip.PrefixFrom(a, a.BitLen()))
				}
			case SetTrustedProxies:
				for _, p := range sets.TrustedProxies {
					mt.Prefixes = append(mt.Prefixes, unmapPrefix(p))
				}
			}
		}
		out = append(out, mt)
	}
	return out
}

func match(list []Matcher, a netip.Addr) *Entry {
	for i := range list {
		for _, p := range list[i].Prefixes {
			if p.Contains(a) {
				e := list[i].Entry
				return &e
			}
		}
	}
	return nil
}

// Action is what a verdict does with a connection or request.
type Action string

// The actions.
const (
	Allow       Action = "allow"
	Refuse      Action = "refuse"
	WouldRefuse Action = "would_refuse" // monitor mode: counted and logged, let in
)

// Verdict is the answer for one address on one scope: what happens, the
// scope and entry that decided, and why in words.
type Verdict struct {
	Action Action `json:"action"`
	Scope  string `json:"scope,omitempty"`
	Mode   Mode   `json:"mode,omitempty"`
	Entry  *Entry `json:"entry,omitempty"`
	Reason string `json:"reason"`
}

// Evaluate is the rule for one address on one scope (D-FW-5): loopback
// always gets in; then a match in all's deny list, then in the scope's,
// refuses; then an empty allow list lets everyone in and a non-empty one
// must match, or all's allow list (its always-allowed entries, while all
// is on) must. A scope off is not evaluated; in monitor a refusal is
// WouldRefuse. An enforced refusal wins over a monitored one.
func Evaluate(scopes map[string]*CompiledScope, scope string, a netip.Addr) Verdict {
	a = a.Unmap()
	if a.IsLoopback() {
		return Verdict{Action: Allow, Reason: "loopback is always allowed"}
	}
	var monitored *Verdict
	refuse := func(v Verdict) (Verdict, bool) {
		if v.Mode == Enforce {
			v.Action = Refuse
			return v, true
		}
		v.Action = WouldRefuse
		if monitored == nil {
			monitored = &v
		}
		return v, false
	}
	all := scopes[ScopeAll]
	if all != nil && all.Mode != Off {
		if e := match(all.Deny, a); e != nil {
			if v, done := refuse(Verdict{Scope: ScopeAll, Mode: all.Mode, Entry: e, Reason: "on the deny list of all"}); done {
				return v
			}
		}
	}
	allowed := Verdict{Action: Allow, Reason: "no rule refuses it"}
	if s := scopes[scope]; s != nil && scope != ScopeAll {
		if s.Mode == Off {
			allowed.Reason = "the scope is off"
		} else if e := match(s.Deny, a); e != nil {
			if v, done := refuse(Verdict{Scope: scope, Mode: s.Mode, Entry: e, Reason: "on the deny list of " + scope}); done {
				return v
			}
		} else if len(s.Allow) > 0 {
			if e := match(s.Allow, a); e != nil {
				allowed = Verdict{Action: Allow, Scope: scope, Mode: s.Mode, Entry: e, Reason: "on the allow list of " + scope}
			} else if e := alwaysAllowed(all, a); e != nil {
				allowed = Verdict{Action: Allow, Scope: ScopeAll, Mode: all.Mode, Entry: e, Reason: "on the allow list of all, which every listener takes"}
			} else if v, done := refuse(Verdict{Scope: scope, Mode: s.Mode, Reason: "not on the allow list of " + scope}); done {
				return v
			}
		}
	}
	if monitored != nil {
		return *monitored
	}
	return allowed
}

// alwaysAllowed is the entry of all's allow list that matches a, while
// all is on.
func alwaysAllowed(all *CompiledScope, a netip.Addr) *Entry {
	if all == nil || all.Mode == Off {
		return nil
	}
	return match(all.Allow, a)
}

// Enforced is scopes with every mode that is not off made enforce, for
// the questions "whom would these rules refuse": the preview, and the
// self-check's warning about a scope in monitor.
func Enforced(scopes map[string]*CompiledScope) map[string]*CompiledScope {
	out := make(map[string]*CompiledScope, len(scopes))
	for k, s := range scopes {
		c := *s
		if c.Mode != Off || len(c.Allow) > 0 || len(c.Deny) > 0 {
			c.Mode = Enforce
		}
		out[k] = &c
	}
	return out
}

// Relaxed is scopes as a node with LOGLINE_FIREWALL=off runs them:
// evaluated and counted as monitor, refusing nobody, with the default
// TLS minimum and no connection limit.
func Relaxed(scopes map[string]*CompiledScope) map[string]*CompiledScope {
	out := make(map[string]*CompiledScope, len(scopes))
	for k, s := range scopes {
		c := *s
		if c.Mode == Enforce {
			c.Mode = Monitor
		}
		c.TLSMin = TLS12
		c.MaxConnections = 0
		out[k] = &c
	}
	return out
}

// RefuseAtAccept says a connection from a is to be closed before its
// TLS handshake (D-FW-6): an explicit deny of all, or of scope when the
// listener has one, in enforce mode. Allow-list misses wait for a
// request, which gets a 403 that says why.
func RefuseAtAccept(scopes map[string]*CompiledScope, scope string, a netip.Addr) (Verdict, bool) {
	a = a.Unmap()
	if a.IsLoopback() {
		return Verdict{}, false
	}
	for _, name := range []string{ScopeAll, scope} {
		s := scopes[name]
		if name == "" || s == nil || s.Mode != Enforce {
			continue
		}
		if e := match(s.Deny, a); e != nil {
			return Verdict{Action: Refuse, Scope: name, Mode: Enforce, Entry: e, Reason: "on the deny list of " + name}, true
		}
	}
	return Verdict{}, false
}

// Rules are a document compiled: its scopes and, during a trial, the
// previous ones that take over at Until.
type Rules struct {
	Doc      *Document
	Current  map[string]*CompiledScope
	Previous map[string]*CompiledScope
	Until    time.Time
}

// Compile compiles a document's scopes and its trial's previous ones.
func Compile(doc *Document, sets Sets) *Rules {
	r := &Rules{Doc: doc}
	if doc == nil {
		r.Current = map[string]*CompiledScope{}
		return r
	}
	r.Current = CompileScopes(doc.Scopes, sets)
	if doc.Trial != nil {
		r.Previous = CompileScopes(doc.Trial.Previous, sets)
		r.Until = doc.Trial.Until
	}
	return r
}

// At are the scopes in force at now.
func (r *Rules) At(now time.Time) map[string]*CompiledScope {
	if r.Previous != nil && !now.Before(r.Until) {
		return r.Previous
	}
	return r.Current
}

// SelfBlock checks proposed scopes against the caller's own addresses
// (D-FW safeguard 2): the first address ui would refuse with the scopes
// as they would be enforced, or ok. Scopes in monitor refuse nobody, so
// they cannot block; Watch names the addresses they would refuse once
// enforced, for a warning.
func SelfBlock(scopes map[string]Scope, sets Sets, addrs []netip.Addr) (blocked netip.Addr, v Verdict, ok bool) {
	only := map[string]Scope{}
	for _, name := range []string{ScopeAll, ScopeUI} {
		if s, has := scopes[name]; has {
			only[name] = s
		}
	}
	c := CompileScopes(only, sets)
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if v := Evaluate(c, ScopeUI, a); v.Action == Refuse {
			return a.Unmap(), v, false
		}
	}
	return netip.Addr{}, Verdict{}, true
}

// Watch is SelfBlock's warning: the caller's addresses the ui and all
// scopes would refuse if their monitored rules were enforced.
func Watch(scopes map[string]Scope, sets Sets, addrs []netip.Addr) map[netip.Addr]Verdict {
	only := map[string]Scope{}
	for _, name := range []string{ScopeAll, ScopeUI} {
		if s, has := scopes[name]; has {
			only[name] = s
		}
	}
	c := CompileScopes(only, sets)
	out := map[netip.Addr]Verdict{}
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		if v := Evaluate(c, ScopeUI, a); v.Action == WouldRefuse {
			out[a.Unmap()] = v
		}
	}
	return out
}
