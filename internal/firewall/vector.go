// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"fmt"
	"net/netip"
	"time"
)

// The rules of the inputs Vector listens for (syslog, tcp, udp, http)
// are written into Vector's configuration with the inputs (#402): an
// allow list as the socket source's permitted origins in TCP mode, as
// the http source's custom authorization, and as a drop stage after a
// UDP source; deny lists as that drop stage (socket inputs) or in the
// authorization (http). The configuration is static until the next
// apply, so what a scope of such an input may hold is narrower than an
// engine scope's (D-FW-17).

// VectorType says the listener of an input of type typ is Vector's own
// (the HEC inputs' listener is the engine's front).
func VectorType(typ string) bool {
	switch typ {
	case "syslog", "tcp", "udp", "http":
		return true
	}
	return false
}

// VectorTCP says an input of type typ with protocol (a syslog input's
// transport, udp when empty) takes connections: tcp inputs and syslog
// over TCP.
func VectorTCP(typ, protocol string) bool {
	return typ == "tcp" || (typ == "syslog" && protocol == "tcp")
}

// VectorUDP says an input of type typ with protocol takes datagrams:
// udp inputs and syslog over UDP.
func VectorUDP(typ, protocol string) bool {
	return typ == "udp" || (typ == "syslog" && protocol != "tcp")
}

// CheckVectorScope refuses in a scope of a Vector input what its
// configuration cannot hold: DNS names and the sets that change without
// an apply (@cluster, @trusted-proxies) (D-FW-17), a TLS minimum, and a
// connection limit where there are no connections to count (UDP) or no
// limit to set (http). typ and protocol are the input's.
func CheckVectorScope(name string, s Scope, typ, protocol string) error {
	what := typ + " input"
	if typ == "syslog" {
		p := protocol
		if p == "" {
			p = "udp"
		}
		what = "syslog input over " + p
	}
	for _, list := range []struct {
		name    string
		entries []Entry
	}{{"allow", s.Allow}, {"deny", s.Deny}} {
		for _, e := range list.entries {
			m, kind, _, err := ParseEntry(e.Match)
			if err != nil {
				return fmt.Errorf("scope %s, %s: %w", name, list.name, err)
			}
			switch {
			case kind == KindName:
				return fmt.Errorf("scope %s, %s: %s is a DNS name; a %s is Vector's listener, whose rules are addresses, networks and @private: its configuration changes only with an apply, so a name's new answer would silently not apply (D-FW-17)", name, list.name, m, what)
			case kind == KindSet && m != SetPrivate:
				return fmt.Errorf("scope %s, %s: %s changes without an apply; a %s is Vector's listener, whose rules are addresses, networks and @private (D-FW-17)", name, list.name, m, what)
			}
		}
	}
	if s.TLSMin != "" {
		return fmt.Errorf("scope %s: tls_min: Vector's listeners do not offer a minimum TLS version; TLS 1.2 or later is negotiated by Vector's TLS library", name)
	}
	if s.MaxConnections > 0 {
		switch {
		case typ == "http":
			return fmt.Errorf("scope %s: max_connections: Vector's http listener has no connection limit", name)
		case VectorUDP(typ, protocol):
			return fmt.Errorf("scope %s: max_connections: a %s takes datagrams, so there are no connections to limit", name, what)
		}
	}
	return nil
}

// VectorScopes are the scopes Vector's configuration is rendered from:
// the rules nobody can take back by waiting. Without a trial they are
// the document's; past a trial's end, the previous ones, as every
// engine enforces them; during a trial, the document's, but all as it
// was before the trial (D402-2): a change to all runs as a trial for
// the sake of the UI's own rules, and Vector's rules change only with
// an apply, so an apply during the trial would otherwise keep the new
// all on Vector's inputs after the trial reverted it.
func VectorScopes(d *Document, now time.Time) map[string]Scope {
	if d == nil {
		return map[string]Scope{}
	}
	switch d.TrialAt(now) {
	case TrialExpired:
		return cloneScopes(d.Trial.Previous)
	case TrialRunning:
		out := cloneScopes(d.Scopes)
		if prev, ok := d.Trial.Previous[ScopeAll]; ok {
			out[ScopeAll] = prev
		} else {
			delete(out, ScopeAll)
		}
		return out
	}
	return cloneScopes(d.Scopes)
}

// VectorRules are one input's rules as Vector's configuration holds
// them.
type VectorRules struct {
	// Allow is the input's allow list when its scope is enforced, with
	// all's allow list (its always-allowed entries) while all is on;
	// empty lets in everyone who is not denied.
	Allow []netip.Prefix
	// Deny is all's deny list when all is enforced, then the input's
	// own when its scope is: addresses, networks and @private. all's DNS
	// names and dynamic sets hold on the engine's listeners only.
	Deny []netip.Prefix
	// MaxConnections is the input's connection limit, 0 for none; like
	// the engine's, it holds in every mode.
	MaxConnections int
}

// Empty says the input renders as it would with no firewall.
func (r VectorRules) Empty() bool {
	return len(r.Allow) == 0 && len(r.Deny) == 0 && r.MaxConnections == 0
}

// ForVector are the rules for input id from scopes (VectorScopes).
// Monitor renders nothing on Vector's inputs (D-FW-19): the preview is
// how a rule is tried there before it is enforced.
func ForVector(scopes map[string]Scope, id string) VectorRules {
	only := map[string]Scope{}
	for _, name := range []string{ScopeAll, InputPrefix + id} {
		if s, ok := scopes[name]; ok {
			only[name] = s
		}
	}
	// Names and the dynamic sets compile to nothing without Sets.
	c := CompileScopes(only, Sets{})
	var r VectorRules
	if all := c[ScopeAll]; all != nil && all.Mode == Enforce {
		r.Deny = appendPrefixes(r.Deny, all.Deny)
	}
	if s := c[InputPrefix+id]; s != nil {
		r.MaxConnections = s.MaxConnections
		if s.Mode == Enforce {
			r.Deny = appendPrefixes(r.Deny, s.Deny)
			r.Allow = appendPrefixes(r.Allow, s.Allow)
			// all's allow entries widen an allow list the input has; they
			// never start one, which would refuse everyone else.
			if all := c[ScopeAll]; len(r.Allow) > 0 && all != nil && all.Mode != Off {
				r.Allow = appendPrefixes(r.Allow, all.Allow)
			}
		}
	}
	return r
}

// Subtract is the networks of from without those of remove, as
// prefixes: each prefix of from that a removed network falls inside is
// split down to it, keeping the halves outside. Vector's permitted
// origins are a list of networks with no "except", so a deny list on a
// TCP input is rendered as what remains allowed (D402-1).
func Subtract(from, remove []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(from))
	for _, p := range from {
		out = append(out, p.Masked())
	}
	for _, d := range remove {
		d = d.Masked()
		next := make([]netip.Prefix, 0, len(out))
		for _, s := range out {
			next = append(next, subtractOne(s, d)...)
		}
		out = next
	}
	return out
}

func subtractOne(s, d netip.Prefix) []netip.Prefix {
	if s.Addr().Is4() != d.Addr().Is4() || !s.Overlaps(d) {
		return []netip.Prefix{s}
	}
	if d.Bits() <= s.Bits() {
		return nil // d covers s
	}
	// s holds d: walk from s down to d, keeping the half d is not in at
	// every step.
	var out []netip.Prefix
	for cur := s; cur.Bits() < d.Bits(); {
		lo, hi := halves(cur)
		if lo.Contains(d.Addr()) {
			out = append(out, hi)
			cur = lo
		} else {
			out = append(out, lo)
			cur = hi
		}
	}
	return out
}

// halves splits a network into its two halves.
func halves(p netip.Prefix) (lo, hi netip.Prefix) {
	bits := p.Bits() + 1
	lo = netip.PrefixFrom(p.Addr(), bits)
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	a, _ := netip.AddrFromSlice(b) // cannot fail: 4 or 16 bytes from an address
	return lo, netip.PrefixFrom(a, bits)
}

// Mapped is an IPv4 network as the IPv4-mapped IPv6 network it is on a
// dual-stack socket (10.0.0.0/8 is ::ffff:10.0.0.0/104), for a listener
// that sees IPv4 peers that way; any other network is itself.
func Mapped(p netip.Prefix) netip.Prefix {
	if !p.Addr().Is4() {
		return p
	}
	return netip.PrefixFrom(netip.AddrFrom16(p.Addr().As16()), p.Bits()+96)
}

// appendPrefixes adds the matchers' networks to out, each once, in the
// order of the entries.
func appendPrefixes(out []netip.Prefix, ms []Matcher) []netip.Prefix {
	for _, m := range ms {
		for _, p := range m.Prefixes {
			p = unmapPrefix(p).Masked()
			dup := false
			for _, q := range out {
				if q == p {
					dup = true
					break
				}
			}
			if !dup {
				out = append(out, p)
			}
		}
	}
	return out
}
