// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
)

// The firewall's rules for the inputs Vector listens for (syslog, tcp,
// udp, http), as Vector's configuration holds them (docs/FIREWALL.md,
// "Vector's inputs"):
//
//   - a TCP listener (tcp, syslog over tcp) refuses the connection of an
//     address it does not permit: the source's permit_origin, which is
//     the allow list (everything when there is none) without the deny
//     lists, plus loopback;
//   - an http listener refuses the request: its custom authorization, a
//     VRL condition over the client's address;
//   - a UDP listener (udp, syslog over udp) cannot refuse anything, so a
//     remap after the source, fw_<id>, drops the datagrams of an address
//     the rules refuse, and Vector counts them as that stage's
//     discarded events.
//
// Loopback is always allowed, as on the engine's listeners (D-FW-5).

// FirewallComponent is the id of a UDP input's firewall stage in the
// generated configuration.
func FirewallComponent(id string) string { return componentName("fw_", id) }

// maxPermitted bounds the networks of one TCP input's permitted origins:
// a long deny list with no allow list is rendered as everything else,
// up to 32 networks an IPv4 entry (160 on a dual-stack listener).
const maxPermitted = 50000

var (
	loopback4 = netip.MustParsePrefix("127.0.0.0/8")
	loopback6 = netip.MustParsePrefix("::1/128")
	all4      = netip.MustParsePrefix("0.0.0.0/0")
	all6      = netip.MustParsePrefix("::/0")
)

// inputFirewall are input in's rules from the scopes Vector takes,
// checked against what its listener can hold.
func inputFirewall(in *Input, scopes map[string]firewall.Scope) (firewall.VectorRules, error) {
	if len(scopes) == 0 || !firewall.VectorType(string(in.Type)) {
		return firewall.VectorRules{}, nil
	}
	name := firewall.InputPrefix + in.ID
	if s, ok := scopes[name]; ok {
		if err := firewall.CheckVectorScope(name, s, string(in.Type), in.Protocol); err != nil {
			return firewall.VectorRules{}, fmt.Errorf("the firewall rules cannot be written for Vector: %w; change them on Settings, Firewall or with `logline firewall`", err)
		}
	}
	return firewall.ForVector(scopes, in.ID), nil
}

// dualStack says an input's listener binds an IPv6 address, so its IPv4
// peers arrive as IPv4-mapped IPv6 addresses (::ffff:10.0.0.5).
func dualStack(in *Input) bool {
	if in.Bind == "" {
		return false
	}
	// A bind that is not an address is taken as both families.
	a, err := netip.ParseAddr(strings.Trim(in.Bind, "[]"))
	return err != nil || a.Is6()
}

// permitOrigin is a TCP listener's permitted origins for its rules.
func permitOrigin(in *Input, r firewall.VectorRules) ([]string, error) {
	dual := dualStack(in)
	base := r.Allow
	if len(base) == 0 {
		base = []netip.Prefix{all4}
		if dual {
			base = append(base, all6)
		}
	} else if dual {
		base = withMapped(base)
	}
	deny := r.Deny
	if dual {
		deny = withMapped(deny)
	}
	nets := firewall.Subtract(base, deny)
	nets = append(nets, loopback4, loopback6)
	if dual {
		nets = append(nets, firewall.Mapped(loopback4))
	}
	if len(nets) > maxPermitted {
		return nil, fmt.Errorf("input %s: its deny lists come to %d networks of permitted origins for Vector; give it an allow list, or deny fewer, wider networks", in.ID, len(nets))
	}
	out := make([]string, 0, len(nets))
	seen := map[string]bool{}
	for _, p := range nets {
		if s := p.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out, nil
}

// withMapped adds to each IPv4 network the IPv4-mapped one.
func withMapped(ps []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, 2*len(ps))
	for _, p := range ps {
		out = append(out, p)
		if p.Addr().Is4() {
			out = append(out, firewall.Mapped(p))
		}
	}
	return out
}

func prefixList(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return vrlStringList(s)
}

// peerVRL puts the sender's address, IPv4 unmapped, in the local
// variable peer; from is the event path that holds it.
func peerVRL(from string) string {
	return "peer = to_string(" + from + ") ?? \"\"\n" +
		"if starts_with(peer, \"::ffff:\") && contains(peer, \".\") { peer = slice!(peer, 7) }\n"
}

const loopbackVRL = `ip_cidr_contains(["127.0.0.0/8", "::1/128"], peer) ?? false`

// FirewallVRL is the program of a UDP input's firewall stage: an event
// whose sender the rules refuse is aborted, which drops it
// (drop_on_abort) and counts it as the stage's discarded event. A socket
// source names the event after its sender in .host, unless the sender's
// own decoded JSON has a host (D402-4).
func FirewallVRL(id string, r firewall.VectorRules) string {
	var b strings.Builder
	b.WriteString("# firewall of input " + id + ": the events of an address the rules refuse are dropped\n")
	b.WriteString(peerVRL(".host"))
	b.WriteString("if !(" + loopbackVRL + ") {\n")
	if len(r.Deny) > 0 {
		b.WriteString("  if ip_cidr_contains(" + prefixList(r.Deny) + ", peer) ?? false { abort }\n")
	}
	if len(r.Allow) > 0 {
		b.WriteString("  if !(ip_cidr_contains(" + prefixList(r.Allow) + ", peer) ?? false) { abort }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// AuthVRL is an http input's custom authorization: true lets the
// request in, false refuses it with 401. The client's address is
// Vector's .address, without a port in 0.61; a port is taken off should
// one come.
func AuthVRL(r firewall.VectorRules) string {
	var b strings.Builder
	// The port comes off before the unmapping, for [::ffff:10.0.0.5]:5000.
	b.WriteString("peer = to_string(.address) ?? \"\"\n")
	b.WriteString("if !is_ipv4(peer) && !is_ipv6(peer) { peer = replace(peer, r'^\\[?([^\\]]*?)\\]?:[0-9]+$', \"$1\") }\n")
	b.WriteString("if starts_with(peer, \"::ffff:\") && contains(peer, \".\") { peer = slice!(peer, 7) }\n")
	var conds []string
	if len(r.Deny) > 0 {
		conds = append(conds, "!(ip_cidr_contains("+prefixList(r.Deny)+", peer) ?? false)")
	}
	if len(r.Allow) > 0 {
		conds = append(conds, "(ip_cidr_contains("+prefixList(r.Allow)+", peer) ?? false)")
	}
	b.WriteString("(" + loopbackVRL + ") || (" + strings.Join(conds, " && ") + ")\n")
	return b.String()
}

// applyFirewall puts input in's rules on its source and returns the
// firewall stage to put between the source and the tagging, if any.
func applyFirewall(in *Input, src omap, r firewall.VectorRules) (omap, omap, error) {
	if r.Empty() {
		return src, nil, nil
	}
	lists := len(r.Allow) > 0 || len(r.Deny) > 0
	switch {
	case firewall.VectorTCP(string(in.Type), in.Protocol):
		if lists {
			origins, err := permitOrigin(in, r)
			if err != nil {
				return nil, nil, err
			}
			src.set("permit_origin", origins)
		}
		if r.MaxConnections > 0 {
			src.set("connection_limit", r.MaxConnections)
			// A slow handshake holds a slot; bounded, a limit cannot be
			// filled by connections that never finish one (D-FW-18).
			if in.TLS {
				src.set("tls_handshake_timeout_secs", 10)
			}
		}
		return src, nil, nil
	case in.Type == InputHTTP:
		if lists {
			src.set("auth", omap{{"strategy", "custom"}, {"source", block(AuthVRL(r))}})
		}
		return src, nil, nil
	case firewall.VectorUDP(string(in.Type), in.Protocol):
		if !lists {
			return src, nil, nil
		}
		return src, omap{
			{"type", "remap"},
			{"inputs", []string{InputComponent(in.ID)}},
			{"drop_on_abort", true},
			{"source", block(FirewallVRL(in.ID, r))},
		}, nil
	}
	return src, nil, nil
}

// rulesDigest names one input's rules in the configuration's header,
// so the rules Vector runs can be told from the rules in the store
// without parsing the configuration.
func rulesDigest(r firewall.VectorRules) string {
	h := sha256.New()
	for _, l := range [][]netip.Prefix{r.Allow, r.Deny} {
		for _, p := range l {
			h.Write([]byte(p.String() + ","))
		}
		h.Write([]byte(";"))
	}
	fmt.Fprintf(h, "%d", r.MaxConnections)
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// firewallHeader is the configuration's line naming the rules of each
// input that has some.
const firewallHeader = "# firewall: "

// NoRules is the digest of a configuration without firewall rules.
const NoRules = "none"

// FirewallDigest names every input's rules at once, for the record of
// an apply: NoRules when no input has any.
func FirewallDigest(rules map[string]string) string {
	if len(rules) == 0 {
		return NoRules
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	h := sha256.New()
	for _, id := range ids {
		h.Write([]byte(id + "=" + rules[id] + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// FirewallOf reads the rules' line of a generated configuration: each
// input's rules digest, empty for a configuration without rules (or
// written before there were any).
func FirewallOf(yaml string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.SplitN(yaml, "\n", 8) {
		rest, ok := strings.CutPrefix(line, firewallHeader)
		if !ok {
			continue
		}
		for _, f := range strings.Fields(rest) {
			if id, d, ok := strings.Cut(f, "="); ok {
				out[id] = d
			}
		}
	}
	return out
}

// RenderStored renders the store's inputs, sourcetypes and firewall
// rules as an apply would now, without writing anything: the Inputs
// page's pending state and `logline vector render`.
func (s *Store) RenderStored(password string, opts RenderOptions) (*Rendered, error) {
	inputs, err := s.Inputs()
	if err != nil {
		return nil, err
	}
	sts, err := s.Sourcetypes()
	if err != nil {
		return nil, err
	}
	if opts.Firewall, _, err = s.FirewallScopes(time.Now()); err != nil {
		return nil, err
	}
	return Render(inputs, sts, password, opts)
}

// FirewallScopes reads firewall.json from the store: the scopes Vector's
// configuration is rendered from at now (firewall.VectorScopes) and the
// document's version. A store without one has no rules. A document that
// does not parse refuses the render: Vector keeps what it runs, and
// `logline firewall disable` replaces the document.
func (s *Store) FirewallScopes(now time.Time) (map[string]firewall.Scope, string, error) {
	st := s.store()
	if st == nil {
		return nil, "", fmt.Errorf("the data directory %s cannot be opened", s.Dir)
	}
	doc, ver, err := firewall.Read(st)
	if errors.Is(err, firewall.ErrInvalid) {
		return nil, "", fmt.Errorf("%w; Vector's configuration is not rendered until it is (`sudo logline firewall disable` replaces it with no rules)", err)
	}
	if err != nil {
		return nil, "", err
	}
	return firewall.VectorScopes(doc, now), ver, nil
}
