// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// FuzzFirewallDocument reads firewall.json as the store holds it (an
// administrator's rules, or a hand edit on the host) and compiles it as
// every engine does. Nothing may panic; a document that parses must
// survive a write and a read unchanged, and compile.
func FuzzFirewallDocument(f *testing.F) {
	for _, s := range []string{
		`{"version":3,"scopes":{"ui":{"mode":"enforce","allow":[{"match":"10.0.0.0/8","note":"office"},{"match":"@private"}],"deny":[{"match":"10.9.9.9"}],"tls_min":"1.3"}}}`,
		`{"version":1,"scopes":{"input:hec":{"mode":"monitor","allow":[{"match":"vpn.example.com."}],"max_connections":50}}}`,
		`{"version":1,"scopes":{"ui":{"mode":"enforce","allow":[{"match":"::ffff:10.0.0.1"},{"match":"2001:db8::/32"}]}},"trial":{"until":"2026-11-20T10:00:00Z","previous":{}}}`,
		`{"scopes":{"nope":{}}}`,
		`{"version":-1}`,
		`{}`,
		``,
	} {
		f.Add([]byte(s), "10.1.2.3")
	}
	sets := Sets{Cluster: []netip.Addr{netip.MustParseAddr("10.0.0.2")}, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		Names: map[string][]netip.Addr{"vpn.example.com": {netip.MustParseAddr("192.0.2.10")}}}
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, data []byte, addr string) {
		d, err := Parse(data)
		if err != nil {
			return
		}
		again, err := json.Marshal(d)
		if err != nil {
			t.Fatalf("a parsed document does not marshal: %v", err)
		}
		d2, err := Parse(again)
		if err != nil {
			t.Fatalf("a parsed document does not read back: %v\n%s", err, again)
		}
		if b2, _ := json.Marshal(d2); string(b2) != string(again) { // cannot fail: it marshalled above
			t.Fatalf("normalizing twice changed the document:\n%s\n%s", again, b2)
		}
		a, err := netip.ParseAddr(addr)
		scopes := Compile(d, sets).At(now)
		for name := range d.Scopes {
			if err == nil {
				Evaluate(scopes, name, a)
				RefuseAtAccept(scopes, name, a)
			}
			ForVector(VectorScopes(d, now), name)
		}
	})
}

// FuzzFirewallEntry reads one allow or deny entry. What it returns as
// normalized must read back as itself.
func FuzzFirewallEntry(f *testing.F) {
	for _, s := range []string{"10.0.0.5", "10.0.0.0/8", "10.1.2.3/8", "::ffff:10.0.0.1", "2001:DB8::/32", "VPN.example.com.", "@Private", "@nope", "", " ", "1.2.3.4/33", "*.example.com", "a..b", "fe80::1%eth0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, match string) {
		norm, kind, pfx, err := ParseEntry(match)
		if err != nil {
			return
		}
		norm2, kind2, pfx2, err := ParseEntry(norm)
		if err != nil || norm2 != norm || kind2 != kind || pfx2 != pfx {
			t.Fatalf("%q normalizes to %q (%v %v), which reads as %q (%v %v, %v)", match, norm, kind, pfx, norm2, kind2, pfx2, err)
		}
	})
}

// FuzzSubtract checks the address arithmetic behind Vector's source
// rules: what is left of a network after taking another out covers
// exactly the addresses of the first that are not in the second.
func FuzzSubtract(f *testing.F) {
	f.Add("10.20.0.0/16", "10.20.9.0/24", "10.20.9.77")
	f.Add("0.0.0.0/0", "203.0.113.7/32", "203.0.113.8")
	f.Add("2001:db8::/32", "2001:db8:1::/48", "2001:db8:1::5")
	f.Add("10.0.0.0/8", "0.0.0.0/0", "10.0.0.1")
	f.Fuzz(func(t *testing.T, from, remove, probe string) {
		fp, err1 := netip.ParsePrefix(from)
		rp, err2 := netip.ParsePrefix(remove)
		a, err3 := netip.ParseAddr(probe)
		if err1 != nil || err2 != nil || err3 != nil || a.Zone() != "" {
			return
		}
		// Mapped forms are folded by the callers (Mapped); here one family.
		if fp.Addr().Is4In6() || rp.Addr().Is4In6() || a.Is4In6() {
			return
		}
		got := Subtract([]netip.Prefix{fp.Masked()}, []netip.Prefix{rp.Masked()})
		if len(got) > 128 {
			t.Fatalf("%v - %v is %d networks", fp, rp, len(got))
		}
		covered := slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Contains(a) })
		want := fp.Masked().Contains(a) && !rp.Masked().Contains(a)
		if covered != want {
			t.Fatalf("%v - %v = %v: %v covered %v, want %v", fp, rp, got, a, covered, want)
		}
	})
}
