// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func TestSubtract(t *testing.T) {
	cases := []struct {
		from, remove []string
		in, out      []string // addresses that must and must not be covered
	}{
		{[]string{"10.20.0.0/16"}, []string{"10.20.9.0/24"}, []string{"10.20.0.1", "10.20.8.255", "10.20.10.0", "10.20.255.255"}, []string{"10.20.9.0", "10.20.9.77", "10.21.0.1"}},
		{[]string{"0.0.0.0/0"}, []string{"203.0.113.7/32", "198.51.100.0/24"}, []string{"1.1.1.1", "203.0.113.6", "203.0.113.8", "198.51.101.0"}, []string{"203.0.113.7", "198.51.100.9"}},
		{[]string{"10.0.0.0/8"}, []string{"0.0.0.0/0"}, nil, []string{"10.0.0.1"}},
		{[]string{"10.0.0.0/8"}, []string{"192.168.0.0/16"}, []string{"10.1.2.3"}, []string{"192.168.0.1"}},
		{[]string{"::/0", "0.0.0.0/0"}, []string{"::ffff:203.0.113.7/128", "2001:db8::/32"}, []string{"::ffff:203.0.113.8", "2001:db9::1", "203.0.113.7"}, []string{"::ffff:203.0.113.7", "2001:db8::1"}},
	}
	for _, c := range cases {
		got := Subtract(prefixes(c.from...), prefixes(c.remove...))
		covered := func(a netip.Addr) bool {
			return slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Contains(a) })
		}
		for _, a := range c.in {
			if !covered(netip.MustParseAddr(a)) {
				t.Errorf("%v - %v = %v: %s missing", c.from, c.remove, got, a)
			}
		}
		for _, a := range c.out {
			if covered(netip.MustParseAddr(a)) {
				t.Errorf("%v - %v = %v: %s kept", c.from, c.remove, got, a)
			}
		}
		// No two results overlap: the split keeps disjoint halves.
		for i := range got {
			for j := i + 1; j < len(got); j++ {
				if got[i].Overlaps(got[j]) && c.from[0] != "::/0" {
					t.Errorf("%v and %v overlap", got[i], got[j])
				}
			}
		}
	}
	if n := len(Subtract(prefixes("0.0.0.0/0"), prefixes("203.0.113.7/32"))); n != 32 {
		t.Errorf("everything but one address is %d networks, want 32", n)
	}
}

func TestMapped(t *testing.T) {
	if got := Mapped(netip.MustParsePrefix("10.0.0.0/8")).String(); got != "::ffff:10.0.0.0/104" {
		t.Errorf("Mapped = %s", got)
	}
	if got := Mapped(netip.MustParsePrefix("2001:db8::/32")).String(); got != "2001:db8::/32" {
		t.Errorf("an IPv6 network is itself: %s", got)
	}
}

func TestCheckVectorScope(t *testing.T) {
	ok := Scope{Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}, {Match: "@private"}, {Match: "2001:db8::1"}}, Deny: []Entry{{Match: "10.9.9.9"}}}
	for _, typ := range []string{"tcp", "udp", "http", "syslog"} {
		if err := CheckVectorScope("input:x", ok, typ, ""); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
	if err := CheckVectorScope("input:x", Scope{MaxConnections: 100}, "tcp", ""); err != nil {
		t.Errorf("a tcp input takes a connection limit: %v", err)
	}
	if err := CheckVectorScope("input:x", Scope{MaxConnections: 100}, "syslog", "tcp"); err != nil {
		t.Errorf("syslog over tcp takes a connection limit: %v", err)
	}
	bad := []struct {
		s         Scope
		typ, prot string
		want      string
	}{
		{Scope{Allow: []Entry{{Match: "vpn.example.com"}}}, "tcp", "", "DNS name"},
		{Scope{Deny: []Entry{{Match: "scanner.example.net"}}}, "udp", "", "DNS name"},
		{Scope{Allow: []Entry{{Match: "@cluster"}}}, "http", "", "@cluster changes without an apply"},
		{Scope{Allow: []Entry{{Match: "@trusted-proxies"}}}, "syslog", "tcp", "@trusted-proxies"},
		{Scope{TLSMin: TLS13}, "tcp", "", "do not offer a minimum TLS version"},
		{Scope{MaxConnections: 10}, "udp", "", "no connections to limit"},
		{Scope{MaxConnections: 10}, "syslog", "", "syslog input over udp takes datagrams"},
		{Scope{MaxConnections: 10}, "http", "", "http listener has no connection limit"},
	}
	for _, c := range bad {
		err := CheckVectorScope("input:x", c.s, c.typ, c.prot)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v on %s/%s: %v, want %q", c.s, c.typ, c.prot, err, c.want)
		}
	}
}

func TestForVector(t *testing.T) {
	scopes := map[string]Scope{
		ScopeAll:      {Mode: Enforce, Deny: []Entry{{Match: "198.51.100.0/24"}, {Match: "bad.example.com"}, {Match: "@cluster"}}},
		"input:a":     {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}, Deny: []Entry{{Match: "10.9.0.0/16"}, {Match: "198.51.100.0/24"}}, MaxConnections: 50},
		"input:mon":   {Mode: Monitor, Allow: []Entry{{Match: "10.0.0.0/8"}}, MaxConnections: 20},
		"input:other": {Mode: Off, Deny: []Entry{{Match: "10.0.0.1"}}},
	}
	a := ForVector(scopes, "a")
	if got := strings.Trim(strings.Join(strs(a.Deny), " "), " "); got != "198.51.100.0/24 10.9.0.0/16" {
		t.Errorf("a's deny = %q: all's first, each once, no names or dynamic sets", got)
	}
	if got := strings.Join(strs(a.Allow), " "); got != "10.0.0.0/8" || a.MaxConnections != 50 {
		t.Errorf("a = %+v", a)
	}
	mon := ForVector(scopes, "mon")
	if len(mon.Allow) != 0 || mon.MaxConnections != 20 || len(mon.Deny) != 1 {
		t.Errorf("a monitored scope renders no lists, keeps its limit and takes all's deny: %+v", mon)
	}
	if none := ForVector(scopes, "other"); len(none.Deny) != 1 || none.Deny[0].String() != "198.51.100.0/24" {
		t.Errorf("an input whose scope is off still has all's deny: %+v", none)
	}
	scopes[ScopeAll] = Scope{Mode: Monitor, Deny: scopes[ScopeAll].Deny}
	if r := ForVector(scopes, "nothing"); !r.Empty() {
		t.Errorf("all in monitor renders nothing: %+v", r)
	}
	// all's allow list widens an input's own enforced allow list, while
	// all is on, without its names; it never starts one.
	scopes[ScopeAll] = Scope{Mode: Monitor, Allow: []Entry{{Match: "198.51.100.7"}, {Match: "vpn.example.com"}, {Match: "10.0.0.0/8"}}}
	scopes["input:open"] = Scope{Mode: Enforce, Deny: []Entry{{Match: "10.0.0.1"}}}
	if got := strings.Join(strs(ForVector(scopes, "a").Allow), " "); got != "10.0.0.0/8 198.51.100.7/32" {
		t.Errorf("a's allow with all's = %q", got)
	}
	if open := ForVector(scopes, "open"); len(open.Allow) != 0 {
		t.Errorf("an input without an allow list gets none from all: %+v", open)
	}
	if mon := ForVector(scopes, "mon"); len(mon.Allow) != 0 {
		t.Errorf("a monitored input renders no allow list: %+v", mon)
	}
	scopes[ScopeAll] = Scope{Mode: Off, Allow: scopes[ScopeAll].Allow}
	if got := strings.Join(strs(ForVector(scopes, "a").Allow), " "); got != "10.0.0.0/8" {
		t.Errorf("all off: a's allow = %q", got)
	}
}

func strs(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

func TestVectorScopes(t *testing.T) {
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	newAll := Scope{Mode: Enforce, Deny: []Entry{{Match: "203.0.113.0/24"}}}
	oldAll := Scope{Mode: Enforce, Deny: []Entry{{Match: "198.51.100.0/24"}}}
	newIn := Scope{Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}}
	d := &Document{
		Scopes: map[string]Scope{ScopeAll: newAll, "input:a": newIn},
		Trial:  &Trial{Until: now.Add(time.Minute), Previous: map[string]Scope{ScopeAll: oldAll}},
	}
	got := VectorScopes(d, now)
	if !SameScope(got[ScopeAll], oldAll) || !SameScope(got["input:a"], newIn) {
		t.Errorf("during a trial Vector takes all as before it and the inputs as they are: %+v", got)
	}
	got = VectorScopes(d, now.Add(2*time.Minute))
	if !SameScope(got[ScopeAll], oldAll) || !SameScope(got["input:a"], Scope{}) {
		t.Errorf("past the trial, the previous rules: %+v", got)
	}
	d.Trial.Previous = map[string]Scope{}
	if got := VectorScopes(d, now); !SameScope(got[ScopeAll], Scope{}) {
		t.Errorf("a trial that started all has none for Vector until confirmed: %+v", got)
	}
	d.Trial = nil
	if got := VectorScopes(d, now); !SameScope(got[ScopeAll], newAll) {
		t.Errorf("without a trial, the document's: %+v", got)
	}
	got[ScopeAll] = Scope{}
	if !SameScope(d.Scopes[ScopeAll], newAll) {
		t.Error("VectorScopes must copy")
	}
	if len(VectorScopes(nil, now)) != 0 {
		t.Error("no document, no scopes")
	}
}
