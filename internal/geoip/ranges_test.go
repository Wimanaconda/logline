// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package geoip

import (
	"net/netip"
	"strings"
	"testing"
)

func prefixes(t *testing.T, first, last string) string {
	t.Helper()
	ps, err := RangePrefixes(netip.MustParseAddr(first), netip.MustParseAddr(last))
	if err != nil {
		t.Fatalf("%s-%s: %v", first, last, err)
	}
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, " ")
}

func TestRangePrefixes(t *testing.T) {
	for _, c := range []struct{ first, last, want string }{
		{"1.0.0.0", "1.0.0.255", "::ffff:1.0.0.0/120"},
		{"1.0.0.0", "1.0.0.0", "::ffff:1.0.0.0/128"},
		{"1.0.0.1", "1.0.0.6", "::ffff:1.0.0.1/128 ::ffff:1.0.0.2/127 ::ffff:1.0.0.4/127 ::ffff:1.0.0.6/128"},
		{"0.0.0.0", "255.255.255.255", "::ffff:0.0.0.0/96"},
		{"1.0.1.0", "1.0.3.255", "::ffff:1.0.1.0/120 ::ffff:1.0.2.0/119"},
		{"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8::/32"},
		{"2a02:c7c::", "2a02:c7c:1:ffff:ffff:ffff:ffff:ffff", "2a02:c7c::/47"},
		{"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::/0"},
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"},
		{"::1", "::2", "::1/128 ::2/128"},
	} {
		if got := prefixes(t, c.first, c.last); got != c.want {
			t.Errorf("%s-%s: got %s, want %s", c.first, c.last, got, c.want)
		}
	}
	for _, c := range [][2]string{{"1.0.0.5", "1.0.0.4"}, {"1.0.0.0", "::1"}} {
		if _, err := RangePrefixes(netip.MustParseAddr(c[0]), netip.MustParseAddr(c[1])); err == nil {
			t.Errorf("%s-%s: no error", c[0], c[1])
		}
	}
}

// The networks of a range cover it exactly: every address of a range
// of odd ends is in one network, and none outside it is.
func TestRangePrefixesCover(t *testing.T) {
	first, last := netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("10.1.9.250")
	ps, err := RangePrefixes(first, last)
	if err != nil {
		t.Fatal(err)
	}
	in := func(a netip.Addr) int {
		n := 0
		for _, p := range ps {
			if p.Contains(netip.AddrFrom16(a.As16())) {
				n++
			}
		}
		return n
	}
	for a := netip.MustParseAddr("10.1.2.0"); a.Compare(netip.MustParseAddr("10.1.10.5")) <= 0; a = a.Next() {
		want := 0
		if a.Compare(first) >= 0 && a.Compare(last) <= 0 {
			want = 1
		}
		if got := in(a); got != want {
			t.Fatalf("%s is in %d networks, want %d", a, got, want)
		}
	}
}

func TestReserved(t *testing.T) {
	for _, c := range []struct {
		p    string
		want bool
	}{
		{"10.1.0.0/16", true}, {"192.168.4.0/24", true}, {"203.0.113.0/24", true}, {"8.8.8.0/24", false},
		{"0.0.0.0/0", false}, {"fe80::/64", true}, {"2001:db8:1::/48", true}, {"2a02:c7c::/32", false},
	} {
		if got := isReserved(widePrefix(netip.MustParsePrefix(c.p))); got != c.want {
			t.Errorf("%s: reserved %v, want %v", c.p, got, c.want)
		}
	}
}
