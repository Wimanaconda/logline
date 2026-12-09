// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package spl

import (
	"reflect"
	"testing"
)

func TestWildcardMatch(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"host", "host", true},
		{"host", "hostname", false},
		{"*", "", true},
		{"*", "anything", true},
		{"client*", "clientip", true},
		{"client*", "client", true},
		{"client*", "xclient", false},
		{"*ip", "clientip", true},
		{"*ip", "ipx", false},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "abc", true},
		{"a*b*c", "acb", false},
		{"*_*", "a_b_c", true},
	}
	for _, c := range cases {
		if got := WildcardMatch(c.pattern, c.name); got != c.want {
			t.Errorf("WildcardMatch(%q, %q) = %v, want %v", c.pattern, c.name, got, c.want)
		}
	}
}

func TestWildcardRename(t *testing.T) {
	cases := []struct {
		from, to, name, want string
		ok                   bool
	}{
		{"client*", "src_*", "clientip", "src_ip", true},
		{"*ip", "*_addr", "clientip", "client_addr", true},
		{"*", "x_*", "host", "x_host", true},
		{"count(*)", "*_n", "count(bytes)", "bytes_n", true},
		{"*_*", "*.*", "a_b_c", "a.b_c", true}, // earliest split wins
		{"a*", "b*", "a", "b", true},
		{"client*", "src_*", "host", "", false},
		{"exact", "other", "exact", "other", true},
	}
	for _, c := range cases {
		got, ok := WildcardRename(c.from, c.to, c.name)
		if got != c.want || ok != c.ok {
			t.Errorf("WildcardRename(%q, %q, %q) = %q, %v; want %q, %v", c.from, c.to, c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestWildcardSources(t *testing.T) {
	cases := []struct {
		from, to, target string
		want             []string
	}{
		{"client*", "src_*", "src_ip", []string{"clientip"}},
		{"client*", "src_*", "host", nil},
		{"*", "x_*", "x_host", []string{"host"}},
		// "a-b_c" renames to "a_b_c" through *-* AS *_*, but "a_b-c" does
		// too; both are sources of the same target.
		{"*-*", "*_*", "a_b_c", []string{"a-b_c", "a_b-c"}},
		{"*_*", "*.*", "a.b.c", []string{"a_b.c", "a.b_c"}},
		{"*_*", "*.*", "a.b_c", []string{"a_b_c"}},
		// The inverse only keeps names the forward rename really maps here:
		// the candidate "a_x_b" splits as a | x_b and renames to "a.x_b".
		{"*_*", "*.*", "a_x.b", nil},
	}
	for _, c := range cases {
		got := WildcardSources(c.from, c.to, c.target)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("WildcardSources(%q, %q, %q) = %q, want %q", c.from, c.to, c.target, got, c.want)
		}
	}
}
