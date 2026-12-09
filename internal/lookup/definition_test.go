// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"strconv"
	"strings"
	"testing"
)

func table(t *testing.T, csv string) *Table {
	t.Helper()
	tab, err := Parse("t", strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	return tab
}

func epoch(v, _ string) (float64, bool) {
	f, err := strconv.ParseFloat(v, 64)
	return f, err == nil
}

func matched(rows [][]string, col int) string {
	var out []string
	for _, r := range rows {
		out = append(out, r[col])
	}
	return strings.Join(out, ",")
}

func TestMatcher(t *testing.T) {
	uris := table(t, "uri,method,kind\n/api/*,GET,api-read\n/api/*,*,api\n/static/*.css,*,style\n/,*,home\n*,*,other\n")
	m, err := NewMatcher(uris, &Definition{Match: map[string]string{"uri": MatchWildcard, "method": MatchWildcard}, MaxMatches: 2}, []string{"uri", "method"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ uri, method, want string }{
		{"/api/users", "GET", "api-read,api"},
		{"/api/users/7/keys", "POST", "api,other"},
		{"/static/a/b.css", "GET", "style,other"},
		{"/", "GET", "home,other"},
		{"/x", "GET", "other"},
	} {
		if got := matched(m.Match([]string{c.uri, c.method}, 0), 2); got != c.want {
			t.Errorf("%s %s: %s, want %s", c.method, c.uri, got, c.want)
		}
	}

	nets := table(t, "net,zone\n10.0.0.0/8,lan\n10.1.0.0/16,lab\n192.0.2.7,host\nnot-a-net,bad\n2001:db8::/32,v6\n")
	m, _ = NewMatcher(nets, &Definition{Match: map[string]string{"net": MatchCIDR}, MaxMatches: 5}, []string{"net"}, nil)
	for _, c := range []struct{ ip, want string }{
		{"10.1.2.3", "lan,lab"}, {"10.9.9.9", "lan"}, {"192.0.2.7", "host"}, {"192.0.2.8", ""},
		{"2001:db8::1", "v6"}, {"::ffff:10.1.0.1", "lan,lab"}, {"nope", ""},
	} {
		if got := matched(m.Match([]string{c.ip}, 0), 1); got != c.want {
			t.Errorf("%s: %s, want %s", c.ip, got, c.want)
		}
	}

	users := table(t, "user,team\nAlice,red\nBOB,blue\n")
	m, _ = NewMatcher(users, &Definition{CaseInsensitive: true}, []string{"user"}, nil)
	if got := matched(m.Match([]string{"alice"}, 0), 1) + matched(m.Match([]string{"Bob"}, 0), 1); got != "redblue" {
		t.Errorf("case-insensitive: %s", got)
	}
	m, _ = NewMatcher(users, nil, []string{"user"}, nil)
	if got := matched(m.Match([]string{"alice"}, 0), 1); got != "" {
		t.Errorf("case-sensitive by default: %s", got)
	}

	// Time-based: the closest earlier rows, within the offsets.
	roles := table(t, "user,role,at\nalice,dev,100\nalice,ops,200\nalice,lead,300\nbob,dev,150\nalice,bad,x\n")
	m, _ = NewMatcher(roles, &Definition{TimeField: "at"}, []string{"user"}, epoch)
	for _, c := range []struct {
		at   float64
		want string
	}{{250, "ops"}, {300, "lead"}, {99, ""}, {1000, "lead"}} {
		if got := matched(m.Match([]string{"alice"}, c.at), 1); got != c.want {
			t.Errorf("at %v: %s, want %s", c.at, got, c.want)
		}
	}
	m, _ = NewMatcher(roles, &Definition{TimeField: "at", MinOffsetSecs: 60, MaxOffsetSecs: 120, MaxMatches: 3}, []string{"user"}, epoch)
	if got := matched(m.Match([]string{"alice"}, 320), 1); got != "ops" {
		t.Errorf("offsets: %s", got)
	}
}

func TestNormalize(t *testing.T) {
	fields := []string{"a", "b", "t"}
	if d, err := (&Definition{MaxMatches: 1, Match: map[string]string{"a": "exact"}}).Normalize(fields); err != nil || d != nil {
		t.Errorf("the plain lookup is nil: %+v %v", d, err)
	}
	d, err := (&Definition{Match: map[string]string{"a": " wildcard "}, MaxMatches: 4}).Normalize(fields)
	if err != nil || d.Match["a"] != MatchWildcard || d.Max() != 4 {
		t.Errorf("normalized: %+v %v", d, err)
	}
	if ok, why := d.SQLable(); ok || why == "" {
		t.Error("a wildcard lookup compiled to SQL")
	}
	if ok, _ := (&Definition{CaseInsensitive: true, MinMatches: 1, DefaultMatch: "x"}).SQLable(); !ok {
		t.Error("case-insensitive with a default should compile to SQL")
	}
	for _, bad := range []*Definition{
		{Match: map[string]string{"z": "CIDR"}}, {Match: map[string]string{"a": "REGEX"}}, {MaxMatches: -1}, {MaxMatches: 1001},
		{MinMatches: 2}, {TimeField: "z"}, {TimeFormat: "%s"}, {TimeField: "t", MinOffsetSecs: -1}, {TimeField: "t", MinOffsetSecs: 9, MaxOffsetSecs: 3},
	} {
		if _, err := bad.Normalize(fields); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestWildcard(t *testing.T) {
	for _, c := range []struct {
		p, s string
		ok   bool
	}{
		{"*", "", true}, {"a*c", "abbbc", true}, {"a*c", "abbb", false}, {"*.css", "a/b.css", true},
		{"a?c", "abc", false}, {"a?c", "a?c", true}, {"[x]", "[x]", true}, {"**a", "ba", true}, {"a", "A", false},
	} {
		if got := wildcard(c.p, c.s); got != c.ok {
			t.Errorf("%q %q: %v", c.p, c.s, got)
		}
	}
}
