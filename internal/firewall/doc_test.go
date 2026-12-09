// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseEntry(t *testing.T) {
	for _, c := range []struct {
		in, want string
		kind     Kind
		err      string
	}{
		{"10.0.0.5", "10.0.0.5", KindAddr, ""},
		{" 10.0.0.5 ", "10.0.0.5", KindAddr, ""},
		{"2001:DB8::1", "2001:db8::1", KindAddr, ""},
		{"::ffff:10.0.0.1", "10.0.0.1", KindAddr, ""},
		{"10.1.2.3/8", "10.0.0.0/8", KindPrefix, ""},
		{"2001:db8::1/32", "2001:db8::/32", KindPrefix, ""},
		{"::ffff:10.0.0.0/104", "10.0.0.0/8", KindPrefix, ""},
		{"VPN.Example.com.", "vpn.example.com", KindName, ""},
		{"@Private", "@private", KindSet, ""},
		{"@cluster", "@cluster", KindSet, ""},
		{"@trusted-proxies", "@trusted-proxies", KindSet, ""},
		{"@office", "", 0, "named sets"},
		{"10.0.0.256", "", 0, "not an address"},
		{"fe80::1%eth0", "", 0, "without a zone"},
		{"10.0.0.0/33", "", 0, "not a network"},
		{"*.example.com", "", 0, "wildcard"},
		{"bad_name!", "", 0, "not an address, a network"},
		{"", "", 0, "empty"},
	} {
		got, kind, _, err := ParseEntry(c.in)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: error %v, want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil || got != c.want || kind != c.kind {
			t.Errorf("%q: %q %v %v, want %q %v", c.in, got, kind, err, c.want, c.kind)
		}
	}
}

func TestNormalize(t *testing.T) {
	d := &Document{Scopes: map[string]Scope{
		"ui":             {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.1"}, {Match: "::ffff:10.0.0.1", Note: "dup"}, {Match: " @private ", Note: " office "}}},
		"input:hec_main": {TLSMin: "1.3", MaxConnections: 10},
	}}
	if err := d.Normalize(); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(d.Scopes["ui"].Allow); got != "[{10.0.0.1 } {@private office}]" {
		t.Errorf("allow: %s", got)
	}
	bad := []struct {
		scopes map[string]Scope
		err    string
	}{
		{map[string]Scope{"web": {}}, "the scopes are"},
		{map[string]Scope{"input:Bad Id": {}}, "not an input id"},
		{map[string]Scope{"all": {Allow: []Entry{{Match: "10.0.0.300"}}}}, `scope all, allow: "10.0.0.300"`},
		{map[string]Scope{"ui": {Mode: "block"}}, "not off, monitor or enforce"},
		{map[string]Scope{"agents": {TLSMin: "1.3"}}, "tls_min is set on ui"},
		{map[string]Scope{"ui": {TLSMin: "1.1"}}, "not 1.2 or 1.3"},
		{map[string]Scope{"ui": {MaxConnections: 5}}, "max_connections is set on the inputs"},
		{map[string]Scope{"input:x": {MaxConnections: -1}}, "between 0"},
		{map[string]Scope{"ui": {Deny: []Entry{{Match: "10.0.0.300"}}}}, `scope ui, deny: "10.0.0.300"`},
		{map[string]Scope{"ui": {Allow: []Entry{{Match: "10.0.0.1", Note: strings.Repeat("x", 201)}}}}, "note"},
	}
	for _, b := range bad {
		d := &Document{Scopes: b.scopes}
		if err := d.Normalize(); err == nil || !strings.Contains(err.Error(), b.err) {
			t.Errorf("%v: %v, want %q", b.scopes, err, b.err)
		}
	}
	// The limits: 512 entries a scope, 64 names in all.
	var many []Entry
	for i := 0; i < MaxEntries+1; i++ {
		many = append(many, Entry{Match: fmt.Sprintf("10.%d.%d.1", i/256, i%256)})
	}
	if err := (&Document{Scopes: map[string]Scope{"ui": {Allow: many}}}).Normalize(); err == nil || !strings.Contains(err.Error(), "at most 512") {
		t.Errorf("entries: %v", err)
	}
	var names []Entry
	for i := 0; i < MaxNames+1; i++ {
		names = append(names, Entry{Match: fmt.Sprintf("h%d.example.com", i)})
	}
	if err := (&Document{Scopes: map[string]Scope{"ui": {Allow: names[:40]}, "agents": {Allow: names[40:]}}}).Normalize(); err == nil || !strings.Contains(err.Error(), "at most 64") {
		t.Errorf("names: %v", err)
	}
}

func compileDoc(t *testing.T, scopes map[string]Scope, sets Sets) map[string]*CompiledScope {
	t.Helper()
	d := &Document{Scopes: scopes}
	if err := d.Normalize(); err != nil {
		t.Fatal(err)
	}
	return CompileScopes(d.Scopes, sets)
}

func TestEvaluateOrder(t *testing.T) {
	addr := netip.MustParseAddr
	sets := Sets{
		Cluster:        []netip.Addr{addr("10.9.0.1")},
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28")},
		Names:          map[string][]netip.Addr{"vpn.example.com": {addr("198.51.100.20"), addr("2001:db8::20")}},
	}
	c := compileDoc(t, map[string]Scope{
		"all":       {Mode: Enforce, Deny: []Entry{{Match: "198.51.100.0/24", Note: "abuse"}}},
		"ui":        {Mode: Enforce, Allow: []Entry{{Match: "@private"}, {Match: "vpn.example.com"}, {Match: "@cluster"}}, Deny: []Entry{{Match: "10.6.6.6"}}},
		"agents":    {Mode: Monitor, Allow: []Entry{{Match: "10.20.0.0/16"}}},
		"input:hec": {Mode: Enforce, Allow: []Entry{{Match: "@trusted-proxies"}}},
	}, sets)
	for _, x := range []struct {
		scope, addr string
		act         Action
		decided     string
	}{
		{"ui", "127.0.0.1", Allow, ""},                        // loopback, always
		{"ui", "::1", Allow, ""},                              // loopback, IPv6
		{"ui", "::ffff:127.0.0.1", Allow, ""},                 // loopback, mapped
		{"ui", "10.1.2.3", Allow, "@private"},                 // on the allow list
		{"ui", "::ffff:10.1.2.3", Allow, "@private"},          // mapped, unmapped first
		{"ui", "10.6.6.6", Refuse, "10.6.6.6"},                // the scope's deny before its allow
		{"ui", "198.51.100.20", Refuse, "198.51.100.0/24"},    // all.deny first, though the name allows it
		{"ui", "2001:db8::20", Allow, "vpn.example.com"},      // the name's AAAA
		{"ui", "203.0.113.7", Refuse, ""},                     // not on the allow list
		{"agents", "203.0.113.7", WouldRefuse, ""},            // monitor
		{"agents", "198.51.100.1", Refuse, "198.51.100.0/24"}, // all in enforce wins over agents' monitor
		{"input:hec", "192.0.2.5", Allow, "@trusted-proxies"}, // a set
		{"input:hec", "192.0.2.17", Refuse, ""},               // outside the set
		{"input:other", "203.0.113.7", Allow, ""},             // no scope: nothing but all
	} {
		v := Evaluate(c, x.scope, addr(x.addr))
		got := ""
		if v.Entry != nil {
			got = v.Entry.Match
		}
		if v.Action != x.act || got != x.decided {
			t.Errorf("%s %s: %s by %q (%s), want %s by %q", x.scope, x.addr, v.Action, got, v.Reason, x.act, x.decided)
		}
	}
	// A name that never resolved matches nothing.
	c = compileDoc(t, map[string]Scope{"ui": {Mode: Enforce, Allow: []Entry{{Match: "gone.example.com"}}}}, Sets{})
	if v := Evaluate(c, "ui", addr("198.51.100.20")); v.Action != Refuse {
		t.Errorf("unresolved name allowed: %+v", v)
	}
	// Off evaluates nothing; all in monitor only counts.
	c = compileDoc(t, map[string]Scope{"all": {Mode: Monitor, Deny: []Entry{{Match: "203.0.113.0/24"}}}, "ui": {Mode: Off, Allow: []Entry{{Match: "10.0.0.0/8"}}}}, Sets{})
	if v := Evaluate(c, "ui", addr("203.0.113.7")); v.Action != WouldRefuse || v.Scope != "all" {
		t.Errorf("monitored all: %+v", v)
	}
	if v := Evaluate(c, "ui", addr("198.51.100.7")); v.Action != Allow {
		t.Errorf("off scope: %+v", v)
	}
	// all's allow list: always allowed on a listener whose own allow list
	// leaves the address out, while all is on; a deny still wins, and a
	// listener without an allow list is not narrowed by it.
	always := map[string]Scope{
		"all":       {Mode: Monitor, Allow: []Entry{{Match: "198.51.100.7", Note: "monitoring"}}, Deny: []Entry{{Match: "203.0.113.0/24"}}},
		"ui":        {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}, Deny: []Entry{{Match: "198.51.100.8"}}},
		"input:hec": {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}, Deny: []Entry{{Match: "198.51.100.7"}}},
		"agents":    {Mode: Enforce, Deny: []Entry{{Match: "192.0.2.1"}}},
	}
	c = compileDoc(t, always, Sets{})
	for _, x := range []struct {
		scope, addr string
		act         Action
		by, decided string
	}{
		{"ui", "198.51.100.7", Allow, "all", "198.51.100.7"},               // not on ui's list, always allowed
		{"ui", "10.1.1.1", Allow, "ui", "10.0.0.0/8"},                      // ui's own list first
		{"ui", "198.51.100.9", Refuse, "ui", ""},                           // on neither list
		{"input:hec", "198.51.100.7", Refuse, "input:hec", "198.51.100.7"}, // the input's deny wins
		{"agents", "192.0.2.9", Allow, "", ""},                             // no allow list: everyone, not only all's
		{"agents", "203.0.113.5", WouldRefuse, "all", "203.0.113.0/24"},    // all's deny, monitored
	} {
		v := Evaluate(c, x.scope, addr(x.addr))
		got := ""
		if v.Entry != nil {
			got = v.Entry.Match
		}
		if v.Action != x.act || v.Scope != x.by || got != x.decided {
			t.Errorf("always allowed, %s %s: %s by %s %q (%s)", x.scope, x.addr, v.Action, v.Scope, got, v.Reason)
		}
	}
	always["all"] = Scope{Mode: Off, Allow: always["all"].Allow}
	c = compileDoc(t, always, Sets{})
	if v := Evaluate(c, "ui", addr("198.51.100.7")); v.Action != Refuse {
		t.Errorf("all off, its allow list holds nothing: %+v", v)
	}
	if v := Evaluate(Enforced(c), "ui", addr("198.51.100.7")); v.Action != Allow || v.Scope != "all" {
		t.Errorf("the preview judges all's allow list as on: %+v", v)
	}

	// Accept time: explicit enforced denies only.
	c = compileDoc(t, map[string]Scope{"all": {Mode: Enforce, Deny: []Entry{{Match: "203.0.113.0/24"}}}, "ui": {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}},
		"input:hec": {Mode: Enforce, Deny: []Entry{{Match: "198.51.100.9"}}}}, Sets{})
	for _, x := range []struct {
		scope, addr string
		refuse      bool
	}{{"", "203.0.113.7", true}, {"", "198.51.100.1", false}, {"", "127.0.0.1", false}, {"input:hec", "198.51.100.9", true}, {"", "198.51.100.9", false}} {
		if _, got := RefuseAtAccept(c, x.scope, addr(x.addr)); got != x.refuse {
			t.Errorf("accept %q %s: %v", x.scope, x.addr, got)
		}
	}
}

// withAll is scopes with all in mode, holding allow entries.
func withAll(scopes map[string]Scope, mode Mode, allow ...string) map[string]Scope {
	out := map[string]Scope{}
	for k, v := range scopes {
		out[k] = v
	}
	s := Scope{Mode: mode}
	for _, a := range allow {
		s.Allow = append(s.Allow, Entry{Match: a})
	}
	out["all"] = s
	return out
}

func TestTightensAndTrial(t *testing.T) {
	ui := func(mode Mode, allow ...string) map[string]Scope {
		s := Scope{Mode: mode}
		for _, a := range allow {
			s.Allow = append(s.Allow, Entry{Match: a})
		}
		return map[string]Scope{"ui": s}
	}
	for _, x := range []struct {
		name     string
		old, new map[string]Scope
		want     bool
	}{
		{"first enforced allow list", ui(Off), ui(Enforce, "10.0.0.0/8"), true},
		{"monitor never tightens", ui(Off), ui(Monitor, "10.0.0.0/8"), false},
		{"entry added", ui(Enforce, "10.0.0.0/8"), ui(Enforce, "10.0.0.0/8", "192.168.0.0/16"), false},
		{"entry removed", ui(Enforce, "10.0.0.0/8", "192.168.0.0/16"), ui(Enforce, "10.0.0.0/8"), true},
		{"allow list emptied", ui(Enforce, "10.0.0.0/8"), ui(Enforce), false},
		{"enforce turned off", ui(Enforce, "10.0.0.0/8"), ui(Off, "10.0.0.0/8"), false},
		{"deny added to all", nil, map[string]Scope{"all": {Mode: Enforce, Deny: []Entry{{Match: "203.0.113.0/24"}}}}, true},
		{"agents only", nil, map[string]Scope{"agents": {Mode: Enforce, Allow: []Entry{{Match: "10.0.0.0/8"}}}}, false},
		{"tls raised", nil, map[string]Scope{"ui": {TLSMin: "1.3"}}, true},
		{"tls lowered", map[string]Scope{"ui": {TLSMin: "1.3"}}, nil, false},
		{"always allowed started", ui(Enforce, "10.0.0.0/8"), withAll(ui(Enforce, "10.0.0.0/8"), Enforce, "198.51.100.7"), false},
		{"always allowed on all alone", nil, withAll(nil, Enforce, "198.51.100.7"), false},
		{"always allowed taken out", withAll(ui(Enforce, "10.0.0.0/8"), Monitor, "198.51.100.7"), withAll(ui(Enforce, "10.0.0.0/8"), Monitor), true},
		{"all turned off with always allowed", withAll(ui(Enforce, "10.0.0.0/8"), Monitor, "198.51.100.7"), withAll(ui(Enforce, "10.0.0.0/8"), Off, "198.51.100.7"), true},
		{"always allowed taken out, ui open", withAll(ui(Off), Enforce, "198.51.100.7"), withAll(ui(Off), Enforce), false},
	} {
		if got := Tightens(x.old, x.new); got != x.want {
			t.Errorf("%s: %v", x.name, got)
		}
	}

	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	cur := &Document{Version: 3, Scopes: ui(Enforce, "10.0.0.0/8", "192.168.0.0/16")}
	if _, err := Prepare(cur, Change{Version: 2, Scopes: ui(Enforce, "10.0.0.0/8")}, now); !errors.Is(err, ErrStale) {
		t.Errorf("stale version: %v", err)
	}
	next, err := Prepare(cur, Change{Version: 3, Scopes: ui(Enforce, "10.0.0.0/8"), By: "admin"}, now)
	if err != nil || next.Version != 4 || next.Trial == nil || !next.Trial.Until.Equal(now.Add(TrialLength)) || len(next.Trial.Previous["ui"].Allow) != 2 {
		t.Fatalf("trial: %v %+v", err, next)
	}
	// During the trial the new rules are in force; after until the old ones.
	if eff := next.Effective(now.Add(time.Minute)); len(eff["ui"].Allow) != 1 {
		t.Errorf("during the trial: %v", eff)
	}
	if eff := next.Effective(now.Add(TrialLength)); len(eff["ui"].Allow) != 2 {
		t.Errorf("after the trial: %v", eff)
	}
	r := Compile(next, Sets{})
	if v := Evaluate(r.At(now.Add(time.Minute)), "ui", netip.MustParseAddr("192.168.1.1")); v.Action != Refuse {
		t.Errorf("trial rules not in force: %+v", v)
	}
	if v := Evaluate(r.At(now.Add(4*time.Minute)), "ui", netip.MustParseAddr("192.168.1.1")); v.Action != Allow {
		t.Errorf("previous rules not back: %+v", v)
	}
	// A second change during the trial keeps the last confirmed rules as
	// the previous ones.
	again, err := Prepare(next, Change{Version: 4, Scopes: ui(Enforce, "10.1.0.0/16")}, now.Add(time.Minute))
	if err != nil || again.Trial == nil || len(again.Trial.Previous["ui"].Allow) != 2 {
		t.Errorf("change during a trial: %v %+v", err, again)
	}
	// Loosening back to the confirmed rules ends the trial at once.
	loose, err := Prepare(next, Change{Version: 4, Scopes: ui(Enforce, "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12")}, now.Add(time.Minute))
	if err != nil || loose.Trial != nil {
		t.Errorf("loosening during a trial: %v %+v", err, loose)
	}
	// Confirm: running only.
	if c, err := Confirm(next, "admin", now.Add(time.Minute)); err != nil || c.Trial != nil || c.Version != 5 {
		t.Errorf("confirm: %v %+v", err, c)
	}
	if _, err := Confirm(next, "admin", now.Add(TrialLength)); err == nil || !strings.Contains(err.Error(), "went back") {
		t.Errorf("confirm after until: %v", err)
	}
	if _, err := Confirm(cur, "admin", now); err == nil {
		t.Error("confirm without a trial")
	}
	// Monitor first: a scope's first allow list without a mode.
	first, err := Prepare(&Document{}, Change{Version: 0, Scopes: map[string]Scope{"agents": {Allow: []Entry{{Match: "10.0.0.0/8"}}}, "ui": {Mode: Enforce}}}, now)
	if err != nil || first.Scopes["agents"].Mode != Monitor || first.Scopes["ui"].Mode != Enforce {
		t.Errorf("monitor first: %v %+v", err, first)
	}
}

func TestDisable(t *testing.T) {
	scopes := map[string]Scope{
		"ui":     {Mode: Enforce, TLSMin: "1.3", Allow: []Entry{{Match: "10.0.0.0/8"}}},
		"agents": {Mode: Off},
		"all":    {Mode: Monitor, Deny: []Entry{{Match: "203.0.113.0/24"}}},
	}
	got := Disable(scopes, nil, Disabled{By: "root", At: time.Unix(0, 0), Via: "cli"})
	if fmt.Sprint(got) != "[all ui]" || scopes["ui"].ModeOf() != Off || scopes["ui"].TLSMin != "" || scopes["ui"].Disabled == nil || len(scopes["ui"].Allow) != 1 {
		t.Errorf("disable: %v %+v", got, scopes)
	}
}
