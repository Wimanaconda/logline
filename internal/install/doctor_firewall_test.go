// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/health"
)

func TestFirewallChecks(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	byName := func(r health.Report) map[string]health.Check {
		out := map[string]health.Check{}
		for _, c := range r {
			out[c.Name] = c
		}
		return out
	}
	// Nothing set: one line, ok; a listener without TLS on every address
	// and no allow list warns.
	r := byName(FirewallChecks(FirewallInput{Doc: &firewall.Document{}, Addr: "0.0.0.0:8000", Now: now}))
	if r["firewall"].Status != health.OK || r["firewall listener"].Status != health.Warn {
		t.Errorf("empty: %+v", r)
	}
	if r := byName(FirewallChecks(FirewallInput{Doc: &firewall.Document{}, Addr: "127.0.0.1:8000", Now: now})); r["firewall listener"].Name != "" {
		t.Errorf("loopback warned: %+v", r)
	}

	doc := &firewall.Document{Scopes: map[string]firewall.Scope{
		"ui":     {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "vpn.example.com"}}},
		"agents": {Mode: firewall.Monitor, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}},
		"all":    {Mode: firewall.Off, Deny: []firewall.Entry{{Match: "203.0.113.0/24"}}, Disabled: &firewall.Disabled{By: "root", At: now.Add(-time.Hour), Via: "cli"}},
	}, Trial: &firewall.Trial{Until: now.Add(2 * time.Minute), By: "admin", Previous: map[string]firewall.Scope{}}}
	st := &firewall.Status{Node: "n1", Loaded: true, Off: true, Names: map[string]firewall.NameState{"vpn.example.com": {Error: "no such host", Addresses: []string{"198.51.100.20"}}}}
	peers := []firewall.PeersFile{{Node: "n1", Scopes: map[string][]firewall.Peer{"agents": {{Address: "203.0.113.7", Count: 4, WouldRefuse: 4, Last: now.Add(-time.Hour)}}}}}
	r = byName(FirewallChecks(FirewallInput{Doc: doc, Status: st, Peers: peers, Addr: "0.0.0.0:443", TLS: true, Now: now}))
	for name, want := range map[string]health.Status{"firewall": health.OK, "firewall trial": health.Warn, "firewall disabled": health.Warn, "firewall monitor": health.OK, "firewall names": health.Warn} {
		if r[name].Status != want {
			t.Errorf("%s: %+v", name, r[name])
		}
	}
	if !strings.Contains(r["firewall trial"].Message, "admin") || !strings.Contains(r["firewall disabled"].Message, "LOGLINE_FIREWALL=off is set on n1") ||
		!strings.Contains(r["firewall monitor"].Message, "agents 4 from 1 addresses") || !strings.Contains(r["firewall names"].Message, "vpn.example.com") {
		t.Errorf("messages: %+v", r)
	}
	all := FirewallChecks(FirewallInput{Doc: doc, Now: now})
	found := false
	for _, c := range all {
		if c.Name == "firewall disabled" && strings.Contains(c.Message, "all by root") {
			found = true
		}
	}
	if !found {
		t.Errorf("disable from the host not named: %+v", all)
	}

	// The cache in use fails; no rules at all fails.
	r = byName(FirewallChecks(FirewallInput{Doc: doc, Status: &firewall.Status{Node: "n1", Loaded: true, CacheInUse: true, Error: "store unreachable"}, Now: now}))
	if r["firewall store"].Status != health.Fail || !strings.Contains(r["firewall store"].Message, "cached copy") || r["firewall"].Status != health.OK {
		t.Errorf("cache: %+v", r)
	}
	r = byName(FirewallChecks(FirewallInput{Status: &firewall.Status{Node: "n1", Error: "store unreachable"}, Now: now}))
	if r["firewall store"].Status != health.Fail || !strings.Contains(r["firewall store"].Message, "no rules are in force") {
		t.Errorf("no rules: %+v", r)
	}
	r = byName(FirewallChecks(FirewallInput{DocErr: errors.New("connection refused"), Cache: "/var/lib/logline/firewall.cache.json", Now: now}))
	if r["firewall store"].Status != health.Fail {
		t.Errorf("store down from a shell: %+v", r)
	}
}

// The rules of Vector's inputs: saved and not applied for more than an
// hour, not renderable, or a node whose Vector runs other rules than the
// cluster's last apply.
func TestFirewallVectorChecks(t *testing.T) {
	now := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	check := func(updated time.Time, v *VectorFirewall) map[string]health.Check {
		out := map[string]health.Check{}
		for _, c := range FirewallChecks(FirewallInput{Doc: &firewall.Document{Updated: updated}, Vector: v, Now: now}) {
			out[c.Name] = c
		}
		return out
	}
	r := check(now.Add(-2*time.Hour), &VectorFirewall{Node: "n1", Pending: []string{"input:edge"}, Running: "none", Record: "none"})
	if c := r["firewall vector"]; c.Status != health.Warn || !strings.Contains(c.Message, "input:edge") || !strings.Contains(c.Message, "n1") {
		t.Errorf("pending for two hours: %+v", r)
	}
	if r := check(now.Add(-10*time.Minute), &VectorFirewall{Node: "n1", Pending: []string{"input:edge"}}); r["firewall vector"].Name != "" {
		t.Errorf("pending for ten minutes is not a warning yet: %+v", r)
	}
	if r := check(now, &VectorFirewall{Node: "n1", Error: "scope input:edge: vpn.example.com is a DNS name"}); r["firewall vector"].Status != health.Warn {
		t.Errorf("not renderable: %+v", r)
	}
	r = check(now, &VectorFirewall{Node: "n2", Running: "none", Record: "abc123", RecordAt: now.Add(-5 * time.Minute)})
	if c := r["firewall vector follow"]; c.Status != health.Warn || !strings.Contains(c.Message, "n2") {
		t.Errorf("a node behind the record: %+v", r)
	}
	if r := check(now, &VectorFirewall{Node: "n2", Running: "none", Record: "abc123", RecordAt: now.Add(-5 * time.Second)}); r["firewall vector follow"].Name != "" {
		t.Errorf("a follower gets its ten seconds: %+v", r)
	}
	if r := check(now, &VectorFirewall{Node: "n2", Running: "abc123", Record: "abc123", RecordAt: now.Add(-time.Hour)}); r["firewall vector follow"].Name != "" || r["firewall vector"].Name != "" {
		t.Errorf("in step: %+v", r)
	}
}
