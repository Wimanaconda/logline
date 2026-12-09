// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseProxies(t *testing.T) {
	got, nets, err := ParseProxies([]string{" 10.0.0.5 ", "192.168.0.0/16", "fd00::1", "", "10.0.0.5", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[10.0.0.5/32 192.168.0.0/16 fd00::1/128 2001:db8::/32]" || len(nets) != 4 {
		t.Errorf("normalized = %v (%d nets)", got, len(nets))
	}
	for _, bad := range []string{"10.0.0", "10.0.0.0/33", "proxy.example.com", "10.0.0.5:8080"} {
		if _, _, err := ParseProxies([]string{bad}); err == nil || !strings.Contains(err.Error(), bad) {
			t.Errorf("%q accepted: %v", bad, err)
		}
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("10.1.%d.0/24", i)
	}
	if _, _, err := ParseProxies(many); err == nil {
		t.Error("65 entries accepted")
	}
	if !Trusted(nets, "192.168.44.2") || !Trusted(nets, "fd00::1") || Trusted(nets, "192.169.0.1") || Trusted(nets, "fd00::2") || Trusted(nets, "nope") {
		t.Error("Trusted")
	}
}

func TestStoreTrustedProxies(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.TrustedNets()) != 0 || len(s.TrustedProxies()) != 0 {
		t.Error("a new store trusts something")
	}
	if err := s.SetTrustedProxies([]string{"10.0.0.1", "bad"}); err == nil {
		t.Error("bad entry stored")
	}
	if err := s.SetTrustedProxies([]string{"10.0.0.1", "172.16.0.0/12"}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(s.TrustedProxies()) != "[10.0.0.1/32 172.16.0.0/12]" || len(s.TrustedNets()) != 2 || !Trusted(s.TrustedNets(), "172.20.1.1") {
		t.Errorf("after set: %v", s.TrustedProxies())
	}
	// Persisted, and parsed again by a fresh store.
	s2, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(s2.TrustedProxies()) != "[10.0.0.1/32 172.16.0.0/12]" || !Trusted(s2.TrustedNets(), "10.0.0.1") {
		t.Errorf("reopened: %v", s2.TrustedProxies())
	}
	// Restore from the configuration history carries them too, and
	// validates them.
	if _, err := s2.Restore(nil, "", []string{"nope"}, "admin"); err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
		t.Errorf("restore with a bad entry: %v", err)
	}
	if _, err := s2.Restore(nil, "", []string{"192.0.2.0/24"}, "admin"); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(s2.TrustedProxies()) != "[192.0.2.0/24]" || Trusted(s2.TrustedNets(), "10.0.0.1") || !Trusted(s2.TrustedNets(), "192.0.2.9") {
		t.Errorf("after restore: %v", s2.TrustedProxies())
	}
	if err := s2.SetTrustedProxies(nil); err != nil || len(s2.TrustedNets()) != 0 {
		t.Errorf("cleared: %v %v", err, s2.TrustedNets())
	}
}
