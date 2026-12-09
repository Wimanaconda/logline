// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/firewall"
)

// A rollback to an engine that does not read the all scope's allow
// list is refused while that list has entries (RELEASE-1.8.md, D4),
// with the commands that take them out.
func TestRollbackFirewallRefusal(t *testing.T) {
	withAllow := &firewall.Document{Scopes: map[string]firewall.Scope{
		firewall.ScopeAll: {Allow: []firewall.Entry{{Match: "10.0.0.0/8"}, {Match: "vpn.example.com"}}},
	}}
	msg, fix := rollbackFirewallRefusal(withAllow, "1.7.0")
	if !strings.Contains(msg, "2 always-allowed entries") || !strings.Contains(msg, "1.7.0 does not read") {
		t.Fatalf("msg = %q", msg)
	}
	for _, want := range []string{"sudo logline firewall remove all 10.0.0.0/8", "sudo logline firewall remove all vpn.example.com"} {
		if !strings.Contains(fix, want) {
			t.Fatalf("fix %q lacks %q", fix, want)
		}
	}
	if msg, _ := rollbackFirewallRefusal(withAllow, "1.8.0"); msg != "" {
		t.Fatalf("back to 1.8.0 refused: %q", msg)
	}
	if msg, _ := rollbackFirewallRefusal(withAllow, "1.8.2"); msg != "" {
		t.Fatalf("back to 1.8.2 refused: %q", msg)
	}
	denyOnly := &firewall.Document{Scopes: map[string]firewall.Scope{
		firewall.ScopeAll: {Deny: []firewall.Entry{{Match: "203.0.113.9"}}},
		firewall.ScopeUI:  {Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}},
	}}
	if msg, _ := rollbackFirewallRefusal(denyOnly, "1.7.0"); msg != "" {
		t.Fatalf("a 1.7 document refused: %q", msg)
	}
	if msg, _ := rollbackFirewallRefusal(nil, "1.7.0"); msg != "" {
		t.Fatalf("no document refused: %q", msg)
	}
	if msg, _ := rollbackFirewallRefusal(withAllow, ""); msg != "" {
		t.Fatalf("an unknown version refused: %q", msg)
	}
	one := &firewall.Document{Scopes: map[string]firewall.Scope{firewall.ScopeAll: {Allow: []firewall.Entry{{Match: "10.1.2.3"}}}}}
	if msg, _ := rollbackFirewallRefusal(one, "1.6.0"); !strings.Contains(msg, "1 always-allowed entry,") {
		t.Fatalf("msg = %q", msg)
	}
}
