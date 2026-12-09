// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/firewall"
)

func renderFW(t *testing.T, inputs []Input, scopes map[string]firewall.Scope, opts RenderOptions) *Rendered {
	t.Helper()
	opts.Firewall = scopes
	r, err := Render(inputs, nil, "pw", opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// section is the block of one component in the rendered YAML.
func section(yaml, name string) string {
	i := strings.Index(yaml, "\n  "+name+":\n")
	if i < 0 {
		return ""
	}
	rest := yaml[i+1:]
	lines := strings.Split(rest, "\n")
	out := []string{lines[0]}
	for _, l := range lines[1:] {
		if !strings.HasPrefix(l, "    ") && l != "" {
			break
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func TestRenderFirewallTCP(t *testing.T) {
	in := Input{ID: "edge", Type: InputTCP, Enabled: true, Port: 5520}
	scopes := map[string]firewall.Scope{
		"input:edge": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.20.0.0/16"}}, Deny: []firewall.Entry{{Match: "10.20.9.0/24"}}, MaxConnections: 200},
	}
	r := renderFW(t, []Input{in}, scopes, RenderOptions{})
	src := section(r.YAML, "in_edge")
	for _, want := range []string{"permit_origin:", `- "10.20.128.0/17"`, `- "10.20.8.0/24"`, `- "127.0.0.0/8"`, `- "::1/128"`, "connection_limit: 200"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	for _, not := range []string{"10.20.9.0", "tls_handshake_timeout_secs", "::ffff:"} {
		if strings.Contains(src, not) {
			t.Errorf("source has %q:\n%s", not, src)
		}
	}
	if strings.Contains(r.YAML, "fw_edge") {
		t.Errorf("a TCP input refuses at the connection; it has no firewall stage:\n%s", r.YAML)
	}
	if !strings.Contains(r.YAML, "# firewall: edge=") {
		t.Errorf("the header names the input's rules:\n%s", r.YAML[:300])
	}

	// A deny list alone: everything else, with loopback; with TLS the
	// handshake is bounded; on a dual-stack bind the mapped networks too.
	in.TLS, in.Bind = true, "[::]"
	scopes["input:edge"] = firewall.Scope{Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "203.0.113.7"}}, MaxConnections: 10}
	r = renderFW(t, []Input{in}, scopes, RenderOptions{TLSCert: "/etc/vector/tls.crt", TLSKey: "/etc/vector/tls.key"})
	src = section(r.YAML, "in_edge")
	for _, want := range []string{`- "0.0.0.0/1"`, `- "203.0.113.6/32"`, `- "203.0.113.8/29"`, `- "::ffff:203.0.113.6/128"`, `- "::ffff:127.0.0.0/104"`, "tls_handshake_timeout_secs: 10", "connection_limit: 10"} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	if strings.Contains(src, `"203.0.113.7/32"`) || strings.Contains(src, `"::ffff:203.0.113.7/128"`) {
		t.Errorf("the denied address is permitted:\n%s", src)
	}

	// syslog over TCP is a TCP listener too; a connection limit alone
	// renders no permitted origins.
	sys := Input{ID: "sys", Type: InputSyslog, Protocol: "tcp", Enabled: true, Port: 601}
	r = renderFW(t, []Input{sys}, map[string]firewall.Scope{"input:sys": {MaxConnections: 300}}, RenderOptions{})
	src = section(r.YAML, "in_sys")
	if !strings.Contains(src, "connection_limit: 300") || strings.Contains(src, "permit_origin") || strings.Contains(src, "tls_handshake") {
		t.Errorf("syslog over tcp with a limit:\n%s", src)
	}
}

func TestRenderFirewallUDP(t *testing.T) {
	inputs := []Input{
		{ID: "dgrams", Type: InputUDP, Enabled: true, Port: 5518},
		{ID: "sys", Type: InputSyslog, Enabled: true, Port: 514},
	}
	scopes := map[string]firewall.Scope{
		firewall.ScopeAll: {Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "198.51.100.0/24"}}},
		"input:dgrams":    {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}},
	}
	r := renderFW(t, inputs, scopes, RenderOptions{})
	fw := section(r.YAML, "fw_dgrams")
	for _, want := range []string{`- "in_dgrams"`, "drop_on_abort: true", "peer = to_string(.host)", `ip_cidr_contains(["198.51.100.0/24"], peer) ?? false { abort }`, `if !(ip_cidr_contains(["10.0.0.0/8"], peer) ?? false) { abort }`, `ip_cidr_contains(["127.0.0.0/8", "::1/128"], peer)`} {
		if !strings.Contains(fw, want) {
			t.Errorf("firewall stage lacks %q:\n%s", want, fw)
		}
	}
	if tag := section(r.YAML, "tag_dgrams"); !strings.Contains(tag, `- "fw_dgrams"`) {
		t.Errorf("the tagging reads the firewall stage:\n%s", tag)
	}
	// all's deny reaches syslog over UDP, with no allow check.
	sys := section(r.YAML, "fw_sys")
	if !strings.Contains(sys, "198.51.100.0/24") || strings.Contains(sys, "if !(ip_cidr_contains([\"10.") {
		t.Errorf("syslog's stage:\n%s", sys)
	}
	if !strings.Contains(r.YAML, "# firewall: dgrams=") || !strings.Contains(r.YAML, " sys=") {
		t.Errorf("the header names both inputs:\n%s", r.YAML[:300])
	}
}

func TestRenderFirewallHTTP(t *testing.T) {
	in := Input{ID: "hooks", Type: InputHTTP, Enabled: true, Port: 8090}
	scopes := map[string]firewall.Scope{"input:hooks": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}}}
	src := section(renderFW(t, []Input{in}, scopes, RenderOptions{}).YAML, "in_hooks")
	for _, want := range []string{"auth:", `strategy: "custom"`, "peer = to_string(.address)", `replace(peer, r'^\[?([^\]]*?)\]?:[0-9]+$', "$1")`, `|| ((ip_cidr_contains(["10.0.0.0/8"], peer) ?? false))`} {
		if !strings.Contains(src, want) {
			t.Errorf("source lacks %q:\n%s", want, src)
		}
	}
	scopes["input:hooks"] = firewall.Scope{Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "10.6.6.6"}}}
	src = section(renderFW(t, []Input{in}, scopes, RenderOptions{}).YAML, "in_hooks")
	if !strings.Contains(src, `|| (!(ip_cidr_contains(["10.6.6.6/32"], peer) ?? false))`) {
		t.Errorf("a deny list alone:\n%s", src)
	}
}

// An input with no rules, or rules in monitor or off, renders exactly
// as with no firewall; HEC, file and journald inputs take no rules here.
func TestRenderFirewallUnchanged(t *testing.T) {
	inputs := []Input{
		{ID: "t", Type: InputTCP, Enabled: true, Port: 5515},
		{ID: "u", Type: InputUDP, Enabled: true, Port: 5516},
		{ID: "h", Type: InputHTTP, Enabled: true, Port: 8090},
		{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Token: "0123abcd-4567-89ef-0123-456789abcdef"},
		{ID: "f", Type: InputFile, Enabled: true, Path: "/var/log/x.log"},
	}
	plain := renderFW(t, inputs, nil, RenderOptions{})
	scopes := map[string]firewall.Scope{
		firewall.ScopeAll: {Mode: firewall.Monitor, Deny: []firewall.Entry{{Match: "198.51.100.0/24"}}},
		"input:t":         {Mode: firewall.Monitor, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}},
		"input:u":         {Mode: firewall.Off, Deny: []firewall.Entry{{Match: "10.0.0.1"}}},
		"input:hec":       {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}, MaxConnections: 10},
		"input:f":         {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}},
	}
	if got := renderFW(t, inputs, scopes, RenderOptions{}); got.YAML != plain.YAML || len(got.Firewall) != 0 {
		t.Errorf("rules that render nothing changed the configuration")
	}
	if strings.Contains(plain.YAML, "# firewall:") {
		t.Error("a configuration without rules has no firewall line")
	}
	if !strings.Contains(plain.YAML, "proxy:\n      enabled: false") {
		t.Errorf("the sink never takes a proxy (D-PX-4)")
	}
}

func TestRenderFirewallRefusals(t *testing.T) {
	cases := []struct {
		in   Input
		s    firewall.Scope
		want string
	}{
		{Input{ID: "x", Type: InputTCP, Enabled: true, Port: 1}, firewall.Scope{Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "vpn.example.com"}}}, "DNS name"},
		{Input{ID: "x", Type: InputUDP, Enabled: true, Port: 1}, firewall.Scope{MaxConnections: 5}, "no connections to limit"},
		{Input{ID: "x", Type: InputHTTP, Enabled: true, Port: 1}, firewall.Scope{MaxConnections: 5}, "no connection limit"},
		{Input{ID: "x", Type: InputSyslog, Enabled: true, Port: 1}, firewall.Scope{MaxConnections: 5}, "takes datagrams"},
		{Input{ID: "x", Type: InputTCP, Enabled: true, Port: 1}, firewall.Scope{TLSMin: "1.3"}, "minimum TLS version"},
	}
	for _, c := range cases {
		_, err := Render([]Input{c.in}, nil, "pw", RenderOptions{Firewall: map[string]firewall.Scope{"input:x": c.s}})
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "Settings, Firewall") {
			t.Errorf("%s with %+v: %v, want %q", c.in.Type, c.s, err, c.want)
		}
	}
	// A disabled input is not rendered, so its rules are not checked.
	off := Input{ID: "x", Type: InputUDP, Port: 1}
	on := Input{ID: "y", Type: InputUDP, Enabled: true, Port: 2}
	if _, err := Render([]Input{off, on}, nil, "pw", RenderOptions{Firewall: map[string]firewall.Scope{"input:x": {MaxConnections: 5}}}); err != nil {
		t.Errorf("a disabled input's rules: %v", err)
	}
}

func TestFirewallDigest(t *testing.T) {
	inputs := []Input{{ID: "a-b", Type: InputUDP, Enabled: true, Port: 5516}, {ID: "c", Type: InputTCP, Enabled: true, Port: 5517}}
	scopes := map[string]firewall.Scope{
		"input:a-b": {Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "10.0.0.1"}}},
		"input:c":   {MaxConnections: 9},
	}
	r := renderFW(t, inputs, scopes, RenderOptions{})
	got := FirewallOf(r.YAML)
	if len(got) != 2 || got["a-b"] != r.Firewall["a-b"] || got["c"] != r.Firewall["c"] {
		t.Errorf("FirewallOf = %v, rendered %v", got, r.Firewall)
	}
	d := FirewallDigest(r.Firewall)
	if d == NoRules || d != FirewallDigest(got) {
		t.Errorf("digest %s", d)
	}
	scopes["input:c"] = firewall.Scope{MaxConnections: 10}
	if FirewallDigest(renderFW(t, inputs, scopes, RenderOptions{}).Firewall) == d {
		t.Error("another limit, the same digest")
	}
	if FirewallDigest(nil) != NoRules || len(FirewallOf("data_dir: x\n")) != 0 {
		t.Error("no rules")
	}
}
