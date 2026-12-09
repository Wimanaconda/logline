// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestFirewallCommand runs the host's command on a data directory with
// no engine running: allow (monitored first), mode, a trial the
// administrator left running, and the break-glass disable, which ends
// it and turns the scopes off for every engine that reads the store.
func TestFirewallCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOGLINE_STORE", "files")
	t.Setenv("LOGLINE_ACTOR", "")
	run := func(args ...string) {
		t.Helper()
		if err := firewallCmd(append(args, "--data", dir)); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	run("allow", "ui", "10.0.0.0/8", "--note", "office")
	doc, _, _ := firewall.Read(st)
	if s := doc.Scopes["ui"]; s.ModeOf() != firewall.Monitor || len(s.Allow) != 1 || s.Allow[0].Note != "office" {
		t.Fatalf("allow: %+v", s)
	}
	run("mode", "ui", "enforce")
	run("deny", "all", "203.0.113.0/24")
	run("mode", "all", "enforce")
	run("allow", "input:hec_main", "10.30.0.0/16", "--enforce")
	doc, _, _ = firewall.Read(st)
	if doc.Scopes["input:hec_main"].ModeOf() != firewall.Enforce || doc.Version != 5 {
		t.Fatalf("doc: %+v", doc)
	}
	if err := firewallCmd([]string{"remove", "ui", "192.168.0.0/16", "--data", dir}); err == nil || !strings.Contains(err.Error(), "no entry") {
		t.Errorf("remove a missing entry: %v", err)
	}
	if err := firewallCmd([]string{"mode", "ui", "block", "--data", dir}); err == nil {
		t.Error("a bad mode passed")
	}

	// A change from the page left on trial, tightening ui further.
	next, err := firewall.Prepare(doc, firewall.Change{Version: doc.Version, Scopes: map[string]firewall.Scope{
		"ui": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.9.9.0/24"}}, TLSMin: "1.3"}, "all": doc.Scopes["all"], "input:hec_main": doc.Scopes["input:hec_main"]}, By: "admin"}, time.Now())
	if err != nil || next.Trial == nil {
		t.Fatalf("trial: %v", err)
	}
	_, ver, _ := firewall.Read(st)
	if _, err := firewall.Write(st, next, ver); err != nil {
		t.Fatal(err)
	}
	// The break-glass, with no engine running.
	run("disable", "--scope", "ui")
	doc, _, _ = firewall.Read(st)
	ui := doc.Scopes["ui"]
	if doc.Trial != nil || ui.ModeOf() != firewall.Off || ui.TLSMin != "" || ui.Disabled == nil || ui.Disabled.Via != "cli" || doc.Scopes["all"].ModeOf() != firewall.Enforce {
		t.Fatalf("disable: %+v", doc)
	}
	// An engine that reads the store now lets the outside in on ui.
	g := firewall.New(firewall.Options{State: st, Logger: slog.New(slog.DiscardHandler)})
	g.Load(context.Background())
	if v := g.Evaluate("ui", netip.MustParseAddr("198.51.100.7")); v.Action != firewall.Allow {
		t.Errorf("after disable: %+v", v)
	}
	run("disable")
	doc, _, _ = firewall.Read(st)
	for name, s := range doc.Scopes {
		if s.ModeOf() != firewall.Off {
			t.Errorf("%s still %s", name, s.Mode)
		}
	}
	// Audited as the host's.
	raw, err := os.ReadFile(auth.AuditPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"event":"firewall.disable"`); n != 2 || !strings.Contains(string(raw), `"via":"cli"`) {
		t.Errorf("audit: %d\n%s", n, raw)
	}
	run("show")
	run("check", "198.51.100.7")
	run("peers")
	if _, err := os.Stat(filepath.Join(dir, firewall.Doc)); err != nil {
		t.Errorf("the document is not in the data directory: %v", err)
	}
}

// TestFirewallDisableInvalid: a document edited by hand into one nobody
// can read is replaced with no rules by the break-glass, and kept.
func TestFirewallDisableInvalid(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOGLINE_STORE", "files")
	broken := []byte(`{"version": 3, "scopes": {"ui": {"mode": "enforce", "allow": [{"match": "10.0.0.300"}]}}}`)
	if err := os.WriteFile(filepath.Join(dir, firewall.Doc), broken, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := firewallCmd([]string{"disable", "--data", dir}); err != nil {
		t.Fatal(err)
	}
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	doc, _, err := firewall.Read(st)
	if err != nil || len(doc.Scopes) != 0 {
		t.Errorf("after disable: %v %+v", err, doc)
	}
	if kept, _, err := st.Read(firewall.InvalidCopy); err != nil || string(kept) != string(broken) {
		t.Errorf("kept: %v %s", err, kept)
	}
}

// TestFirewallEnvOff: LOGLINE_FIREWALL=off on a node counts what the
// rules would refuse and refuses nothing, with the default TLS minimum
// and no connection limit, whatever the store says.
func TestFirewallEnvOff(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := firewall.Update(st, "test", time.Now, func(s map[string]firewall.Scope) error {
		s["ui"] = firewall.Scope{Mode: firewall.Enforce, TLSMin: "1.3", Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}}
		s["input:hec"] = firewall.Scope{Mode: firewall.Enforce, MaxConnections: 5}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv(firewall.EnvVar, "off")
	g := firewall.New(firewall.Options{State: st, Logger: slog.New(slog.DiscardHandler), Off: strings.EqualFold(os.Getenv(firewall.EnvVar), "off")})
	g.Load(context.Background())
	if v := g.Check("ui", netip.MustParseAddr("203.0.113.7"), false); v.Action != firewall.WouldRefuse {
		t.Errorf("off: %+v", v)
	}
	if g.TLSMin("ui") != firewall.TLS12 || g.MaxConnections("input:hec") != 0 || !g.Status().Off {
		t.Errorf("off: tls %s, limit %d, status %+v", g.TLSMin("ui"), g.MaxConnections("input:hec"), g.Status())
	}
}

// TestFirewallVectorScopeCommand: the host's command refuses on a
// Vector input's scope what Vector cannot hold, and its break-glass on
// such a scope applies Vector's configuration at once.
func TestFirewallVectorScopeCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOGLINE_STORE", "files")
	t.Setenv("LOGLINE_ACTOR", "")
	s, err := ingest.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddInput(ingest.Input{ID: "edge", Type: ingest.InputTCP, Port: 5520, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	err = firewallCmd([]string{"allow", "input:edge", "vpn.example.com", "--data", dir})
	if err == nil || !strings.Contains(err.Error(), "DNS name") {
		t.Fatalf("a DNS name on a tcp input: %v", err)
	}
	if err := firewallCmd([]string{"allow", "input:edge", "10.0.0.0/8", "--enforce", "--data", dir}); err != nil {
		t.Fatal(err)
	}
	// A DNS name on an engine scope is still fine.
	if err := firewallCmd([]string{"allow", "ui", "vpn.example.com", "--data", dir}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in vector is a shell script")
	}
	bin := filepath.Join(t.TempDir(), "vector")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "vector-out")
	t.Setenv("LOGLINE_VECTOR_BINARY", bin)
	t.Setenv("LOGLINE_VECTOR_CONFIG", out)
	t.Setenv("LOGLINE_VECTOR_METRICS", "127.0.0.1:1")
	if err := vectorCmd([]string{"apply", "--data", dir}); err != nil {
		t.Fatal(err)
	}
	if y, _ := os.ReadFile(filepath.Join(out, "vector.yaml")); !strings.Contains(string(y), "permit_origin") {
		t.Fatalf("the apply did not take the rule:\n%s", y)
	}
	if err := firewallCmd([]string{"disable", "--scope", "input:edge", "--data", dir}); err != nil {
		t.Fatal(err)
	}
	if y, _ := os.ReadFile(filepath.Join(out, "vector.yaml")); strings.Contains(string(y), "permit_origin") {
		t.Fatalf("the break-glass did not reach Vector:\n%s", y)
	}
}
