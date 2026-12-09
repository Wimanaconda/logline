// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestEgressAllowCommand: a first list from the shell starts in monitor;
// enforcing is the page's; removing under enforce is refused; off is the
// break-glass and keeps the entries.
func TestEgressAllowCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOGLINE_STORE", "files")
	t.Setenv("LOGLINE_ACTOR", "")
	run := func(args ...string) error {
		t.Helper()
		return egressCmd(append(args, "--data", dir))
	}
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	store := egress.OpenStore(st, nil)
	load := func() egress.Allow {
		t.Helper()
		s, _, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		return s.Allow
	}
	if err := run("allow", "add", "logline.cloud", "*.slack.com", "--note", "alerts"); err != nil {
		t.Fatal(err)
	}
	a := load()
	if a.Mode != egress.AllowMonitor || !reflect.DeepEqual(a.Hosts, []egress.AllowEntry{{Match: "logline.cloud", Note: "alerts"}, {Match: "*.slack.com", Note: "alerts"}}) {
		t.Fatalf("add: %+v", a)
	}
	if err := run("allow", "enforce"); err == nil || !strings.Contains(err.Error(), "Settings, Outbound and proxy") {
		t.Fatalf("enforce from the shell: %v", err)
	}
	if err := run("allow", "add", "https://bad.example/"); err == nil {
		t.Fatal("a bad entry was added")
	}
	if err := run("allow", "remove", "logline.cloud"); err != nil {
		t.Fatal(err)
	}
	if a := load(); len(a.Hosts) != 1 || a.Hosts[0].Match != "*.slack.com" {
		t.Fatalf("remove: %+v", a)
	}
	if err := run("allow", "remove", "nothere.example"); err == nil {
		t.Fatal("removed an entry that is not there")
	}
	// Under enforce (set as the page would), remove is refused and off
	// still works.
	s, v, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	enforced := egress.Allow{Mode: egress.AllowEnforce, Hosts: s.Allow.Hosts}
	if _, _, err := store.Set(egress.Change{Settings: s, Allow: &enforced, Version: v}, "test"); err != nil {
		t.Fatal(err)
	}
	if err := run("allow", "remove", "*.slack.com"); err == nil || !strings.Contains(err.Error(), "monitor first") {
		t.Fatalf("remove under enforce: %v", err)
	}
	if err := run("allow", "off"); err != nil {
		t.Fatal(err)
	}
	if a := load(); a.Mode != egress.AllowOff || len(a.Hosts) != 1 {
		t.Fatalf("off: %+v", a)
	}
}

// TestEgressPolicyCommand: the address policy from the shell; private
// allow is the way back from enforce, and other changes keep it.
func TestEgressPolicyCommand(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOGLINE_STORE", "files")
	t.Setenv("LOGLINE_ACTOR", "")
	run := func(args ...string) error {
		t.Helper()
		return egressCmd(append(args, "--data", dir))
	}
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	store := egress.OpenStore(st, nil)
	load := func() egress.Policy {
		t.Helper()
		s, _, err := store.Load()
		if err != nil {
			t.Fatal(err)
		}
		return s.Policy
	}
	if err := run("policy", "private", "enforce"); err != nil {
		t.Fatal(err)
	}
	if err := run("policy", "internal", "add", "chat.corp.example", "10.20.0.0/16", "--note", "chat"); err != nil {
		t.Fatal(err)
	}
	p := load()
	if p.PrivateMode() != egress.PrivateEnforce || len(p.Internal) != 2 || p.Internal[0].Note != "chat" {
		t.Fatalf("policy: %+v", p)
	}
	if err := run("policy", "private", "deny"); err == nil {
		t.Fatal("a bad mode was saved")
	}
	if err := run("mode", "off"); err != nil {
		t.Fatal(err)
	}
	if err := run("policy", "internal", "remove", "chat.corp.example"); err != nil {
		t.Fatal(err)
	}
	if err := run("policy", "internal", "remove", "nothere.example"); err == nil {
		t.Fatal("removed an entry that is not there")
	}
	if p := load(); p.PrivateMode() != egress.PrivateEnforce || len(p.Internal) != 1 || p.Internal[0].Match != "10.20.0.0/16" {
		t.Fatalf("after a mode change and a removal: %+v", p)
	}
	if err := run("policy", "private", "allow"); err != nil {
		t.Fatal(err)
	}
	if load().PrivateMode() != egress.PrivateAllow {
		t.Fatal("allow")
	}
	// An entry kept from before 1.6 (D416-15): reviewed drops the mark
	// and keeps the entry; a port goes with an address.
	if _, _, err := store.Migrate(egress.MigrationLoopbackKept, []egress.AllowEntry{{Match: "127.0.0.1:9000", Note: egress.KeptNote}}, "logline"); err != nil {
		t.Fatal(err)
	}
	if p := load(); len(p.Kept) != 1 {
		t.Fatalf("kept: %+v", p)
	}
	if err := run("policy", "internal", "reviewed"); err != nil {
		t.Fatal(err)
	}
	if p := load(); len(p.Kept) != 0 || len(p.Internal) != 2 || p.Internal[1].Match != "127.0.0.1:9000" {
		t.Fatalf("reviewed: %+v", p)
	}
	if err := run("policy", "internal", "add", "[::1]:8088"); err != nil {
		t.Fatal(err)
	}
	if p := load(); len(p.Internal) != 3 || p.Internal[2].Match != "[::1]:8088" {
		t.Fatalf("an address and a port: %+v", p)
	}
}
