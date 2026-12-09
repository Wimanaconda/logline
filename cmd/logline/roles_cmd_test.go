// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"slices"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
)

// TestRolesCapsAsBefore: --caps written for 1.5 with services.control
// gives backups and upgrades too; --exact-caps, or a list naming a new
// capability, is taken as written (D412-15).
func TestRolesCapsAsBefore(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOGLINE_STORE", "files")
	run := func(args ...string) {
		t.Helper()
		if err := rolesCmd(append(args, "--data", dir)); err != nil {
			t.Fatal(err)
		}
	}
	caps := func(name string) []auth.Capability {
		t.Helper()
		st, err := auth.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		d, err := st.RoleDef(auth.Role(name))
		if err != nil {
			t.Fatal(err)
		}
		return d.Capabilities
	}
	run("add", "ops", "--caps", "services.control,health.read", "--indexes", "*")
	if c := caps("ops"); !slices.Contains(c, auth.CapOperationsRun) || !slices.Contains(c, auth.CapUpgradesRun) {
		t.Fatalf("a 1.5 list: %v", c)
	}
	run("set", "ops", "--caps", "services.control", "--exact-caps")
	if c := caps("ops"); !slices.Equal(c, []auth.Capability{auth.CapServicesControl}) {
		t.Fatalf("exact: %v", c)
	}
	run("add", "bk", "--caps", "services.control,operations.run", "--indexes", "*")
	if c := caps("bk"); slices.Contains(c, auth.CapUpgradesRun) {
		t.Fatalf("a 1.6 list: %v", c)
	}
}
