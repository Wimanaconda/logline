// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"strings"
	"testing"
)

func TestRoleSearchLimits(t *testing.T) {
	s := newStore(t)
	// Validation: negative or absurd values are refused; zeros are the default and store nothing.
	if _, err := s.CreateRole(RoleDef{Name: "x", Capabilities: []Capability{CapSearch}, Indexes: []string{"*"}, SearchLimits: &SearchLimits{Concurrent: -1}}, "root"); err == nil || !strings.Contains(err.Error(), "search_limits.concurrent") {
		t.Errorf("negative: %v", err)
	}
	if _, err := s.CreateRole(RoleDef{Name: "x", Capabilities: []Capability{CapSearch}, Indexes: []string{"*"}, SearchLimits: &SearchLimits{MaxEvents: 10000001}}, "root"); err == nil || !strings.Contains(err.Error(), "search_limits.max_events") {
		t.Errorf("too many: %v", err)
	}
	plain, err := s.CreateRole(RoleDef{Name: "plain", Capabilities: []Capability{CapSearch}, Indexes: []string{"*"}, SearchLimits: &SearchLimits{}}, "root")
	if err != nil || plain.SearchLimits != nil {
		t.Errorf("all-zero limits stored: %v %+v", err, plain.SearchLimits)
	}
	// A role with limits carries them, and an account with it gets them.
	analyst, err := s.CreateRole(RoleDef{Name: "analyst", Capabilities: []Capability{CapSearch}, Indexes: []string{"web"}, SearchLimits: &SearchLimits{Concurrent: 4, MaxEvents: 2000}}, "root")
	if err != nil || analyst.SearchLimits == nil || analyst.SearchLimits.Concurrent != 4 || analyst.SearchLimits.MaxEvents != 2000 || analyst.SearchLimits.Jobs != 0 {
		t.Fatalf("analyst: %v %+v", err, analyst.SearchLimits)
	}
	if _, err := s.CreateUser("dana", "", "analyst", "correct-horse-battery-staple", false); err != nil {
		t.Fatal(err)
	}
	a, err := s.Access("dana")
	if err != nil || a.SearchLimits != (SearchLimits{Concurrent: 4, MaxEvents: 2000}) {
		t.Errorf("dana's access: %v %+v", err, a.SearchLimits)
	}
	// Several roles: the most generous value of each.
	if _, err := s.CreateRole(RoleDef{Name: "bulk", Capabilities: []Capability{CapSearch}, Indexes: []string{"*"}, SearchLimits: &SearchLimits{Concurrent: 2, Jobs: 100, MaxEvents: 500}}, "root"); err != nil {
		t.Fatal(err)
	}
	if got := s.AccessOfRoles([]Role{"analyst", "bulk", "plain"}).SearchLimits; got != (SearchLimits{Concurrent: 4, Jobs: 100, MaxEvents: 2000}) {
		t.Errorf("union: %+v", got)
	}
	// An update replaces the set; an all-zero set clears it.
	d, err := s.UpdateRole("analyst", RoleUpdate{SearchLimits: &SearchLimits{Jobs: 5}}, "root")
	if err != nil || d.SearchLimits == nil || *d.SearchLimits != (SearchLimits{Jobs: 5}) {
		t.Errorf("replaced: %v %+v", err, d.SearchLimits)
	}
	if _, err := s.UpdateRole("analyst", RoleUpdate{SearchLimits: &SearchLimits{Concurrent: 1001}}, "root"); err == nil {
		t.Error("over the bound accepted on update")
	}
	d, err = s.UpdateRole("analyst", RoleUpdate{SearchLimits: &SearchLimits{}}, "root")
	if err != nil || d.SearchLimits != nil {
		t.Errorf("cleared: %v %+v", err, d.SearchLimits)
	}
	// A built-in role takes limits too, and keeps them across a reload,
	// while its capabilities still come from the code.
	if _, err := s.UpdateRole(RoleUser, RoleUpdate{SearchLimits: &SearchLimits{Concurrent: 3}}, "root"); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	u, err := s2.RoleDef(RoleUser)
	if err != nil || u.SearchLimits == nil || u.SearchLimits.Concurrent != 3 || !u.Builtin || len(u.Capabilities) == 0 {
		t.Errorf("built-in after reload: %v %+v builtin=%v caps=%d", err, u.SearchLimits, u.Builtin, len(u.Capabilities))
	}
	if _, err := s2.UpdateRole(RoleAdmin, RoleUpdate{SearchLimits: &SearchLimits{Concurrent: 1}}, "root"); err == nil {
		t.Error("the admin role took limits")
	}
}

// TestAccountSearchLimits: an account's own limits win over its roles',
// lower or higher, field by field; quotas take the most generous too,
// where a role without one means none (D135-4, 5).
func TestAccountSearchLimits(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateRole(RoleDef{Name: "metered", Capabilities: []Capability{CapSearch}, Indexes: []string{"*"}, SearchLimits: &SearchLimits{Concurrent: 2, SearchesPerHour: 60, RowsPerHour: 1e9}}, "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRole(RoleDef{Name: "heavy", Capabilities: []Capability{CapSearch}, Indexes: []string{"*"}, SearchLimits: &SearchLimits{SearchesPerHour: 600, RowsPerHour: 5e9}}, "root"); err != nil {
		t.Fatal(err)
	}
	if got := s.AccessOfRoles([]Role{"metered", "heavy"}).SearchLimits; got != (SearchLimits{Concurrent: 2, SearchesPerHour: 600, RowsPerHour: 5e9}) {
		t.Errorf("metered and heavy: %+v", got)
	}
	if got := s.AccessOfRoles([]Role{"metered", RoleUser}).SearchLimits; got.SearchesPerHour != 0 || got.RowsPerHour != 0 || got.Concurrent != 2 {
		t.Errorf("a role without quotas leaves none: %+v", got)
	}
	if got := s.AccessOfRoles([]Role{"metered"}).SearchLimits; got.SearchesPerHour != 60 {
		t.Errorf("one role: %+v", got)
	}
	if _, err := s.CreateUser("erin", "", "metered", "correct-horse-battery-staple", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update("erin", UserUpdate{SearchLimits: &SearchLimits{RowsPerHour: -1}}); err == nil {
		t.Error("a negative quota accepted")
	}
	u, err := s.Update("erin", UserUpdate{SearchLimits: &SearchLimits{Concurrent: 5, SearchesPerHour: 10}})
	if err != nil || u.SearchLimits == nil || u.SearchLimits.Concurrent != 5 {
		t.Fatalf("set: %v %+v", err, u.SearchLimits)
	}
	if a, _ := s.Access("erin"); a.SearchLimits != (SearchLimits{Concurrent: 5, SearchesPerHour: 10, RowsPerHour: 1e9}) {
		t.Errorf("erin's access: %+v", a.SearchLimits)
	}
	s2, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := s2.Access("erin"); a.SearchLimits.Concurrent != 5 {
		t.Errorf("after reload: %+v", a.SearchLimits)
	}
	if u, err := s2.Update("erin", UserUpdate{SearchLimits: &SearchLimits{}}); err != nil || u.SearchLimits != nil {
		t.Errorf("cleared: %v %+v", err, u.SearchLimits)
	}
	if a, _ := s2.Access("erin"); a.SearchLimits != (SearchLimits{Concurrent: 2, SearchesPerHour: 60, RowsPerHour: 1e9}) {
		t.Errorf("back to the role's: %+v", a.SearchLimits)
	}
}
