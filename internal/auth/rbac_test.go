// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBuiltinRolesNest(t *testing.T) {
	s := newStore(t)
	roles := s.Roles()
	var names []Role
	for _, d := range roles {
		names = append(names, d.Name)
		if !d.Builtin {
			t.Errorf("%s: not marked built-in", d.Name)
		}
	}
	if !slices.Equal(names, Roles) {
		t.Fatalf("roles %v, want %v", names, Roles)
	}
	// Each role holds everything the one below it holds.
	for i := 0; i+1 < len(roles); i++ {
		if !roles[i].Access().Covers(roles[i+1].Access()) {
			t.Errorf("%s does not cover %s", roles[i].Name, roles[i+1].Name)
		}
		if roles[i+1].Access().Covers(roles[i].Access()) {
			t.Errorf("%s covers %s", roles[i+1].Name, roles[i].Name)
		}
	}
	admin := roles[0]
	if len(admin.Capabilities) != len(Capabilities) || !AllIndexes(admin.Indexes) {
		t.Errorf("admin: %+v", admin)
	}
	// The other built-ins read every ordinary index and the metrics, not
	// the platform's logs or its audit trail.
	for _, d := range roles[1:] {
		if !slices.Equal(d.Indexes, []string{"*", "_metrics"}) {
			t.Errorf("%s indexes %v, want every ordinary index and _metrics", d.Name, d.Indexes)
		}
		if !IndexAllowed(d.Indexes, "_metrics") || IndexAllowed(d.Indexes, "_internal") || IndexAllowed(d.Indexes, "_audit") {
			t.Errorf("%s reaches the wrong platform indexes: %v", d.Name, d.Indexes)
		}
	}
}

// Accounts written before roles existed keep their role, and with no
// index list of their own they search their role's indexes.
func TestMigrationKeepsRoles(t *testing.T) {
	dir := t.TempDir()
	old := `[
  {"name": "root", "role": "admin", "created_at": "2026-10-01T00:00:00Z", "updated_at": "2026-10-01T00:00:00Z"},
  {"name": "ann", "role": "user", "created_at": "2026-10-01T00:00:00Z", "updated_at": "2026-10-01T00:00:00Z"},
  {"name": "bob", "role": "readonly", "created_at": "2026-10-01T00:00:00Z", "updated_at": "2026-10-01T00:00:00Z"}
]
`
	if err := os.WriteFile(filepath.Join(dir, "users.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]Role{"root": RoleAdmin, "ann": RoleUser, "bob": RoleReadOnly} {
		a, err := s.Access(name)
		if err != nil || a.Role != want || a.OwnIndexes {
			t.Errorf("%s: %+v %v", name, a, err)
		}
	}
	ann, _ := s.Access("ann")
	bob, _ := s.Access("bob")
	if !ann.Can(CapDashboardsWrite) || !ann.Can(CapTokensWrite) || ann.Can(CapUsersWrite) {
		t.Errorf("user: %v", ann.Capabilities)
	}
	if !bob.Can(CapSearch) || bob.Can(CapDashboardsWrite) {
		t.Errorf("readonly: %v", bob.Capabilities)
	}
	if IndexAllowed(bob.Indexes, "_audit") || !IndexAllowed(bob.Indexes, "web") || !IndexAllowed(bob.Indexes, "_metrics") {
		t.Errorf("readonly indexes: %v", bob.Indexes)
	}
}

// A roles.json entry without an index list reads nothing, for a custom
// role and for a built-in whose stored change left the key out: a missing
// list is never every index. The list is [] in JSON, not null, so the
// Roles page can join it.
func TestRoleWithoutIndexListReadsNothing(t *testing.T) {
	dir := t.TempDir()
	stored := `{"roles": [
  {"name": "blind", "capabilities": ["search"]},
  {"name": "user", "description": "edited by hand"}
]}
`
	if err := os.WriteFile(filepath.Join(dir, "roles.json"), []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []Role{"blind", RoleUser} {
		d, err := s.RoleDef(role)
		if err != nil {
			t.Fatal(err)
		}
		if d.Indexes == nil || len(d.Indexes) != 0 || d.Capabilities == nil {
			t.Errorf("%s: %+v", role, d)
		}
		b, _ := json.Marshal(d)
		if !strings.Contains(string(b), `"indexes":[]`) {
			t.Errorf("%s JSON: %s", role, b)
		}
		if _, err := s.CreateUser("u-"+string(role), "", role, "a-long-enough-password", false); err != nil {
			t.Fatal(err)
		}
		a, _ := s.Access("u-" + string(role))
		if a.Indexes == nil || IndexAllowed(a.Indexes, "web") || IndexAllowed(a.Indexes, "_audit") || AllIndexes(a.Indexes) {
			t.Errorf("%s access: %+v", role, a)
		}
	}
	if !AllIndexes(EveryIndex()) {
		t.Errorf("EveryIndex %v does not reach every index", EveryIndex())
	}
}

func TestIndexAllowed(t *testing.T) {
	cases := []struct {
		patterns []string
		index    string
		want     bool
	}{
		{[]string{"*"}, "web", true},
		{[]string{"*"}, "_internal", false},
		{[]string{"_*"}, "_internal", true},
		{[]string{"_*"}, "web", false},
		{[]string{"web"}, "web", true},
		{[]string{"web"}, "web2", false},
		{[]string{"web*"}, "web2", true},
		{[]string{"*-prod"}, "app-prod", true},
		{[]string{"*-prod"}, "_x-prod", false},
		{[]string{"a*b*c"}, "axxbyyc", true},
		{[]string{"a*b*c"}, "axxcyyb", false},
		{[]string{"_audit"}, "_audit", true},
		{[]string{"_audit"}, "_internal", false},
		// The built-ins' list: _metrics exactly, nothing else under _.
		{[]string{"*", "_metrics"}, "_metrics", true},
		{[]string{"*", "_metrics"}, "_audit", false},
		{[]string{"*", "_metrics"}, "_internal", false},
		{[]string{"_metrics"}, "_metrics2", false},
		{[]string{}, "web", false},
		{nil, "web", false},
		{[]string{"web"}, "WEB", true},
	}
	for _, c := range cases {
		if got := IndexAllowed(c.patterns, c.index); got != c.want {
			t.Errorf("IndexAllowed(%v, %q) = %v, want %v", c.patterns, c.index, got, c.want)
		}
	}
}

func TestCovers(t *testing.T) {
	a := func(caps []Capability, idx ...string) Access { return Access{Capabilities: caps, Indexes: idx} }
	search := []Capability{CapSearch}
	both := []Capability{CapSearch, CapDashboardsRead}
	cases := []struct {
		name string
		x, y Access
		want bool
	}{
		{"same", a(search, "web"), a(search, "web"), true},
		{"more capabilities", a(both, "web"), a(search, "web"), true},
		{"fewer capabilities", a(search, "web"), a(both, "web"), false},
		{"star covers names", a(search, "*"), a(search, "web", "app*"), true},
		{"star does not cover internal", a(search, "*"), a(search, "_audit"), false},
		{"internal star", a(search, "*", "_*"), a(search, "_audit", "web"), true},
		{"a name does not cover a glob", a(search, "web"), a(search, "web*"), false},
		{"nothing covers nothing", a(nil), a(nil), true},
		{"tokens.write is not compared", a(search, "web"), a([]Capability{CapSearch, CapTokensWrite}, "web"), true},
	}
	for _, c := range cases {
		if got := c.x.Covers(c.y); got != c.want {
			t.Errorf("%s: Covers = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCustomRoles(t *testing.T) {
	s := newStore(t)
	d, err := s.CreateRole(RoleDef{Name: "Analyst", Capabilities: []Capability{CapSearch, CapDashboardsRead, CapSearch}, Indexes: []string{"Web", "app-*"}}, "root")
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "analyst" || !slices.Equal(d.Indexes, []string{"app-*", "web"}) || len(d.Capabilities) != 2 {
		t.Errorf("normalized: %+v", d)
	}
	if _, err := s.CreateRole(RoleDef{Name: "analyst"}, "root"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := s.CreateRole(RoleDef{Name: "user"}, "root"); !errors.Is(err, ErrExists) {
		t.Errorf("built-in name: %v", err)
	}
	if _, err := s.CreateRole(RoleDef{Name: "x", Capabilities: []Capability{"root.everything"}}, "root"); err == nil {
		t.Error("unknown capability accepted")
	}
	if _, err := s.CreateRole(RoleDef{Name: "x", Indexes: []string{"web;drop"}}, "root"); err == nil {
		t.Error("bad index pattern accepted")
	}
	if _, err := s.CreateUser("ann", "", "analyst", "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	a, _ := s.Access("ann")
	if !a.Can(CapSearch) || a.Can(CapTokensWrite) || !IndexAllowed(a.Indexes, "app-prod") || IndexAllowed(a.Indexes, "os") {
		t.Errorf("analyst access: %+v", a)
	}
	// A change applies to the account at once.
	caps := []Capability{CapSearch}
	idx := []string{"os"}
	if _, err := s.UpdateRole("analyst", RoleUpdate{Capabilities: &caps, Indexes: &idx}, "root"); err != nil {
		t.Fatal(err)
	}
	a, _ = s.Access("ann")
	if a.Can(CapDashboardsRead) || !slices.Equal(a.Indexes, []string{"os"}) {
		t.Errorf("after update: %+v", a)
	}
	if err := s.DeleteRole("analyst"); !errors.Is(err, ErrRoleInUse) {
		t.Errorf("delete in use: %v", err)
	}
	if err := s.DeleteUser("ann"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRole("analyst"); err != nil {
		t.Errorf("delete: %v", err)
	}
	if s.RoleExists("analyst") {
		t.Error("still there")
	}
}

func TestBuiltinRoleChanges(t *testing.T) {
	s := newStore(t)
	idx := []string{"web"}
	caps := []Capability{CapSearch}
	if _, err := s.UpdateRole(RoleAdmin, RoleUpdate{Indexes: &idx}, "root"); !errors.Is(err, ErrBuiltinRole) {
		t.Errorf("admin change: %v", err)
	}
	if _, err := s.UpdateRole(RoleUser, RoleUpdate{Capabilities: &caps}, "root"); !errors.Is(err, ErrBuiltinRole) {
		t.Errorf("user capabilities: %v", err)
	}
	if err := s.DeleteRole(RoleReadOnly); err == nil {
		t.Error("built-in deleted")
	}
	d, err := s.UpdateRole(RoleUser, RoleUpdate{Indexes: &idx}, "root")
	if err != nil || !slices.Equal(d.Indexes, idx) || !d.Builtin {
		t.Fatalf("user indexes: %+v %v", d, err)
	}
	// The stored change keeps only the index list: the capabilities still
	// come from the code after a reopen.
	s2, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := s2.RoleDef(RoleUser)
	if !slices.Equal(d2.Indexes, idx) || !slices.Equal(d2.Capabilities, userCaps) {
		t.Errorf("reopened: %+v", d2)
	}
}

func TestUserIndexes(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateUser("ann", "", RoleUser, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	u, err := s.SetUserIndexes("ann", []string{"web", "WEB", "os"})
	if err != nil || !slices.Equal(u.Indexes, []string{"os", "web"}) {
		t.Fatalf("set: %+v %v", u, err)
	}
	a, _ := s.Access("ann")
	if !a.OwnIndexes || !slices.Equal(a.Indexes, []string{"os", "web"}) {
		t.Errorf("own: %+v", a)
	}
	// An empty list is no index at all, and it survives a reopen.
	if _, err := s.SetUserIndexes("ann", []string{}); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(s.dir)
	a, _ = s2.Access("ann")
	if !a.OwnIndexes || len(a.Indexes) != 0 || a.Indexes == nil {
		t.Errorf("empty: %+v", a)
	}
	if _, err := s2.SetUserIndexes("ann", nil); err != nil {
		t.Fatal(err)
	}
	a, _ = s2.Access("ann")
	if a.OwnIndexes || !slices.Equal(a.Indexes, []string{"*", "_metrics"}) {
		t.Errorf("back to the role's: %+v", a)
	}
}

// roles.json written by the CLI reaches a running store, as users.json does.
func TestRolesRefresh(t *testing.T) {
	s := newStore(t)
	other, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.CreateRole(RoleDef{Name: "ops", Capabilities: []Capability{CapSearch}, Indexes: []string{"os"}}, "cli"); err != nil {
		t.Fatal(err)
	}
	// The stamp is size and mtime; make sure a coarse clock still differs.
	future := time.Now().Add(time.Second)
	_ = os.Chtimes(filepath.Join(s.dir, "roles.json"), future, future)
	if !s.RoleExists("ops") {
		t.Error("role written elsewhere not seen")
	}
}

func TestSSOMapping(t *testing.T) {
	s := newStore(t)
	if _, err := s.SetSSO(SSOMapping{Groups: map[string][]Role{"Ops": {"nope"}}}, "root"); err == nil {
		t.Error("unknown role accepted")
	}
	m, err := s.SetSSO(SSOMapping{Groups: map[string][]Role{"Ops": {RolePower}, "Auditors": {RoleReadOnly, RoleReadOnly}, "Empty": nil}}, "root")
	if err != nil {
		t.Fatal(err)
	}
	if m.DefaultRole != RoleReadOnly || len(m.Groups) != 2 || len(m.Groups["Auditors"]) != 1 {
		t.Errorf("cleaned: %+v", m)
	}
	roles, err := m.MapGroups([]string{"ops", "auditors", "other"})
	if err != nil || !slices.Equal(roles, []Role{RolePower, RoleReadOnly}) {
		t.Errorf("mapped: %v %v", roles, err)
	}
	roles, err = m.MapGroups([]string{"other"})
	if err != nil || !slices.Equal(roles, []Role{RoleReadOnly}) {
		t.Errorf("default: %v %v", roles, err)
	}
	m.DenyUnmapped, m.DefaultRole = true, ""
	if _, err := m.MapGroups([]string{"other"}); !errors.Is(err, ErrUnmapped) {
		t.Errorf("deny unmapped: %v", err)
	}
	union := s.AccessOfRoles([]Role{RoleReadOnly, RolePower})
	if !union.Can(CapAlertsWrite) || !union.Can(CapSearch) || !slices.Equal(union.Indexes, []string{"*", "_metrics"}) {
		t.Errorf("union: %+v", union)
	}
	// A deleted role leaves the mapping.
	if _, err := s.CreateRole(RoleDef{Name: "temp", Capabilities: []Capability{CapSearch}}, "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSSO(SSOMapping{Groups: map[string][]Role{"T": {"temp"}, "Ops": {RolePower, "temp"}}}, "root"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRole("temp"); err != nil {
		t.Fatal(err)
	}
	got := s.SSO()
	if _, ok := got.Groups["T"]; ok || !slices.Equal(got.Groups["Ops"], []Role{RolePower}) {
		t.Errorf("after delete: %+v", got.Groups)
	}
}

// A role and an index list change together or not at all.
func TestUpdateAtomic(t *testing.T) {
	s := newStore(t)
	if _, err := s.CreateUser("ann", "", RoleUser, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	bad, idx := Role("nope"), []string{"web"}
	if _, err := s.Update("ann", UserUpdate{Role: &bad, Indexes: &idx}); err == nil {
		t.Fatal("unknown role accepted")
	}
	if u, _ := s.User("ann"); u.Role != RoleUser || u.Indexes != nil {
		t.Errorf("half applied: %+v", u)
	}
	power := RolePower
	u, err := s.Update("ann", UserUpdate{Role: &power, Indexes: &idx})
	if err != nil || u.Role != RolePower || !slices.Equal(u.Indexes, idx) {
		t.Errorf("both: %+v %v", u, err)
	}
}
