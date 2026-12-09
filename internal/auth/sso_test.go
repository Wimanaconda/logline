// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"errors"
	"testing"
)

func ssoStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser("admin", "", RoleAdmin, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSSO(SSOMapping{Groups: map[string][]Role{"Logline Admins": {RoleAdmin}, "Analysts": {RolePower}, "Ops": {RoleUser}}, DefaultRole: RoleReadOnly}, "admin"); err != nil {
		t.Fatal(err)
	}
	return s
}

func jane(groups ...string) SSOIdentity {
	return SSOIdentity{Provider: "okta", Subject: "sub-1", Username: "Jane.Doe", DisplayName: "Jane Doe", Email: "jane@example.com", Groups: groups}
}

func TestSignInSSOMakesAndUpdatesTheAccount(t *testing.T) {
	s := ssoStore(t)
	u, res, err := s.SignInSSO(jane("Analysts", "Ops", "Everyone"), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Created || u.Name != "jane.doe" || u.Provider != "okta" || u.Subject != "sub-1" || u.Role != RolePower || len(u.Roles) != 2 || u.Roles[1] != RoleUser || u.Local() {
		t.Fatalf("created: %+v %+v", u, res)
	}
	if len(u.Groups) != 3 || u.Groups[0] != "Analysts" || u.Email != "jane@example.com" || u.PasswordHash != "" {
		t.Errorf("account: %+v", u)
	}
	// Access is the union of the mapped roles.
	a, err := s.Access("jane.doe")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Can(CapAlertsWrite) || !a.Can(CapTokensWrite) || a.Can(CapUsersWrite) || a.Role != RolePower {
		t.Errorf("access: %+v", a)
	}

	// The next sign-in finds the account by subject, even under a new
	// username, keeps the name and follows the groups.
	id := jane("Logline Admins")
	id.Username = "jane.doe@example.com"
	id.DisplayName = ""
	u, res, err = s.SignInSSO(id, "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if res.Created || u.Name != "jane.doe" || u.DisplayName != "Jane Doe" || u.Role != RoleAdmin || len(u.Roles) != 1 || len(res.RolesBefore) != 2 {
		t.Errorf("updated: %+v %+v", u, res)
	}
	if s.Count() != 2 {
		t.Errorf("%d accounts", s.Count())
	}
	if got := s.SSOUser("okta", "sub-1"); got == nil || got.Name != "jane.doe" {
		t.Errorf("SSOUser: %+v", got)
	}
	if s.SSOUser("okta", "nobody") != nil {
		t.Error("SSOUser found nobody")
	}
}

func TestSignInSSORefusals(t *testing.T) {
	s := ssoStore(t)
	// A username that belongs to a local account.
	id := jane()
	id.Username = "admin"
	if _, _, err := s.SignInSSO(id, ""); !errors.Is(err, ErrNameTaken) {
		t.Errorf("local name: %v", err)
	}
	// Or to another subject of the same provider.
	if _, _, err := s.SignInSSO(jane(), ""); err != nil {
		t.Fatal(err)
	}
	other := jane()
	other.Subject = "sub-2"
	if _, _, err := s.SignInSSO(other, ""); !errors.Is(err, ErrNameTaken) {
		t.Errorf("same name, other subject: %v", err)
	}
	// Or to another provider.
	other = jane()
	other.Provider = "ad"
	if _, _, err := s.SignInSSO(other, ""); !errors.Is(err, ErrNameTaken) {
		t.Errorf("same name, other provider: %v", err)
	}
	// Unusable identities.
	for _, bad := range []SSOIdentity{{Provider: "okta", Subject: "x"}, {Provider: "okta", Username: "jane"}, {Subject: "x", Username: "jane"}, {Provider: "okta", Subject: "x", Username: "has space"}} {
		if _, _, err := s.SignInSSO(bad, ""); !errors.Is(err, ErrBadIdentity) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	// Deny unmapped.
	if _, err := s.SetSSO(SSOMapping{Groups: map[string][]Role{"Analysts": {RolePower}}, DenyUnmapped: true}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignInSSO(jane("Everyone"), ""); !errors.Is(err, ErrUnmapped) {
		t.Errorf("deny unmapped: %v", err)
	}
	// Disabled.
	f := false
	tr := true
	if _, err := s.Update("jane.doe", UserUpdate{Disabled: &tr}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignInSSO(jane("Analysts"), ""); !errors.Is(err, ErrDisabled) {
		t.Errorf("disabled: %v", err)
	}
	if _, err := s.Update("jane.doe", UserUpdate{Disabled: &f}); err != nil {
		t.Fatal(err)
	}
	// A mapped role that was deleted gives nothing; with none left the
	// sign-in is refused.
	if _, err := s.CreateRole(RoleDef{Name: "temp", Capabilities: []Capability{CapSearch}, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSSO(SSOMapping{Groups: map[string][]Role{"Analysts": {"temp"}}, DenyUnmapped: true}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRole("temp"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignInSSO(jane("Analysts"), ""); !errors.Is(err, ErrUnmapped) {
		t.Errorf("deleted role: %v", err)
	}
}

func TestSSOAccountsHaveNoPasswordAndNoLocalRole(t *testing.T) {
	s := ssoStore(t)
	if _, _, err := s.SignInSSO(jane("Logline Admins"), ""); err != nil {
		t.Fatal(err)
	}
	// No password works, and the failure counts like a wrong one.
	if _, err := s.Authenticate("jane.doe", "", "1.2.3.4"); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("empty password: %v", err)
	}
	if _, err := s.Authenticate("jane.doe", "this-password-is-never-accepted", "1.2.3.4"); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("dummy password: %v", err)
	}
	if s.LockedUntil("jane.doe", "1.2.3.4").IsZero() == false && s.MaxFailures > 2 {
		t.Error("locked too early")
	}
	if err := s.SetPassword("jane.doe", "a-long-enough-password", false); !errors.Is(err, ErrSSOAccount) {
		t.Errorf("SetPassword: %v", err)
	}
	r := RoleUser
	if _, err := s.Update("jane.doe", UserUpdate{Role: &r}); !errors.Is(err, ErrSSOAccount) {
		t.Errorf("Update role: %v", err)
	}
	// An own index list and a display name are fine.
	name := "J. Doe"
	idx := []string{"web"}
	u, err := s.Update("jane.doe", UserUpdate{DisplayName: &name, Indexes: &idx})
	if err != nil || u.DisplayName != "J. Doe" || len(u.Indexes) != 1 {
		t.Errorf("Update others: %v %+v", err, u)
	}
	a, _ := s.Access("jane.doe")
	if !a.OwnIndexes || a.Indexes[0] != "web" || !a.Can(CapUsersWrite) {
		t.Errorf("access with own indexes: %+v", a)
	}
	// An SSO admin does not keep the last local admin from being the
	// last: deleting or demoting the local one is still refused.
	if err := s.DeleteUser("admin"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("delete last local admin with an SSO admin present: %v", err)
	}
	// A role an SSO account holds cannot be deleted.
	if _, err := s.CreateRole(RoleDef{Name: "temp", Capabilities: []Capability{CapSearch}, Indexes: []string{"*"}}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSSO(SSOMapping{Groups: map[string][]Role{"Logline Admins": {RoleAdmin, "temp"}}}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignInSSO(jane("Logline Admins"), ""); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRole("temp"); !errors.Is(err, ErrRoleInUse) {
		t.Errorf("delete a held role: %v", err)
	}
}

func TestLockoutHelpers(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.MaxFailures = 2
	if err := s.CheckLockout("jdoe", "1.1.1.1"); err != nil {
		t.Fatal(err)
	}
	s.RecordFailure("JDoe", "1.1.1.1")
	s.RecordFailure("jdoe", "1.1.1.1")
	if err := s.CheckLockout("jdoe", "2.2.2.2"); !errors.Is(err, ErrLocked) {
		t.Errorf("username lock: %v", err)
	}
	if err := s.CheckLockout("other", "1.1.1.1"); !errors.Is(err, ErrLocked) {
		t.Errorf("address lock: %v", err)
	}
	if err := s.CheckLockout("other", "3.3.3.3"); err != nil {
		t.Errorf("unrelated: %v", err)
	}
}

// TestLinkSSO: what a link may and may not attach, and that a linked
// sign-in keeps the account's own role without the mapping (D131-1, -2).
func TestLinkSSO(t *testing.T) {
	s := ssoStore(t)
	if _, err := s.CreateUser("pat", "", RoleUser, "a-long-enough-password", false); err != nil {
		t.Fatal(err)
	}
	// A JIT account of another identity cannot link.
	if _, _, err := s.SignInSSO(SSOIdentity{Provider: "okta", Subject: "sub-9", Username: "sam", Groups: []string{"Ops"}}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkSSO("sam", jane()); !errors.Is(err, ErrNotLocal) {
		t.Errorf("an SSO account linked: %v", err)
	}
	if _, err := s.LinkSSO("nobody", jane()); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing account: %v", err)
	}
	// sam's own identity cannot be linked to pat.
	if _, err := s.LinkSSO("pat", SSOIdentity{Provider: "okta", Subject: "sub-9"}); !errors.Is(err, ErrIdentityTaken) {
		t.Errorf("another account's identity: %v", err)
	}
	u, err := s.LinkSSO("pat", jane())
	if err != nil || len(u.Links) != 1 || u.Links[0].Username != "jane.doe" {
		t.Fatalf("link: %+v %v", u, err)
	}
	if _, err := s.LinkSSO("pat", jane()); err != nil {
		t.Errorf("linking the same identity again: %v", err)
	}
	if _, err := s.LinkSSO("pat", SSOIdentity{Provider: "okta", Subject: "sub-2"}); !errors.Is(err, ErrLinked) {
		t.Errorf("a second identity of the provider: %v", err)
	}
	// A linked sign-in needs no mapped group and keeps pat's role.
	got, res, err := s.SignInSSO(jane("Unmapped"), "")
	if err != nil || got.Name != "pat" || !res.Linked || len(res.Roles) != 1 || res.Roles[0] != RoleUser || got.Role != RoleUser {
		t.Fatalf("linked sign-in: %+v %+v %v", got, res, err)
	}
	if got.Provider != "" || got.Groups != nil {
		t.Errorf("the account became an SSO account: %+v", got)
	}
	// Disabled, the link signs in no more.
	off := true
	if _, err := s.UpdateUser("pat", nil, nil, &off); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignInSSO(jane(), ""); !errors.Is(err, ErrDisabled) {
		t.Errorf("disabled: %v", err)
	}
	if _, err := s.UnlinkSSO("pat", "okta"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnlinkSSO("pat", "okta"); !errors.Is(err, ErrNoLink) {
		t.Errorf("unlink twice: %v", err)
	}
	if u, _ := s.User("pat"); u.Links != nil {
		t.Errorf("links after unlinking: %+v", u.Links)
	}
}

// TestEndSSOSessions: a provider's logout ends the sessions of that
// NameID, of every session index or of the ones named, and no others.
func TestEndSSOSessions(t *testing.T) {
	s := ssoStore(t)
	mk := func(user, provider, nameID, idx string) string {
		var sso *SessionSSO
		if provider != "" {
			sso = &SessionSSO{Provider: provider, NameID: nameID, SessionIndex: idx}
		}
		secret, err := s.CreateSessionSSO(user, "", "", sso)
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	a1 := mk("admin", "saml", "jane@x", "s1")
	a2 := mk("admin", "saml", "jane@x", "s2")
	b := mk("admin", "saml", "sam@x", "s3")
	other := mk("admin", "okta", "jane@x", "s1")
	local := mk("admin", "", "", "")
	if n := s.EndSSOSessions("saml", "jane@x", []string{"s1"}); n != 1 {
		t.Errorf("by session index: %d ended", n)
	}
	alive := func(secret string) bool { _, err := s.Session(secret); return err == nil }
	if alive(a1) || !alive(a2) || !alive(b) || !alive(other) || !alive(local) {
		t.Errorf("after one index: a1 %v a2 %v b %v other %v local %v", alive(a1), alive(a2), alive(b), alive(other), alive(local))
	}
	if n := s.EndSSOSessions("saml", "jane@x", nil); n != 1 || alive(a2) || !alive(b) {
		t.Errorf("every index: %d ended, a2 %v", n, alive(a2))
	}
	if got := s.EndSession(b); got == nil || got.SSO == nil || got.SSO.NameID != "sam@x" || alive(b) {
		t.Errorf("EndSession: %+v", got)
	}
	if s.EndSession(b) != nil {
		t.Error("an ended session ended again")
	}
}
