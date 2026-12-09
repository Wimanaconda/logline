// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Accounts that sign in through SSO (OIDC or LDAP; the providers and the
// protocol work are in internal/sso). Such an account is made the first
// time its identity signs in, named after the provider's username claim
// or attribute, and found again by provider and subject. Its roles are
// whatever the group mapping (rbac.go) gives its directory groups at
// every sign-in, so a change in the directory or the mapping reaches the
// account the next time it signs in; it has no password here, and the
// local admin keeps working whatever the provider does.

// SSOIdentity is what a provider learned about who signed in.
type SSOIdentity struct {
	// Provider is the provider's id, Subject its stable id for the
	// account: the OIDC sub claim, the LDAP DN.
	Provider string
	Subject  string
	// Username is the name the account is known by at the provider; the
	// account's name here is made from it.
	Username    string
	DisplayName string
	Email       string
	// Groups are the directory groups, as the mapping sees them.
	Groups []string
}

// SSOResult says what a sign-in did to the account, for the audit log.
type SSOResult struct {
	Created     bool
	Roles       []Role
	RolesBefore []Role
	// Linked says the identity signed in to a local account through a
	// link, which keeps its own role.
	Linked bool
}

// SSOLink is an SSO identity a local account also signs in with.
type SSOLink struct {
	Provider string    `json:"provider"`
	Subject  string    `json:"subject"`
	Username string    `json:"username,omitempty"`
	LinkedAt time.Time `json:"linked_at"`
}

// Errors of linking.
var (
	ErrIdentityTaken = errors.New("this identity already signs in to another account; that account must be deleted, or the identity unlinked from it, first")
	ErrNotLocal      = errors.New("only a local account can link a provider; an SSO account already signs in through one")
	ErrLinked        = errors.New("the account already has an identity of this provider linked; unlink it first")
	ErrNoLink        = errors.New("the account has no identity of this provider linked")
)

// owner is the account an identity signs in to, as its own SSO account
// or through a link; nil when it has none. Callers hold s.mu.
func (s *Store) owner(provider, subject string) (*User, bool) {
	for i := range s.users {
		u := &s.users[i]
		if u.Provider == provider && u.Subject == subject {
			return u, false
		}
		for _, l := range u.Links {
			if l.Provider == provider && l.Subject == subject {
				return u, true
			}
		}
	}
	return nil, false
}

// LinkSSO attaches an identity to a local account, which then also signs
// in through the provider (D131-1). The caller has proved both: the
// account's session started the flow, and the identity signed in at the
// provider. Refused for an SSO account, for an identity that already
// reaches an account, and when the account has this provider linked.
func (s *Store) LinkSSO(name string, id SSOIdentity) (User, error) {
	if id.Provider == "" || id.Subject == "" {
		return User{}, ErrBadIdentity
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u := s.find(name)
	if u == nil {
		return User{}, ErrNotFound
	}
	if !u.Local() {
		return User{}, ErrNotLocal
	}
	if u.Disabled {
		return User{}, ErrDisabled
	}
	if other, _ := s.owner(id.Provider, id.Subject); other != nil {
		if other.Name == u.Name {
			return u.Public(), nil // linked already
		}
		return User{}, ErrIdentityTaken
	}
	for _, l := range u.Links {
		if l.Provider == id.Provider {
			return User{}, ErrLinked
		}
	}
	prev := slices.Clone(u.Links)
	u.Links = append(u.Links, SSOLink{Provider: id.Provider, Subject: id.Subject, Username: strings.ToLower(strings.TrimSpace(id.Username)), LinkedAt: s.Now()})
	if err := s.saveUsers(); err != nil {
		u.Links = prev
		return User{}, err
	}
	return u.Public(), nil
}

// UnlinkSSO removes an account's link to a provider.
func (s *Store) UnlinkSSO(name, provider string) (SSOLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	u := s.find(name)
	if u == nil {
		return SSOLink{}, ErrNotFound
	}
	for i, l := range u.Links {
		if l.Provider != provider {
			continue
		}
		prev := slices.Clone(u.Links)
		u.Links = slices.Delete(u.Links, i, i+1)
		if len(u.Links) == 0 {
			u.Links = nil
		}
		if err := s.saveUsers(); err != nil {
			u.Links = prev
			return SSOLink{}, err
		}
		return l, nil
	}
	return SSOLink{}, ErrNoLink
}

// Usernames from a directory may be e-mail addresses or hold a plus or
// an at sign; the local rule (nameRe) is kept for accounts made here.
var ssoNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,127}$`)

// ErrBadIdentity is an identity the store cannot make an account from.
var ErrBadIdentity = errors.New("the provider gave no usable username or subject")

// SignInSSO resolves an identity to its account, making the account at
// its first sign-in and bringing its roles, groups, display name and
// e-mail up to date after that. It refuses the sign-in when the group
// mapping maps none of the groups and denies unmapped accounts
// (ErrUnmapped), when the account is disabled (ErrDisabled), and when
// the username belongs to another account (ErrNameTaken): a local one,
// or one of another provider or another subject. An account keeps the
// name it was made with when the provider later reports another.
func (s *Store) SignInSSO(id SSOIdentity, ip string) (User, SSOResult, error) {
	name := strings.ToLower(strings.TrimSpace(id.Username))
	if id.Provider == "" || id.Subject == "" || !ssoNameRe.MatchString(name) {
		return User{}, SSOResult{}, ErrBadIdentity
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	// A local account linked to the identity signs in with its own role;
	// the group mapping does not apply to it (D131-2).
	if lu, linked := s.owner(id.Provider, id.Subject); linked {
		if lu.Disabled {
			return User{}, SSOResult{}, ErrDisabled
		}
		prev := lu.LastLogin
		lu.LastLogin = s.Now()
		if err := s.saveUsers(); err != nil {
			lu.LastLogin = prev
			return User{}, SSOResult{}, err
		}
		roles := slices.Clone(lu.Roles)
		if len(roles) == 0 {
			roles = []Role{lu.Role}
		}
		return lu.Public(), SSOResult{Roles: roles, Linked: true}, nil
	}
	roles, err := s.roles.SSO.MapGroups(id.Groups)
	if err != nil {
		return User{}, SSOResult{}, err
	}
	// A mapped role that no longer exists would give nothing; drop it
	// so Role names a real one, and refuse when none is left.
	roles = slices.DeleteFunc(roles, func(r Role) bool { _, ok := s.roleDef(r); return !ok })
	if len(roles) == 0 {
		return User{}, SSOResult{}, ErrUnmapped
	}
	now := s.Now()
	groups := slices.Clone(id.Groups)
	slices.Sort(groups)
	groups = slices.Compact(groups)
	u, _ := s.owner(id.Provider, id.Subject)
	if u == nil {
		if s.find(name) != nil {
			return User{}, SSOResult{}, ErrNameTaken
		}
		nu := User{Name: name, DisplayName: strings.TrimSpace(id.DisplayName), Email: strings.TrimSpace(id.Email), Role: roles[0], Roles: roles, Groups: groups,
			Provider: id.Provider, Subject: id.Subject, CreatedAt: now, UpdatedAt: now, LastLogin: now}
		s.users = append(s.users, nu)
		if err := s.saveUsers(); err != nil {
			s.users = s.users[:len(s.users)-1]
			return User{}, SSOResult{}, err
		}
		return nu.Public(), SSOResult{Created: true, Roles: roles}, nil
	}
	if u.Disabled {
		return User{}, SSOResult{}, ErrDisabled
	}
	prev := *u
	res := SSOResult{Roles: roles, RolesBefore: slices.Clone(u.Roles)}
	if !slices.Equal(u.Roles, roles) {
		u.Roles, u.Role = roles, roles[0]
		u.UpdatedAt = now
	}
	if d := strings.TrimSpace(id.DisplayName); d != "" {
		u.DisplayName = d
	}
	if e := strings.TrimSpace(id.Email); e != "" {
		u.Email = e
	}
	u.Groups = groups
	u.LastLogin = now
	if err := s.saveUsers(); err != nil {
		*u = prev
		return User{}, SSOResult{}, err
	}
	return u.Public(), res, nil
}

// SSOUser finds the account of an identity, its own or the local one it
// is linked to, without signing it in, for the provider test: nil when
// the identity has no account yet.
func (s *Store) SSOUser(provider, subject string) *User {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if u, _ := s.owner(provider, subject); u != nil {
		pub := u.Public()
		return &pub
	}
	return nil
}
