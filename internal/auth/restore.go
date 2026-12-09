// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The restore from the configuration history (docs/CONFIG-HISTORY.md):
// the history holds accounts without their password hashes and roles
// without the admin role, so a restore merges what it is given with what
// the store has.

// RestoreUsers replaces the accounts with wanted. An account that exists
// keeps its password hash, must-change flag, last login and creation
// time; one that does not comes back disabled with a generated password
// that is returned once, to be changed at first login; accounts not in
// wanted are removed with their sessions and API tokens. It is refused
// when it would leave no enabled local admin, or when a role does not
// exist.
func (s *Store) RestoreUsers(wanted []User) (passwords map[string]string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	now := s.Now()
	passwords = map[string]string{}
	next := make([]User, 0, len(wanted))
	seen := map[string]bool{}
	admins := 0
	for _, w := range wanted {
		w.Name = strings.ToLower(strings.TrimSpace(w.Name))
		if !nameRe.MatchString(w.Name) {
			return nil, fmt.Errorf("account %q: username must be 1-64 characters of a-z, 0-9, dot, underscore or dash", w.Name)
		}
		if seen[w.Name] {
			return nil, fmt.Errorf("account %q twice", w.Name)
		}
		seen[w.Name] = true
		if _, ok := s.roleDef(w.Role); !ok {
			return nil, fmt.Errorf("account %q: unknown role %q", w.Name, w.Role)
		}
		for _, r := range w.Roles {
			if _, ok := s.roleDef(r); !ok {
				return nil, fmt.Errorf("account %q: unknown role %q", w.Name, r)
			}
		}
		if w.Indexes, err = CleanIndexes(w.Indexes); err != nil {
			return nil, fmt.Errorf("account %q: %w", w.Name, err)
		}
		if cur := s.find(w.Name); cur != nil {
			w.PasswordHash, w.MustChange, w.LastLogin, w.CreatedAt = cur.PasswordHash, cur.MustChange, cur.LastLogin, cur.CreatedAt
		} else if w.Local() {
			pw, err := RandomPassword()
			if err != nil {
				return nil, err
			}
			if w.PasswordHash, err = HashPassword(pw); err != nil {
				return nil, err
			}
			passwords[w.Name] = pw
			w.MustChange, w.Disabled, w.CreatedAt = true, true, now
		} else {
			w.CreatedAt = now
		}
		w.UpdatedAt = now
		if w.Local() && w.Role == RoleAdmin && !w.Disabled {
			admins++
		}
		next = append(next, w)
	}
	if admins == 0 {
		return nil, errors.New("the restore would leave no enabled local admin account")
	}
	prevUsers, prevTokens := s.users, s.tokens
	for _, u := range prevUsers {
		if !seen[u.Name] {
			s.dropSessions(u.Name)
		}
	}
	s.users = next
	s.tokens = slices.DeleteFunc(slices.Clone(prevTokens), func(t Token) bool { return !seen[t.User] })
	if err := s.saveUsers(); err != nil {
		s.users, s.tokens = prevUsers, prevTokens
		return nil, err
	}
	if err := s.saveTokens(); err != nil {
		return nil, err
	}
	return passwords, nil
}

// RestoreRoles replaces the custom roles and the changes to built-in
// ones with defs: a built-in role keeps the code's capabilities and takes
// only its description and indexes (and is not stored when those are the
// defaults), the admin role is never changed, and every role an account
// in holders (the store's accounts when nil) or the SSO mapping names
// must exist afterwards. The mapping itself is left as it is.
func (s *Store) RestoreRoles(defs []RoleDef, holders []User, by string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refresh()
	if holders == nil {
		holders = s.users
	}
	defaults := map[Role]RoleDef{}
	for _, d := range builtinRoles() {
		defaults[d.Name] = d
	}
	now := s.Now()
	var stored []RoleDef
	names := map[Role]bool{RoleAdmin: true}
	for _, d := range defs {
		d.Name = Role(strings.ToLower(strings.TrimSpace(string(d.Name))))
		if names[d.Name] && d.Name != RoleAdmin {
			return fmt.Errorf("role %q twice", d.Name)
		}
		if d.Name == RoleAdmin {
			continue
		}
		idx, err := CleanIndexes(indexList(d.Indexes))
		if err != nil {
			return fmt.Errorf("role %q: %w", d.Name, err)
		}
		desc := strings.TrimSpace(d.Description)
		if def, ok := defaults[d.Name]; ok {
			names[d.Name] = true
			if desc == def.Description && slices.Equal(idx, def.Indexes) {
				continue // as shipped: nothing to store
			}
			stored = append(stored, RoleDef{Name: d.Name, Description: desc, Indexes: idx, UpdatedAt: now, UpdatedBy: by})
			continue
		}
		if !roleNameRe.MatchString(string(d.Name)) {
			return fmt.Errorf("role %q: the name must be 1-32 characters of a-z, 0-9, underscore or dash, starting with a letter", d.Name)
		}
		caps, err := cleanCaps(d.Capabilities)
		if err != nil {
			return fmt.Errorf("role %q: %w", d.Name, err)
		}
		names[d.Name] = true
		stored = append(stored, RoleDef{Name: d.Name, Description: desc, Capabilities: caps, Indexes: idx, UpdatedAt: now, UpdatedBy: by})
	}
	for _, def := range defaults {
		names[def.Name] = true
	}
	for _, u := range holders {
		if !names[u.Role] {
			return fmt.Errorf("account %q holds role %q, which the restore removes", u.Name, u.Role)
		}
		for _, r := range u.Roles {
			if !names[r] {
				return fmt.Errorf("account %q holds role %q, which the restore removes", u.Name, r)
			}
		}
	}
	if d := s.roles.SSO.DefaultRole; d != "" && !names[d] {
		return fmt.Errorf("the SSO default role %q would no longer exist", d)
	}
	for g, roles := range s.roles.SSO.Groups {
		for _, r := range roles {
			if !names[r] {
				return fmt.Errorf("SSO group %q maps to role %q, which the restore removes", g, r)
			}
		}
	}
	sort := func(a, b RoleDef) int { return strings.Compare(string(a.Name), string(b.Name)) }
	slices.SortFunc(stored, sort)
	prev := s.roles.Roles
	s.roles.Roles = stored
	if err := s.saveRoles(); err != nil {
		s.roles.Roles = prev
		return err
	}
	return nil
}
