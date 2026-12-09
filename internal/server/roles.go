// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/Wimanaconda/logline/internal/auth"
)

// ---- roles and the SSO mapping ------------------------------------------------
// Nobody hands out more than they hold: a role an account creates, changes
// or assigns, and an index list it sets, must be covered by its own access
// (auth.Access.Covers), and it may only manage accounts whose access it
// covers. Admins cover everything, so for them none of this bites.

// forbidden answers 403 with kind forbidden.
func forbidden(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusForbidden, map[string]any{"error": msg, "kind": "forbidden"})
}

// manages reports whether the caller may manage the named account: its
// access must be covered by the caller's. It answers the request when not.
func (s *Server) manages(w http.ResponseWriter, p principal, name string) bool {
	target, err := s.cfg.Auth.Access(name)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return false
	}
	if !p.Access.Covers(target) {
		forbidden(w, "that account has access you do not hold")
		return false
	}
	return true
}

// grants reports whether the caller may give an account this role and
// index list (nil for the role's). It answers the request when not.
func (s *Server) grants(w http.ResponseWriter, p principal, role auth.Role, indexes []string) bool {
	a, err := s.cfg.Auth.AccessOf(role, indexes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	if !p.Access.Covers(a) {
		forbidden(w, "you can only grant capabilities and indexes you hold yourself")
		return false
	}
	return true
}

func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request) {
	roles := s.cfg.Auth.Roles()
	counts := map[auth.Role]int{}
	for _, u := range s.cfg.Auth.Users() {
		if len(u.Roles) == 0 {
			counts[u.Role]++
			continue
		}
		for _, r := range u.Roles {
			counts[r]++
		}
	}
	type roleView struct {
		auth.RoleDef
		Accounts int `json:"accounts"`
	}
	out := make([]roleView, len(roles))
	for i, d := range roles {
		out[i] = roleView{RoleDef: d, Accounts: counts[d.Name]}
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": out, "capabilities": auth.Capabilities})
}

// expandCaps reads a capability list a client wrote for 1.5
// (auth.ExpandServicesControl, D412-15) unless the request says exact:
// it adds the capabilities split from services.control that the caller
// holds, and answers the deprecation note (empty when nothing was read
// that way), logged for the operator as well.
func (s *Server) expandCaps(r *http.Request, p principal, list []auth.Capability, exact bool) ([]auth.Capability, string) {
	if exact {
		return list, ""
	}
	out, added := auth.ExpandServicesControl(list)
	if len(added) == 0 {
		return list, ""
	}
	var kept, left []auth.Capability
	for _, c := range added {
		if p.can(c) {
			kept = append(kept, c)
		} else {
			left = append(left, c)
			out = slices.DeleteFunc(out, func(x auth.Capability) bool { return x == c })
		}
	}
	note := auth.ServicesControlNote(kept, left)
	s.cfg.Logger.Warn("auth: a capability list named services.control as before 1.6.0; the reading is deprecated", "user", p.User.Name, "path", r.URL.Path, "added", fmt.Sprint(kept))
	return out, note
}

// withNote adds a deprecation note to an answer.
func withNote(out map[string]any, note string) map[string]any {
	if note != "" {
		out["deprecation"] = note
	}
	return out
}

func (s *Server) handleCreateRole(w http.ResponseWriter, r *http.Request) {
	var req struct {
		auth.RoleDef
		// Exact takes the capability list as written (D412-15).
		Exact bool `json:"exact_capabilities"`
	}
	if !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	var note string
	req.Capabilities, note = s.expandCaps(r, p, req.Capabilities, req.Exact)
	if !p.Access.Covers(auth.Access{Capabilities: req.Capabilities, Indexes: req.Indexes}) {
		forbidden(w, "you can only grant capabilities and indexes you hold yourself")
		return
	}
	d, err := s.cfg.Auth.CreateRole(req.RoleDef, p.User.Name)
	details := map[string]any{"capabilities": req.Capabilities, "indexes": req.Indexes, "search_limits": req.SearchLimits}
	if note != "" {
		details["deprecation"] = note
	}
	s.audit(r, "role.create", string(req.Name), err, details)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, withNote(map[string]any{"role": d}, note))
}

func (s *Server) handleUpdateRole(w http.ResponseWriter, r *http.Request) {
	name := auth.Role(r.PathValue("name"))
	var req struct {
		Description  *string            `json:"description"`
		Capabilities *[]auth.Capability `json:"capabilities"`
		Indexes      *[]string          `json:"indexes"`
		SearchLimits *auth.SearchLimits `json:"search_limits"`
		// Exact takes the capability list as written (D412-15).
		Exact bool `json:"exact_capabilities"`
	}
	if !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	var note string
	if req.Capabilities != nil {
		caps, n := s.expandCaps(r, p, *req.Capabilities, req.Exact)
		req.Capabilities, note = &caps, n
	}
	cur, err := s.cfg.Auth.RoleDef(name)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	// Both what the role holds now and what it would hold must be the
	// caller's to give, or they could widen a role they cannot see all of.
	next := cur.Access()
	if req.Capabilities != nil {
		next.Capabilities = *req.Capabilities
	}
	if req.Indexes != nil {
		next.Indexes = *req.Indexes
	}
	if !p.Access.Covers(cur.Access()) || !p.Access.Covers(next) {
		forbidden(w, "you can only change roles within the access you hold yourself")
		return
	}
	d, err := s.cfg.Auth.UpdateRole(name, auth.RoleUpdate{Description: req.Description, Capabilities: req.Capabilities, Indexes: req.Indexes, SearchLimits: req.SearchLimits}, p.User.Name)
	details := map[string]any{"before": map[string]any{"capabilities": cur.Capabilities, "indexes": cur.Indexes, "search_limits": cur.SearchLimits}}
	if req.SearchLimits != nil {
		details["search_limits"] = *req.SearchLimits
	}
	if req.Capabilities != nil {
		details["capabilities"] = *req.Capabilities
	}
	if req.Indexes != nil {
		details["indexes"] = *req.Indexes
	}
	if note != "" {
		details["deprecation"] = note
	}
	s.audit(r, "role.update", string(name), err, details)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, withNote(map[string]any{"role": d}, note))
}

func (s *Server) handleDeleteRole(w http.ResponseWriter, r *http.Request) {
	name := auth.Role(r.PathValue("name"))
	p, _ := principalFrom(r.Context())
	if cur, err := s.cfg.Auth.RoleDef(name); err == nil && !p.Access.Covers(cur.Access()) {
		forbidden(w, "you can only change roles within the access you hold yourself")
		return
	}
	err := s.cfg.Auth.DeleteRole(name)
	s.audit(r, "role.delete", string(name), err, nil)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSSO(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"sso": s.cfg.Auth.SSO()})
}

func (s *Server) handleSetSSO(w http.ResponseWriter, r *http.Request) {
	var req auth.SSOMapping
	if !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	// Every role the mapping hands out is the caller's to give.
	roles := []auth.Role{}
	if req.DefaultRole != "" {
		roles = append(roles, req.DefaultRole)
	}
	for _, rs := range req.Groups {
		roles = append(roles, rs...)
	}
	for _, role := range roles {
		if !s.grants(w, p, role, nil) {
			return
		}
	}
	before := s.cfg.Auth.SSO()
	m, err := s.cfg.Auth.SetSSO(req, p.User.Name)
	s.audit(r, "sso.mapping.update", "", err, map[string]any{"groups": req.Groups, "default_role": req.DefaultRole, "deny_unmapped": req.DenyUnmapped,
		"before": map[string]any{"groups": before.Groups, "default_role": before.DefaultRole, "deny_unmapped": before.DenyUnmapped}})
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sso": m})
}

// indexesField reads the optional "indexes" of a user change: absent is
// no change, null goes back to the role's list, a list (even empty) is
// the account's own.
func indexesField(raw json.RawMessage) (set bool, list []string, err error) {
	if len(raw) == 0 {
		return false, nil, nil
	}
	if string(raw) == "null" {
		return true, nil, nil
	}
	list = []string{}
	if err := json.Unmarshal(raw, &list); err != nil {
		return false, nil, errors.New("indexes must be a list of index patterns or null")
	}
	return true, list, nil
}
