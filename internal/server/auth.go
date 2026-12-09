// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
)

// Cookie and header names. Browser clients must send ClientHeader on
// state-changing requests; a cross-site page cannot add a custom header
// without a CORS preflight, which closes CSRF on top of SameSite=Strict.
const (
	SessionCookie = "logline_session"
	ClientHeader  = "X-Logline-Client"
)

// principal is who is making a request, and what they may do: Access is
// resolved from the account's current role on every request, so a role
// change reaches open sessions and tokens at once.
type principal struct {
	User   auth.User
	Via    string // "session" or "token"
	Token  auth.Token
	Access auth.Access
}

// can reports whether the principal holds a capability.
func (p principal) can(c auth.Capability) bool { return p.Access.Can(c) }

type principalKey struct{}

func principalFrom(ctx context.Context) (principal, bool) {
	p, ok := ctx.Value(principalKey{}).(principal)
	return p, ok
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// authenticate resolves the bearer token or the session cookie.
func (s *Server) authenticate(r *http.Request) (principal, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		if !strings.HasPrefix(h, "Bearer ") {
			return principal{}, auth.ErrNoSession
		}
		tok, u, err := s.cfg.Auth.TokenAuth(strings.TrimSpace(h[len("Bearer "):]))
		if errors.Is(err, auth.ErrDisabled) {
			return principal{User: u, Via: "token", Token: tok}, err // named for the audit of the refusal
		}
		if err != nil {
			return principal{}, err
		}
		p, err := s.withAccess(principal{User: u, Via: "token", Token: tok})
		if err != nil {
			return principal{}, err
		}
		// A token with its own index list reads that much of its owner's access.
		p.Access = tok.Narrow(p.Access)
		return p, nil
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return principal{}, auth.ErrNoSession
	}
	u, err := s.cfg.Auth.Session(c.Value)
	if err != nil {
		return principal{}, err
	}
	return s.withAccess(principal{User: u, Via: "session"})
}

func (s *Server) withAccess(p principal) (principal, error) {
	a, err := s.cfg.Auth.Access(p.User.Name)
	if err != nil {
		return principal{}, auth.ErrNoSession
	}
	p.Access = a
	return p, nil
}

// guard is what an endpoint asks of its caller: one of the capabilities
// in any (none means any signed-in account), whether a search-scoped token
// may call it, and whether it is open while a password change is pending.
type guard struct {
	any             []auth.Capability
	searchScope     bool
	allowMustChange bool
	// savedResults lets a token limited to one saved search call it
	// (D131-4); the handler checks it is that search.
	savedResults bool
}

func needs(caps ...auth.Capability) guard { return guard{any: caps} }

func (g guard) tokens() guard     { g.searchScope = true; return g }
func (g guard) mustChange() guard { g.allowMustChange = true; return g }
func (g guard) savedToken() guard { g.savedResults = true; return g }
func (g guard) allows(p principal) bool {
	if len(g.any) == 0 {
		return true
	}
	for _, c := range g.any {
		if p.can(c) {
			return true
		}
	}
	return false
}

// require wraps a handler with authentication and authorization.
func (s *Server) require(g guard, h http.HandlerFunc) *guarded {
	return &guarded{g: g, inner: h, h: func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			if errors.Is(err, auth.ErrDisabled) && p.User.Name != "" {
				s.auditRefusal(r, "auth.disabled", p.User.Name, p.Via, "a token of a disabled account")
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="logline"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "not signed in", "kind": "auth"})
			return
		}
		if p.Via == "session" && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(ClientHeader) == "" {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing " + ClientHeader + " header", "kind": "csrf"})
			return
		}
		if p.Via == "token" && p.Token.SavedSearch != "" && !g.savedResults {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "this token is limited to the results of the saved search " + p.Token.SavedSearch, "kind": "forbidden"})
			return
		}
		if p.Via == "token" && p.Token.Scope == "search" && !g.searchScope {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "this token is limited to search", "kind": "forbidden"})
			return
		}
		if !g.allows(p) {
			names := make([]string, len(g.any))
			for i, c := range g.any {
				names[i] = string(c)
			}
			msg := "requires the " + strings.Join(names, " or ") + " capability"
			s.auditRefusal(r, "auth.forbidden", p.User.Name, p.Via, msg)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": msg, "kind": "forbidden", "capability": names})
			return
		}
		if p.User.MustChange && !g.allowMustChange {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "password change required", "kind": "must_change_password"})
			return
		}
		if ri, ok := r.Context().Value(reqInfoKey{}).(*reqInfo); ok {
			ri.user, ri.via = p.User.Name, p.Via
		}
		if !s.withinBudget(w, r, p) {
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	}}
}

// actor is who an audit line is about: the request's principal, or the
// account a job runs as, with the request that submitted it.
type actor struct {
	user, via, ip, reqID string
	// system says the search is the platform's own (a built-in alert)
	// and reads every index.
	system bool
	// indexes is a token's own index list, cutting down the owner's
	// access when the search runs; nil leaves it whole.
	indexes []string
}

func actorOf(r *http.Request) actor {
	a := actor{ip: clientIP(r), reqID: RequestID(r.Context())}
	if p, ok := principalFrom(r.Context()); ok {
		a.user, a.via, a.indexes = p.User.Name, p.Via, p.Token.Indexes
	}
	return a
}

func (s *Server) audit(r *http.Request, event, target string, err error, details map[string]any) {
	s.auditAs(actorOf(r), event, target, err, details)
}

func (s *Server) auditAs(a actor, event, target string, err error, details map[string]any) {
	ev := auth.AuditEvent{Event: event, Actor: a.user, Via: a.via, IP: a.ip, Target: target, OK: err == nil, Details: details, RequestID: a.reqID}
	if err != nil {
		ev.Error = err.Error()
	}
	s.cfg.Audit.Log(ev)
	if err == nil {
		s.commitConfig(a, event, target, details)
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite set; Secure whenever the request came over TLS (s.secure)
		Name: SessionCookie, Value: value, Path: "/", HttpOnly: true, Secure: s.secure(r),
		SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeUpTo(w, r, v, 1<<20)
}

// decodeUpTo is decode with its own size limit, for the few bodies that
// carry data rather than settings.
func decodeUpTo(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad request body: "+err.Error())
		return false
	}
	return true
}

// ---- auth endpoints -------------------------------------------------------

// handleLogin is the username and password sign-in: against the local
// accounts, or, with a provider named, against that LDAP directory
// (sso.go).
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Provider string `json:"provider"`
	}
	if !decode(w, r, &req) {
		return
	}
	if r.Header.Get(ClientHeader) == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "missing " + ClientHeader + " header", "kind": "csrf"})
		return
	}
	if req.Provider != "" {
		s.ldapLogin(w, r, req.Provider, req.Username, req.Password)
		return
	}
	ip := clientIP(r)
	u, err := s.cfg.Auth.Authenticate(req.Username, req.Password, ip)
	s.cfg.Audit.Log(auth.AuditEvent{Event: "login", Actor: strings.ToLower(strings.TrimSpace(req.Username)), Via: "session", IP: ip, OK: err == nil, Error: errString(err)})
	if err != nil {
		if writeBusy(w, err) {
			return
		}
		status := http.StatusUnauthorized
		if errors.Is(err, auth.ErrLocked) {
			status = http.StatusTooManyRequests
			until := s.cfg.Auth.LockedUntil(req.Username, ip)
			w.Header().Set("Retry-After", until.UTC().Format(http.TimeFormat))
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "kind": "login"})
		return
	}
	s.finishLogin(w, r, u)
}

// busyRetry is the Retry-After of a 503 for a sign-in that found every
// hashing slot taken (auth.ErrBusy).
const busyRetry = "5"

// writeBusy answers a sign-in, a password change or an LDAP bind that
// waited for a hashing slot and got none: 503, kind busy, Retry-After.
// It reports whether err was that.
func writeBusy(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, auth.ErrBusy) {
		return false
	}
	w.Header().Set("Retry-After", busyRetry)
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "kind": "busy"})
	return true
}

// endPresentedSession ends the session the request's cookie names, if
// any: a sign-in or a link starts a fresh one, so a session id planted
// in a browser before it signs in is worth nothing after (fixation).
func (s *Server) endPresentedSession(r *http.Request) {
	if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
		s.cfg.Auth.EndSession(c.Value)
	}
}

// finishLogin starts the session of an account that just proved who it
// is and answers the sign-in request with the account and its access.
func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, u auth.User) {
	s.endPresentedSession(r)
	secret, err := s.cfg.Auth.CreateSession(u.Name, clientIP(r), r.UserAgent())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.setSessionCookie(w, r, secret, int(s.cfg.Auth.SessionTTL/time.Second))
	access, err := s.cfg.Auth.Access(u.Name)
	if err != nil {
		// The session is made; the UI gets the user without the access
		// list and asks again on its next load.
		s.cfg.Logger.Error("the user's access is unreadable after login", "request_id", RequestID(r.Context()), "user", u.Name, "err", err.Error())
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "access": access, "must_change_password": u.MustChange})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	var sess *auth.Session
	if c, err := r.Cookie(SessionCookie); err == nil {
		sess = s.cfg.Auth.EndSession(c.Value)
	}
	s.setSessionCookie(w, r, "", -1)
	out := map[string]any{"ok": true}
	details := map[string]any{}
	// A session from a SAML provider with single logout signs out there
	// too: the browser goes on to the provider with a signed request
	// (D131-13).
	if sess != nil && sess.SSO != nil && s.cfg.SSO != nil {
		if p, err := s.cfg.SSO.Provider(sess.SSO.Provider); err == nil && p.SingleLogout {
			u, err := s.saml.BeginLogout(p, s.samlEndpoints(r, p), sess.SSO.NameID, sess.SSO.NameIDFormat, sess.SSO.SessionIndex)
			if err != nil {
				details["single_logout_error"] = err.Error()
			} else {
				out["redirect"] = u
				details["single_logout"] = p.ID
			}
		}
	}
	s.audit(r, "logout", "", nil, details)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	out := map[string]any{"user": p.User, "access": p.Access, "via": p.Via, "must_change_password": p.User.MustChange}
	if p.Via == "token" {
		out["token"] = p.Token
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if p.Via != "session" {
		writeError(w, http.StatusForbidden, "change passwords from a browser session, not a token")
		return
	}
	if !p.User.Local() {
		writeError(w, http.StatusBadRequest, auth.ErrSSOAccount.Error())
		return
	}
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &req) {
		return
	}
	ip := clientIP(r)
	if _, err := s.cfg.Auth.Authenticate(p.User.Name, req.Current, ip); err != nil {
		s.audit(r, "password.change", p.User.Name, err, nil)
		if writeBusy(w, err) {
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "current password is wrong", "kind": "login"})
		return
	}
	if err := s.cfg.Auth.SetPassword(p.User.Name, req.New, false); err != nil {
		s.audit(r, "password.change", p.User.Name, err, nil)
		if writeBusy(w, err) {
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "password.change", p.User.Name, nil, nil)
	// SetPassword ended every session; start a fresh one so the browser
	// stays signed in.
	secret, err := s.cfg.Auth.CreateSession(p.User.Name, ip, r.UserAgent())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.setSessionCookie(w, r, secret, int(s.cfg.Auth.SessionTTL/time.Second))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- users (admin) ----------------------------------------------------------

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"users": s.cfg.Auth.Users()})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string    `json:"name"`
		DisplayName string    `json:"display_name"`
		Role        auth.Role `json:"role"`
		Password    string    `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Role == "" {
		req.Role = auth.RoleUser
	}
	p, _ := principalFrom(r.Context())
	if !s.grants(w, p, req.Role, nil) {
		return
	}
	generated := ""
	if req.Password == "" {
		pw, err := auth.RandomPassword()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		req.Password, generated = pw, pw
	}
	u, err := s.cfg.Auth.CreateUser(req.Name, req.DisplayName, req.Role, req.Password, generated != "")
	s.audit(r, "user.create", strings.ToLower(req.Name), err, map[string]any{"role": req.Role})
	if writeBusy(w, err) {
		return
	}
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	out := map[string]any{"user": u}
	if generated != "" {
		out["password"] = generated // shown once; the user must change it
	}
	writeJSON(w, http.StatusCreated, out)
}

// userPathName is the account named in a /api/users/{name} path as the
// store knows it: lower case and trimmed, as Store.find matches, so that
// a check against the caller's own name cannot be stepped around by case.
func userPathName(r *http.Request) string {
	return strings.ToLower(strings.TrimSpace(r.PathValue("name")))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	name := userPathName(r)
	var req struct {
		DisplayName *string         `json:"display_name"`
		Role        *auth.Role      `json:"role"`
		Disabled    *bool           `json:"disabled"`
		Indexes     json.RawMessage `json:"indexes"`
		// SearchLimits are the account's own (D135-4); {} goes back to
		// its roles'.
		SearchLimits *auth.SearchLimits `json:"search_limits"`
	}
	if !decode(w, r, &req) {
		return
	}
	setIndexes, indexes, err := indexesField(req.Indexes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, _ := principalFrom(r.Context())
	if name == p.User.Name && (req.Role != nil || setIndexes || req.SearchLimits != nil || (req.Disabled != nil && *req.Disabled)) {
		writeError(w, http.StatusBadRequest, "you cannot change your own role, indexes or search limits, or disable yourself")
		return
	}
	if req.SearchLimits != nil {
		if err := req.SearchLimits.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if !s.manages(w, p, name) {
		return
	}
	before, err := s.cfg.Auth.User(name)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	if setIndexes && !p.can(auth.CapRolesWrite) {
		forbidden(w, "an account's own index list requires the roles.write capability")
		return
	}
	if req.SearchLimits != nil && !p.can(auth.CapRolesWrite) {
		forbidden(w, "an account's own search limits require the roles.write capability")
		return
	}
	// What the account would hold afterwards must be the caller's to give.
	role, own := before.Role, before.Indexes
	if req.Role != nil {
		role = *req.Role
	}
	if setIndexes {
		own = indexes
	}
	if (req.Role != nil || setIndexes) && !s.grants(w, p, role, own) {
		return
	}
	details := map[string]any{"role": req.Role, "disabled": req.Disabled}
	if req.Role != nil {
		details["role_before"] = before.Role
	}
	if setIndexes {
		details["indexes"], details["indexes_before"] = indexes, before.Indexes
	}
	if req.SearchLimits != nil {
		details["search_limits"], details["search_limits_before"] = req.SearchLimits, before.SearchLimits
	}
	up := auth.UserUpdate{DisplayName: req.DisplayName, Role: req.Role, Disabled: req.Disabled, SearchLimits: req.SearchLimits}
	if setIndexes {
		up.Indexes = &indexes
	}
	u, err := s.cfg.Auth.Update(name, up)
	s.audit(r, "user.update", name, err, details)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	name := userPathName(r)
	var req struct {
		Password string `json:"password"`
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	if !s.manages(w, p, name) {
		return
	}
	generated := ""
	if req.Password == "" {
		pw, err := auth.RandomPassword()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		req.Password, generated = pw, pw
	}
	err := s.cfg.Auth.SetPassword(name, req.Password, true)
	s.audit(r, "user.password.reset", name, err, nil)
	if writeBusy(w, err) {
		return
	}
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	out := map[string]any{"ok": true}
	if generated != "" {
		out["password"] = generated
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	name := userPathName(r)
	p, _ := principalFrom(r.Context())
	if name == p.User.Name {
		writeError(w, http.StatusBadRequest, "you cannot delete yourself")
		return
	}
	if !s.manages(w, p, name) {
		return
	}
	err := s.cfg.Auth.DeleteUser(name)
	s.audit(r, "user.delete", name, err, nil)
	if err == nil && s.cfg.History != nil {
		if herr := s.cfg.History.Clear(name); herr != nil {
			s.cfg.Logger.Error("search history removal failed", "user", name, "err", herr.Error())
		}
	}
	if err == nil && s.cfg.Dashboards != nil {
		if ferr := s.cfg.Dashboards.ClearFavorites(name); ferr != nil {
			s.cfg.Logger.Error("dashboard favorites removal failed", "user", name, "err", ferr.Error())
		}
	}
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- tokens ------------------------------------------------------------------

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	user := p.User.Name
	if r.URL.Query().Get("all") == "1" && p.can(auth.CapTokensAdmin) {
		user = ""
	}
	// The capabilities a new token may hold, the caller's, described for
	// the Account page's token builder (an account without users.write
	// cannot read them from /api/roles).
	held := []auth.CapabilityInfo{}
	for _, c := range auth.Capabilities {
		if p.can(c.Name) {
			held = append(held, c)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": s.cfg.Auth.Tokens(user), "capabilities": held, "tls": s.tokenTLS()})
}

// tokenTLS says how a client trusts this engine's certificate, for the
// token page's "try it" command (#456): a public certificate needs
// nothing; the installer's local CA needs --cacert on the engine's host
// or the key pin anywhere else, as the one-line agent install uses.
func (s *Server) tokenTLS() map[string]any {
	_, public := s.agentTrust()
	out := map[string]any{"public": public}
	if !public && s.cfg.AgentPin != nil {
		if pin := s.cfg.AgentPin(); pin != "" {
			out["pin"] = pin
		}
	}
	return out
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if p.Via != "session" {
		writeError(w, http.StatusForbidden, "create tokens from a browser session")
		return
	}
	var req struct {
		Name         string            `json:"name"`
		Scope        string            `json:"scope"`
		TTLHours     float64           `json:"ttl_hours"`
		Indexes      []string          `json:"indexes"`
		Capabilities []auth.Capability `json:"capabilities"`
		SavedSearch  string            `json:"saved_search"`
		// SharedResults: whether the token reads search jobs shared by
		// link; absent takes the default for its index list (D364-2).
		SharedResults *bool `json:"shared_results"`
		// Exact takes the capability list as written (D412-15).
		Exact bool `json:"exact_capabilities"`
	}
	if !decode(w, r, &req) {
		return
	}
	// A list written for 1.5 gets the capabilities split from
	// services.control that the owner holds (a token acts within them).
	var note string
	req.Capabilities, note = s.expandCaps(r, p, req.Capabilities, req.Exact)
	if req.Scope == "" {
		req.Scope = "search"
	}
	if req.TTLHours < 0 || req.TTLHours > auth.MaxTokenTTL.Hours() {
		writeError(w, http.StatusBadRequest, "ttl_hours must be 0 (no expiry) or a number of hours up to ten years (87600)")
		return
	}
	// A token for one saved search: the owner must see that search now.
	if id := strings.TrimSpace(req.SavedSearch); id != "" {
		if s.cfg.Saved == nil {
			writeError(w, http.StatusBadRequest, "no saved searches on this engine")
			return
		}
		sv, err := s.cfg.Saved.Get(id)
		if err != nil || !canSeeSaved(p, sv) {
			writeError(w, http.StatusBadRequest, "no saved search "+id+" that you can see")
			return
		}
		if sv.Query == "" {
			writeError(w, http.StatusBadRequest, "the saved search "+id+" watches a health check and has no results to fetch")
			return
		}
	}
	secret, tok, err := s.cfg.Auth.CreateTokenWith(p.User.Name, auth.TokenOptions{Name: req.Name, Scope: req.Scope, TTL: time.Duration(req.TTLHours * float64(time.Hour)),
		Indexes: req.Indexes, Capabilities: req.Capabilities, SavedSearch: req.SavedSearch, SharedResults: req.SharedResults})
	details := map[string]any{"name": req.Name, "scope": req.Scope}
	if err == nil {
		details["shared_results"] = tok.ReadsShared()
		if !tok.ExpiresAt.IsZero() {
			details["expires_at"] = tok.ExpiresAt
		}
	}
	if len(tok.Indexes) > 0 {
		details["indexes"] = tok.Indexes
	}
	if len(tok.Capabilities) > 0 {
		details["capabilities"] = tok.Capabilities
	}
	if tok.SavedSearch != "" {
		details["saved_search"] = tok.SavedSearch
	}
	if note != "" {
		details["deprecation"] = note
	}
	s.audit(r, "token.create", tok.ID, err, details)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, withNote(map[string]any{"token": tok, "secret": secret}, note))
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	id := r.PathValue("id")
	owner := p.User.Name
	if p.can(auth.CapTokensAdmin) {
		owner = ""
	}
	err := s.cfg.Auth.RevokeToken(id, owner)
	s.audit(r, "token.revoke", id, err, nil)
	if err != nil {
		writeError(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, auth.ErrExists):
		return http.StatusConflict
	case errors.Is(err, auth.ErrLastAdmin), errors.Is(err, auth.ErrRoleInUse):
		return http.StatusConflict
	case errors.Is(err, auth.ErrBuiltinRole):
		return http.StatusForbidden
	default:
		return http.StatusBadRequest
	}
}
