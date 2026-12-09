// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/sso"
)

// Single sign-on (docs/AUTH.md "SSO sign-in"). The sign-in screen lists
// the enabled providers; an OIDC provider is a button that leaves for
// the issuer and comes back to the callback below, a SAML provider a
// button that leaves for the identity provider and comes back to the
// assertion consumer service (saml.go), an LDAP provider is picked on
// the username and password form and the password is bound against the
// directory. All end in auth.Store.SignInSSO, which makes or updates
// the account and gives it the roles its groups map to, and in the same
// session cookie a local sign-in gets. Administrators set providers up
// under /api/sso/providers with settings.write and try one before
// turning it on.

// OIDCCookie carries the state of a sign-in that left for the issuer,
// so the callback knows it is the same browser. SameSite=Lax, because
// the callback is a top-level navigation from another site, which a
// Strict cookie would not accompany.
const OIDCCookie = "logline_oidc"

func (s *Server) setOIDCCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite set; Secure whenever the request came over TLS (s.secure)
		Name: OIDCCookie, Value: value, Path: "/api/auth/oidc/", HttpOnly: true, Secure: s.secure(r),
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge,
	})
}

// publicURL is how browsers reach the engine: the stored public URL, or
// what a trusted proxy said (X-Forwarded-Proto, X-Forwarded-Host), or
// the request's own scheme and host. The scheme is https when the
// engine serves TLS or was told it sits behind a TLS proxy.
func (s *Server) publicURL(r *http.Request) string {
	if u := s.cfg.SSO.PublicURL(); u != "" {
		return u
	}
	f := forwardedFrom(r)
	scheme, host := "http", r.Host
	if f.host != "" {
		host = f.host
	}
	if s.secure(r) {
		scheme = "https"
	}
	if f.proto != "" {
		scheme = f.proto
	}
	return scheme + "://" + host
}

func redirectURL(base, id string) string {
	return base + "/api/auth/oidc/" + url.PathEscape(id) + "/callback"
}

// ssoReady answers 404 when the engine has no SSO store at all (a test
// server without one) and reports whether it has.
func (s *Server) ssoReady(w http.ResponseWriter) bool {
	if s.cfg.SSO == nil {
		writeError(w, http.StatusNotFound, "single sign-on is not available on this engine")
		return false
	}
	return true
}

// provider finds the provider named in the path, answering 404 when
// there is none.
func (s *Server) provider(w http.ResponseWriter, r *http.Request) (sso.Provider, bool) {
	if !s.ssoReady(w) {
		return sso.Provider{}, false
	}
	p, err := s.cfg.SSO.Provider(strings.ToLower(r.PathValue("id")))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return sso.Provider{}, false
	}
	return p, true
}

// handleAuthProviders is the sign-in screen's list: the enabled
// providers by id, type and name, nothing else, for anyone.
func (s *Server) handleAuthProviders(w http.ResponseWriter, r *http.Request) {
	if s.cfg.SSO == nil {
		writeJSON(w, http.StatusOK, map[string]any{"providers": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": s.cfg.SSO.Enabled()})
}

// handleOIDCStart leaves for the issuer. The public route signs in; the
// settings route (handleSSOTry, settings.write) runs the same flow as
// a test whose callback shows what the issuer said instead of signing
// anyone in.
func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) { s.oidcStart(w, r, false) }

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request, test bool) {
	p, ok := s.provider(w, r)
	if !ok {
		return
	}
	if p.Kind != sso.KindOIDC {
		writeError(w, http.StatusBadRequest, "the provider is not an OIDC provider; sign in with the username and password form")
		return
	}
	if !p.Enabled && !test {
		writeError(w, http.StatusNotFound, sso.ErrDisabled.Error())
		return
	}
	authURL, state, err := s.oidc.BeginFrom(r.Context(), p, redirectURL(s.publicURL(r), p.ID), test, sso.FlowClient(clientIP(r)))
	if tooManyFlows(w, err) {
		return
	}
	if err != nil {
		s.cfg.Logger.Error("oidc sign-in could not start", "request_id", RequestID(r.Context()), "provider", p.ID, "err", err.Error())
		s.audit(r, "login", "", err, map[string]any{"provider": p.ID, "stage": "start"})
		if test {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.loginFailed(w, r, "the sign-in provider did not answer; try again or sign in with a local account")
		return
	}
	s.setOIDCCookie(w, r, state, int(sso.FlowTTL/time.Second))
	http.Redirect(w, r, authURL, http.StatusFound) // #nosec G710 -- the authorization endpoint of the provider an administrator configured, not from the request
}

// flowsRetry is the Retry-After of a sign-in refused because too many
// are waiting at identity providers: a minute, when the sweep runs.
const flowsRetry = "60"

// tooManyFlows answers a sign-in or link that could not start past the
// caps on waiting flows (sso.ErrTooManyFlows): 429 with Retry-After,
// neither logged nor audited, since a flood of them is what the caps
// are for. It reports whether err was that.
func tooManyFlows(w http.ResponseWriter, err error) bool {
	if !errors.Is(err, sso.ErrTooManyFlows) {
		return false
	}
	w.Header().Set("Retry-After", flowsRetry)
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": err.Error(), "kind": "busy"})
	return true
}

// loginFailed sends the browser back to the sign-in screen with a
// message it shows; the detail stays in the log and the audit.
func (s *Server) loginFailed(w http.ResponseWriter, r *http.Request, msg string) {
	s.clearSSOCookies(w, r)
	http.Redirect(w, r, "/?sso_error="+url.QueryEscape(msg), http.StatusFound)
}

// clearSSOCookies drops the flow cookies once a sign-in is over.
func (s *Server) clearSSOCookies(w http.ResponseWriter, r *http.Request) {
	s.setOIDCCookie(w, r, "", -1)
	s.setSAMLCookie(w, r, "", -1)
}

// handleOIDCCallback is where the issuer sends the browser back.
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	p, ok := s.provider(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	ip := clientIP(r)
	if e := q.Get("error"); e != "" {
		desc := q.Get("error_description")
		s.cfg.Audit.Log(auth.AuditEvent{Event: "login", Via: "session", IP: ip, OK: false, Error: "the provider answered " + e + ": " + desc, Details: map[string]any{"provider": p.ID}, RequestID: RequestID(r.Context())})
		s.loginFailed(w, r, "the sign-in provider refused: "+e+" "+desc)
		return
	}
	cookieState := ""
	if c, err := r.Cookie(OIDCCookie); err == nil {
		cookieState = c.Value
	}
	id, err := s.oidc.Complete(r.Context(), p, q.Get("state"), cookieState, q.Get("code"))
	s.completeSSO(w, r, p, id, err, "callback", map[string]any{"redirect_url": redirectURL(s.publicURL(r), p.ID)}, nil)
}

// completeSSO ends a browser sign-in through an OIDC or SAML provider
// once the protocol work is done: a failure goes back to the sign-in
// screen (or, for a try, to the caller as 502); a try shows the identity,
// what it was read from and the roles it would get; a sign-in makes or
// updates the account and the session. view goes into the try's answer,
// extra into the login's audit line.
func (s *Server) completeSSO(w http.ResponseWriter, r *http.Request, p sso.Provider, id sso.Identity, err error, stage string, view, extra map[string]any) {
	ip := clientIP(r)
	if err != nil {
		s.cfg.Logger.Warn("sso sign-in failed", "request_id", RequestID(r.Context()), "provider", p.ID, "type", p.Kind, "err", err.Error())
		s.cfg.Audit.Log(auth.AuditEvent{Event: "login", Via: "session", IP: ip, OK: false, Error: err.Error(), Details: map[string]any{"provider": p.ID, "stage": stage}, RequestID: RequestID(r.Context())})
		msg := "the sign-in could not be completed; try again"
		if errors.Is(err, sso.ErrFlowUnknown) || errors.Is(err, sso.ErrFlowMismatch) {
			msg = err.Error()
		}
		if id.Test {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.loginFailed(w, r, msg)
		return
	}
	s.clearSSOCookies(w, r)
	if id.Link != "" {
		s.finishLink(w, r, p, id)
		return
	}
	if id.Test {
		// The administrator's own sign-in, shown rather than made: the
		// identity, the claims it came from and the roles it would get.
		out := map[string]any{"identity": identityView(id.SSOIdentity), "claims": id.Claims, "warnings": strs(id.Warnings)}
		for k, v := range view {
			out[k] = v
		}
		out["roles"], out["roles_error"] = s.wouldMap(id.Groups)
		out["warnings"] = append(out["warnings"].([]string), s.accountNotes(out, p.ID, id.SSOIdentity)...)
		s.audit(r, "sso.provider.test", p.ID, nil, map[string]any{"type": p.Kind, "username": id.Username, "groups": len(id.Groups)})
		writeJSON(w, http.StatusOK, out)
		return
	}
	u, res, err := s.cfg.Auth.SignInSSO(id.SSOIdentity, ip)
	details := map[string]any{"provider": p.ID, "subject": id.Subject, "groups": id.Groups, "roles": res.Roles, "created": res.Created}
	if res.Linked {
		details["linked"] = u.Name
	}
	for k, v := range extra {
		details[k] = v
	}
	if len(res.RolesBefore) > 0 && !equalRoles(res.RolesBefore, res.Roles) {
		details["roles_before"] = res.RolesBefore
	}
	if len(id.Warnings) > 0 {
		details["warnings"] = id.Warnings
	}
	actorName := strings.ToLower(id.Username)
	if res.Linked {
		actorName = u.Name
	}
	s.cfg.Audit.Log(auth.AuditEvent{Event: "login", Actor: actorName, Via: "session", IP: ip, OK: err == nil, Error: errString(err), Details: details, RequestID: RequestID(r.Context())})
	if err != nil {
		s.loginFailed(w, r, signInError(err))
		return
	}
	if res.Created {
		s.cfg.Audit.Log(auth.AuditEvent{Event: "user.create", Actor: u.Name, Via: "session", IP: ip, Target: u.Name, OK: true, Details: map[string]any{"provider": p.ID, "roles": res.Roles, "jit": true}, RequestID: RequestID(r.Context())})
	}
	s.endPresentedSession(r)
	secret, err := s.cfg.Auth.CreateSessionSSO(u.Name, ip, r.UserAgent(), id.Session)
	if err != nil {
		s.cfg.Logger.Error("session could not be made after an SSO sign-in", "request_id", RequestID(r.Context()), "user", u.Name, "err", err.Error())
		s.loginFailed(w, r, "signed in, but the session could not be saved; try again")
		return
	}
	s.setSessionCookie(w, r, secret, int(s.cfg.Auth.SessionTTL/time.Second))
	target := "/"
	if id.Return != "" {
		target = id.Return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// signInError is what the sign-in screen says for a store refusal.
func signInError(err error) string {
	switch {
	case errors.Is(err, auth.ErrUnmapped):
		return "none of your directory groups maps to a role on this host; ask an administrator"
	case errors.Is(err, auth.ErrNameTaken), errors.Is(err, auth.ErrDisabled), errors.Is(err, auth.ErrBadIdentity):
		return err.Error()
	default:
		return "the sign-in could not be completed; try again"
	}
}

func equalRoles(a, b []auth.Role) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// accountNotes sets out["account"] to the account the identity already
// has here, and says when its username is taken by another account, so
// the test shows the refusal a sign-in would meet.
func (s *Server) accountNotes(out map[string]any, provider string, id auth.SSOIdentity) []string {
	if u := s.cfg.Auth.SSOUser(provider, id.Subject); u != nil {
		out["account"] = u.Name
		return nil
	}
	if other, err := s.cfg.Auth.User(id.Username); err == nil {
		kind := "a local account"
		if other.Provider != "" {
			kind = "an account from the provider " + other.Provider
		}
		return []string{"the username " + other.Name + " belongs to " + kind + " already; this sign-in would be refused until that account links this identity from its Account page, or is renamed or deleted"}
	}
	return nil
}

// wouldMap says which roles the mapping gives a set of groups, or why
// none.
func (s *Server) wouldMap(groups []string) ([]auth.Role, string) {
	roles, err := s.cfg.Auth.SSO().MapGroups(groups)
	if err != nil {
		return []auth.Role{}, err.Error()
	}
	return roles, ""
}

func identityView(id auth.SSOIdentity) map[string]any {
	groups := id.Groups
	if groups == nil {
		groups = []string{}
	}
	return map[string]any{"provider": id.Provider, "subject": id.Subject, "username": id.Username, "display_name": id.DisplayName, "email": id.Email, "groups": groups}
}

// ldapLogin is the username and password sign-in through an LDAP
// provider, from handleLogin. The lockout policy applies as for a local
// account, keyed by the username typed and the client address.
func (s *Server) ldapLogin(w http.ResponseWriter, r *http.Request, providerID, username, password string) {
	if !s.ssoReady(w) {
		return
	}
	ip := clientIP(r)
	actor := strings.ToLower(strings.TrimSpace(username))
	fail := func(status int, err error, shown string) {
		s.cfg.Audit.Log(auth.AuditEvent{Event: "login", Actor: actor, Via: "session", IP: ip, OK: false, Error: errString(err), Details: map[string]any{"provider": providerID}, RequestID: RequestID(r.Context())})
		writeJSON(w, status, map[string]any{"error": shown, "kind": "login"})
	}
	p, err := s.cfg.SSO.Provider(strings.ToLower(providerID))
	if err != nil || !p.Enabled {
		fail(http.StatusBadRequest, errors.New("unknown or disabled provider"), "that sign-in provider is not available")
		return
	}
	if p.Kind != sso.KindLDAP {
		fail(http.StatusBadRequest, errors.New("not an LDAP provider"), "use the provider's sign-in button")
		return
	}
	if err := s.cfg.Auth.CheckLockout(username, ip); err != nil {
		until := s.cfg.Auth.LockedUntil(username, ip)
		w.Header().Set("Retry-After", until.UTC().Format(http.TimeFormat))
		fail(http.StatusTooManyRequests, err, err.Error())
		return
	}
	release, err := auth.EnterBind()
	if err != nil {
		s.cfg.Audit.Log(auth.AuditEvent{Event: "login", Actor: actor, Via: "session", IP: ip, OK: false, Error: err.Error(), Details: map[string]any{"provider": providerID}, RequestID: RequestID(r.Context())})
		writeBusy(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*p.Timeout())
	defer cancel()
	res, err := sso.Authenticate(ctx, p, username, password)
	release()
	if err != nil {
		if errors.Is(err, auth.ErrBadCredentials) {
			s.cfg.Auth.RecordFailure(username, ip)
			fail(http.StatusUnauthorized, errors.New(lastStep(res)), auth.ErrBadCredentials.Error())
			return
		}
		// The directory, not the password: say so without naming hosts.
		s.cfg.Logger.Error("ldap sign-in failed", "request_id", RequestID(r.Context()), "provider", p.ID, "err", err.Error())
		fail(http.StatusBadGateway, err, "the directory did not answer; try again or sign in with a local account")
		return
	}
	u, sres, err := s.cfg.Auth.SignInSSO(res.Identity, ip)
	details := map[string]any{"provider": p.ID, "subject": res.Identity.Subject, "groups": res.Identity.Groups, "roles": sres.Roles, "created": sres.Created}
	if len(sres.RolesBefore) > 0 && !equalRoles(sres.RolesBefore, sres.Roles) {
		details["roles_before"] = sres.RolesBefore
	}
	if len(res.Warnings) > 0 {
		details["warnings"] = res.Warnings
	}
	if sres.Linked {
		actor, details["linked"] = u.Name, u.Name
	}
	s.cfg.Audit.Log(auth.AuditEvent{Event: "login", Actor: actor, Via: "session", IP: ip, OK: err == nil, Error: errString(err), Details: details, RequestID: RequestID(r.Context())})
	if err != nil {
		status := http.StatusForbidden
		if errors.Is(err, auth.ErrDisabled) {
			status = http.StatusUnauthorized
		}
		writeJSON(w, status, map[string]any{"error": signInError(err), "kind": "login"})
		return
	}
	if sres.Created {
		s.cfg.Audit.Log(auth.AuditEvent{Event: "user.create", Actor: u.Name, Via: "session", IP: ip, Target: u.Name, OK: true, Details: map[string]any{"provider": p.ID, "roles": sres.Roles, "jit": true}, RequestID: RequestID(r.Context())})
	}
	s.finishLogin(w, r, u)
}

// lastStep is the detail of the last step an LDAP sign-in reached, for
// the audit line of a refused password.
func lastStep(res sso.LDAPResult) string {
	if len(res.Steps) == 0 {
		return "refused before the directory was reached"
	}
	st := res.Steps[len(res.Steps)-1]
	return st.Step + ": " + st.Detail
}

// ---- provider settings (settings.write) ---------------------------------------

func (s *Server) handleSSOProviders(w http.ResponseWriter, r *http.Request) {
	if !s.ssoReady(w) {
		return
	}
	base := s.publicURL(r)
	providers := s.cfg.SSO.Providers()
	out := make([]sso.Provider, len(providers))
	redirects := map[string]string{}
	samlEndpoints := map[string]sso.SAMLEndpoints{}
	for i, p := range providers {
		out[i] = p.Public()
		switch p.Kind {
		case sso.KindOIDC:
			redirects[p.ID] = redirectURL(base, p.ID)
		case sso.KindSAML:
			samlEndpoints[p.ID] = p.Endpoints(base)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": out, "presets": sso.Presets, "public_url": s.cfg.SSO.PublicURL(), "redirect_base": base, "redirect_urls": redirects, "saml_endpoints": samlEndpoints,
		"trusted_proxies": s.cfg.SSO.TrustedProxies(), "forwarded_from": forwardedFrom(r).proxy, "client_ip": clientIP(r)})
}

// handlePutTrustedProxies stores the addresses and networks whose
// forwarding headers the engine believes (proxy.go).
func (s *Server) handlePutTrustedProxies(w http.ResponseWriter, r *http.Request) {
	if !s.ssoReady(w) {
		return
	}
	var req struct {
		TrustedProxies []string `json:"trusted_proxies"`
	}
	if !decode(w, r, &req) {
		return
	}
	before := s.cfg.SSO.TrustedProxies()
	err := s.cfg.SSO.SetTrustedProxies(req.TrustedProxies)
	s.audit(r, "sso.trusted_proxies.update", "", err, map[string]any{"trusted_proxies": req.TrustedProxies, "before": before})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"trusted_proxies": s.cfg.SSO.TrustedProxies()})
}

// providerDetails is what the audit log keeps of a provider change:
// everything but the secrets.
func providerDetails(p sso.Provider) map[string]any {
	d := map[string]any{"type": p.Kind, "name": p.Name, "enabled": p.Enabled, "preset": p.Preset}
	switch p.Kind {
	case sso.KindOIDC:
		d["issuer"], d["client_id"], d["scopes"], d["username_claim"], d["groups_claim"] = p.Issuer, p.ClientID, p.Scopes, p.UsernameClaim, p.GroupsClaim
	case sso.KindSAML:
		samlAuditDetails(d, p)
	default:
		d["url"], d["start_tls"], d["bind_dn"], d["base_dn"], d["user_filter"], d["user_dn_template"], d["group_filter"] = p.URL, p.StartTLS, p.BindDN, p.BaseDN, p.UserFilter, p.UserDNTemplate, p.GroupFilter
	}
	return d
}

func (s *Server) handlePutSSOProvider(w http.ResponseWriter, r *http.Request) {
	if !s.ssoReady(w) {
		return
	}
	var req sso.Provider
	if !decode(w, r, &req) {
		return
	}
	req.ID = strings.ToLower(r.PathValue("id"))
	p, _ := principalFrom(r.Context())
	before, hadBefore := s.cfg.SSO.Provider(req.ID)
	// A SAML provider with a metadata URL takes the metadata as it is
	// published now.
	err := s.fetchSAMLMetadata(r.Context(), &req)
	var saved sso.Provider
	if err == nil {
		saved, err = s.cfg.SSO.Put(req, p.User.Name)
	}
	details := providerDetails(req)
	if err == nil {
		details = providerDetails(saved) // as stored: with what the metadata filled in
	}
	if hadBefore == nil {
		details["before"] = providerDetails(before)
	}
	s.audit(r, "sso.provider.update", req.ID, err, details)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, sso.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err.Error())
		return
	}
	if saved.Kind == sso.KindOIDC {
		s.oidc.Forget(saved.Issuer)
	}
	status := http.StatusOK
	if hadBefore != nil {
		status = http.StatusCreated
	}
	out := map[string]any{"provider": saved.Public(), "redirect_url": redirectURL(s.publicURL(r), saved.ID)}
	if saved.Kind == sso.KindSAML {
		out["endpoints"] = saved.Endpoints(s.publicURL(r))
	}
	writeJSON(w, status, out)
}

func (s *Server) handleDeleteSSOProvider(w http.ResponseWriter, r *http.Request) {
	if !s.ssoReady(w) {
		return
	}
	id := strings.ToLower(r.PathValue("id"))
	before, _ := s.cfg.SSO.Provider(id) // best effort: an unknown id is Delete's 404 below
	err := s.cfg.SSO.Delete(id)
	s.audit(r, "sso.provider.delete", id, err, providerDetails(before))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePutPublicURL(w http.ResponseWriter, r *http.Request) {
	if !s.ssoReady(w) {
		return
	}
	var req struct {
		PublicURL string `json:"public_url"`
	}
	if !decode(w, r, &req) {
		return
	}
	before := s.cfg.SSO.PublicURL()
	err := s.cfg.SSO.SetPublicURL(req.PublicURL)
	s.audit(r, "sso.public_url.update", "", err, map[string]any{"public_url": req.PublicURL, "before": before})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"public_url": s.cfg.SSO.PublicURL(), "redirect_base": s.publicURL(r)})
}

// handleTestSSOProvider tries a provider as saved. OIDC: discovery
// against the issuer, with what it does not list of the settings; the
// sign-in itself is tried through handleSSOTry, since it needs a
// browser. SAML: the certificates and their lifetimes, the engine's own
// endpoints, and whether the metadata at the provider's URL still
// matches; the sign-in is tried through handleSSOTry too. LDAP: connect
// and bind the service account, and with a username and password in
// the body, the whole sign-in as the sign-in screen would run it,
// reporting the DN, the attributes, the groups and the roles the
// mapping gives them; no account is made or changed.
func (s *Server) handleTestSSOProvider(w http.ResponseWriter, r *http.Request) {
	p, ok := s.provider(w, r)
	if !ok {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*p.Timeout())
	defer cancel()
	out := map[string]any{"provider": p.ID, "type": p.Kind}
	var err error
	switch p.Kind {
	case sso.KindOIDC:
		var d sso.Discovery
		var warnings []string
		d, warnings, err = s.oidc.Discover(ctx, p)
		out["discovery"], out["warnings"], out["redirect_url"] = d, strs(warnings), redirectURL(s.publicURL(r), p.ID)
		out["ok"] = err == nil
		if err != nil {
			out["error"] = err.Error()
		}
	case sso.KindSAML:
		var chk sso.SAMLCheck
		var warnings []string
		chk, warnings, err = sso.CheckSAML(ctx, p, s.samlEndpoints(r, p))
		out["saml"], out["warnings"], out["ok"] = chk, strs(warnings), err == nil
		if c := p.SPCertInfo(); c != nil {
			out["sp_certificate"] = c
		}
		if err != nil {
			out["error"] = err.Error()
		}
	case sso.KindLDAP:
		if req.Username == "" {
			res := sso.Probe(ctx, p)
			out["steps"], out["ok"] = res.Steps, stepsOK(res.Steps)
			break
		}
		var res sso.LDAPResult
		res, err = sso.Authenticate(ctx, p, req.Username, req.Password)
		out["steps"], out["warnings"], out["ok"] = res.Steps, strs(res.Warnings), err == nil
		if err != nil {
			out["error"] = err.Error()
			break
		}
		out["identity"], out["dn"], out["attributes"] = identityView(res.Identity), res.DN, res.Attributes
		out["roles"], out["roles_error"] = s.wouldMap(res.Identity.Groups)
		out["warnings"] = append(out["warnings"].([]string), s.accountNotes(out, p.ID, res.Identity)...)
	}
	s.audit(r, "sso.provider.test", p.ID, err, map[string]any{"type": p.Kind, "username": strings.ToLower(req.Username)})
	// The test's own outcome is in the body: a failing provider is a
	// successful test.
	writeJSON(w, http.StatusOK, out)
}

// strs is a string list for JSON: [] rather than null when empty.
func strs(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func stepsOK(steps []sso.Step) bool {
	for _, st := range steps {
		if !st.OK {
			return false
		}
	}
	return true
}

// handleRenewSPKey gives a SAML provider a new key of the engine's,
// keeping the old one for decryption until the next renewal (D131-8).
func (s *Server) handleRenewSPKey(w http.ResponseWriter, r *http.Request) {
	if !s.ssoReady(w) {
		return
	}
	p, err := s.cfg.SSO.RenewSPKey(r.PathValue("id"), actorOf(r).user)
	details := map[string]any{}
	if c := p.SPCertInfo(); c != nil {
		details["fingerprint"] = c.Fingerprint
	}
	s.audit(r, "sso.provider.key", r.PathValue("id"), err, details)
	switch {
	case errors.Is(err, sso.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"provider": p.Public(), "sp_certificate": p.SPCertInfo()})
	}
}
