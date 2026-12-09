// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/sso"
)

// ---- linking an SSO identity to a local account (docs/AUTH.md, D131-1) ---------
// A signed-in local account starts the link from its Account page: the
// start is a POST under the session (so the client header guards it
// against a cross-site request) and the flow it begins remembers the
// account; the provider's callback then attaches the identity that
// signed in there to that account. An LDAP identity is linked with its
// directory password instead. Nobody links an account but the account.

// linker is the signed-in local account a link request comes from.
func (s *Server) linker(w http.ResponseWriter, r *http.Request) (principal, bool) {
	p, _ := principalFrom(r.Context())
	if p.Via != "session" {
		writeError(w, http.StatusForbidden, "a provider is linked from a browser session, not with a token")
		return p, false
	}
	if !p.User.Local() {
		writeError(w, http.StatusBadRequest, auth.ErrNotLocal.Error())
		return p, false
	}
	return p, true
}

// handleLinkStart begins a link: for OIDC and SAML it answers with the
// URL to send the browser to (and sets the flow cookie), for LDAP it
// checks the directory password in the body and links at once.
func (s *Server) handleLinkStart(w http.ResponseWriter, r *http.Request) {
	if !s.ssoReady(w) {
		return
	}
	pr, ok := s.linker(w, r)
	if !ok {
		return
	}
	prov, ok := s.provider(w, r)
	if !ok {
		return
	}
	if !prov.Enabled {
		writeError(w, http.StatusNotFound, sso.ErrDisabled.Error())
		return
	}
	user := pr.User.Name
	switch prov.Kind {
	case sso.KindOIDC:
		authURL, state, err := s.oidc.BeginLink(r.Context(), prov, redirectURL(s.publicURL(r), prov.ID), user)
		if tooManyFlows(w, err) {
			return
		}
		if err != nil {
			s.audit(r, "user.link", user, err, map[string]any{"provider": prov.ID, "stage": "start"})
			writeError(w, http.StatusBadGateway, "the provider did not answer: "+err.Error())
			return
		}
		s.setOIDCCookie(w, r, state, int(sso.FlowTTL/time.Second))
		writeJSON(w, http.StatusOK, map[string]any{"redirect": authURL})
	case sso.KindSAML:
		redirect, state, err := s.saml.BeginLink(prov, s.samlEndpoints(r, prov), user)
		if tooManyFlows(w, err) {
			return
		}
		if err != nil {
			s.audit(r, "user.link", user, err, map[string]any{"provider": prov.ID, "stage": "start"})
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.setSAMLCookie(w, r, state, int(sso.FlowTTL/time.Second))
		writeJSON(w, http.StatusOK, map[string]any{"redirect": redirect})
	case sso.KindLDAP:
		s.linkLDAP(w, r, prov, user)
	default:
		writeError(w, http.StatusBadRequest, "this provider cannot be linked")
	}
}

// linkLDAP checks the directory username and password in the body and
// links the identity they sign in as. The lockout policy applies to the
// name typed and the client address, as for a sign-in.
func (s *Server) linkLDAP(w http.ResponseWriter, r *http.Request, prov sso.Provider, user string) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil || strings.TrimSpace(req.Username) == "" {
		writeError(w, http.StatusBadRequest, "the directory username and password are required")
		return
	}
	ip := clientIP(r)
	if err := s.cfg.Auth.CheckLockout(req.Username, ip); err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": err.Error(), "kind": "lockout"})
		return
	}
	release, err := auth.EnterBind()
	if err != nil {
		writeBusy(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*prov.Timeout())
	defer cancel()
	res, err := sso.Authenticate(ctx, prov, req.Username, req.Password)
	release()
	if err != nil {
		if errors.Is(err, auth.ErrBadCredentials) {
			s.cfg.Auth.RecordFailure(req.Username, ip)
			s.audit(r, "user.link", user, errors.New(lastStep(res)), map[string]any{"provider": prov.ID, "username": strings.ToLower(req.Username)})
			writeError(w, http.StatusUnauthorized, auth.ErrBadCredentials.Error())
			return
		}
		s.audit(r, "user.link", user, err, map[string]any{"provider": prov.ID})
		writeError(w, http.StatusBadGateway, "the directory did not answer; try again")
		return
	}
	u, err := s.cfg.Auth.LinkSSO(user, res.Identity)
	s.audit(r, "user.link", user, err, map[string]any{"provider": prov.ID, "subject": res.Identity.Subject, "username": res.Identity.Username})
	if err != nil {
		writeError(w, linkStatus(err), err.Error())
		return
	}
	s.rotateSession(w, r, user)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

// rotateSession gives the account a new session id once a link is made:
// the session that asked for the link ends and the browser gets a fresh
// one, so a session id known before the link is worth nothing after
// (fixation). A failure to make the new one leaves the browser signed
// out, which is the safe side.
func (s *Server) rotateSession(w http.ResponseWriter, r *http.Request, user string) {
	s.endPresentedSession(r)
	secret, err := s.cfg.Auth.CreateSession(user, clientIP(r), r.UserAgent())
	if err != nil {
		s.cfg.Logger.Error("a new session could not be made after a link", "request_id", RequestID(r.Context()), "user", user, "err", err.Error())
		s.setSessionCookie(w, r, "", -1)
		return
	}
	s.setSessionCookie(w, r, secret, int(s.cfg.Auth.SessionTTL/time.Second))
}

// finishLink attaches the identity a provider's callback brought back to
// the account that started the flow, and sends the browser to its
// Account page with the outcome.
func (s *Server) finishLink(w http.ResponseWriter, r *http.Request, p sso.Provider, id sso.Identity) {
	_, err := s.cfg.Auth.LinkSSO(id.Link, id.SSOIdentity)
	details := map[string]any{"provider": p.ID, "subject": id.Subject, "username": id.Username}
	s.cfg.Audit.Log(auth.AuditEvent{Event: "user.link", Actor: id.Link, Via: "session", IP: clientIP(r), Target: id.Link, OK: err == nil, Error: errString(err), Details: details, RequestID: RequestID(r.Context())})
	q := url.Values{}
	if err != nil {
		q.Set("link_error", err.Error())
	} else {
		q.Set("linked", p.ID)
		s.rotateSession(w, r, id.Link)
	}
	http.Redirect(w, r, "/?"+q.Encode()+"#settings/account", http.StatusFound)
}

// handleUnlinkOwn removes the caller's own link to a provider.
func (s *Server) handleUnlinkOwn(w http.ResponseWriter, r *http.Request) {
	pr, ok := s.linker(w, r)
	if !ok {
		return
	}
	s.unlink(w, r, pr.User.Name, r.PathValue("id"))
}

// handleUnlinkUser is an administrator removing an account's link.
func (s *Server) handleUnlinkUser(w http.ResponseWriter, r *http.Request) {
	s.unlink(w, r, r.PathValue("name"), r.PathValue("provider"))
}

func (s *Server) unlink(w http.ResponseWriter, r *http.Request, user, provider string) {
	l, err := s.cfg.Auth.UnlinkSSO(user, provider)
	s.audit(r, "user.unlink", user, err, map[string]any{"provider": provider, "subject": l.Subject})
	if err != nil {
		writeError(w, linkStatus(err), err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func linkStatus(err error) int {
	switch {
	case errors.Is(err, auth.ErrNotFound), errors.Is(err, auth.ErrNoLink):
		return http.StatusNotFound
	case errors.Is(err, auth.ErrIdentityTaken), errors.Is(err, auth.ErrLinked):
		return http.StatusConflict
	case errors.Is(err, auth.ErrNotLocal), errors.Is(err, auth.ErrDisabled), errors.Is(err, auth.ErrBadIdentity):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}
