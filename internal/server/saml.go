// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"github.com/Wimanaconda/logline/internal/auth"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/sso"
)

// SAML sign-in (docs/AUTH.md "SSO sign-in", SAML). A SAML provider is a
// button on the sign-in screen like an OIDC one: the start leaves for
// the identity provider with an AuthnRequest, the provider posts its
// Response to the assertion consumer service below, and the engine's
// own metadata is served for the provider to read. The end is the same
// completeSSO the OIDC callback uses.

// SAMLCookie carries the relay state of a sign-in that left for the
// provider. The provider's answer is a cross-site POST, which a Lax
// cookie would not accompany, so over TLS the cookie is SameSite=None;
// without TLS it is Lax and the sign-in fails with a clear message.
const SAMLCookie = "logline_saml"

func (s *Server) setSAMLCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	secure := s.secure(r)
	same := http.SameSiteLaxMode
	if secure {
		same = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly and SameSite set; Secure whenever the request came over TLS (s.secure)
		Name: SAMLCookie, Value: value, Path: "/api/auth/saml/", HttpOnly: true, Secure: secure,
		SameSite: same, MaxAge: maxAge,
	})
}

// samlEndpoints are the provider's engine-side URLs for this request.
func (s *Server) samlEndpoints(r *http.Request, p sso.Provider) sso.SAMLEndpoints {
	return p.Endpoints(s.publicURL(r))
}

func (s *Server) handleSAMLStart(w http.ResponseWriter, r *http.Request) { s.samlStart(w, r, false) }

// handleSSOTry runs a real sign-in through an OIDC or SAML provider as
// a test (settings.write): the end shows what the provider said instead
// of signing anyone in.
func (s *Server) handleSSOTry(w http.ResponseWriter, r *http.Request) {
	p, ok := s.provider(w, r)
	if !ok {
		return
	}
	switch p.Kind {
	case sso.KindOIDC:
		s.oidcStart(w, r, true)
	case sso.KindSAML:
		s.samlStart(w, r, true)
	default:
		writeError(w, http.StatusBadRequest, "an LDAP provider is tried with a username and password through the test")
	}
}

func (s *Server) samlStart(w http.ResponseWriter, r *http.Request, test bool) {
	p, ok := s.provider(w, r)
	if !ok {
		return
	}
	if p.Kind != sso.KindSAML {
		writeError(w, http.StatusBadRequest, "the provider is not a SAML provider")
		return
	}
	if !p.Enabled && !test {
		writeError(w, http.StatusNotFound, sso.ErrDisabled.Error())
		return
	}
	redirect, state, err := s.saml.BeginFrom(p, s.samlEndpoints(r, p), test, sso.FlowClient(clientIP(r)))
	if tooManyFlows(w, err) {
		return
	}
	if err != nil {
		s.cfg.Logger.Error("saml sign-in could not start", "request_id", RequestID(r.Context()), "provider", p.ID, "err", err.Error())
		s.audit(r, "login", "", err, map[string]any{"provider": p.ID, "stage": "start"})
		if test {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		s.loginFailed(w, r, "the sign-in could not start; try again or sign in with a local account")
		return
	}
	s.setSAMLCookie(w, r, state, int(sso.FlowTTL/time.Second))
	http.Redirect(w, r, redirect, http.StatusFound) // #nosec G710 -- the identity provider's sign-in URL from the provider an administrator configured, not from the request
}

// handleSAMLACS is the assertion consumer service: where the provider
// posts the response.
func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	p, ok := s.provider(w, r)
	if !ok {
		return
	}
	if p.Kind != sso.KindSAML {
		writeError(w, http.StatusBadRequest, "the provider is not a SAML provider")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "the posted form could not be read")
		return
	}
	cookieState := ""
	if c, err := r.Cookie(SAMLCookie); err == nil {
		cookieState = c.Value
	}
	e := s.samlEndpoints(r, p)
	// The relay state and the artifact come in the query or the form.
	relay := r.FormValue("RelayState")
	var id sso.Identity
	var res sso.SAMLResult
	var err error
	if art := r.FormValue("SAMLart"); art != "" {
		// The artifact binding: fetch the response from the provider
		// (D131-14).
		id, res, err = s.saml.CompleteArtifact(r.Context(), p, relay, cookieState, art)
	} else if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "the assertion consumer service takes a posted SAMLResponse or a SAMLart")
		return
	} else if p.AllowIdPInitiated && !s.saml.Pending(relay) {
		// A relay state this engine is not waiting on is a sign-in started
		// at the provider, for a provider that allows them (D131-12).
		id, res, err = s.saml.CompleteUnsolicited(p, e, relay, r.PostFormValue("SAMLResponse"))
	} else {
		id, res, err = s.saml.Complete(p, relay, cookieState, r.PostFormValue("SAMLResponse"))
	}
	view := map[string]any{"endpoints": e, "signed": res.Signed, "name_id": res.NameID, "name_id_format": res.NameIDFormat, "encrypted": res.Encrypted}
	extra := map[string]any{"signed": res.Signed}
	if res.Encrypted {
		extra["encrypted"] = true
	}
	if res.Unsolicited {
		extra["started_at"] = "provider"
	}
	if res.Artifact {
		extra["binding"] = "artifact"
	}
	s.completeSSO(w, r, p, id, err, "acs", view, extra)
}

// handleSAMLMetadata serves the engine's metadata for a provider, for
// the identity provider to read: the entity id and the ACS URL, nothing
// secret, so anyone may fetch it.
func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	p, ok := s.provider(w, r)
	if !ok {
		return
	}
	if p.Kind != sso.KindSAML {
		writeError(w, http.StatusNotFound, "the provider is not a SAML provider")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, p.SPMetadata(s.samlEndpoints(r, p))) // #nosec G705 -- XML served as application/samlmetadata+xml with nosniff, every value escaped by SPMetadata; best effort: a client that went away gets nothing
}

// fetchSAMLMetadata fills a SAML provider's metadata from its URL
// before it is stored, so the entity id, the endpoint and the
// certificates are what the provider publishes now.
func (s *Server) fetchSAMLMetadata(ctx context.Context, p *sso.Provider) error {
	if p.Kind != sso.KindSAML || strings.TrimSpace(p.IdPMetadataURL) == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*p.Timeout())
	defer cancel()
	data, err := sso.FetchIdPMetadata(ctx, p.IdPMetadataURL, p.Timeout())
	if err != nil {
		return err
	}
	p.IdPMetadata = string(data)
	return nil
}

// samlAuditDetails is what the audit log keeps of a SAML provider.
func samlAuditDetails(d map[string]any, p sso.Provider) {
	d["idp_entity_id"], d["idp_sso_url"], d["idp_metadata_url"], d["sp_entity_id"], d["name_id_format"] = p.IdPEntityID, p.IdPSSOURL, p.IdPMetadataURL, p.SPEntityID, p.NameIDFormat
	d["username_attr"], d["group_attr"], d["allow_sha1"] = p.UsernameAttr, p.GroupAttr, p.AllowSHA1
	if certs, err := p.IdPCerts(); err == nil {
		d["certificates"] = len(certs)
	}
}

// handleSAMLSLO is the single logout service (D131-13): the provider's
// LogoutResponse to the engine's request, or its own LogoutRequest, on
// the redirect binding (a GET) or the POST binding.
func (s *Server) handleSAMLSLO(w http.ResponseWriter, r *http.Request) {
	p, ok := s.provider(w, r)
	if !ok {
		return
	}
	if p.Kind != sso.KindSAML {
		writeError(w, http.StatusBadRequest, "the provider is not a SAML provider")
		return
	}
	var form url.Values
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			writeError(w, http.StatusBadRequest, "the posted form could not be read")
			return
		}
		form = r.PostForm
	}
	e := s.samlEndpoints(r, p)
	res, err := s.saml.HandleSLO(p, e, sso.SLOMessage{RawQuery: r.URL.RawQuery, Form: form})
	ip := clientIP(r)
	if err != nil {
		s.cfg.Logger.Warn("saml single logout refused", "request_id", RequestID(r.Context()), "provider", p.ID, "err", err.Error())
		s.cfg.Audit.Log(auth.AuditEvent{Event: "logout", Via: "saml", IP: ip, OK: false, Error: err.Error(), Details: map[string]any{"provider": p.ID, "single_logout": "refused"}, RequestID: RequestID(r.Context())})
		writeError(w, http.StatusBadRequest, "the logout message was refused: "+err.Error())
		return
	}
	if res.Response {
		// The provider signed the browser out after the engine did.
		details := map[string]any{"provider": p.ID, "single_logout": "done", "status": res.Status}
		s.cfg.Audit.Log(auth.AuditEvent{Event: "logout", Via: "saml", IP: ip, OK: true, Details: details, RequestID: RequestID(r.Context())})
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	// The provider asks the engine to end a NameID's sessions.
	n := s.cfg.Auth.EndSSOSessions(p.ID, res.NameID, res.SessionIndexes)
	s.cfg.Audit.Log(auth.AuditEvent{Event: "logout", Via: "saml", IP: ip, OK: true, Details: map[string]any{"provider": p.ID, "single_logout": "provider", "name_id": res.NameID, "sessions": n}, RequestID: RequestID(r.Context())})
	if c, err := r.Cookie(SessionCookie); err == nil {
		s.cfg.Auth.DeleteSession(c.Value) // this browser too, whoever it was
	}
	s.setSessionCookie(w, r, "", -1)
	back, err := s.saml.LogoutResponseURL(p, e, res.ID, res.RelayState)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.Redirect(w, r, back, http.StatusFound) // #nosec G710 -- the configured provider's logout URL with the signed response; the relay state is only a query value on it
}
