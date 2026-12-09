// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

// savedProvider saves p through a store, so it gets the engine's key.
func savedProvider(t *testing.T, p sso.Provider) sso.Provider {
	t.Helper()
	st, err := sso.Open(t.TempDir(), secrets.Generate())
	if err != nil {
		t.Fatal(err)
	}
	out, err := st.Put(p, "admin")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSAMLSingleLogout: a sign-in records what logout needs; signing out
// sends a LogoutRequest the engine's certificate verifies; the
// provider's response must answer it and be signed; the provider's own
// LogoutRequest, signed on either binding, names who to sign out and is
// answered with a signed LogoutResponse (D131-13).
func TestSAMLSingleLogout(t *testing.T) {
	idp := ssotest.NewSAML(t)
	idp.SLOURL = "https://idp.test/slo"
	p := idp.Provider()
	p.SingleLogout = true
	p = savedProvider(t, p)
	if p.IdPSLOURL != idp.SLOURL || p.SPKey == "" {
		t.Fatalf("provider: slo %q key %v", p.IdPSLOURL, p.SPKey != "")
	}
	if md := p.SPMetadata(endpoints); !strings.Contains(md, `<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="`+endpoints.SLO+`"/>`) {
		t.Errorf("metadata lacks the SLO service:\n%s", md)
	}
	// The sign-in records the NameID and the session index.
	id, res, err := samlRound(t, p, idp, ssotest.ResponseOptions{SignAssertion: true})
	if err != nil || id.Session == nil || id.Session.NameID != "jane.doe@example.com" || id.Session.SessionIndex == "" || id.Session.SessionIndex != res.SessionIndex {
		t.Fatalf("sign-in: %+v %+v %v", id.Session, res, err)
	}

	s := sso.NewSAML()
	out, err := s.BeginLogout(p, endpoints, id.Session.NameID, id.Session.NameIDFormat, id.Session.SessionIndex)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(out)
	raw := u.RawQuery
	i := strings.Index(raw, "&Signature=")
	sig, _ := base64.StdEncoding.DecodeString(u.Query().Get("Signature"))
	sum := sha256.Sum256([]byte(raw[:i]))
	if !strings.HasPrefix(out, idp.SLOURL+"?SAMLRequest=") || rsa.VerifyPKCS1v15(certKey(t, p.SPCert), crypto.SHA256, sum[:], sig) != nil {
		t.Fatalf("logout request not signed by the engine: %s", out)
	}
	deflated, _ := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	inflated, _ := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
	var lr struct {
		ID           string `xml:"ID,attr"`
		NameID       string `xml:"NameID"`
		SessionIndex string `xml:"SessionIndex"`
	}
	if err := xml.Unmarshal(inflated, &lr); err != nil || lr.NameID != "jane.doe@example.com" || lr.SessionIndex != id.Session.SessionIndex {
		t.Fatalf("logout request: %+v %v\n%s", lr, err, inflated)
	}
	// The provider's answer, signed; then the same again is unknown.
	answer := idp.RedirectQuery("SAMLResponse", idp.LogoutResponse(lr.ID, endpoints.SLO), "", false)
	if r, err := s.HandleSLO(p, endpoints, sso.SLOMessage{RawQuery: answer}); err != nil || !r.Response || !strings.HasSuffix(r.Status, "Success") {
		t.Errorf("logout response: %+v %v", r, err)
	}
	if _, err := s.HandleSLO(p, endpoints, sso.SLOMessage{RawQuery: answer}); err == nil || !strings.Contains(err.Error(), "answers no logout") {
		t.Errorf("a logout response twice: %v", err)
	}

	// The provider's own LogoutRequest, on the redirect binding.
	req := idp.RedirectQuery("SAMLRequest", idp.LogoutRequest("_idplr1", "jane.doe@example.com", "s1", endpoints.SLO), "back-to-idp", false)
	r, err := s.HandleSLO(p, endpoints, sso.SLOMessage{RawQuery: req})
	if err != nil || !r.Request || r.ID != "_idplr1" || r.NameID != "jane.doe@example.com" || len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != "s1" || r.RelayState != "back-to-idp" {
		t.Fatalf("provider's logout request: %+v %v", r, err)
	}
	back, err := s.LogoutResponseURL(p, endpoints, r.ID, r.RelayState)
	if err != nil || !strings.HasPrefix(back, idp.SLOURL+"?SAMLResponse=") || !strings.Contains(back, "&RelayState=back-to-idp&SigAlg=") || !strings.Contains(back, "&Signature=") {
		t.Errorf("the answer: %s %v", back, err)
	}
	// Unsigned, tampered, another destination: refused.
	refusals := map[string]sso.SLOMessage{
		"unsigned":      {RawQuery: idp.RedirectQuery("SAMLRequest", idp.LogoutRequest("_x", "jane.doe@example.com", "s1", endpoints.SLO), "", true)},
		"tampered":      {RawQuery: strings.Replace(req, "RelayState=back-to-idp", "RelayState=elsewhere", 1)},
		"elsewhere":     {RawQuery: idp.RedirectQuery("SAMLRequest", idp.LogoutRequest("_y", "jane.doe@example.com", "s1", "https://other.example/slo"), "", false)},
		"unsigned post": {Form: url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(idp.LogoutRequest("_z", "jane", "s1", endpoints.SLO)))}}},
		"nothing":       {},
	}
	for name, m := range refusals {
		if _, err := s.HandleSLO(p, endpoints, m); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// The POST binding, with the XML signature.
	posted := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(idp.SignedLogoutRequestXML("_post1", "jane.doe@example.com", endpoints.SLO)))}}
	if r, err := s.HandleSLO(p, endpoints, sso.SLOMessage{Form: posted}); err != nil || !r.Request || r.NameID != "jane.doe@example.com" {
		t.Errorf("POST binding: %+v %v", r, err)
	}
	// A provider without single logout takes none of it.
	p.SingleLogout = false
	if _, err := s.HandleSLO(p, endpoints, sso.SLOMessage{RawQuery: req}); err == nil {
		t.Error("a provider without single logout took a logout request")
	}
}

// TestSAMLArtifact: with the artifact binding the request asks for an
// artifact; the engine resolves it at the provider with a signed
// ArtifactResolve and checks the Response it gets as a posted one
// (D131-14).
func TestSAMLArtifact(t *testing.T) {
	idp := ssotest.NewSAML(t)
	var lastReq ssotest.Request
	var resolves int
	ars := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resolves++
		body, _ := io.ReadAll(r.Body)
		var env struct {
			Body struct {
				Resolve struct {
					ID       string `xml:"ID,attr"`
					Artifact string `xml:"Artifact"`
					Sig      struct {
						Value string `xml:"SignatureValue"`
					} `xml:"Signature"`
				} `xml:"ArtifactResolve"`
			} `xml:"Body"`
		}
		if r.Header.Get("SOAPAction") == "" || xml.Unmarshal(body, &env) != nil || env.Body.Resolve.Sig.Value == "" {
			w.WriteHeader(500)
			return
		}
		io.WriteString(w, idp.ArtifactResponse(env.Body.Resolve.ID, idp.ResponseXML(lastReq, ssotest.ResponseOptions{SignAssertion: true})))
	}))
	defer ars.Close()
	idp.ArtifactURL = ars.URL + "/resolve"
	p := idp.Provider()
	p.Binding = sso.BindingArtifact
	p = savedProvider(t, p)
	if p.IdPArtifactURL != idp.ArtifactURL {
		t.Fatalf("artifact service %q", p.IdPArtifactURL)
	}
	if md := p.SPMetadata(endpoints); !strings.Contains(md, `Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"`) {
		t.Errorf("metadata lacks the artifact ACS:\n%s", md)
	}
	s := sso.NewSAML()
	redirect, state, err := s.Begin(p, endpoints, false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(redirect)
	deflated, _ := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	inflated, _ := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
	if !strings.Contains(string(inflated), `ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"`) {
		t.Errorf("the request does not ask for an artifact: %s", inflated)
	}
	lastReq = ssotest.ParseRequest(t, redirect)
	id, res, err := s.CompleteArtifact(context.Background(), p, lastReq.RelayState, state, idp.Artifact())
	if err != nil || id.Username != "jane.doe@example.com" || !res.Artifact || resolves != 1 {
		t.Fatalf("artifact sign-in: %+v %+v %v", id.SSOIdentity, res, err)
	}
	// An artifact of another provider is not sent anywhere.
	other := ssotest.NewSAML(t)
	other.EntityID = "https://other.example/idp"
	redirect, state, _ = s.Begin(p, endpoints, false)
	lastReq = ssotest.ParseRequest(t, redirect)
	if _, _, err := s.CompleteArtifact(context.Background(), p, lastReq.RelayState, state, other.Artifact()); err == nil || !strings.Contains(err.Error(), "not from the provider") || resolves != 1 {
		t.Errorf("another provider's artifact: %v (%d resolves)", err, resolves)
	}
	// A provider not on the artifact binding refuses one.
	post := idp.Provider()
	redirect, state, _ = s.Begin(post, endpoints, false)
	lastReq = ssotest.ParseRequest(t, redirect)
	if _, _, err := s.CompleteArtifact(context.Background(), post, lastReq.RelayState, state, idp.Artifact()); err == nil || !strings.Contains(err.Error(), "not set to the artifact binding") {
		t.Errorf("a POST provider took an artifact: %v", err)
	}
}
