// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

var endpoints = sso.SAMLEndpoints{ACS: "https://logline.example/api/auth/saml/saml/acs", Metadata: "https://logline.example/api/auth/saml/saml/metadata", EntityID: "https://logline.example/api/auth/saml/saml/metadata", SLO: "https://logline.example/api/auth/saml/saml/slo"}

func TestSAMLProviderFromMetadata(t *testing.T) {
	idp := ssotest.NewSAML(t)
	p := idp.Provider()
	if p.IdPEntityID != idp.EntityID || p.IdPSSOURL != idp.SSOURL || !strings.HasPrefix(p.IdPCertPEM, "-----BEGIN CERTIFICATE-----") || strings.Count(p.IdPCertPEM, "BEGIN") != 1 {
		t.Errorf("from metadata: entity=%q sso=%q certs=%d", p.IdPEntityID, p.IdPSSOURL, strings.Count(p.IdPCertPEM, "BEGIN"))
	}
	if p.EmailAttr != "mail" || p.DisplayAttr != "displayName" || p.GroupAttr != "groups" || p.UsernameAttr != "" {
		t.Errorf("defaults: %+v", p)
	}
	e := p.Endpoints("https://logline.example")
	if e != endpoints {
		t.Errorf("endpoints: %+v", e)
	}
	p.SPEntityID = "urn:logline:prod"
	if p.Endpoints("https://logline.example").EntityID != "urn:logline:prod" {
		t.Error("sp_entity_id is not the entity id")
	}
	md := p.SPMetadata(e)
	for _, want := range []string{`entityID="https://logline.example/api/auth/saml/saml/metadata"`, `WantAssertionsSigned="true"`, `Location="` + e.ACS + `"`, `HTTP-POST`} {
		if !strings.Contains(md, want) {
			t.Errorf("SP metadata lacks %s:\n%s", want, md)
		}
	}
	// Typed instead of metadata: the same provider by hand, a bare
	// base64 certificate accepted.
	typed := sso.Provider{ID: "typed", Kind: sso.KindSAML, Name: "Typed", IdPEntityID: idp.EntityID, IdPSSOURL: idp.SSOURL, IdPCertPEM: idp.CertBase64()}
	if err := typed.Validate(); err != nil || typed.IdPCertPEM != p.IdPCertPEM {
		t.Errorf("typed: %v (certs equal: %v)", err, typed.IdPCertPEM == p.IdPCertPEM)
	}
	for _, bad := range []sso.Provider{
		{ID: "x", Kind: sso.KindSAML, Name: "x"},
		{ID: "x", Kind: sso.KindSAML, Name: "x", IdPEntityID: "urn:idp", IdPSSOURL: "ftp://idp", IdPCertPEM: idp.CertPEM()},
		{ID: "x", Kind: sso.KindSAML, Name: "x", IdPEntityID: "urn:idp", IdPSSOURL: "https://idp/sso", IdPCertPEM: "not a cert"},
		{ID: "x", Kind: sso.KindSAML, Name: "x", IdPEntityID: "urn:idp", IdPSSOURL: "https://idp/sso", IdPCertPEM: idp.CertPEM(), Issuer: "https://x"},
		{ID: "x", Kind: sso.KindSAML, Name: "x", IdPEntityID: "urn:idp", IdPSSOURL: "https://idp/sso", IdPCertPEM: idp.CertPEM(), NameIDFormat: "email"},
		{ID: "x", Kind: sso.KindSAML, Name: "x", IdPMetadataURL: "http://idp.example/metadata", IdPEntityID: "urn:idp", IdPSSOURL: "https://idp/sso", IdPCertPEM: idp.CertPEM()},
		{ID: "x", Kind: sso.KindSAML, Name: "x", IdPMetadata: strings.Replace(idp.Metadata(), "IDPSSODescriptor", "SPSSODescriptor", 2)},
		{ID: "x", Kind: sso.KindOIDC, Name: "x", Issuer: "https://x", ClientID: "c", IdPEntityID: "urn:idp"},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

// TestSAMLSignIn runs the whole flow against the test provider with the
// three ways a response is signed, and reads the identity from the
// NameID and the attributes.
func TestSAMLSignIn(t *testing.T) {
	idp := ssotest.NewSAML(t)
	p := idp.Provider()
	for _, opt := range []ssotest.ResponseOptions{{SignAssertion: true}, {SignResponse: true}, {SignResponse: true, SignAssertion: true}} {
		s := sso.NewSAML()
		redirect, state, err := s.Begin(p, endpoints, false)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(redirect, idp.SSOURL+"?") || !strings.Contains(redirect, "SAMLRequest=") || !strings.Contains(redirect, "RelayState="+state) {
			t.Fatalf("redirect: %s", redirect)
		}
		req := ssotest.ParseRequest(t, redirect)
		if req.ACS != endpoints.ACS || req.Issuer != endpoints.EntityID || req.Destination != idp.SSOURL || !strings.HasPrefix(req.ID, "_") || req.RelayState != state {
			t.Fatalf("request: %+v", req)
		}
		id, res, err := s.Complete(p, req.RelayState, state, idp.Response(req, opt))
		if err != nil {
			t.Fatalf("%+v: %v", opt, err)
		}
		if id.Username != "jane.doe@example.com" || id.Subject != "jane.doe@example.com" || id.DisplayName != "Jane Doe" || id.Email != "jane@example.com" || id.Provider != "saml" {
			t.Errorf("identity: %+v", id.SSOIdentity)
		}
		if len(id.Groups) != 2 || id.Groups[0] != "Logline Admins" || len(id.Warnings) != 0 || id.Test {
			t.Errorf("groups %v warnings %v", id.Groups, id.Warnings)
		}
		want := map[bool]map[bool]string{true: {true: "both", false: "response"}, false: {true: "assertion"}}[opt.SignResponse][opt.SignAssertion]
		if res.Signed != want || res.NameID != "jane.doe@example.com" || res.NameIDFormat != sso.NameIDEmail || res.AssertionID == "" {
			t.Errorf("result: %+v", res)
		}
		if id.Claims["NameID"] != "jane.doe@example.com" || id.Claims["displayName"] != "Jane Doe" {
			t.Errorf("claims: %v", id.Claims)
		}
		// A flow is good once.
		if _, _, err := s.Complete(p, req.RelayState, state, idp.Response(req, opt)); !errors.Is(err, sso.ErrFlowUnknown) {
			t.Errorf("second completion: %v", err)
		}
	}
}

func TestSAMLAttributes(t *testing.T) {
	idp := ssotest.NewSAML(t)
	idp.NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	idp.NameID = "_random-every-time"
	idp.Attributes = []ssotest.Attribute{
		{Name: "urn:oid:0.9.2342.19200300.100.1.1", FriendlyName: "uid", Values: []string{"jdoe"}},
		{Name: "urn:oid:0.9.2342.19200300.100.1.3", FriendlyName: "mail", Values: []string{"jane@example.com"}},
		{Name: "eduPersonAffiliation", Values: []string{"staff", "member"}},
	}
	p := idp.Provider()
	s := sso.NewSAML()
	run := func(p sso.Provider) (sso.Identity, error) {
		redirect, state, err := s.Begin(p, endpoints, true)
		if err != nil {
			t.Fatal(err)
		}
		req := ssotest.ParseRequest(t, redirect)
		id, _, err := s.Complete(p, state, state, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true}))
		return id, err
	}
	// A transient NameID and no username attribute: no account could
	// be found again.
	if _, err := run(p); err == nil || !strings.Contains(err.Error(), "transient") {
		t.Errorf("transient without username attribute: %v", err)
	}
	p.UsernameAttr, p.GroupAttr = "UID", "eduPersonAffiliation"
	id, err := run(p)
	if err != nil {
		t.Fatal(err)
	}
	if id.Username != "jdoe" || id.Subject != "username:jdoe" || id.Email != "jane@example.com" || len(id.Groups) != 2 || id.Groups[1] != "member" || !id.Test {
		t.Errorf("identity: %+v", id.SSOIdentity)
	}
	if len(id.Warnings) != 1 || !strings.Contains(id.Warnings[0], "transient") {
		t.Errorf("warnings: %v", id.Warnings)
	}
	// An attribute that is not there is named with those that are.
	p.UsernameAttr = "sAMAccountName"
	if _, err := run(p); err == nil || !strings.Contains(err.Error(), `"sAMAccountName"`) || !strings.Contains(err.Error(), "uid") {
		t.Errorf("missing attribute: %v", err)
	}
	// The NameID has no format: it is the subject; the groups attribute
	// missing is a warning.
	idp.NameIDFormat, idp.NameID = "", "jdoe"
	p.UsernameAttr, p.GroupAttr = "", "memberOf"
	id, err = run(p)
	if err != nil || id.Subject != "jdoe" || len(id.Groups) != 0 || len(id.Warnings) != 1 || !strings.Contains(id.Warnings[0], `"memberOf"`) {
		t.Errorf("no groups: %v %+v %v", err, id.SSOIdentity, id.Warnings)
	}
}

// TestSAMLRefusals is every way a response is turned away.
func TestSAMLRefusals(t *testing.T) {
	idp := ssotest.NewSAML(t)
	p := idp.Provider()
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	cases := []struct {
		name string
		opt  ssotest.ResponseOptions
		want string
	}{
		{"unsigned", ssotest.ResponseOptions{}, "neither the response nor the assertion is signed"},
		{"tampered assertion", ssotest.ResponseOptions{SignAssertion: true, Tamper: true}, "digest does not match"},
		{"tampered inside a signed response", ssotest.ResponseOptions{SignResponse: true, Tamper: true}, "digest does not match"},
		{"another key", ssotest.ResponseOptions{SignAssertion: true, Key: otherKey}, "does not verify with the provider's certificate"},
		{"sha1", ssotest.ResponseOptions{SignAssertion: true, SHA1: true}, "SHA-1"},
		{"expired", ssotest.ResponseOptions{SignAssertion: true, Expired: true}, "expired"},
		{"not yet valid", ssotest.ResponseOptions{SignAssertion: true, Early: true}, "not valid before"},
		{"other audience", ssotest.ResponseOptions{SignAssertion: true, Audience: "https://other.example"}, "not for this engine's entity id"},
		{"other recipient", ssotest.ResponseOptions{SignAssertion: true, Recipient: "https://other.example/acs"}, "addressed to"},
		{"another request", ssotest.ResponseOptions{SignAssertion: true, InResponseTo: "_someone-elses"}, "another request"},
		{"unsolicited", ssotest.ResponseOptions{SignAssertion: true}, "started at the provider"},
		{"failed status", ssotest.ResponseOptions{SignAssertion: true, Status: "urn:oasis:names:tc:SAML:2.0:status:Responder"}, "the provider answered Responder"},
		{"wrapped assertion", ssotest.ResponseOptions{SignAssertion: true, ExtraAssertion: true}, "2 assertions"},
		{"wrapped in a signed response", ssotest.ResponseOptions{SignResponse: true, ExtraAssertion: true}, "2 assertions"},
		{"encrypted", ssotest.ResponseOptions{SignResponse: true, Encrypted: true}, "encrypted"},
		{"no authentication statement", ssotest.ResponseOptions{SignAssertion: true, NoAuthnStatement: true}, "no authentication statement"},
	}
	s := sso.NewSAML()
	for _, c := range cases {
		redirect, state, err := s.Begin(p, endpoints, false)
		if err != nil {
			t.Fatal(err)
		}
		req := ssotest.ParseRequest(t, redirect)
		resp := idp.Response(req, c.opt)
		if c.name == "unsolicited" {
			// No InResponseTo on the response element (a sign-in started
			// at the provider); the assertion inside keeps its own, and
			// the response is refused before it is read.
			xml := idp.ResponseXML(req, ssotest.ResponseOptions{SignAssertion: true})
			resp = b64(strings.Replace(xml, ` InResponseTo="`+req.ID+`" IssueInstant`, ` IssueInstant`, 1))
		}
		_, _, err = s.Complete(p, state, state, resp)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	// SHA-1 goes through when the provider allows it.
	p.AllowSHA1 = true
	redirect, state, _ := s.Begin(p, endpoints, false)
	req := ssotest.ParseRequest(t, redirect)
	if _, res, err := s.Complete(p, state, state, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true, SHA1: true})); err != nil || res.Signed != "assertion" {
		t.Errorf("sha1 allowed: %v %+v", err, res)
	}
	p.AllowSHA1 = false
	// The flow, not the response: an unknown state, the cookie of
	// another browser, a disabled provider, a replayed assertion.
	if _, _, err := s.Complete(p, "nope", "nope", "x"); !errors.Is(err, sso.ErrFlowUnknown) {
		t.Errorf("unknown state: %v", err)
	}
	redirect, state, _ = s.Begin(p, endpoints, false)
	if _, _, err := s.Complete(p, state, "other", "x"); !errors.Is(err, sso.ErrFlowMismatch) {
		t.Errorf("cookie mismatch: %v", err)
	}
	off := p
	off.Enabled = false
	if _, _, err := s.Begin(off, endpoints, false); !errors.Is(err, sso.ErrDisabled) {
		t.Errorf("disabled begin: %v", err)
	}
	if _, _, err := s.Begin(off, endpoints, true); err != nil {
		t.Errorf("disabled try: %v", err)
	}
	redirect, state, _ = s.Begin(p, endpoints, false)
	req = ssotest.ParseRequest(t, redirect)
	resp := idp.Response(req, ssotest.ResponseOptions{SignAssertion: true})
	if _, _, err := s.Complete(p, state, state, resp); err != nil {
		t.Fatal(err)
	}
	// The same response through a new flow: it answers the old request.
	_, state2, _ := s.Begin(p, endpoints, false)
	if _, _, err := s.Complete(p, state2, state2, resp); err == nil || !strings.Contains(err.Error(), "another request") {
		t.Errorf("an old response for a new flow: %v", err)
	}
	// Wrong provider for the flow.
	redirect, state, _ = s.Begin(p, endpoints, false)
	req = ssotest.ParseRequest(t, redirect)
	q := p
	q.ID = "other"
	if _, _, err := s.Complete(q, state, state, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true})); !errors.Is(err, sso.ErrFlowUnknown) {
		t.Errorf("other provider: %v", err)
	}
	// A clock far off: the flow keeper's clock is what counts.
	s.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	redirect, state, _ = s.Begin(p, endpoints, false)
	req = ssotest.ParseRequest(t, redirect)
	if _, _, err := s.Complete(p, state, state, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true})); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("engine clock ahead: %v", err)
	}
}

func TestSAMLCheck(t *testing.T) {
	idp := ssotest.NewSAML(t)
	md := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(idp.Metadata())) }))
	defer md.Close()
	p := idp.Provider()
	p.IdPMetadataURL = md.URL + "/metadata"
	p.AllowSHA1 = true
	ctx := context.Background()
	out, warnings, err := sso.CheckSAML(ctx, p, endpoints)
	if err != nil {
		t.Fatal(err)
	}
	if out.EntityID != idp.EntityID || len(out.Certificates) != 1 || out.Certificates[0].Fingerprint != idp.Fingerprint() || out.Certificates[0].KeyBits != 2048 || !out.MetadataFresh || out.Endpoints != endpoints {
		t.Errorf("check: %+v", out)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "SHA-1") {
		t.Errorf("warnings: %v", warnings)
	}
	// The provider rotates its key: the metadata at the URL differs.
	other := ssotest.NewSAML(t)
	other.EntityID, other.SSOURL = idp.EntityID, idp.SSOURL
	md2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(other.Metadata())) }))
	defer md2.Close()
	p.IdPMetadataURL, p.AllowSHA1, p.IdPSSOURL = md2.URL, false, "http://idp.example/sso"
	out, warnings, err = sso.CheckSAML(ctx, p, endpoints)
	if err != nil || out.MetadataFresh || len(warnings) != 2 || !strings.Contains(warnings[0], "in the clear") || !strings.Contains(warnings[1], "differs") {
		t.Errorf("rotated: %v %+v %v", err, out, warnings)
	}
	// A metadata URL that is not https is refused, and a dead one
	// reported.
	if _, err := sso.FetchIdPMetadata(ctx, "http://idp.example/metadata", time.Second); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("http metadata: %v", err)
	}
	md2.Close()
	if _, _, err := sso.CheckSAML(ctx, p, endpoints); err == nil {
		t.Error("a dead metadata URL was not reported")
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
