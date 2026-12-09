// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
)

// TestSPKeyAndSignedRequests: a provider that signs its requests gets a
// key of the engine's when saved, sealed at rest and never shown; its
// AuthnRequest carries a redirect-binding signature the certificate in
// the metadata verifies; a renewal keeps the old key as the previous
// (D131-8, D131-9).
func TestSPKeyAndSignedRequests(t *testing.T) {
	idp := ssotest.NewSAML(t)
	dir := t.TempDir()
	st, err := sso.Open(dir, secrets.Generate())
	if err != nil {
		t.Fatal(err)
	}
	p := idp.Provider()
	p.SignRequests = true
	saved, err := st.Put(p, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if saved.SPKey == "" || saved.SPCert == "" {
		t.Fatal("no key made for a provider that signs its requests")
	}
	pub := saved.Public()
	if pub.SPKey != "" || pub.SPPrevKey != "" || !pub.SPKeySet || pub.SPCert == "" {
		t.Errorf("public view: key %q set %v cert %v", pub.SPKey, pub.SPKeySet, pub.SPCert != "")
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "sso.json"))
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Error("sso.json holds the key in the clear")
	}
	// Saving again from the API's view keeps the key; a sent key is ignored.
	pub.SPKey = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	again, err := st.Put(pub, "admin")
	if err != nil || again.SPKey != saved.SPKey || again.SPCert != saved.SPCert {
		t.Fatalf("saved again: %v", err)
	}

	s := sso.NewSAML()
	redirect, _, err := s.Begin(again, endpoints, false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(redirect)
	rawQ := u.RawQuery
	i := strings.Index(rawQ, "&Signature=")
	if i < 0 || !strings.HasPrefix(rawQ, "SAMLRequest=") || !strings.Contains(rawQ, "&RelayState=") || !strings.Contains(rawQ, "&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256") {
		t.Fatalf("redirect query: %s", rawQ)
	}
	sig, err := base64.StdEncoding.DecodeString(u.Query().Get("Signature"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(again.SPCert))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(rawQ[:i]))
	if err := rsa.VerifyPKCS1v15(cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("the request's signature does not verify: %v", err)
	}
	if req := ssotest.ParseRequest(t, redirect); req.ACS != endpoints.ACS {
		t.Errorf("the signed request: %+v", req)
	}
	md := again.SPMetadata(endpoints)
	certB64 := base64.StdEncoding.EncodeToString(block.Bytes)
	if !strings.Contains(md, `AuthnRequestsSigned="true"`) || strings.Count(md, certB64) != 2 || !strings.Contains(md, `use="signing"`) || !strings.Contains(md, `use="encryption"`) {
		t.Errorf("metadata:\n%s", md)
	}

	renewed, err := st.RenewSPKey(p.ID, "admin")
	if err != nil || renewed.SPKey == again.SPKey || renewed.SPPrevKey != again.SPKey || renewed.SPPrevCert != again.SPCert {
		t.Fatalf("renewal: %v", err)
	}
	if md := renewed.SPMetadata(endpoints); strings.Count(md, "<md:KeyDescriptor") != 3 {
		t.Errorf("metadata after a renewal lists %d keys", strings.Count(md, "<md:KeyDescriptor"))
	}
	if _, err := st.RenewSPKey("nope", "admin"); err == nil {
		t.Error("renewed an unknown provider")
	}
	// A provider that signs nothing has no key and an unsigned request.
	plain := idp.Provider()
	plain.ID = "plain"
	p2, err := st.Put(plain, "admin")
	if err != nil || p2.SPKey != "" {
		t.Fatalf("plain provider: %v", err)
	}
	r2, _, _ := s.Begin(p2, endpoints, false)
	if strings.Contains(r2, "Signature=") || !strings.Contains(p2.SPMetadata(endpoints), `AuthnRequestsSigned="false"`) {
		t.Errorf("an unsigned provider signed: %s", r2)
	}
}

// TestSAMLECDSA: a response signed with ECDSA verifies against an EC
// certificate; a signature that is not the certificate's is refused
// (D131-11).
func TestSAMLECDSA(t *testing.T) {
	idp := ssotest.NewSAMLEC(t)
	p := idp.Provider()
	for _, opt := range []ssotest.ResponseOptions{{SignAssertion: true}, {SignResponse: true}} {
		s := sso.NewSAML()
		redirect, state, err := s.Begin(p, endpoints, false)
		if err != nil {
			t.Fatal(err)
		}
		req := ssotest.ParseRequest(t, redirect)
		id, res, err := s.Complete(p, req.RelayState, state, idp.Response(req, opt))
		if err != nil || id.Username != "jane.doe@example.com" || res.Signed == "" {
			t.Fatalf("%+v: %v %+v", opt, err, res)
		}
	}
	// The same EC response against another EC provider's certificate.
	other := ssotest.NewSAMLEC(t)
	p2 := other.Provider()
	s := sso.NewSAML()
	redirect, state, _ := s.Begin(p2, endpoints, false)
	req := ssotest.ParseRequest(t, redirect)
	idp.EntityID = other.EntityID
	if _, _, err := s.Complete(p2, req.RelayState, state, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true})); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Errorf("another key: %v", err)
	}
}
