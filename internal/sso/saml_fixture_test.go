// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

// TestSAMLRealResponse verifies a response a real identity provider
// made (SimpleSAMLphp 1.15 in a container, signing the response and the
// assertion with RSA-SHA1 over exclusive canonicalization, a transient
// NameID and three attributes), captured with its metadata and relay
// state in testdata/saml. The canonicalizer and the verifier are thus
// checked against another implementation's output, not just the test
// provider's.
func TestSAMLRealResponse(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile("testdata/saml/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}
	response, relay := read("simplesamlphp-response.b64"), read("simplesamlphp-relay-state.txt")
	p := Provider{ID: "lab", Kind: KindSAML, Name: "Lab", Enabled: true, IdPMetadata: read("simplesamlphp-idp-metadata.xml"), UsernameAttr: "email", EmailAttr: "email", GroupAttr: "eduPersonAffiliation", AllowSHA1: true}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.IdPEntityID != "http://127.0.0.1:8085/simplesaml/saml2/idp/metadata.php" || p.IdPSSOURL != "http://127.0.0.1:8085/simplesaml/saml2/idp/SSOService.php" || strings.Count(p.IdPCertPEM, "BEGIN") != 1 {
		t.Fatalf("metadata read: %q %q %d certificates", p.IdPEntityID, p.IdPSSOURL, strings.Count(p.IdPCertPEM, "BEGIN"))
	}
	e := SAMLEndpoints{ACS: "http://127.0.0.1:8086/acs", Metadata: "http://127.0.0.1:8086/metadata", EntityID: "http://127.0.0.1:8086/metadata"}
	issued := time.Date(2026, 11, 9, 0, 14, 28, 0, time.UTC)
	// The flow the response answers, as the engine would have kept it.
	keeper := func(now time.Time, p Provider) (*SAML, string) {
		s := NewSAML()
		s.Now = func() time.Time { return now }
		s.flows[relay] = samlFlow{provider: p.ID, requestID: "_6562cae9a1b3d1a9128c50c0b92207a0ce8c1f9a71a0b822", endpoints: e, created: now}
		return s, relay
	}
	s, state := keeper(issued.Add(2*time.Second), p)
	id, res, err := s.Complete(p, state, state, response)
	if err != nil {
		t.Fatal(err)
	}
	if res.Signed != "both" || res.NameIDFormat != nameIDTransient || res.AssertionID != "_1a0e57c83cbe2509fb3010b433071f91a6fe1c830c" {
		t.Errorf("result: %+v", res)
	}
	if id.Username != "user1@example.com" || id.Subject != "username:user1@example.com" || id.Email != "user1@example.com" || len(id.Groups) != 1 || id.Groups[0] != "group1" {
		t.Errorf("identity: %+v", id.SSOIdentity)
	}
	if id.Claims["uid"] != "1" || len(id.Warnings) != 1 || !strings.Contains(id.Warnings[0], "transient") {
		t.Errorf("claims %v warnings %v", id.Claims, id.Warnings)
	}
	// Without the SHA-1 allowance it is refused; after the assertion's
	// NotOnOrAfter (five minutes) it has expired; posted to another
	// ACS it is refused.
	strict := p
	strict.AllowSHA1 = false
	s, state = keeper(issued.Add(2*time.Second), strict)
	if _, _, err := s.Complete(strict, state, state, response); err == nil || !strings.Contains(err.Error(), "SHA-1") {
		t.Errorf("sha1: %v", err)
	}
	s, state = keeper(issued.Add(10*time.Minute), p)
	if _, _, err := s.Complete(p, state, state, response); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("late: %v", err)
	}
	s, state = keeper(issued.Add(2*time.Second), p)
	s.flows[state] = samlFlow{provider: p.ID, requestID: "_6562cae9a1b3d1a9128c50c0b92207a0ce8c1f9a71a0b822", endpoints: SAMLEndpoints{ACS: "http://other/acs", EntityID: e.EntityID}, created: s.Now()}
	if _, _, err := s.Complete(p, state, state, response); err == nil || !strings.Contains(err.Error(), "addressed to") {
		t.Errorf("other acs: %v", err)
	}
	// One byte of the assertion changed: the digest fails.
	raw, _ := decodeBase64(response)
	tampered := strings.Replace(string(raw), ">group1<", ">admins<", 1)
	s, state = keeper(issued.Add(2*time.Second), p)
	if _, _, err := s.Complete(p, state, state, base64.StdEncoding.EncodeToString([]byte(tampered))); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("tampered: %v", err)
	}
}
