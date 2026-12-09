// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso_test

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/sso/ssotest"
	"github.com/Wimanaconda/logline/internal/state"
)

func certKey(t *testing.T, certPEM string) *rsa.PublicKey {
	t.Helper()
	b, _ := pem.Decode([]byte(certPEM))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.PublicKey.(*rsa.PublicKey)
}

func samlRound(t *testing.T, p sso.Provider, idp *ssotest.SAMLIdP, opt ssotest.ResponseOptions) (sso.Identity, sso.SAMLResult, error) {
	t.Helper()
	s := sso.NewSAML()
	redirect, state, err := s.Begin(p, endpoints, false)
	if err != nil {
		t.Fatal(err)
	}
	req := ssotest.ParseRequest(t, redirect)
	return s.Complete(p, req.RelayState, state, idp.Response(req, opt))
}

// TestSAMLEncrypted: an assertion encrypted for the engine's key opens
// and is checked as one in the clear; RSA PKCS#1 v1.5 is refused; a
// provider that wants encryption refuses a clear assertion; the previous
// key still opens after a renewal (D131-10).
func TestSAMLEncrypted(t *testing.T) {
	idp := ssotest.NewSAML(t)
	st, err := sso.Open(t.TempDir(), secrets.Generate())
	if err != nil {
		t.Fatal(err)
	}
	p := idp.Provider()
	p.WantEncrypted = true
	p, err = st.Put(p, "admin")
	if err != nil || p.SPKey == "" {
		t.Fatalf("no key for a provider that wants encryption: %v", err)
	}
	pub := certKey(t, p.SPCert)
	for name, opt := range map[string]ssotest.ResponseOptions{
		"gcm, oaep":                {SignAssertion: true, EncryptTo: pub},
		"cbc, oaep":                {SignAssertion: true, EncryptTo: pub, CBC: true},
		"gcm, oaep 1.1 sha-256":    {SignAssertion: true, EncryptTo: pub, OAEP11: true},
		"signed response, gcm":     {SignResponse: true, EncryptTo: pub},
		"signed both, cbc, oaep11": {SignResponse: true, SignAssertion: true, EncryptTo: pub, CBC: true, OAEP11: true},
	} {
		id, res, err := samlRound(t, p, idp, opt)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !res.Encrypted || id.Username != "jane.doe@example.com" || len(id.Groups) != 2 || res.Signed == "" {
			t.Errorf("%s: %+v %+v", name, id.SSOIdentity, res)
		}
	}
	refusals := map[string]struct {
		opt  ssotest.ResponseOptions
		want string
	}{
		"pkcs#1 v1.5":      {ssotest.ResponseOptions{SignAssertion: true, EncryptTo: pub, RSA15: true}, "PKCS#1 v1.5, which is refused"},
		"in the clear":     {ssotest.ResponseOptions{SignAssertion: true}, "arrived in the clear"},
		"unsigned inside":  {ssotest.ResponseOptions{EncryptTo: pub}, "neither the response nor the assertion is signed"},
		"another key":      {ssotest.ResponseOptions{SignAssertion: true, EncryptTo: certKey(t, idp.CertPEM())}, "does not open with the engine's key"},
		"tampered, signed": {ssotest.ResponseOptions{SignAssertion: true, Tamper: true, EncryptTo: pub}, "digest does not match"},
	}
	for name, c := range refusals {
		if _, _, err := samlRound(t, p, idp, c.opt); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// After a renewal, an assertion for the old certificate still opens.
	renewed, err := st.RenewSPKey(p.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, res, err := samlRound(t, renewed, idp, ssotest.ResponseOptions{SignAssertion: true, EncryptTo: pub}); err != nil || !res.Encrypted {
		t.Errorf("the previous key: %v", err)
	}
	// A provider without a key cannot open one.
	plain := idp.Provider()
	if _, _, err := samlRound(t, plain, idp, ssotest.ResponseOptions{SignAssertion: true, EncryptTo: pub}); err == nil || !strings.Contains(err.Error(), "has no key") {
		t.Errorf("without a key: %v", err)
	}
}

// TestSAMLIdPInitiated: a provider that allows it takes a response that
// answers no request, once, landing on a local path only; one that does
// not allow it refuses (D131-12).
func TestSAMLIdPInitiated(t *testing.T) {
	idp := ssotest.NewSAML(t)
	p := idp.Provider()
	s := sso.NewSAML()
	var mu sync.Mutex
	seen := map[string]time.Time{}
	s.Seen = func(key string, until time.Time) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if _, ok := seen[key]; ok {
			return false, nil
		}
		seen[key] = until
		return true, nil
	}
	unsolicited := idp.Response(ssotest.Request{ACS: endpoints.ACS, Issuer: endpoints.EntityID}, ssotest.ResponseOptions{SignAssertion: true, Unsolicited: true})
	if _, _, err := s.CompleteUnsolicited(p, endpoints, "", unsolicited); err == nil || !strings.Contains(err.Error(), "does not allow") {
		t.Errorf("not allowed: %v", err)
	}
	p.AllowIdPInitiated = true
	id, res, err := s.CompleteUnsolicited(p, endpoints, "/#dashboards", unsolicited)
	if err != nil || id.Username != "jane.doe@example.com" || id.Return != "/#dashboards" || !res.Unsolicited {
		t.Fatalf("started at the provider: %+v %+v %v", id.SSOIdentity, res, err)
	}
	if _, _, err := s.CompleteUnsolicited(p, endpoints, "", unsolicited); err == nil || !strings.Contains(err.Error(), "used before") {
		t.Errorf("a replay: %v", err)
	}
	for relay, want := range map[string]string{"https://evil.example/": "", "//evil.example/x": "", "/\\evil": "", "javascript:alert(1)": "", "/#search": "/#search"} {
		r := idp.Response(ssotest.Request{ACS: endpoints.ACS, Issuer: endpoints.EntityID}, ssotest.ResponseOptions{SignAssertion: true, Unsolicited: true})
		if id, _, err := s.CompleteUnsolicited(p, endpoints, relay, r); err != nil || id.Return != want {
			t.Errorf("relay %q: return %q %v", relay, id.Return, err)
		}
	}
	// One that answers no request must say it was meant for this engine:
	// its audience and its recipient (D417-20).
	for name, opt := range map[string]ssotest.ResponseOptions{
		"no audience":  {SignAssertion: true, Unsolicited: true, NoAudience: true},
		"no recipient": {SignAssertion: true, Unsolicited: true, NoRecipient: true},
	} {
		r := idp.Response(ssotest.Request{ACS: endpoints.ACS, Issuer: endpoints.EntityID}, opt)
		if _, _, err := s.CompleteUnsolicited(p, endpoints, "", r); err == nil || !strings.Contains(err.Error(), "must name this engine") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A response that answers a request is not one started at the provider.
	solicited := idp.Response(ssotest.Request{ID: "_req1", ACS: endpoints.ACS, Issuer: endpoints.EntityID}, ssotest.ResponseOptions{SignAssertion: true})
	if _, _, err := s.CompleteUnsolicited(p, endpoints, "", solicited); err == nil || !strings.Contains(err.Error(), "answers a request") {
		t.Errorf("a solicited response: %v", err)
	}
	// The flow path still refuses a response that answers nothing.
	redirect, state, _ := s.Begin(p, endpoints, false)
	req := ssotest.ParseRequest(t, redirect)
	if _, _, err := s.Complete(p, req.RelayState, state, idp.Response(req, ssotest.ResponseOptions{SignAssertion: true, Unsolicited: true})); err == nil || !strings.Contains(err.Error(), "answers no request") {
		t.Errorf("unsolicited on a flow: %v", err)
	}
	if s.Pending(state) {
		t.Error("a failed completion left its flow pending")
	}
}

// TestAssertionRecord: the shared record takes an assertion once and
// forgets it after it expires.
func TestAssertionRecord(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 11, 1, 0, 0, 0, time.UTC)
	rec := sso.AssertionRecord(st, func() time.Time { return now })
	if fresh, err := rec("p a1", now.Add(time.Minute)); !fresh || err != nil {
		t.Fatalf("first: %v %v", fresh, err)
	}
	if fresh, _ := rec("p a1", now.Add(time.Minute)); fresh {
		t.Error("taken twice")
	}
	if fresh, _ := rec("p a2", now.Add(time.Minute)); !fresh {
		t.Error("another assertion refused")
	}
	now = now.Add(2 * time.Minute)
	if fresh, _ := rec("p a1", now.Add(time.Minute)); !fresh {
		t.Error("an expired record still held")
	}
}
