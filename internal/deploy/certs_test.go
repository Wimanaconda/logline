// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/state"
)

// agentKey is an agent's key pair and the PEM of its public key.
func agentKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func parseCert(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(p))
	if b == nil {
		t.Fatalf("not a PEM: %q", p)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func enrolled(t *testing.T, r *Registry, host string) Agent {
	t.Helper()
	_, key, err := r.CreateKey("k-"+host, nil, 0, 0, "test")
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := r.Enroll(key, agent.EnrollRequest{Facts: agent.Facts{Hostname: host, OS: "linux"}})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func agentByID(t *testing.T, r *Registry, id string) *Agent {
	t.Helper()
	all, err := r.Agents()
	if err != nil {
		t.Fatal(err)
	}
	for i := range all {
		if all[i].ID == id {
			return &all[i]
		}
	}
	t.Fatalf("no agent %s", id)
	return nil
}

// TestCertIssueAndVerify: a certificate names its agent, chains to the
// agents CA, and is refused for another agent, after a revocation and
// from another CA; the CA is made once and kept private.
func TestCertIssueAndVerify(t *testing.T) {
	dir := t.TempDir()
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := New(st)
	a, b := enrolled(t, r, "web-01"), enrolled(t, r, "web-02")
	_, pub := agentKey(t)
	certPEM, rec, err := r.IssueCert(a.ID, pub, "")
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, certPEM)
	if c.Subject.CommonName != a.ID || SerialOf(c) != rec.Serial || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("certificate: %+v", c.Subject)
	}
	if d := rec.Expires.Sub(rec.Issued); d < CertLife-10*time.Minute || d > CertLife {
		t.Errorf("life: %s", d)
	}
	now := time.Now()
	ag := agentByID(t, r, a.ID)
	if err := r.VerifyCert(ag, c, now); err != nil {
		t.Errorf("verify: %v", err)
	}
	if v, why := r.JudgeCert(ag, c, true, false, now); v != CertAccept {
		t.Errorf("judge, the current certificate: %v %s", v, why)
	}
	// Another agent's secret with this certificate: refused.
	if err := r.VerifyCert(agentByID(t, r, b.ID), c, now); !errors.Is(err, ErrCertMismatch) {
		t.Errorf("another agent's certificate: %v", err)
	}
	// A certificate with the right name and serial from another CA.
	forged := forge(t, c)
	if err := r.VerifyCert(ag, forged, now); !errors.Is(err, ErrCertMismatch) {
		t.Errorf("another CA: %v", err)
	}
	// The CA is made once: a second registry on the store signs with it.
	r2 := New(st)
	ca1, _ := r.CA()
	ca2, err := r2.CA()
	if err != nil || ca1.PEM() != ca2.PEM() {
		t.Errorf("the CA was made twice: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(dir, "agent-ca.json")); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("agent-ca.json: %v %v", fi, err)
		}
	}
	// Public keys the engine does not sign.
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	for _, bad := range []string{"", "nope", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))} {
		if _, _, err := r.IssueCert(a.ID, bad, ""); err == nil {
			t.Errorf("issued for %.20q", bad)
		}
	}
	// Revoked: refused even where no group requires one, not renewed by
	// the secret, and a new one once allowed.
	if _, err := r.RevokeCert(a.ID); err != nil {
		t.Fatal(err)
	}
	ag = agentByID(t, r, a.ID)
	if v, _ := r.JudgeCert(ag, c, false, true, now); v != CertRefuse {
		t.Errorf("a revoked certificate: %v", v)
	}
	if v, _ := r.JudgeCert(ag, nil, false, true, now); v != CertAccept {
		t.Errorf("revoked, no requirement, no certificate: %v", v)
	}
	if v, _ := r.JudgeCert(ag, nil, true, true, now); v != CertRefuse {
		t.Errorf("revoked, required: %v", v)
	}
	if _, _, err := r.IssueCert(a.ID, pub, ""); err == nil {
		t.Error("issued while revoked")
	}
	if _, err := r.AllowCert(a.ID); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.JudgeCert(agentByID(t, r, a.ID), nil, true, true, now); v != CertIssue {
		t.Errorf("allowed again: %v", v)
	}
}

// forge signs a copy of c with a CA of its own.
func forge(t *testing.T, c *x509.Certificate) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Logline agents CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caT, caT, &k.PublicKey, k)
	ca, _ := x509.ParseCertificate(caDER)
	leaf := &x509.Certificate{SerialNumber: c.SerialNumber, Subject: c.Subject, NotBefore: c.NotBefore, NotAfter: c.NotAfter, ExtKeyUsage: c.ExtKeyUsage, KeyUsage: c.KeyUsage}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, c.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := x509.ParseCertificate(der)
	return out
}

// TestCertRotation: a check-in near the expiry renews by the
// certificate; the old one stays accepted until the new one is seen; a
// lost answer is issued again from the previous; an expired one is
// renewed at a check-in only; and without a certificate the groups'
// requirement decides.
func TestCertRotation(t *testing.T) {
	r := newRegistry(t)
	a := enrolled(t, r, "db-01")
	_, pub := agentKey(t)
	now := time.Now()

	// No certificate yet: the first comes at a check-in, even where one
	// is required; other requests go on without one unless required.
	ag := agentByID(t, r, a.ID)
	if v, _ := r.JudgeCert(ag, nil, true, true, now); v != CertIssue {
		t.Errorf("the first, at a check-in: %v", v)
	}
	if v, _ := r.JudgeCert(ag, nil, false, false, now); v != CertAccept {
		t.Errorf("no certificate, none required: %v", v)
	}
	if v, _ := r.JudgeCert(ag, nil, true, false, now); v != CertRefuse {
		t.Errorf("no certificate, required: %v", v)
	}
	p1, _, err := r.IssueCert(a.ID, pub, "")
	if err != nil {
		t.Fatal(err)
	}
	c1 := parseCert(t, p1)
	// Holding one: the secret alone gets no other.
	ag = agentByID(t, r, a.ID)
	if v, _ := r.JudgeCert(ag, nil, false, true, now); v != CertAccept {
		t.Errorf("holding one, a check-in without it: %v", v)
	}
	if v, _ := r.JudgeCert(ag, nil, true, true, now); v != CertRefuse {
		t.Errorf("holding one, required, without it: %v", v)
	}
	// Fresh: nothing to rotate. Near expiry: a new one at a check-in.
	if v, _ := r.JudgeCert(ag, c1, true, true, now); v != CertAccept {
		t.Errorf("fresh: %v", v)
	}
	late := now.Add(CertLife - RotateBefore + time.Hour)
	if v, _ := r.JudgeCert(ag, c1, true, true, late); v != CertIssue {
		t.Errorf("near expiry, a check-in: %v", v)
	}
	if v, _ := r.JudgeCert(ag, c1, true, false, late); v != CertAccept {
		t.Errorf("near expiry, events: %v", v)
	}
	r.Now = func() time.Time { return late }
	p2, _, err := r.IssueCert(a.ID, pub, SerialOf(c1))
	if err != nil {
		t.Fatal(err)
	}
	c2 := parseCert(t, p2)
	ag = agentByID(t, r, a.ID)
	if ag.PrevCert == nil || ag.PrevCert.Serial != SerialOf(c1) {
		t.Fatalf("the previous: %+v", ag.PrevCert)
	}
	// The answer was lost: the previous is presented again, accepted, and
	// a check-in with it is answered with another new one.
	if v, _ := r.JudgeCert(ag, c1, true, false, late); v != CertAccept {
		t.Errorf("the previous, events: %v", v)
	}
	if v, _ := r.JudgeCert(ag, c1, true, true, late); v != CertIssue {
		t.Errorf("the previous, a check-in: %v", v)
	}
	p3, _, err := r.IssueCert(a.ID, pub, SerialOf(c1))
	if err != nil {
		t.Fatal(err)
	}
	c3 := parseCert(t, p3)
	ag = agentByID(t, r, a.ID)
	if ag.PrevCert == nil || ag.PrevCert.Serial != SerialOf(c1) {
		t.Errorf("the previous after a second issue: %+v", ag.PrevCert)
	}
	if v, _ := r.JudgeCert(ag, c2, false, false, late); v != CertRefuse {
		t.Errorf("the lost one, never seen: %v", v)
	}
	// The new one seen: the previous is refused from then on.
	if err := r.SeenCert(a.ID, SerialOf(c3)); err != nil {
		t.Fatal(err)
	}
	ag = agentByID(t, r, a.ID)
	if ag.PrevCert != nil {
		t.Errorf("the previous stays: %+v", ag.PrevCert)
	}
	if v, _ := r.JudgeCert(ag, c1, false, false, late); v != CertRefuse {
		t.Errorf("the previous after the new was seen: %v", v)
	}
	// Expired: a check-in renews it; anything else is refused.
	gone := late.Add(CertLife + time.Hour)
	if err := r.VerifyCert(ag, c3, gone); !errors.Is(err, ErrCertExpired) {
		t.Errorf("expired: %v", err)
	}
	if v, _ := r.JudgeCert(ag, c3, false, true, gone); v != CertIssue {
		t.Errorf("expired, a check-in: %v", v)
	}
	if v, _ := r.JudgeCert(ag, c3, false, false, gone); v != CertRefuse {
		t.Errorf("expired, events: %v", v)
	}
	// Any matching group's requirement holds, not only the first's.
	if _, err := r.PutGroup(Group{Name: "first"}, "t"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PutGroup(Group{Name: "strict", Settings: agent.Settings{RequireCert: true}}, "t"); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := r.ConfigFor(ag)
	if err != nil || !cfg.Settings.RequireCert {
		t.Errorf("the second group's requirement: %+v %v", cfg.Settings, err)
	}
}
