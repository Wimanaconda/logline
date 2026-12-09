// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"
)

// The engine's own SAML key (docs/AUTH.md, "SAML"; D131-8): an RSA key and
// a self-signed certificate per provider, made when a feature needs one
// (signed requests, encrypted assertions, single logout, the artifact
// binding) or when the administrator asks. The identity provider trusts
// the certificate by pinning it from the metadata, not through a chain.
// The private key is sealed with the master key in sso.json and never
// leaves the engine; the previous key is kept after a renewal so that
// assertions encrypted for it still open until the provider re-reads the
// metadata.

// SPKeyBits is the size of the key; SPCertYears its certificate's life.
const (
	SPKeyBits   = 2048
	SPCertYears = 10
)

// algRSASHA256Sig is the signature algorithm the engine signs with.
const algRSASHA256Sig = algRSASHA256

// NeedsSPKey says a provider's settings need the engine's key.
func (p Provider) NeedsSPKey() bool {
	return p.Kind == KindSAML && (p.SignRequests || p.WantEncrypted || p.SingleLogout || p.Binding == BindingArtifact)
}

// newSPKey makes a key and its self-signed certificate, PEM.
func newSPKey(providerID string, now time.Time) (keyPEM, certPEM string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, SPKeyBits)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "logline saml " + providerID, Organization: []string{"Logline"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(SPCertYears, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// parseSPKey reads a PEM private key.
func parseSPKey(s string) (*rsa.PrivateKey, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return nil, errors.New("the engine's SAML key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the engine's SAML key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("the engine's SAML key is not RSA")
	}
	return rk, nil
}

// spKeys are the provider's keys for decryption, the current one first.
func (p Provider) spKeys() []*rsa.PrivateKey {
	var out []*rsa.PrivateKey
	for _, s := range []string{p.SPKey, p.SPPrevKey} {
		if s == "" {
			continue
		}
		if k, err := parseSPKey(s); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// certBase64 is a PEM certificate's DER in base64, as metadata carries it.
func certBase64(certPEM string) string {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(b.Bytes)
}

// SPCertInfo describes the engine's certificate for a provider.
func (p Provider) SPCertInfo() *CertInfo {
	if p.SPCert == "" {
		return nil
	}
	certs, err := parseCerts(p.SPCert)
	if err != nil || len(certs) == 0 {
		return nil
	}
	c := certs[0]
	sum := sha256.Sum256(c.Raw)
	bits := 0
	if pub, ok := c.PublicKey.(*rsa.PublicKey); ok {
		bits = pub.N.BitLen()
	}
	return &CertInfo{Subject: c.Subject.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter, Fingerprint: fmt.Sprintf("%x", sum[:]), KeyBits: bits}
}

// redirectQuery is the query of a message on the HTTP-Redirect binding:
// the deflated, base64 message under param (SAMLRequest or SAMLResponse)
// and the relay state, signed when key is set. The binding signs the
// parameters exactly as they are encoded, in the order param,
// RelayState, SigAlg, so they are written by hand.
func redirectQuery(param, deflatedB64, relayState string, key *rsa.PrivateKey) (string, error) {
	q := param + "=" + url.QueryEscape(deflatedB64)
	if relayState != "" {
		q += "&RelayState=" + url.QueryEscape(relayState)
	}
	if key == nil {
		return q, nil
	}
	q += "&SigAlg=" + url.QueryEscape(algRSASHA256Sig)
	sum := sha256.Sum256([]byte(q))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return q + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig)), nil
}

// joinQuery adds a query to a URL that may already have one.
func joinQuery(base, q string) string {
	if strings.Contains(base, "?") {
		return base + "&" + q
	}
	return base + "?" + q
}
