// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentbuilds

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
)

// Pin is the public key pin of the certificate at certPath (its first
// one, the engine's own), as curl's --pinnedpubkey takes it:
// "sha256//" and the base64 of the SHA-256 of its SubjectPublicKeyInfo.
// The one-line install pins the engine's key with it, so it needs no CA
// on the host to start from. "" when the file does not read.
func Pin(certPath string) string {
	data, err := os.ReadFile(certPath) // #nosec G304 -- the engine's own certificate under /etc/logline
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return ""
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}

// Trust is what a download's agent.json says about the engine's
// certificate: the CA's PEM to pin, and whether the system's roots are
// trusted too. The engine's own CA is pinned alone when the certificate
// it serves is signed by it; a certificate from elsewhere (ACME, one the
// operator put in) also trusts the system's roots, with the CA kept for
// the cluster's other nodes.
func Trust(caPath, certPath string, acme bool) (caPEM string, public bool) {
	ca, err := os.ReadFile(caPath) // #nosec G304 -- the engine's own CA under /etc/logline
	if err != nil {
		return "", true
	}
	if acme || certPath == "" {
		return string(ca), true
	}
	certPEM, err := os.ReadFile(certPath) // #nosec G304 -- the engine's own certificate under /etc/logline
	if err != nil {
		return string(ca), true
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return "", true
	}
	block, rest := pem.Decode(certPEM)
	if block == nil {
		return string(ca), true
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return string(ca), true
	}
	inter := x509.NewCertPool()
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return string(ca), true
	}
	return string(ca), false
}
