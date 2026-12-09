// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

// TestSignedArtifactResolve: the engine's own XML signature verifies with
// the verifier the engine uses for providers: the canonical form it
// writes is the one the canonicalizer computes.
func TestSignedArtifactResolve(t *testing.T) {
	keyPEM, certPEM, err := newSPKey("t", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, err := parseSPKey(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(certPEM))
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := signedArtifactResolve("_r1", "https://idp.test/resolve?a=1&b=2", "https://logline.example/sp<&>", "AAQAAA==", time.Now(), key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := parseXML([]byte(`<soap11:Envelope xmlns:soap11="` + nsSOAP11 + `"><soap11:Body>` + msg + `</soap11:Body></soap11:Envelope>`))
	if err != nil {
		t.Fatal(err)
	}
	ar := root.child(nsSOAP11, "Body").child(nsSAMLP, "ArtifactResolve")
	if err := verifySignature(signatureOf(ar), ar, []*x509.Certificate{cert}, false); err != nil {
		t.Fatalf("the engine's signature does not verify: %v\n%s", err, msg)
	}
}
