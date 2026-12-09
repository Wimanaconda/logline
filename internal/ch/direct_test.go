// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ch

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// TestNeverProxied: ClickHouse is internal traffic, so a proxy in the
// environment never diverts it, for a node's address that is not
// loopback either (D-PX-8).
func TestNeverProxied(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	c, err := Open("http://default:pw@10.0.0.12:8123", "logline")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := c.WithCA(selfSigned(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, hc := range map[string]*http.Client{"Open": c.http, "As": c.As("search", "x").http, "WithCA": ca.http} {
		tr, ok := hc.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("%s: transport %T", name, hc.Transport)
		}
		if tr.Proxy != nil {
			u, _ := tr.Proxy(&http.Request{URL: &url.URL{Scheme: "http", Host: "10.0.0.12:8123"}}) // best effort: any function at all fails
			t.Fatalf("%s: a proxy function (%v)", name, u)
		}
	}
}

func selfSigned(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cluster CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
