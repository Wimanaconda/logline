// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package signingtest gives tests a signing key the engine trusts for
// the test's duration.
package signingtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/Wimanaconda/logline/internal/signing"
)

// Keys makes a key pair and makes the engine trust it until the test
// ends.
func Keys(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signing.SetKeysForTest(pub))
	return pub, priv
}
