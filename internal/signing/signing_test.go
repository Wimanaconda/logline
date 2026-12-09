// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package signing_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/signing"
	"github.com/Wimanaconda/logline/internal/signing/signingtest"
)

// The compiled-in key is the one app envelopes in the library are
// signed with, and the one that signed releases up to 1.6.0: moving it
// out of the license package must not change a byte.
func TestCompiledKeyUnchanged(t *testing.T) {
	keys := signing.PublicKeys()
	if len(keys) != 1 || hex.EncodeToString(keys[0]) != "04137a59337f5fdc35534c7e8decaa2dcc3d6b1f66da2e40eb10eb3905599d97" {
		t.Fatalf("compiled keys: %x", keys)
	}
}

func TestKeygenAndPrivateKeyFormats(t *testing.T) {
	kp, err := signing.Keygen()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(kp.PrivatePEM), "-----BEGIN PRIVATE KEY-----") || len(kp.PublicHex) != 64 {
		t.Fatalf("keygen output: %q %q", kp.PrivatePEM[:30], kp.PublicHex)
	}
	fromPEM, err := signing.ParsePrivateKey(string(kp.PrivatePEM))
	if err != nil {
		t.Fatal(err)
	}
	fromEnv, err := signing.ParsePrivateKey(kp.PrivateEnv)
	if err != nil {
		t.Fatal(err)
	}
	if !fromPEM.Equal(fromEnv) {
		t.Fatal("the PEM and the env forms are different keys")
	}
	file := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(file, kp.PrivatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := signing.ReadPrivateKey(file)
	if err != nil || !fromFile.Equal(fromPEM) {
		t.Fatalf("read from file: %v", err)
	}
	// What it signs verifies against the hex public key.
	pub, err := hex.DecodeString(kp.PublicHex)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello")
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, ed25519.Sign(fromPEM, msg)) {
		t.Fatal("the public hex does not verify the private key's signature")
	}
	if _, err := signing.ParsePrivateKey("not a key"); err == nil {
		t.Fatal("garbage parsed as a key")
	}
}

func TestKeysForTest(t *testing.T) {
	compiled := signing.PublicKeys()
	t.Run("inner", func(t *testing.T) {
		pub, _ := signingtest.Keys(t)
		if got := signing.PublicKeys(); len(got) != 1 || !got[0].Equal(pub) {
			t.Fatalf("test key not trusted: %x", got)
		}
	})
	if got := signing.PublicKeys(); len(got) != len(compiled) || !got[0].Equal(compiled[0]) {
		t.Fatalf("compiled keys not restored: %x", got)
	}
}
