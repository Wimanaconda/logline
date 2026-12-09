// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package signing holds the owner's Ed25519 issuer keys the engine
// trusts: library app envelopes (internal/apps) are signed with them, and
// so were release manifests up to release.TransitionVersion
// (internal/release). Licenses and leases were signed with the same keys
// until 1.9.0 made Logline open source; nothing reads those any more.
// The signing side (Keygen, ReadPrivateKey) is for the owner's release
// tools.
package signing

import (
	"crypto/ed25519"
	"encoding/hex"
	"sync"
)

// publicKeyHex are the Ed25519 public keys an app envelope may be signed
// with, newest first. Two slots let the signing key rotate: the new key
// goes in, the old one stays until everything signed with it has been
// re-signed. The private keys are not in this repository.
var publicKeyHex = []string{
	"04137a59337f5fdc35534c7e8decaa2dcc3d6b1f66da2e40eb10eb3905599d97", // issued 2026-11-09
}

var (
	keysMu    sync.RWMutex
	keysCache []ed25519.PublicKey
	keysSet   bool
)

// PublicKeys returns the keys the engine trusts.
func PublicKeys() []ed25519.PublicKey {
	keysMu.RLock()
	if keysSet {
		defer keysMu.RUnlock()
		return keysCache
	}
	keysMu.RUnlock()
	keysMu.Lock()
	defer keysMu.Unlock()
	if !keysSet {
		keysCache = decodeKeys(publicKeyHex)
		keysSet = true
	}
	return keysCache
}

func decodeKeys(hexes []string) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, h := range hexes {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != ed25519.PublicKeySize {
			continue
		}
		out = append(out, ed25519.PublicKey(b))
	}
	return out
}

// SetKeysForTest replaces the trusted keys for the rest of the process
// and returns a function that puts the compiled-in ones back. Tests sign
// with a key they made; nothing else may call this.
func SetKeysForTest(keys ...ed25519.PublicKey) (restore func()) {
	keysMu.Lock()
	prev, prevSet := keysCache, keysSet
	keysCache, keysSet = keys, true
	keysMu.Unlock()
	return func() {
		keysMu.Lock()
		keysCache, keysSet = prev, prevSet
		keysMu.Unlock()
	}
}
