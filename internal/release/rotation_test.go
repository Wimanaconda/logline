// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/Wimanaconda/logline/internal/releasekey"
)

// TestRotatedReleaseKey (F-417-9, D417-29): the three steps of a
// rotation. A build carrying the old key alone verifies what the old key
// signs and not the new; one carrying both (the release that adds the
// new key) verifies either; one carrying the new key alone (the release
// that drops the old) verifies the new and refuses the old. Past the
// transition a license-signed manifest stays refused at every step.
func TestRotatedReleaseKey(t *testing.T) {
	trustTestKey(t)
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader) // cannot fail: crypto/rand
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader) // cannot fail: crypto/rand
	m := plainManifest("1.8.0")
	byOld, byNew := Sign(m, oldPriv), Sign(m, newPriv)
	for _, step := range []struct {
		name       string
		keys       []ed25519.PublicKey
		old, newOK bool
	}{
		{"old key alone", []ed25519.PublicKey{oldPub}, true, false},
		{"both keys", []ed25519.PublicKey{oldPub, newPub}, true, true},
		{"new key alone", []ed25519.PublicKey{newPub}, false, true},
	} {
		restore := releasekey.SetForTest(step.keys...)
		if err := byOld.Verify(); (err == nil) != step.old {
			t.Errorf("%s: signed by the old key: %v", step.name, err)
		}
		if err := byNew.Verify(); (err == nil) != step.newOK {
			t.Errorf("%s: signed by the new key: %v", step.name, err)
		}
		var lic *LicenseSignedError
		if err := Sign(m, testKey()).Verify(); !errors.As(err, &lic) {
			t.Errorf("%s: signed by the license key: %v", step.name, err)
		}
		n := 0
		for _, k := range Keys() {
			if k.Equal(oldPub) || k.Equal(newPub) {
				n++
			}
		}
		if n != len(step.keys) {
			t.Errorf("%s: Keys() lists %d of the release keys, want %d", step.name, n, len(step.keys))
		}
		restore()
	}
}
