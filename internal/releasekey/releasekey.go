// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package releasekey is the release key (D-SEC-6): an Ed25519 key made
// once and held offline by the owner, whose public half is compiled into
// the engine and the agents from release.pub. It vouches for a release's
// manifest, its SHA256SUMS and every agent build; the license key, which
// logline.cloud holds online, vouches for licenses and leases and, up to
// the transition release, for releases (internal/release).
//
// release.pub holds the public keys, each as 64 hex digits on a line of
// its own, or nothing; lines starting with # are comments, and so is
// anything after a # on a key's line. More than one key is how the key
// is rotated (F-417-9, D417-29; docs/VERSIONING.md, "Rotating the
// release key"): a release carries the old key and the new, so what is
// signed by either verifies, the next is signed with the new key, and a
// later one drops the old. While the file holds no key the engine and
// the agents behave as before the key existed: a manifest verifies
// against the license key and an agent takes a build by the SHA-256 the
// engine announces. The package uses the standard library alone, since
// the agent imports it.
package releasekey

import (
	"bytes"
	"crypto/ed25519"
	_ "embed" // release.pub
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

//go:embed release.pub
var pubFile []byte

var (
	mu   sync.RWMutex
	keys []ed25519.PublicKey
)

func init() {
	k, err := ParseKeys(pubFile)
	if err != nil {
		// A build with a broken key file must not ship: the test in this
		// package fails first, and a binary built anyway stops here.
		panic("internal/releasekey/release.pub: " + err.Error())
	}
	keys = k
}

// ParseKeys reads a public key file: one key a line, 64 hex digits, or
// none (nil). Lines starting with # are comments, and so is what follows
// a # on a key's line; blank lines are skipped. The same key twice is an
// error, as is any line that is not a key.
func ParseKeys(b []byte) ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for n, line := range strings.Split(string(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		raw, err := hex.DecodeString(line)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("line %d: %q is not an Ed25519 public key in hex (64 digits)", n+1, line)
		}
		k := ed25519.PublicKey(raw)
		for _, have := range out {
			if have.Equal(k) {
				return nil, fmt.Errorf("line %d: the key %s is listed twice", n+1, Fingerprint(k))
			}
		}
		out = append(out, k)
	}
	return out, nil
}

// Parse reads a file that holds one key or none (nil): ParseKeys, with
// more than one key an error.
func Parse(b []byte) (ed25519.PublicKey, error) {
	k, err := ParseKeys(b)
	switch {
	case err != nil:
		return nil, err
	case len(k) > 1:
		return nil, errors.New("more than one key")
	case len(k) == 1:
		return k[0], nil
	}
	return nil, nil
}

// Keys are the release keys this build carries, in the file's order;
// none when it carries none.
func Keys() []ed25519.PublicKey {
	mu.RLock()
	defer mu.RUnlock()
	return append([]ed25519.PublicKey(nil), keys...)
}

// Carried says whether this build carries any release key.
func Carried() bool { return len(Keys()) > 0 }

// Has says whether k is one of the keys this build carries.
func Has(k ed25519.PublicKey) bool {
	for _, have := range Keys() {
		if have.Equal(k) {
			return true
		}
	}
	return false
}

// Hex is each key in hex, in the file's order.
func Hex() []string {
	var out []string
	for _, k := range Keys() {
		out = append(out, hex.EncodeToString(k))
	}
	return out
}

// Fingerprint is a key's first 16 hex digits, for messages.
func Fingerprint(k ed25519.PublicKey) string {
	h := hex.EncodeToString(k)
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// SetForTest puts other keys in place (none: no key; nil entries are
// left out) and returns what puts the build's own back. For tests only:
// nothing outside a test calls it, and nothing at run time reaches it.
func SetForTest(ks ...ed25519.PublicKey) (restore func()) {
	var set []ed25519.PublicKey
	for _, k := range ks {
		if k != nil {
			set = append(set, k)
		}
	}
	mu.Lock()
	old := keys
	keys = set
	mu.Unlock()
	return func() {
		mu.Lock()
		keys = old
		mu.Unlock()
	}
}

// agentBuildPrefix keeps an agent build's signature from ever reading as
// a release manifest's, which the same key signs.
const agentBuildPrefix = "logline-agent-build-v1"

// AgentBuildText is what an agent build's signature covers: the prefix,
// the system, the architecture, the version and the SHA-256 of the
// program (uncompressed), one a line.
func AgentBuildText(goos, arch, version, sha256Hex string) []byte {
	return []byte(strings.Join([]string{agentBuildPrefix, goos, arch, version, strings.ToLower(sha256Hex)}, "\n"))
}

// SignAgentBuild signs an agent build: base64, one line.
func SignAgentBuild(priv ed25519.PrivateKey, goos, arch, version, sha256Hex string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, AgentBuildText(goos, arch, version, sha256Hex)))
}

// ErrUnsigned is a build that carries no signature by the release key.
var ErrUnsigned = errors.New("the build is not signed by the release key")

// VerifyAgentBuild checks an agent build's signature against k.
func VerifyAgentBuild(k ed25519.PublicKey, sig, goos, arch, version, sha256Hex string) error {
	if len(k) != ed25519.PublicKeySize {
		return errors.New("no release key to check the build against")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return ErrUnsigned
	}
	if !ed25519.Verify(k, AgentBuildText(goos, arch, version, sha256Hex), raw) {
		return ErrUnsigned
	}
	return nil
}

// VerifyAgentBuildByAny checks an agent build's signature against each
// of ks and takes it when one verifies it.
func VerifyAgentBuildByAny(ks []ed25519.PublicKey, sig, goos, arch, version, sha256Hex string) error {
	if len(ks) == 0 {
		return errors.New("no release key to check the build against")
	}
	for _, k := range ks {
		if VerifyAgentBuild(k, sig, goos, arch, version, sha256Hex) == nil {
			return nil
		}
	}
	return ErrUnsigned
}

// SignDetached signs a file's bytes as SHA256SUMS.sig carries it: the
// Ed25519 signature over the bytes, base64, one line with a newline.
func SignDetached(priv ed25519.PrivateKey, data []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n")
}

// VerifyDetached checks a detached signature (SHA256SUMS.sig) over data.
func VerifyDetached(k ed25519.PublicKey, data, sig []byte) error {
	if len(k) != ed25519.PublicKeySize {
		return errors.New("no release key to check the signature against")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("the signature is not a base64 Ed25519 signature")
	}
	if !ed25519.Verify(k, data, raw) {
		return errors.New("the signature does not verify with the release key")
	}
	return nil
}

// VerifyDetachedByAny checks a detached signature against each of ks and
// returns the key that verifies it.
func VerifyDetachedByAny(ks []ed25519.PublicKey, data, sig []byte) (ed25519.PublicKey, error) {
	if len(ks) == 0 {
		return nil, errors.New("no release key to check the signature against")
	}
	var err error
	for _, k := range ks {
		if err = VerifyDetached(k, data, sig); err == nil {
			return k, nil
		}
	}
	if len(ks) > 1 {
		return nil, errors.New("the signature does not verify with any of the release keys")
	}
	return nil, err
}
