// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// The signing side: the owner's key pair. The private key is a PKCS#8
// PEM file (what Node's crypto reads too, so logline.cloud signs app
// envelopes with the same key); the public key is the hex that goes into
// keys.go.

// KeyPair is what Keygen writes.
type KeyPair struct {
	// PrivatePEM is the PKCS#8 PEM of the private key.
	PrivatePEM []byte
	// PrivateEnv is the same key as one line of base64 DER, for an
	// environment variable on the site.
	PrivateEnv string
	// PublicHex is the public key for keys.go.
	PublicHex string
}

// Keygen makes a new Ed25519 signing key pair.
func Keygen() (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return &KeyPair{
		PrivatePEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		PrivateEnv: base64.StdEncoding.EncodeToString(der),
		PublicHex:  hex.EncodeToString(pub),
	}, nil
}

// ReadPrivateKey reads a signing key from a file holding either the
// PKCS#8 PEM or the one-line base64 DER.
func ReadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the owner's signing key, named on the command line
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(string(b))
}

// ParsePrivateKey parses the PKCS#8 PEM or the base64 DER of an Ed25519
// private key.
func ParsePrivateKey(text string) (ed25519.PrivateKey, error) {
	text = strings.TrimSpace(text)
	var der []byte
	if block, _ := pem.Decode([]byte(text)); block != nil {
		der = block.Bytes
	} else {
		b, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, errors.New("signing: the key is neither a PEM block nor base64")
		}
		der = b
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("signing: key: %w", err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signing: the key is not an Ed25519 key")
	}
	return priv, nil
}
