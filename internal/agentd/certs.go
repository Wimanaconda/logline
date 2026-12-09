// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

// The agent's client certificate (docs/AGENT.md, "Encryption"). The
// agent makes its own key pair once, in client.key in its state
// directory (0600; the private key never leaves the host), and sends the
// public key when it enrolls and at every check-in. The engine answers a
// certificate signed by its agents CA, at enrollment and again before
// the one it holds expires, which the agent keeps in client.crt and
// presents in every TLS handshake from its next connection.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	clientKeyFile  = "client.key"
	clientCertFile = "client.crt"
)

// ClientKey loads the agent's key pair, making it the first time, and
// answers it with the PEM of its public key.
func (s *State) ClientKey() (*ecdsa.PrivateKey, string, error) {
	// A rotation stopped between keeping the new certificate and moving
	// its key into place (manage.go) finishes here.
	if next, err := s.readKey(clientKeyNextFile); err == nil && next != nil {
		if data, err := os.ReadFile(filepath.Join(s.Dir, clientCertFile)); err == nil {
			if c, err := pairCert(data, next); err == nil && c != nil {
				os.Rename(filepath.Join(s.Dir, clientKeyNextFile), filepath.Join(s.Dir, clientKeyFile)) // best effort: read again below either way
			}
		}
	}
	key, err := s.readKey(clientKeyFile)
	switch {
	case err != nil:
		return nil, "", err
	case key == nil:
		if key, err = generateKey(); err != nil {
			return nil, "", err
		}
		if err := s.saveKey(clientKeyFile, key); err != nil {
			return nil, "", err
		}
	}
	pub, err := publicPEM(key)
	return key, pub, err
}

// readKey reads a key pair the agent made; nil when the file is not there.
func (s *State) readKey(name string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir, name)) // #nosec G304 -- a fixed name in the agent's own state directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, fmt.Errorf("%s is not a PEM key", name)
	}
	key, err := x509.ParseECPrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return key, nil
}

// saveKey keeps a key pair, readable by the agent alone.
func (s *State) saveKey(name string, key *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(s.Dir, name), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func generateKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

// publicPEM is the PEM of a key pair's public key, as the engine takes it.
func publicPEM(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// ClientCert loads the certificate the engine issued for the key; nil
// when there is none or it is for another key (the key was made again).
func (s *State) ClientCert(key *ecdsa.PrivateKey) (*tls.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir, clientCertFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return pairCert(data, key)
}

// SaveClientCert keeps a certificate the engine sent, after checking it
// is for the agent's key.
func (s *State) SaveClientCert(certPEM string, key *ecdsa.PrivateKey) (*tls.Certificate, error) {
	c, err := pairCert([]byte(certPEM), key)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, errors.New("the engine's certificate is not for this agent's key")
	}
	return c, writeFile(filepath.Join(s.Dir, clientCertFile), []byte(certPEM), 0o600)
}

// DropClientCert forgets the certificate (the engine refused it).
func (s *State) DropClientCert() {
	os.Remove(filepath.Join(s.Dir, clientCertFile)) // best effort: a missing file is the same
}

func pairCert(data []byte, key *ecdsa.PrivateKey) (*tls.Certificate, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", clientCertFile)
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil
	}
	return &tls.Certificate{Certificate: [][]byte{b.Bytes}, PrivateKey: key, Leaf: leaf}, nil
}

// certExpires is a certificate's expiry for the log, "" for none.
func certExpires(c *tls.Certificate) string {
	if c == nil || c.Leaf == nil {
		return ""
	}
	return c.Leaf.NotAfter.UTC().Format(time.RFC3339)
}
