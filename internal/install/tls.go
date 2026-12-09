// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/Wimanaconda/logline/internal/fsutil"
)

// LocalCA is a CA generated at install. Its certificate is what operators
// install on clients so the UI is trusted; its key never leaves the host.
type LocalCA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// NewLocalCA creates a ten-year ECDSA P-256 CA.
func NewLocalCA(host string) (*LocalCA, []byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Logline local CA (" + host + ")", Organization: []string{"Logline"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return &LocalCA{Cert: cert, Key: key}, certPEM, keyPEM, nil
}

// LoadLocalCA reads a CA written by NewLocalCA.
func LoadLocalCA(certPath, keyPath string) (*LocalCA, error) {
	certPEM, err := os.ReadFile(certPath) // #nosec G304 -- the engine's CA under /etc/logline
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath) // #nosec G304 -- the engine's CA key under /etc/logline
	if err != nil {
		return nil, err
	}
	return ParseLocalCA(certPEM, keyPEM)
}

// ParseLocalCA reads a CA from its PEM certificate and key: a join
// bundle's, for the certificates a joining host issues itself.
func ParseLocalCA(certPEM, keyPEM []byte) (*LocalCA, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("ca.crt or ca.key is not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	return &LocalCA{Cert: cert, Key: key}, nil
}

// ServerCert issues a two-year certificate for the names and addresses.
func (ca *LocalCA) ServerCert(names []string, ips []net.IP) (certPEM, keyPEM []byte, err error) {
	return ca.issue(names, ips, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
}

// NodeCert issues a two-year certificate with the server and the client
// purposes: a cluster node's ClickHouse serves with it and presents it
// to the other nodes, which ask for one once the cluster's traffic is
// authenticated (docs/CLUSTER.md, "Encrypting the cluster's own
// traffic"; ClickHouse refuses a client certificate without the client
// purpose, D414-12).
func (ca *LocalCA) NodeCert(names []string, ips []net.IP) (certPEM, keyPEM []byte, err error) {
	return ca.issue(names, ips, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
}

func (ca *LocalCA) issue(names []string, ips []net.IP, usage []x509.ExtKeyUsage) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	if len(names) == 0 {
		return nil, nil, errors.New("a server certificate needs at least one name")
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: names[0], Organization: []string{"Logline"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  usage,
		DNSNames:     names,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// CertDetails is what a TLS step reads of a certificate.
type CertDetails struct {
	Names     []string
	IPs       []net.IP
	NotBefore time.Time
	NotAfter  time.Time
	// Client says it carries the client purpose.
	Client bool
	// SHA256 is the certificate's fingerprint, hex.
	SHA256 string
}

// ReadCertDetails reads the first certificate of a PEM file.
func ReadCertDetails(path string) (CertDetails, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- a certificate of the install
	if err != nil {
		return CertDetails{}, err
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return CertDetails{}, fmt.Errorf("%s: not PEM", path)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return CertDetails{}, err
	}
	return detailsOf(c), nil
}

func detailsOf(c *x509.Certificate) CertDetails {
	d := CertDetails{Names: c.DNSNames, IPs: c.IPAddresses, NotBefore: c.NotBefore, NotAfter: c.NotAfter}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			d.Client = true
		}
	}
	sum := sha256.Sum256(c.Raw)
	d.SHA256 = hex.EncodeToString(sum[:])
	return d
}

// CertInfo reads a PEM certificate's names and expiry.
func CertInfo(path string) (names []string, ips []net.IP, notAfter time.Time, err error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- a certificate of the install, or the one the operator names
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	return certInfoPEM(path, raw)
}

// certInfoInside is CertInfo for a certificate in a directory the
// engine's user writes (ACME's, in the engine's data directory): read
// inside an os.Root of root as a regular file of at most 1 MiB, since
// doctor runs as root (F-417-8). A path outside root is read as
// CertInfo reads it.
func certInfoInside(root, path string) (names []string, ips []net.IP, notAfter time.Time, err error) {
	rel, rerr := filepath.Rel(root, path)
	if rerr != nil || !filepath.IsLocal(rel) {
		return CertInfo(path)
	}
	raw, err := fsutil.ReadInside(root, rel, 1<<20)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	return certInfoPEM(path, raw)
}

func certInfoPEM(path string, raw []byte) (names []string, ips []net.IP, notAfter time.Time, err error) {
	b, _ := pem.Decode(raw)
	if b == nil {
		return nil, nil, time.Time{}, fmt.Errorf("%s: not PEM", path)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	return c.DNSNames, c.IPAddresses, c.NotAfter, nil
}
