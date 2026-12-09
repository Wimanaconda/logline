// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package acme gets the engine a public certificate from an ACME CA
// (Let's Encrypt unless another directory is named) and keeps it
// renewed, with golang.org/x/crypto/acme/autocert doing the protocol.
// The engine's own listener serves what the CA issued through
// Manager.TLSConfig; the HEC front and Vector's TLS listeners read files,
// so the current certificate and key are also exported next to the
// cache as current.crt and current.key, rewritten when the certificate
// changes (the front restarts its TLS listeners when the files do;
// Vector gets the new files at the next apply). Until the CA has issued
// one, and whenever it cannot, the fallback certificate (the install's
// local CA one) is served and exported, so the UI stays reachable and
// the log says what the CA answered.
//
// Challenges: TLS-ALPN-01 on the engine's own port, which works when
// that is 443; and HTTP-01 through HTTPHandler when the engine also
// listens on port 80 (LOGLINE_ACME_HTTP), which redirects everything
// else to https.
package acme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/fsutil"
)

// LetsEncrypt is the directory an empty Options.DirectoryURL means.
const LetsEncrypt = acme.LetsEncryptURL

// Options configure a Manager.
type Options struct {
	Domains      []string // the names the certificate is for; the CA must reach this host under them
	Email        string   // the account's contact; setting it accepts the CA's terms of service
	CacheDir     string   // autocert's cache and the exported files
	DirectoryURL string   // "" is Let's Encrypt's production directory
	// FallbackCert and FallbackKey are served and exported until the CA
	// has issued a certificate, and when it cannot; "" is none, and
	// handshakes then fail until the CA answers.
	FallbackCert, FallbackKey string
	Logger                    *slog.Logger
	// fetch obtains a certificate for a client hello; nil is autocert.
	fetch func(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// Manager serves and exports the certificate.
type Manager struct {
	o        Options
	ac       *autocert.Manager
	fallback *tls.Certificate
	mu       sync.Mutex
	exported string // the serial of the exported certificate
	lastErr  string
	lastAt   time.Time
}

// File names in CacheDir.
const (
	CertFileName = "current.crt"
	KeyFileName  = "current.key"
	// RefreshEvery is how often Run asks for the certificates, so a
	// renewal happens before a client's handshake needs it.
	RefreshEvery = 12 * time.Hour
)

// New prepares a manager: the cache directory, the fallback loaded and
// exported when there is no certificate yet. Nothing is asked of the CA
// until a handshake or Run.
func New(o Options) (*Manager, error) {
	if len(o.Domains) == 0 {
		return nil, errors.New("ACME needs at least one domain")
	}
	for i, d := range o.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || strings.ContainsAny(d, " /:") || !strings.Contains(d, ".") {
			return nil, fmt.Errorf("ACME domain %q is not a DNS name the CA can reach", o.Domains[i])
		}
		o.Domains[i] = d
	}
	if o.CacheDir == "" {
		return nil, errors.New("ACME needs a cache directory")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if err := os.MkdirAll(o.CacheDir, 0o750); err != nil {
		return nil, fmt.Errorf("ACME cache: %w", err)
	}
	m := &Manager{o: o}
	m.ac = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(o.CacheDir),
		HostPolicy: autocert.HostWhitelist(o.Domains...),
		Email:      o.Email,
	}
	// The ACME client always gets the outbound client, so a proxy and a
	// trusted CA apply to Let's Encrypt too; an empty DirectoryURL is
	// Let's Encrypt's.
	m.ac.Client = &acme.Client{DirectoryURL: o.DirectoryURL, HTTPClient: egress.Client(egress.PurposeACME, 2*time.Minute)}
	if m.o.fetch == nil {
		m.o.fetch = m.ac.GetCertificate
	}
	if o.FallbackCert != "" && o.FallbackKey != "" {
		c, err := tls.LoadX509KeyPair(o.FallbackCert, o.FallbackKey)
		if err != nil {
			return nil, fmt.Errorf("ACME fallback certificate: %w", err)
		}
		m.fallback = &c
		if !exists(m.CertFile()) || !exists(m.KeyFile()) {
			if err := m.export(&c); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// CertFile and KeyFile are the exported certificate chain and key: what
// the engine serves now, for the listeners that read files.
func (m *Manager) CertFile() string { return filepath.Join(m.o.CacheDir, CertFileName) }
func (m *Manager) KeyFile() string  { return filepath.Join(m.o.CacheDir, KeyFileName) }

// Domains are the names the certificate is for.
func (m *Manager) Domains() []string { return append([]string(nil), m.o.Domains...) }

// TLSConfig is the engine listener's: the CA's certificate per handshake,
// TLS-ALPN-01 answered, HTTP/2 offered.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
	}
}

// GetCertificate answers a handshake: the CA's certificate for one of the
// domains, exported when it changed; the fallback for other names (an IP
// address, localhost) and when the CA has not issued one.
func (m *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(hello.ServerName)
	if !m.allowed(name) {
		if m.fallback != nil {
			return m.fallback, nil
		}
		return nil, fmt.Errorf("acme: no certificate for %q", name)
	}
	cert, err := m.o.fetch(hello)
	if err != nil {
		m.noteError(name, err)
		if m.fallback != nil {
			return m.fallback, nil
		}
		return nil, err
	}
	m.exportIfChanged(cert)
	return cert, nil
}

func (m *Manager) allowed(name string) bool {
	for _, d := range m.o.Domains {
		if d == name {
			return true
		}
	}
	return false
}

// HTTPHandler answers HTTP-01 challenges and redirects everything else
// to https; for a listener on port 80.
func (m *Manager) HTTPHandler() http.Handler { return m.ac.HTTPHandler(nil) }

// Run asks the CA for every domain's certificate now and every
// RefreshEvery, so renewals happen ahead of the handshakes that need
// them, and logs what it got.
func (m *Manager) Run(ctx context.Context) {
	m.refresh(ctx)
	t := time.NewTicker(RefreshEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.refresh(ctx)
		}
	}
}

func (m *Manager) refresh(ctx context.Context) {
	for _, d := range m.o.Domains {
		if ctx.Err() != nil {
			return
		}
		// A hello of the manager's own: autocert takes a nil context as
		// the background one and its own timeout.
		cert, err := m.o.fetch(&tls.ClientHelloInfo{ServerName: d, SupportedProtos: []string{"h2", "http/1.1"}})
		if err != nil {
			m.noteError(d, err)
			continue
		}
		m.exportIfChanged(cert)
		if leaf := leafOf(cert); leaf != nil {
			m.o.Logger.Info("ACME certificate", "domain", d, "issuer", leaf.Issuer.CommonName, "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
		}
	}
}

// Status says what the manager holds, for the log and for doctor.
type Status struct {
	Domains   []string
	Exported  bool      // a CA certificate is exported (not the fallback)
	NotAfter  time.Time // of the exported certificate
	LastError string
	LastAt    time.Time
}

// Status reports the current state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Status{Domains: m.Domains(), LastError: m.lastErr, LastAt: m.lastAt}
	if b, err := os.ReadFile(m.CertFile()); err == nil {
		if block, _ := pem.Decode(b); block != nil {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				s.NotAfter = c.NotAfter
				s.Exported = m.fallback == nil || m.fallback.Leaf == nil || !c.Equal(m.fallback.Leaf)
			}
		}
	}
	return s
}

// noteError logs a CA failure once per domain per ten minutes: the
// handshakes that fall back to the local certificate would otherwise
// repeat it.
func (m *Manager) noteError(domain string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	msg := err.Error()
	if msg == m.lastErr && time.Since(m.lastAt) < 10*time.Minute {
		return
	}
	m.lastErr, m.lastAt = msg, time.Now()
	hint := "the CA must reach this host on port 443 under that name (or port 80 with LOGLINE_ACME_HTTP)"
	if m.fallback != nil {
		hint += "; the local CA's certificate is served meanwhile"
	}
	m.o.Logger.Warn("ACME: no certificate from the CA", "domain", domain, "err", msg, "hint", hint)
}

func leafOf(cert *tls.Certificate) *x509.Certificate {
	if cert == nil {
		return nil
	}
	if cert.Leaf != nil {
		return cert.Leaf
	}
	if len(cert.Certificate) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil
	}
	return leaf
}

// exportIfChanged writes the certificate's files when its serial is not
// the exported one.
func (m *Manager) exportIfChanged(cert *tls.Certificate) {
	leaf := leafOf(cert)
	if leaf == nil {
		return
	}
	serial := hex.EncodeToString(leaf.SerialNumber.Bytes())
	m.mu.Lock()
	same := m.exported == serial
	m.mu.Unlock()
	if same {
		return
	}
	if err := m.export(cert); err != nil {
		m.o.Logger.Warn("ACME: cannot export the certificate for the HEC front and Vector", "err", err)
		return
	}
	m.mu.Lock()
	m.exported = serial
	m.mu.Unlock()
	m.o.Logger.Info("ACME: certificate exported", "cert", m.CertFile(), "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
}

// export writes the key (0640) then the chain (0644), each atomically.
func (m *Manager) export(cert *tls.Certificate) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return fmt.Errorf("ACME export: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	if err := fsutil.WriteAtomic(m.KeyFile(), keyPEM, 0o640); err != nil {
		return fmt.Errorf("ACME export: %w", err)
	}
	if err := fsutil.WriteAtomic(m.CertFile(), chain, 0o644); err != nil {
		return fmt.Errorf("ACME export: %w", err)
	}
	return nil
}
