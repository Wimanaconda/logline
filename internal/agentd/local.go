// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package agentd is the collection agent's program (cmd/logline-agent):
// the inputs that read a host's logs, the pipeline that batches and sends
// them to the engine, the check-in that receives the configuration, and
// the budgets that keep it out of the host's way (docs/AGENT.md,
// docs/decisions/AGENT.md).
package agentd

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Wimanaconda/logline/internal/agent"
)

// Local is the agent's own file, agent.json: where the engine is, how to
// trust it, and how to enroll. The download writes it; the engine sends
// everything else.
type Local struct {
	// Servers are the engine's URLs (https://host:port), tried in order.
	Servers []string `json:"servers"`
	// CA is the PEM of the CA that signs the engine's certificates (the
	// cluster's own); empty with PublicTLS trusts the system's roots.
	CA        string `json:"ca,omitempty"`
	PublicTLS bool   `json:"public_tls,omitempty"`
	// EnrollKey is used once, for the first start; the agent's own id and
	// secret replace it.
	EnrollKey string   `json:"enroll_key,omitempty"`
	Name      string   `json:"name,omitempty"` // the host name when empty
	Tags      []string `json:"tags,omitempty"`
	// StateDir holds the identity, positions and logs; the platform's
	// default when empty.
	StateDir string `json:"state_dir,omitempty"`
	// Proxy is how the agent reaches the engine when its group leaves
	// that to it (docs/AGENT.md, "Through a proxy"); absent is the
	// service's environment. Its URL may carry the proxy's credentials:
	// only here, never from the engine (D-PX-17).
	Proxy *agent.Proxy `json:"proxy,omitempty"`
	// TrustUnsignedBuilds lets an agent that carries the release key take
	// a build without the key's signature, by the engine's SHA-256 alone:
	// the installers' --trust-unsigned-builds, for builds an operator
	// makes with mkagents and no key (D-SEC-5). Only here, never from the
	// engine; a build before 1.6 does not read the file with it.
	TrustUnsignedBuilds bool `json:"trust_unsigned_builds,omitempty"`
	// Path is the file this was read from: a new build's self-test reads
	// it before an upgrade switches to that build.
	Path string `json:"-"`
}

// DefaultConfigPath and DefaultStateDir are where an installed agent
// keeps its file and its state.
func DefaultConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(programData(), "Logline Agent", "agent.json")
	case "darwin":
		return "/Library/Application Support/Logline Agent/agent.json"
	}
	return "/etc/logline-agent/agent.json"
}

func DefaultStateDir() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(programData(), "Logline Agent", "state")
	case "darwin":
		return "/Library/Application Support/Logline Agent/state"
	}
	return "/var/lib/logline-agent"
}

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

// LoadLocal reads and checks agent.json.
func LoadLocal(path string) (*Local, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- agent.json, the path the service or the administrator gives
	if err != nil {
		return nil, err
	}
	var l Local
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := l.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if l.StateDir == "" {
		l.StateDir = DefaultStateDir()
	}
	l.Path = path
	return &l, nil
}

// Validate checks the file's fields.
func (l *Local) Validate() error {
	if len(l.Servers) == 0 {
		return errors.New("servers: at least one engine URL")
	}
	for _, s := range l.Servers {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return fmt.Errorf("servers: %q is not an https:// URL with a host", s)
		}
	}
	if l.CA == "" && !l.PublicTLS {
		return errors.New("ca: the engine's CA certificate, or public_tls when its certificate is publicly trusted")
	}
	if l.CA != "" {
		if _, err := certPool(l.CA); err != nil {
			return fmt.Errorf("ca: %w", err)
		}
	}
	if len(l.Name) > 253 || strings.ContainsAny(l.Name, " \t\n\r/\\\"'") {
		return errors.New("name: a host name, with no spaces, quotes or slashes")
	}
	for _, t := range l.Tags {
		if t == "" || len(t) > 63 || strings.ContainsAny(t, " \t\n\r,\"'") {
			return fmt.Errorf("tags: %q is not a tag", t)
		}
	}
	if l.Proxy != nil {
		if err := l.Proxy.Check(false); err != nil {
			return fmt.Errorf("proxy: %w", err)
		}
	}
	return nil
}

// ParseProxyArg reads the installers' --proxy and `logline-agent proxy
// set`: a mode (environment, system, none), or a proxy's URL for manual.
func ParseProxyArg(s string) (*agent.Proxy, error) {
	switch s {
	case agent.ProxyEnvironment, agent.ProxySystem, agent.ProxyNone:
		return &agent.Proxy{Mode: s}, nil
	case "", agent.ProxyManual:
		return nil, errors.New("--proxy takes system, none, environment, or the proxy's URL (http://proxy:8080)")
	}
	p := &agent.Proxy{Mode: agent.ProxyManual, URL: s}
	if err := p.Check(false); err != nil {
		return nil, err
	}
	return p, nil
}

// localWithProxy reads an agent.json as written (a state directory
// LoadLocal fills in stays unset) with another proxy setting, checked.
func localWithProxy(path string, p *agent.Proxy) (*Local, error) {
	if _, err := LoadLocal(path); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- agent.json, read again by the path checked just above
	if err != nil {
		return nil, err
	}
	var file Local
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	// The environment is the default: no setting says it, so a build
	// before 1.6 still reads the file.
	if p != nil && p.Mode == agent.ProxyEnvironment {
		p = nil
	}
	file.Proxy = p
	if err := file.Validate(); err != nil {
		return nil, err
	}
	return &file, nil
}

// CopyLocalWithProxy writes src's agent.json to dst, mode mode, with the
// proxy setting p: the installers' --proxy.
func CopyLocalWithProxy(src, dst string, p *agent.Proxy, mode os.FileMode) error {
	if p == nil {
		p = &agent.Proxy{Mode: agent.ProxyEnvironment}
	}
	return CopyLocalForInstall(src, dst, p, false, mode)
}

// CopyLocalForInstall writes src's agent.json to dst, mode mode, with
// the installers' settings: --proxy's when px is not nil, and
// trust_unsigned_builds when trustUnsigned (--trust-unsigned-builds).
func CopyLocalForInstall(src, dst string, px *agent.Proxy, trustUnsigned bool, mode os.FileMode) error {
	var l *Local
	if px != nil {
		var err error
		if l, err = localWithProxy(src, px); err != nil {
			return err
		}
	} else {
		if _, err := LoadLocal(src); err != nil {
			return err
		}
		raw, err := os.ReadFile(src) // #nosec G304 -- the download's agent.json the administrator names
		if err != nil {
			return err
		}
		l = &Local{}
		if err := json.Unmarshal(raw, l); err != nil {
			return err
		}
	}
	if trustUnsigned {
		l.TrustUnsignedBuilds = true
	}
	return writeLocal(dst, l, mode)
}

// SetLocalProxy rewrites an agent.json with another proxy setting (nil
// removes it: the service's environment), keeping its mode and owner.
func SetLocalProxy(path string, p *agent.Proxy) error {
	l, err := localWithProxy(path, p)
	if err != nil {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if err := writeLocal(path, l, fi.Mode().Perm()); err != nil {
		return err
	}
	keepOwner(path, fi)
	return nil
}

func writeLocal(dst string, l *Local, mode os.FileMode) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(dst, append(b, '\n'), mode)
}

func certPool(caPEM string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := []byte(caPEM)
	n := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return nil, errors.New("no certificate in the PEM")
	}
	return pool, nil
}
