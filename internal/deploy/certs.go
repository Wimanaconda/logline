// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

// Mutual TLS for the agents (docs/AGENT.md, "Encryption"; D278-1 to
// D278-3). The engine keeps a CA of its own for the agents, the agents
// CA, in the state store, so every engine of a cluster signs and checks
// with the same one; the cluster's CA, whose key is root's alone, is not
// touched. An agent makes its own key pair and sends the public key; the
// engine signs a client certificate for it (the agent's id as the
// subject) at enrollment and again before it expires. The registry keeps
// the serial of each agent's current certificate, so a certificate that
// is not the agent's current one (rotated away, revoked, or the agent
// removed) is refused, and a certificate must name the agent whose
// secret the request carries.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// The agents CA's document and the certificates' lives.
const (
	caDoc        = "agent-ca.json"
	CertLife     = 90 * 24 * time.Hour // a client certificate's life
	RotateBefore = 30 * 24 * time.Hour // a new one is issued this long before expiry
	caLife       = 20 * 365 * 24 * time.Hour
)

// Errors of the certificate path.
var (
	// ErrCertMismatch is a certificate that is not this agent's current
	// one: another agent's, one rotated away or revoked, one from before
	// the agent was removed, or one another CA signed.
	ErrCertMismatch = errors.New("the client certificate is not this agent's current one")
	// ErrCertExpired is the agent's current certificate past its expiry;
	// a check-in with it is still answered, with a new one.
	ErrCertExpired = errors.New("the client certificate has expired")
	// ErrNoPublicKey is a request that needs a public key and has none.
	ErrNoPublicKey = errors.New("the agent sent no public key")
)

// CertRecord is what the registry keeps of a certificate it issued.
type CertRecord struct {
	Serial  string    `json:"serial"`
	Issued  time.Time `json:"issued"`
	Expires time.Time `json:"expires"`
}

// caDocument is the agents CA as stored: both PEMs. The document is
// private in the state store (files.go keeps it 0600, as the agents'
// secret hashes are).
type caDocument struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// agentsCA is the loaded CA.
type agentsCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
	pem  string
}

// AgentsCA is the CA as the server shows it.
type AgentsCA struct{ ca *agentsCA }

// PEM is the CA certificate.
func (c *AgentsCA) PEM() string { return c.ca.pem }

// Expires is when the CA certificate expires.
func (c *AgentsCA) Expires() time.Time { return c.ca.cert.NotAfter }

// CA loads the agents CA, making it the first time. Two engines that
// start together both try; the one whose write loses reads the other's.
func (r *Registry) CA() (*AgentsCA, error) {
	r.caMu.Lock()
	defer r.caMu.Unlock()
	if r.ca != nil {
		return &AgentsCA{r.ca}, nil
	}
	for try := 0; try < 3; try++ {
		var doc caDocument
		version, err := state.ReadJSON(r.st, caDoc, &doc)
		if err != nil {
			return nil, err
		}
		if version != state.Absent && doc.Cert != "" {
			ca, err := parseCA(doc)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", caDoc, err)
			}
			r.ca = ca
			return &AgentsCA{ca}, nil
		}
		doc, err = newCA(r.Now())
		if err != nil {
			return nil, err
		}
		if _, err := state.WriteJSON(r.st, caDoc, doc, state.Absent); err != nil && !errors.Is(err, state.ErrConflict) {
			return nil, err
		}
	}
	return nil, errors.New("the agents CA could not be made: another engine kept writing it")
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

func newCA(now time.Time) (caDocument, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return caDocument{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return caDocument{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Logline agents CA", Organization: []string{"Logline"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caLife),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return caDocument{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return caDocument{}, err
	}
	return caDocument{Cert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Key: string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))}, nil
}

func parseCA(doc caDocument) (*agentsCA, error) {
	cb, _ := pem.Decode([]byte(doc.Cert))
	kb, _ := pem.Decode([]byte(doc.Key))
	if cb == nil || kb == nil {
		return nil, errors.New("the CA document is not two PEMs")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &agentsCA{cert: cert, key: key, pool: pool, pem: doc.Cert}, nil
}

// ParsePublicKey reads the PEM an agent sends: a PKIX public key, ECDSA
// on P-256 or P-384, or Ed25519.
func ParsePublicKey(pemText string) (any, error) {
	if pemText == "" {
		return nil, ErrNoPublicKey
	}
	if len(pemText) > 4096 {
		return nil, invalid("the public key is too long")
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, invalid("the public key is not a PEM PUBLIC KEY")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, invalid("the public key does not parse: %v", err)
	}
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, invalid("the public key's curve is not P-256 or P-384")
		}
		return k, nil
	case ed25519.PublicKey:
		return k, nil
	}
	return nil, invalid("the public key is not an ECDSA or Ed25519 key")
}

// issue signs a client certificate for an agent's public key.
func (ca *agentsCA) issue(id string, pub any, now time.Time) (string, CertRecord, error) {
	serial, err := randomSerial()
	if err != nil {
		return "", CertRecord{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: id, Organization: []string{"Logline agents"}},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(CertLife),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		return "", CertRecord{}, err
	}
	rec := CertRecord{Serial: serialHex(serial), Issued: now.UTC().Truncate(time.Second), Expires: tmpl.NotAfter.UTC().Truncate(time.Second)}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), rec, nil
}

func serialHex(n *big.Int) string { return hex.EncodeToString(n.Bytes()) }

// SerialOf is a certificate's serial as the registry writes it.
func SerialOf(c *x509.Certificate) string { return serialHex(c.SerialNumber) }

// CertVerdict is what the engine does with an agent's request, from the
// certificate it presented (JudgeCert).
type CertVerdict int

const (
	CertAccept CertVerdict = iota // go on
	CertIssue                     // go on, and answer a new certificate (a check-in only)
	CertRefuse                    // answer "certificate"
)

// JudgeCert decides about a request whose secret named agent a: the
// certificate it presented (nil for none), whether a group requires one,
// and whether the request is a check-in, which may be answered with a
// certificate. The rules (D278-2):
//
//   - A certificate presented must be the agent's current one, or the
//     one before a rotation, and chain to the agents CA; otherwise the
//     request is refused, whatever the groups say. An expired current
//     one is refused too, except at a check-in, which renews it.
//   - A check-in that presents the current one near its expiry, or the
//     previous one (the answer that carried the new one was lost), gets
//     a new one: rotation needs the certificate, not the secret alone.
//   - An agent the engine never issued a certificate (enrolled by an
//     older version, or allowed a new one after a revocation) gets its
//     first at a check-in, by its secret.
//   - Without a certificate, a request is refused when a group requires
//     one, except that first check-in.
//   - A revoked certificate is never renewed until an operator allows a
//     new one.
func (r *Registry) JudgeCert(a *Agent, presented *x509.Certificate, required, checkin bool, now time.Time) (CertVerdict, string) {
	if presented != nil {
		err := r.VerifyCert(a, presented, now)
		switch {
		case err == nil:
			serial := SerialOf(presented)
			previous := a.PrevCert != nil && a.PrevCert.Serial == serial && (a.Cert == nil || a.Cert.Serial != serial)
			if checkin && !a.CertRevoked && (previous || NeedsCert(a, now)) {
				return CertIssue, ""
			}
			return CertAccept, ""
		case errors.Is(err, ErrCertExpired) && checkin && !a.CertRevoked:
			return CertIssue, ""
		case errors.Is(err, ErrCertExpired):
			return CertRefuse, "the client certificate has expired; the agent checks in for a new one"
		}
		return CertRefuse, "the client certificate is not this agent's current one: it was revoked or rotated away, or it is another agent's"
	}
	switch {
	case a.CertRevoked && required:
		return CertRefuse, "this agent's certificate was revoked and its group requires one; allow a new one on the Agents page"
	case a.CertRevoked:
		return CertAccept, ""
	case a.Cert == nil && checkin:
		return CertIssue, ""
	case required:
		return CertRefuse, "no client certificate, and this agent's group requires one"
	}
	return CertAccept, ""
}

// NeedsCert says whether the agent's current certificate is due for
// rotation: it has none, or it expires within RotateBefore.
func NeedsCert(a *Agent, now time.Time) bool {
	return a.Cert == nil || a.RotateCert || now.Add(RotateBefore).After(a.Cert.Expires)
}

// IssueCert issues an agent a certificate for the public key and records
// it as the current one. presented is the serial of the certificate the
// request carried ("" for none): when it is the current one it becomes
// the previous, accepted until the new one is seen (SeenCert); when it is
// the previous already, it stays so.
func (r *Registry) IssueCert(id, publicKey, presented string) (string, CertRecord, error) {
	pub, err := ParsePublicKey(publicKey)
	if err != nil {
		return "", CertRecord{}, err
	}
	ca, err := r.CA()
	if err != nil {
		return "", CertRecord{}, err
	}
	now := r.Now()
	certPEM, rec, err := ca.ca.issue(id, pub, now)
	if err != nil {
		return "", CertRecord{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.agents()
	if err != nil {
		return "", CertRecord{}, err
	}
	for i := range all {
		a := &all[i]
		if a.ID != id {
			continue
		}
		if a.CertRevoked {
			return "", CertRecord{}, invalid("this agent's certificate was revoked; allow a new one first")
		}
		switch {
		case presented != "" && a.Cert != nil && a.Cert.Serial == presented:
			a.PrevCert = a.Cert
		case presented != "" && a.PrevCert != nil && a.PrevCert.Serial == presented:
		default:
			a.PrevCert = nil
		}
		c := rec
		a.Cert = &c
		if a.RotateCert || len(a.Actions) > 0 {
			r.certIssued(a, rec.Serial, now)
		}
		return certPEM, rec, r.put(agentsDoc, all)
	}
	return "", CertRecord{}, ErrNotFound
}

// SeenCert records that the agent presented the certificate with this
// serial: when it is the current one, the one before it stops being
// accepted. It writes only when something changes.
func (r *Registry) SeenCert(id, serial string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.agents()
	if err != nil {
		return err
	}
	for i := range all {
		if all[i].ID != id {
			continue
		}
		if all[i].PrevCert != nil && all[i].Cert != nil && all[i].Cert.Serial == serial {
			all[i].PrevCert = nil
			return r.put(agentsDoc, all)
		}
		return nil
	}
	return ErrNotFound
}

// RevokeCert refuses the agent's certificates from its next request and
// holds back a new one until AllowCert. The agent's secret is not
// touched: an agent whose groups do not require a certificate goes on
// without one.
func (r *Registry) RevokeCert(id string) (Agent, error) {
	return r.setCert(id, true)
}

// AllowCert lifts a revocation (or forgets a certificate the agent lost):
// the agent gets a new certificate at its next check-in.
func (r *Registry) AllowCert(id string) (Agent, error) {
	return r.setCert(id, false)
}

func (r *Registry) setCert(id string, revoked bool) (Agent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	all, err := r.agents()
	if err != nil {
		return Agent{}, err
	}
	for i := range all {
		if all[i].ID != id {
			continue
		}
		all[i].Cert, all[i].PrevCert, all[i].CertRevoked = nil, nil, revoked
		return all[i], r.put(agentsDoc, all)
	}
	return Agent{}, ErrNotFound
}

// VerifyCert checks a certificate an agent presented against the agents
// CA and the agent's record: it must chain to the CA, name the agent
// (the subject's common name is its id) and carry the serial of the
// agent's current certificate or the one before it. An expired current
// certificate is ErrCertExpired; anything else wrong is ErrCertMismatch.
func (r *Registry) VerifyCert(a *Agent, cert *x509.Certificate, now time.Time) error {
	ca, err := r.CA()
	if err != nil {
		return err
	}
	if cert.Subject.CommonName != a.ID || a.CertRevoked {
		return ErrCertMismatch
	}
	serial := SerialOf(cert)
	current := a.Cert != nil && a.Cert.Serial == serial
	previous := a.PrevCert != nil && a.PrevCert.Serial == serial
	if !current && !previous {
		return ErrCertMismatch
	}
	opts := x509.VerifyOptions{Roots: ca.ca.pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if _, err := cert.Verify(opts); err != nil {
		var ie x509.CertificateInvalidError
		if errors.As(err, &ie) && ie.Reason == x509.Expired && current {
			return ErrCertExpired
		}
		return fmt.Errorf("%w: %v", ErrCertMismatch, err)
	}
	return nil
}
