// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// Mutual TLS for the collection agents (docs/AGENT.md, "Encryption";
// D278-1 to D278-3): the listener asks an agent's connection for its
// client certificate, and every agent request is held to the rules in
// deploy.JudgeCert.

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"slices"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/deploy"
)

// AgentTLS is the engine listener's TLS configuration with the agents'
// handshake added: a client that offers the agents' ALPN protocol is
// asked for a client certificate, which the agent API checks itself
// (deploy.VerifyCert), so an expired one still reaches a check-in that
// renews it. Nobody else is asked, so a browser with certificates of its
// own never shows a picker.
func AgentTLS(base *tls.Config) *tls.Config {
	c := base.Clone()
	if c.MinVersion == 0 {
		c.MinVersion = tls.VersionTLS12
	}
	if len(c.NextProtos) == 0 {
		c.NextProtos = []string{"h2", "http/1.1"}
	}
	ag := c.Clone()
	ag.GetConfigForClient = nil
	ag.ClientAuth = tls.RequestClientCert
	prev := c.GetConfigForClient
	c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if slices.Contains(h.SupportedProtos, agent.ALPN) {
			return ag, nil
		}
		if prev != nil {
			return prev(h)
		}
		return nil, nil
	}
	return c
}

// peerCert is the client certificate a request's connection presented.
func peerCert(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

// certGate holds an agent's request to the certificate rules. It answers
// whether a check-in is to carry a new certificate and the serial of the
// one presented, or false once it wrote the refusal.
func (s *Server) certGate(w http.ResponseWriter, r *http.Request, a *deploy.Agent, required, checkin bool) (issue bool, presented string, ok bool) {
	set, err := s.cfg.Deploy.Settings()
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "busy", "the agents' settings cannot be read now")
		return false, "", false
	}
	if set.ClientCerts == deploy.CertsOff {
		return false, "", true
	}
	cert := peerCert(r)
	v, why := s.cfg.Deploy.JudgeCert(a, cert, required, checkin, time.Now())
	if v == deploy.CertRefuse {
		agentError(w, http.StatusForbidden, "certificate", why)
		return false, "", false
	}
	if cert != nil {
		presented = deploy.SerialOf(cert)
		if a.PrevCert != nil && a.Cert != nil && a.Cert.Serial == presented {
			if err := s.cfg.Deploy.SeenCert(a.ID, presented); err != nil {
				s.cfg.Logger.Warn("an agent's new certificate was not recorded as seen", "agent", a.ID, "err", err.Error())
			}
		}
	}
	return v == deploy.CertIssue, presented, true
}

// issueCert signs a certificate for the agent's public key, for an
// enrollment's or a check-in's answer; "" when there is none to give.
func (s *Server) issueCert(r *http.Request, a *deploy.Agent, publicKey, presented, why string) string {
	if publicKey == "" {
		return ""
	}
	certPEM, rec, err := s.cfg.Deploy.IssueCert(a.ID, publicKey, presented)
	s.auditAs(agentActor(r, a.Name), "agent.cert.issue", a.ID, err, map[string]any{"why": why, "serial": rec.Serial, "expires": rec.Expires})
	if err != nil {
		s.cfg.Logger.Warn("no client certificate issued to an agent", "agent", a.ID, "err", err.Error())
		return ""
	}
	return certPEM
}

// handleAgentCert revokes an agent's certificate, or allows it a new one
// (POST /api/agents/{id}/certificate/{action}).
func (s *Server) handleAgentCert(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	id := r.PathValue("id")
	var (
		a   deploy.Agent
		err error
	)
	switch act := r.PathValue("action"); act {
	case "revoke":
		a, err = s.cfg.Deploy.RevokeCert(id)
		s.audit(r, "agent.cert.revoke", id, err, nil)
	case "allow":
		a, err = s.cfg.Deploy.AllowCert(id)
		s.audit(r, "agent.cert.allow", id, err, nil)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "the actions are revoke and allow", "kind": "not_found"})
		return
	}
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cert_revoked": a.CertRevoked})
}

// handlePutAgentSettings sets the agents' engine-wide settings (Settings,
// Agents): whether client certificates are issued and checked.
func (s *Server) handlePutAgentSettings(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req deploy.Settings
	if !decodeUpTo(w, r, &req, 4096) {
		return
	}
	p, _ := principalFrom(r.Context())
	out, err := s.cfg.Deploy.SetSettings(deploy.Settings{ClientCerts: req.ClientCerts}, p.User.Name)
	s.audit(r, "agent.settings", "", err, map[string]any{"client_certs": req.ClientCerts})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": out})
}
