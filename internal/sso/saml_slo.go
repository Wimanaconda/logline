// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"bytes"
	"compress/flate"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// SAML single logout (docs/AUTH.md, "Single logout"; D131-13). Signing out
// of the engine sends the browser to the provider with a LogoutRequest the
// engine signs, naming the NameID and the session index of the sign-in;
// the provider's LogoutResponse comes back to the SLO endpoint. A
// LogoutRequest the provider sends there (another application signed
// out) ends the engine's sessions of that NameID, and is answered with a
// signed LogoutResponse. The provider's messages must be signed: on the
// redirect binding the query signature, on the POST binding the XML
// signature, both checked against the pinned certificates.

// maxInflated bounds a deflated redirect-binding message.
const maxInflated = 1 << 20

type pendingLogout struct {
	provider string
	created  time.Time
}

// BeginLogout returns the URL that carries a signed LogoutRequest for a
// sign-in to the provider's single logout service, and remembers the
// request so the provider's answer is known.
func (s *SAML) BeginLogout(p Provider, e SAMLEndpoints, nameID, nameIDFormat, sessionIndex string) (string, error) {
	if !p.SingleLogout || p.IdPSLOURL == "" {
		return "", errors.New("the provider has no single logout")
	}
	key, err := parseSPKey(p.SPKey)
	if err != nil {
		return "", fmt.Errorf("signing the logout request: %w", err)
	}
	id := "_" + random()
	now := s.Now()
	var b strings.Builder
	b.WriteString(`<samlp:LogoutRequest xmlns:samlp="` + nsSAMLP + `" xmlns:saml="` + nsSAML + `" ID="` + id + `" Version="2.0" IssueInstant="` + now.UTC().Format(time.RFC3339) + `" Destination="` + escapeAttr(p.IdPSLOURL) + `">`)
	b.WriteString(`<saml:Issuer>` + escapeText(e.EntityID) + `</saml:Issuer>`)
	if nameIDFormat != "" {
		b.WriteString(`<saml:NameID Format="` + escapeAttr(nameIDFormat) + `">` + escapeText(nameID) + `</saml:NameID>`)
	} else {
		b.WriteString(`<saml:NameID>` + escapeText(nameID) + `</saml:NameID>`)
	}
	if sessionIndex != "" {
		b.WriteString(`<samlp:SessionIndex>` + escapeText(sessionIndex) + `</samlp:SessionIndex>`)
	}
	b.WriteString(`</samlp:LogoutRequest>`)
	q, err := redirectMessageWith("SAMLRequest", b.String(), "", key)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	if s.logouts == nil {
		s.logouts = map[string]pendingLogout{}
	}
	s.sweepLocked(now)
	if len(s.logouts) >= MaxFlows {
		// Only a signed-in session starts one, so this is a table no
		// sweep has emptied yet: the answer that would match is lost,
		// not the logout here, which is done.
		s.mu.Unlock()
		return "", ErrTooManyFlows
	}
	s.logouts[id] = pendingLogout{provider: p.ID, created: now}
	s.mu.Unlock()
	return joinQuery(p.IdPSLOURL, q), nil
}

// SLOMessage is a message that came to the SLO endpoint: the binding's
// parameters as received.
type SLOMessage struct {
	// RawQuery is the request's query as sent, for the redirect
	// binding's signature, which covers the parameters as encoded.
	RawQuery string
	// Form is the POST binding's form.
	Form url.Values
}

// SLOResult is what a message to the SLO endpoint was.
type SLOResult struct {
	// Response is a LogoutResponse to a request of the engine's; Request
	// a LogoutRequest from the provider.
	Response bool
	Request  bool
	// For a request: who to sign out, and what to answer.
	ID             string
	NameID         string
	SessionIndexes []string
	RelayState     string
	// Status is a response's status.
	Status string
}

// HandleSLO verifies and reads a message to the SLO endpoint.
func (s *SAML) HandleSLO(p Provider, e SAMLEndpoints, m SLOMessage) (SLOResult, error) {
	var res SLOResult
	if !p.SingleLogout {
		return res, errors.New("the provider has no single logout")
	}
	certs, err := p.IdPCerts()
	if err != nil {
		return res, err
	}
	var root *xmlNode
	q, _ := url.ParseQuery(m.RawQuery) // best effort: a bad query has no message and is refused below
	switch {
	case q.Get("SAMLRequest") != "" || q.Get("SAMLResponse") != "":
		param := "SAMLRequest"
		if q.Get("SAMLRequest") == "" {
			param = "SAMLResponse"
		}
		if err := verifyRedirectSignature(m.RawQuery, param, certs, p.AllowSHA1); err != nil {
			return res, err
		}
		raw, err := decodeBase64(q.Get(param))
		if err != nil {
			return res, fmt.Errorf("the %s is not base64: %w", param, err)
		}
		inflated, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(raw)), maxInflated+1))
		if err != nil || len(inflated) > maxInflated {
			return res, fmt.Errorf("the %s is not deflated", param)
		}
		if root, err = parseXML(inflated); err != nil {
			return res, err
		}
		res.RelayState = q.Get("RelayState")
	case m.Form.Get("SAMLRequest") != "" || m.Form.Get("SAMLResponse") != "":
		param := "SAMLRequest"
		if m.Form.Get("SAMLRequest") == "" {
			param = "SAMLResponse"
		}
		raw, err := decodeBase64(m.Form.Get(param))
		if err != nil {
			return res, fmt.Errorf("the %s is not base64: %w", param, err)
		}
		if root, err = parseXML(raw); err != nil {
			return res, err
		}
		sig := signatureOf(root)
		if sig == nil {
			return res, errors.New("the provider's logout message is not signed")
		}
		if err := verifySignature(sig, root, certs, p.AllowSHA1); err != nil {
			return res, fmt.Errorf("the logout message's signature: %w", err)
		}
		res.RelayState = m.Form.Get("RelayState")
	default:
		return res, errors.New("no SAMLRequest or SAMLResponse")
	}
	if iss := root.child(nsSAML, "Issuer"); iss == nil || strings.TrimSpace(iss.content()) != p.IdPEntityID {
		return res, errors.New("the logout message is not from the provider's entity id")
	}
	if d := root.attr("Destination"); d != "" && d != e.SLO {
		return res, fmt.Errorf("the logout message is addressed to %s, not to this engine's %s", d, e.SLO)
	}
	now := s.Now()
	switch {
	case root.is(nsSAMLP, "LogoutResponse"):
		res.Response = true
		irt := root.attr("InResponseTo")
		s.mu.Lock()
		l, ok := s.logouts[irt]
		delete(s.logouts, irt)
		s.mu.Unlock()
		if !ok || l.provider != p.ID || now.Sub(l.created) > FlowTTL {
			return res, errors.New("the logout response answers no logout of this engine's")
		}
		res.Status = statusSuccess
		if st := root.child(nsSAMLP, "Status"); st != nil {
			if code := st.child(nsSAMLP, "StatusCode"); code != nil {
				res.Status = code.attr("Value")
			}
		}
		return res, nil
	case root.is(nsSAMLP, "LogoutRequest"):
		res.Request = true
		res.ID = root.attr("ID")
		if res.ID == "" {
			return res, errors.New("the logout request has no ID")
		}
		if na := root.attr("NotOnOrAfter"); na != "" {
			t, err := samlTime(na)
			if err != nil {
				return res, err
			}
			if !now.Add(-ClockSkew).Before(t) {
				return res, errors.New("the logout request has expired")
			}
		}
		if root.child(nsSAML, "EncryptedID") != nil {
			return res, errors.New("the logout request's NameID is encrypted, which is not supported")
		}
		nid := root.child(nsSAML, "NameID")
		if nid == nil || strings.TrimSpace(nid.content()) == "" {
			return res, errors.New("the logout request names no NameID")
		}
		res.NameID = strings.TrimSpace(nid.content())
		for _, si := range root.elems(nsSAMLP, "SessionIndex") {
			if v := strings.TrimSpace(si.content()); v != "" {
				res.SessionIndexes = append(res.SessionIndexes, v)
			}
		}
		return res, nil
	}
	return res, errors.New("the message is neither a LogoutRequest nor a LogoutResponse")
}

// LogoutResponseURL is the URL that carries the engine's signed answer to
// a provider's LogoutRequest back to it.
func (s *SAML) LogoutResponseURL(p Provider, e SAMLEndpoints, inResponseTo, relayState string) (string, error) {
	key, err := parseSPKey(p.SPKey)
	if err != nil {
		return "", fmt.Errorf("signing the logout response: %w", err)
	}
	dest := p.IdPSLOResponseURL
	if dest == "" {
		dest = p.IdPSLOURL
	}
	var b strings.Builder
	b.WriteString(`<samlp:LogoutResponse xmlns:samlp="` + nsSAMLP + `" xmlns:saml="` + nsSAML + `" ID="_` + random() + `" InResponseTo="` + escapeAttr(inResponseTo) + `" Version="2.0" IssueInstant="` + s.Now().UTC().Format(time.RFC3339) + `" Destination="` + escapeAttr(dest) + `">`)
	b.WriteString(`<saml:Issuer>` + escapeText(e.EntityID) + `</saml:Issuer>`)
	b.WriteString(`<samlp:Status><samlp:StatusCode Value="` + statusSuccess + `"/></samlp:Status></samlp:LogoutResponse>`)
	q, err := redirectMessageWith("SAMLResponse", b.String(), relayState, key)
	if err != nil {
		return "", err
	}
	return joinQuery(dest, q), nil
}

// rawParam is a query parameter as it was encoded on the wire.
func rawParam(rawQuery, name string) (string, bool) {
	for _, kv := range strings.Split(rawQuery, "&") {
		k, v, _ := strings.Cut(kv, "=")
		if k == name {
			return v, true
		}
	}
	return "", false
}

// verifyRedirectSignature checks the HTTP-Redirect binding's signature:
// over param, RelayState (when present) and SigAlg, in that order, as
// they were encoded.
func verifyRedirectSignature(rawQuery, param string, certs []*x509.Certificate, allowSHA1 bool) error {
	msg, _ := rawParam(rawQuery, param)
	sigAlgRaw, hasAlg := rawParam(rawQuery, "SigAlg")
	sigRaw, hasSig := rawParam(rawQuery, "Signature")
	if !hasAlg || !hasSig {
		return errors.New("the provider's logout message is not signed (no SigAlg and Signature)")
	}
	signed := param + "=" + msg
	if relay, ok := rawParam(rawQuery, "RelayState"); ok {
		signed += "&RelayState=" + relay
	}
	signed += "&SigAlg=" + sigAlgRaw
	alg, err := url.QueryUnescape(sigAlgRaw)
	if err != nil {
		return errors.New("the SigAlg is not URL-encoded")
	}
	sigB64, err := url.QueryUnescape(sigRaw)
	if err != nil {
		return errors.New("the Signature is not URL-encoded")
	}
	sig, err := decodeBase64(sigB64)
	if err != nil {
		return errors.New("the Signature is not base64")
	}
	hash, ec, err := signatureHash(alg, allowSHA1)
	if err != nil {
		return err
	}
	if !verifyWith(certs, hash, ec, hashOf(hash, []byte(signed)), sig) {
		return errors.New("the logout message's signature does not verify with the provider's certificate")
	}
	return nil
}
