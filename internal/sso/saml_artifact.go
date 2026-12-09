// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- the SAML artifact's SourceID is SHA-1 by the standard
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

// The artifact binding (docs/AUTH.md, "The artifact binding"; D131-14).
// The provider sends the browser back with SAMLart, a reference to the
// response; the engine fetches the response from the provider's
// ArtifactResolutionService with an ArtifactResolve it signs, over SOAP,
// and checks the response as one posted would be. The assertion never
// passes through the browser.

const (
	nsSOAP11   = "http://schemas.xmlsoap.org/soap/envelope/"
	soapAction = "http://www.oasis-open.org/committees/security"
)

// CompleteArtifact finishes a sign-in whose response comes by the
// artifact binding: the flow is checked as for Complete, then the
// artifact is resolved at the provider.
func (s *SAML) CompleteArtifact(ctx context.Context, p Provider, relayState, cookieState, artifact string) (Identity, SAMLResult, error) {
	f, id, err := s.takeFlow(p, relayState, cookieState)
	if err != nil {
		return id, SAMLResult{}, err
	}
	if p.Binding != BindingArtifact {
		return id, SAMLResult{}, errors.New("the provider sent an artifact, and it is not set to the artifact binding")
	}
	root, err := s.resolveArtifact(ctx, p, f.endpoints, artifact)
	if err != nil {
		return id, SAMLResult{Artifact: true}, err
	}
	certs, err := p.IdPCerts()
	if err != nil {
		return id, SAMLResult{Artifact: true}, err
	}
	a, res, err := verifyResponseNode(root, f, p, certs, s.Now())
	res.Artifact = true
	if err != nil {
		return id, res, err
	}
	id, err = finishSAML(p, a, res, id)
	return id, res, err
}

// takeFlow is the flow a relay state names, taken once: known, not
// expired, bound to this browser's cookie, of this provider.
func (s *SAML) takeFlow(p Provider, relayState, cookieState string) (samlFlow, Identity, error) {
	s.mu.Lock()
	f, ok := s.flows[relayState]
	if ok {
		delete(s.flows, relayState)
		s.limit.remove(f.client)
	}
	s.mu.Unlock()
	if !ok || s.Now().Sub(f.created) > FlowTTL {
		return f, Identity{}, ErrFlowUnknown
	}
	id := Identity{Test: f.test, Link: f.link}
	if cookieState == "" || cookieState != relayState {
		return f, id, ErrFlowMismatch
	}
	if f.provider != p.ID {
		return f, id, ErrFlowUnknown
	}
	if !p.Enabled && !f.test {
		return f, id, ErrDisabled
	}
	return f, id, nil
}

// resolveArtifact fetches the Response an artifact stands for.
func (s *SAML) resolveArtifact(ctx context.Context, p Provider, e SAMLEndpoints, artifact string) (*xmlNode, error) {
	raw, err := decodeBase64(artifact)
	// A SAML 2.0 artifact: type 0x0004, an endpoint index, the source id
	// (SHA-1 of the provider's entity id) and a message handle.
	if err != nil || len(raw) != 44 || raw[0] != 0 || raw[1] != 4 {
		return nil, errors.New("SAMLart is not a SAML 2.0 artifact")
	}
	if src := sha1.Sum([]byte(p.IdPEntityID)); !bytes.Equal(raw[4:24], src[:]) { // #nosec G401 -- the SAML artifact's SourceID is SHA-1 by the standard
		return nil, errors.New("the artifact is not from the provider's entity id")
	}
	if p.IdPArtifactURL == "" {
		return nil, errors.New("the provider's metadata offers no artifact resolution service")
	}
	key, err := parseSPKey(p.SPKey)
	if err != nil {
		return nil, fmt.Errorf("signing the artifact request: %w", err)
	}
	reqID := "_" + random()
	msg, err := signedArtifactResolve(reqID, p.IdPArtifactURL, e.EntityID, artifact, s.Now(), key)
	if err != nil {
		return nil, err
	}
	envelope := `<soap11:Envelope xmlns:soap11="` + nsSOAP11 + `"><soap11:Body>` + msg + `</soap11:Body></soap11:Envelope>`
	ctx, cancel := context.WithTimeout(ctx, p.Timeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.IdPArtifactURL, strings.NewReader(envelope))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", soapAction)
	client := s.HTTPClient
	if client == nil {
		client = egress.Client(egress.PurposeSSO, p.Timeout())
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("resolving the artifact at the provider: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxXML+1))
	if err != nil {
		return nil, fmt.Errorf("resolving the artifact at the provider: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the provider's artifact service answered %s", resp.Status)
	}
	doc, err := parseXML(body)
	if err != nil {
		return nil, fmt.Errorf("the artifact service's answer: %w", err)
	}
	if !doc.is(nsSOAP11, "Envelope") || doc.child(nsSOAP11, "Body") == nil {
		return nil, errors.New("the artifact service's answer is not a SOAP envelope")
	}
	soapBody := doc.child(nsSOAP11, "Body")
	ar := soapBody.child(nsSAMLP, "ArtifactResponse")
	if ar == nil {
		if fault := soapBody.child(nsSOAP11, "Fault"); fault != nil {
			return nil, fmt.Errorf("the artifact service answered a fault: %s", strings.TrimSpace(fault.content()))
		}
		return nil, errors.New("the artifact service's answer holds no ArtifactResponse")
	}
	if ar.attr("InResponseTo") != reqID {
		return nil, errors.New("the ArtifactResponse answers another request than this engine's")
	}
	if iss := ar.child(nsSAML, "Issuer"); iss != nil && strings.TrimSpace(iss.content()) != p.IdPEntityID {
		return nil, errors.New("the ArtifactResponse is not from the provider's entity id")
	}
	if st := ar.child(nsSAMLP, "Status"); st != nil {
		if code := st.child(nsSAMLP, "StatusCode"); code != nil && code.attr("Value") != statusSuccess {
			return nil, fmt.Errorf("the artifact service answered %s", shortURN(code.attr("Value")))
		}
	}
	if sig := signatureOf(ar); sig != nil {
		certs, err := p.IdPCerts()
		if err != nil {
			return nil, err
		}
		if err := verifySignature(sig, ar, certs, p.AllowSHA1); err != nil {
			return nil, fmt.Errorf("the ArtifactResponse's signature: %w", err)
		}
	}
	inner := ar.child(nsSAMLP, "Response")
	if inner == nil {
		return nil, errors.New("the artifact resolved to no Response (it may have been used already)")
	}
	return inner, nil
}

// signedArtifactResolve is an ArtifactResolve with an enveloped XML
// signature by key. The engine writes the element in exclusive canonical
// form itself, so the digest is over the text as written: namespace
// declarations where each prefix is first used, attributes in order,
// no whitespace between elements.
func signedArtifactResolve(id, dest, issuer, artifact string, now time.Time, key *rsa.PrivateKey) (string, error) {
	head := `<samlp:ArtifactResolve xmlns:samlp="` + nsSAMLP + `" Destination="` + escapeAttr(dest) + `" ID="` + id + `" IssueInstant="` + now.UTC().Format(time.RFC3339) + `" Version="2.0">`
	issuerEl := `<saml:Issuer xmlns:saml="` + nsSAML + `">` + escapeText(issuer) + `</saml:Issuer>`
	tail := `<samlp:Artifact>` + escapeText(artifact) + `</samlp:Artifact></samlp:ArtifactResolve>`
	sig, err := envelopedSignature(id, head+issuerEl+tail, key)
	if err != nil {
		return "", err
	}
	return head + issuerEl + sig + tail, nil
}

// envelopedSignature is a ds:Signature for the element with ID id whose
// exclusive canonical form, without the signature, is canonical: RSA
// SHA-256 over SHA-256 digests.
func envelopedSignature(id, canonical string, key *rsa.PrivateKey) (string, error) {
	digest := sha256.Sum256([]byte(canonical))
	signedInfo := `<ds:SignedInfo xmlns:ds="` + nsDS + `">` +
		`<ds:CanonicalizationMethod Algorithm="` + algExcC14N + `"></ds:CanonicalizationMethod>` +
		`<ds:SignatureMethod Algorithm="` + algRSASHA256 + `"></ds:SignatureMethod>` +
		`<ds:Reference URI="#` + id + `"><ds:Transforms><ds:Transform Algorithm="` + algEnveloped + `"></ds:Transform><ds:Transform Algorithm="` + algExcC14N + `"></ds:Transform></ds:Transforms>` +
		`<ds:DigestMethod Algorithm="` + algSHA256 + `"></ds:DigestMethod><ds:DigestValue>` + base64.StdEncoding.EncodeToString(digest[:]) + `</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	sum := sha256.Sum256([]byte(signedInfo))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	// Inside the signature the ds prefix is declared on ds:Signature, so
	// SignedInfo's own declaration goes; canonicalized on its own it comes
	// back, which is what was signed.
	return `<ds:Signature xmlns:ds="` + nsDS + `">` + strings.Replace(signedInfo, ` xmlns:ds="`+nsDS+`"`, "", 1) +
		`<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) + `</ds:SignatureValue></ds:Signature>`, nil
}
