// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/egress"
)

// SAML 2.0 Web Browser SSO, the service-provider side: the engine sends
// the browser to the identity provider with an AuthnRequest (the
// HTTP-Redirect binding), the provider signs the user in and posts a
// Response to the engine's assertion consumer service (the HTTP-POST
// binding), and the engine verifies the signature (xmldsig.go), the
// conditions and the subject before reading the identity out of the
// assertion. Nothing is encrypted and nothing is signed by the engine,
// so it needs no key of its own; the provider's certificates come from
// its metadata or are pasted.

// SAML bindings, formats and status codes.
const (
	bindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	bindingPOST     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	bindingArtifact = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"
	bindingSOAP     = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"
	statusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	nameIDTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	confirmBearer   = "urn:oasis:names:tc:SAML:2.0:cm:bearer" // #nosec G101 -- a SAML confirmation method URN, not a credential
	// NameIDFormats are the formats the UI offers.
	NameIDUnspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	NameIDEmail       = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	NameIDPersistent  = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
)

// ClockSkew is how far the provider's clock may be from the engine's
// before a condition fails.
const ClockSkew = 3 * time.Minute

// SAMLEndpoints are the engine's own URLs for a provider, built from
// the public URL: where the provider posts the response, where it reads
// the engine's metadata, and the entity id the engine goes by (the
// metadata URL unless the provider sets sp_entity_id).
type SAMLEndpoints struct {
	ACS      string `json:"acs_url"`
	Metadata string `json:"metadata_url"`
	EntityID string `json:"entity_id"`
	SLO      string `json:"slo_url"`
}

// BindingArtifact is Provider.Binding for the artifact binding.
const BindingArtifact = "artifact"

// Endpoints returns a SAML provider's engine-side URLs for a public URL.
func (p Provider) Endpoints(publicURL string) SAMLEndpoints {
	base := publicURL + "/api/auth/saml/" + url.PathEscape(p.ID)
	e := SAMLEndpoints{ACS: base + "/acs", Metadata: base + "/metadata", EntityID: p.SPEntityID, SLO: base + "/slo"}
	if e.EntityID == "" {
		e.EntityID = e.Metadata
	}
	return e
}

// SAML runs the sign-ins through SAML providers: the requests out and
// not yet answered. A response must answer one of them by id and a
// request is answered once, which is what keeps an assertion from
// being used twice.
type SAML struct {
	mu    sync.Mutex
	flows map[string]samlFlow
	limit flowLimit
	Now   func() time.Time
	// Seen records an assertion of a sign-in started at the identity
	// provider until it expires, and says whether it was new: such a
	// response answers no request, so the record is what keeps it from
	// being used twice (D131-12). The engine keeps it in the state store,
	// shared by a cluster's engines.
	Seen func(key string, until time.Time) (fresh bool, err error)
	// logouts are the LogoutRequests sent and not yet answered.
	logouts map[string]pendingLogout
	// HTTPClient resolves artifacts (nil is a client with the provider's
	// timeout).
	HTTPClient *http.Client
}

type samlFlow struct {
	provider  string
	requestID string
	endpoints SAMLEndpoints
	test      bool
	link      string
	created   time.Time
	// unsolicited is a response no request of the engine's asked for.
	unsolicited bool
	// client is who started it, for MaxFlowsPerClient (flows.go).
	client string
}

// NewSAML makes the flow keeper.
func NewSAML() *SAML {
	return &SAML{flows: map[string]samlFlow{}, Now: time.Now}
}

// Begin starts a sign-in through p: it returns the URL to send the
// browser to (the provider's single sign-on URL with the deflated,
// base64 AuthnRequest and the relay state) and the state the browser
// must bring back in a cookie. With test set, Complete reports the
// identity instead of a sign-in happening.
func (s *SAML) Begin(p Provider, e SAMLEndpoints, test bool) (redirect, state string, err error) {
	return s.begin(p, e, test, "", "")
}

// BeginFrom is Begin for a sign-in from client (FlowClient of its
// address), which may have at most MaxFlowsPerClient waiting;
// ErrTooManyFlows past that or past MaxFlows.
func (s *SAML) BeginFrom(p Provider, e SAMLEndpoints, test bool, client string) (redirect, state string, err error) {
	return s.begin(p, e, test, "", client)
}

// BeginLink starts the flow that links the identity to the local account
// user, which is signed in and started it (D131-1).
func (s *SAML) BeginLink(p Provider, e SAMLEndpoints, user string) (redirect, state string, err error) {
	if user == "" {
		return "", "", errors.New("no account to link to")
	}
	return s.begin(p, e, false, user, LinkClient(user))
}

func (s *SAML) begin(p Provider, e SAMLEndpoints, test bool, link, client string) (redirect, state string, err error) {
	if !p.Enabled && !test {
		return "", "", ErrDisabled
	}
	if p.Kind != KindSAML {
		return "", "", errors.New("not a SAML provider")
	}
	state = random()
	reqID := "_" + random()
	now := s.Now()
	s.mu.Lock()
	s.sweepLocked(now)
	if err := s.limit.admit(len(s.flows), client); err != nil {
		s.mu.Unlock()
		return "", "", err
	}
	s.flows[state] = samlFlow{provider: p.ID, requestID: reqID, endpoints: e, test: test, link: link, created: now, client: client}
	s.limit.add(client)
	s.mu.Unlock()
	req := authnRequest(p, e, reqID, now)
	q, err := redirectMessage("SAMLRequest", req, state, p)
	if err != nil {
		return "", "", err
	}
	return joinQuery(p.IdPSSOURL, q), state, nil
}

// redirectMessage deflates and encodes a message for the HTTP-Redirect
// binding under param, with the relay state, signed with the engine's
// key when the provider signs its requests.
func redirectMessage(param, msg, relayState string, p Provider) (string, error) {
	var key *rsa.PrivateKey
	if p.SignRequests {
		k, err := parseSPKey(p.SPKey)
		if err != nil {
			return "", fmt.Errorf("signing the request: %w", err)
		}
		key = k
	}
	return redirectMessageWith(param, msg, relayState, key)
}

// redirectMessageWith is redirectMessage signed with key.
func redirectMessageWith(param, msg, relayState string, key *rsa.PrivateKey) (string, error) {
	var deflated bytes.Buffer
	fw, err := flate.NewWriter(&deflated, flate.DefaultCompression)
	if err != nil {
		return "", err
	}
	if _, err := fw.Write([]byte(msg)); err != nil {
		return "", err
	}
	if err := fw.Close(); err != nil {
		return "", err
	}
	return redirectQuery(param, base64.StdEncoding.EncodeToString(deflated.Bytes()), relayState, key)
}

// authnRequest is the request the browser carries to the provider.
func authnRequest(p Provider, e SAMLEndpoints, id string, now time.Time) string {
	var b strings.Builder
	binding := bindingPOST
	if p.Binding == BindingArtifact {
		binding = bindingArtifact
	}
	b.WriteString(`<samlp:AuthnRequest xmlns:samlp="` + nsSAMLP + `" xmlns:saml="` + nsSAML + `" ID="` + id + `" Version="2.0" IssueInstant="` + now.UTC().Format(time.RFC3339) +
		`" Destination="` + escapeAttr(p.IdPSSOURL) + `" AssertionConsumerServiceURL="` + escapeAttr(e.ACS) + `" ProtocolBinding="` + binding + `">`)
	b.WriteString(`<saml:Issuer>` + escapeText(e.EntityID) + `</saml:Issuer>`)
	if p.NameIDFormat != "" {
		b.WriteString(`<samlp:NameIDPolicy Format="` + escapeAttr(p.NameIDFormat) + `" AllowCreate="true"/>`)
	} else {
		b.WriteString(`<samlp:NameIDPolicy AllowCreate="true"/>`)
	}
	b.WriteString(`</samlp:AuthnRequest>`)
	return b.String()
}

// SPMetadata is the engine's metadata for a provider, for the identity
// provider to read.
func (p Provider) SPMetadata(e SAMLEndpoints) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<md:EntityDescriptor xmlns:md="` + nsMD + `" entityID="` + escapeAttr(e.EntityID) + `">` + "\n")
	b.WriteString(`  <md:SPSSODescriptor AuthnRequestsSigned="` + strconv.FormatBool(p.SignRequests) + `" WantAssertionsSigned="true" protocolSupportEnumeration="` + nsSAMLP + `">` + "\n")
	// The engine's certificates, when it has a key: the current one for
	// signing and encryption, the previous one for encryption while a
	// renewal settles.
	for _, kd := range []struct{ cert, use string }{{p.SPCert, "signing"}, {p.SPCert, "encryption"}, {p.SPPrevCert, "encryption"}} {
		if c := certBase64(kd.cert); c != "" {
			b.WriteString(`    <md:KeyDescriptor use="` + kd.use + `"><ds:KeyInfo xmlns:ds="` + nsDS + `"><ds:X509Data><ds:X509Certificate>` + c + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` + "\n")
		}
	}
	if p.NameIDFormat != "" {
		b.WriteString(`    <md:NameIDFormat>` + escapeText(p.NameIDFormat) + `</md:NameIDFormat>` + "\n")
	}
	if p.SingleLogout {
		b.WriteString(`    <md:SingleLogoutService Binding="` + bindingRedirect + `" Location="` + escapeAttr(e.SLO) + `"/>` + "\n")
		b.WriteString(`    <md:SingleLogoutService Binding="` + bindingPOST + `" Location="` + escapeAttr(e.SLO) + `"/>` + "\n")
	}
	b.WriteString(`    <md:AssertionConsumerService Binding="` + bindingPOST + `" Location="` + escapeAttr(e.ACS) + `" index="0" isDefault="` + strconv.FormatBool(p.Binding != BindingArtifact) + `"/>` + "\n")
	if p.Binding == BindingArtifact {
		b.WriteString(`    <md:AssertionConsumerService Binding="` + bindingArtifact + `" Location="` + escapeAttr(e.ACS) + `" index="1" isDefault="true"/>` + "\n")
	}
	b.WriteString(`  </md:SPSSODescriptor>` + "\n")
	b.WriteString(`</md:EntityDescriptor>` + "\n")
	return b.String()
}

// SAMLResult is what Complete learned beyond the identity: which parts
// were signed, the NameID and its format, for the try and the audit.
type SAMLResult struct {
	Signed       string // "response", "assertion" or "both"
	NameID       string
	NameIDFormat string
	AssertionID  string
	// Encrypted says the assertion arrived encrypted; Unsolicited that the
	// sign-in was started at the identity provider; Artifact that it came
	// by the artifact binding.
	Encrypted   bool
	Unsolicited bool
	Artifact    bool
	// SessionIndex is the provider's session the sign-in belongs to, for
	// single logout.
	SessionIndex string
}

// Pending says a relay state is a sign-in this engine started and has
// not finished.
func (s *SAML) Pending(relayState string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.flows[relayState]
	return ok && s.Now().Sub(f.created) <= FlowTTL
}

// CompleteUnsolicited finishes a sign-in the identity provider started,
// for a provider that allows them (D131-12): the response must answer
// no request, its assertion must say when it expires, and its id must
// not have been seen before; the relay state is kept only as a path on
// this engine to land on.
func (s *SAML) CompleteUnsolicited(p Provider, e SAMLEndpoints, relayState, samlResponse string) (Identity, SAMLResult, error) {
	id := Identity{}
	if !p.AllowIdPInitiated {
		return id, SAMLResult{}, errors.New("the response answers no request of this engine, and the provider does not allow sign-ins started at the provider")
	}
	if !p.Enabled {
		return id, SAMLResult{}, ErrDisabled
	}
	if s.Seen == nil {
		return id, SAMLResult{}, errors.New("sign-ins started at the provider need the engine's record of assertions, which is not set up")
	}
	now := s.Now()
	f := samlFlow{provider: p.ID, endpoints: e, unsolicited: true, created: now}
	a, res, err := s.verify(p, f, samlResponse, now)
	res.Unsolicited = true
	if err != nil {
		return id, res, err
	}
	if a.notOnOrAfter.IsZero() {
		return id, res, errors.New("an assertion of a sign-in started at the provider must say when it expires (NotOnOrAfter)")
	}
	if !a.addressed {
		return id, res, errors.New("an assertion of a sign-in started at the provider must name this engine as its audience and its ACS as the recipient: it answers no request of this engine, so nothing else says it was meant for it")
	}
	fresh, err := s.Seen(p.ID+" "+a.id, a.notOnOrAfter.Add(ClockSkew))
	if err != nil {
		return id, res, fmt.Errorf("recording the assertion: %w", err)
	}
	if !fresh {
		return id, res, errors.New("this assertion was used before; a sign-in started at the provider is good once")
	}
	id, err = finishSAML(p, a, res, id)
	id.Return = localPath(relayState)
	return id, res, err
}

// localPath is a relay state as a path on this engine (/#dashboards), or
// "" when it is anything else: never a URL to another site.
func localPath(s string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "\\\r\n") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return ""
	}
	return s
}

// verify decodes and checks a posted response for a flow.
func (s *SAML) verify(p Provider, f samlFlow, samlResponse string, now time.Time) (assertion, SAMLResult, error) {
	if samlResponse == "" {
		return assertion{}, SAMLResult{}, errors.New("the provider sent no SAMLResponse")
	}
	raw, err := decodeBase64(samlResponse)
	if err != nil {
		return assertion{}, SAMLResult{}, fmt.Errorf("the SAMLResponse is not base64: %w", err)
	}
	certs, err := p.IdPCerts()
	if err != nil {
		return assertion{}, SAMLResult{}, err
	}
	return verifyResponse(raw, f, p, certs, now)
}

// Complete finishes the sign-in that Begin started with the response
// the browser posted: the relay state must be a known flow and match
// the cookie, the response must be addressed to this flow and this
// engine, signed by the provider, within its conditions. The
// identity's subject is the NameID, or the username when
// the NameID is transient (a new value every sign-in).
func (s *SAML) Complete(p Provider, relayState, cookieState, samlResponse string) (Identity, SAMLResult, error) {
	f, id, err := s.takeFlow(p, relayState, cookieState)
	if err != nil {
		return id, SAMLResult{}, err
	}
	now := s.Now()
	a, res, err := s.verify(p, f, samlResponse, now)
	if err != nil {
		return id, res, err
	}
	id, err = finishSAML(p, a, res, id)
	return id, res, err
}

// finishSAML reads the identity out of a verified assertion.
func finishSAML(p Provider, a assertion, res SAMLResult, id Identity) (Identity, error) {
	id.Claims = a.claims()
	if p.SingleLogout && a.nameID != "" {
		id.Session = &auth.SessionSSO{Provider: p.ID, NameID: a.nameID, NameIDFormat: a.nameIDFormat, SessionIndex: a.sessionIndex}
	}
	id.SSOIdentity, id.Warnings = identityFromAssertion(p, a, id.Warnings)
	if id.Username == "" {
		keys := make([]string, 0, len(id.Claims))
		for k := range id.Claims {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if p.UsernameAttr == "" {
			return id, errors.New("the assertion has no NameID to name the account after; set the username attribute")
		}
		return id, fmt.Errorf("the assertion has no %q attribute; present are %s", p.UsernameAttr, strings.Join(keys, ", "))
	}
	if id.Subject == "" {
		return id, errors.New("the NameID is transient (a new value every sign-in) and no username attribute is set, so no account could be found again; set the username attribute or ask the provider for a persistent NameID")
	}
	return id, nil
}

// assertion is what the engine reads out of a verified assertion.
type assertion struct {
	id           string
	nameID       string
	nameIDFormat string
	sessionIndex string
	notOnOrAfter time.Time
	attrs        []samlAttr
	// addressed says the assertion named this engine both as its audience
	// and, in the bearer confirmation that held, as its recipient. Either
	// may be left out of an assertion that answers this engine's request;
	// one that answers none must carry both (D417-20).
	addressed bool
}

type samlAttr struct {
	name, friendly string
	values         []string
}

// claims is the assertion as the try shows it: the NameID and every
// attribute by its Name (and FriendlyName).
func (a assertion) claims() map[string]any {
	out := map[string]any{}
	if a.nameID != "" {
		out["NameID"] = a.nameID
		if a.nameIDFormat != "" {
			out["NameID.Format"] = a.nameIDFormat
		}
	}
	put := func(k string, v []string) {
		if k == "" {
			return
		}
		if _, there := out[k]; there {
			return
		}
		if len(v) == 1 {
			out[k] = v[0]
			return
		}
		l := make([]any, len(v))
		for i, x := range v {
			l[i] = x
		}
		out[k] = l
	}
	for _, at := range a.attrs {
		put(at.name, at.values)
		put(at.friendly, at.values)
	}
	return out
}

// values returns an attribute's values by its Name or FriendlyName,
// case-insensitively.
func (a assertion) values(name string) []string {
	if name == "" {
		return nil
	}
	var out []string
	for _, at := range a.attrs {
		if strings.EqualFold(at.name, name) || strings.EqualFold(at.friendly, name) {
			out = append(out, at.values...)
		}
	}
	return out
}

func identityFromAssertion(p Provider, a assertion, warnings []string) (auth.SSOIdentity, []string) {
	first := func(name string) string {
		if v := a.values(name); len(v) > 0 {
			return v[0]
		}
		return ""
	}
	id := auth.SSOIdentity{Provider: p.ID, Username: a.nameID, DisplayName: first(p.DisplayAttr), Email: first(p.EmailAttr)}
	if p.UsernameAttr != "" {
		id.Username = first(p.UsernameAttr)
	}
	transient := a.nameIDFormat == nameIDTransient
	switch {
	case a.nameID != "" && !transient:
		id.Subject = a.nameID
	case id.Username != "" && p.UsernameAttr != "":
		id.Subject = "username:" + strings.ToLower(strings.TrimSpace(id.Username))
		if transient {
			warnings = append(warnings, "the NameID is transient (a new value every sign-in); the account is found again by its username, so a renamed user gets a new account")
		}
	}
	if p.GroupAttr != "" {
		id.Groups = a.values(p.GroupAttr)
		if len(id.Groups) == 0 {
			warnings = append(warnings, fmt.Sprintf("no %q attribute in the assertion; the account gets the default role", p.GroupAttr))
		}
	}
	return id, warnings
}

// verifyResponse checks the posted response against the flow and reads
// the assertion. It refuses encrypted assertions, an unsuccessful
// status, a response not addressed to this flow and engine, a response
// whose signed parts do not cover exactly the one assertion it holds,
// an assertion outside its conditions, and a subject not confirmed to
// this engine.
func verifyResponse(raw []byte, f samlFlow, p Provider, certs []*x509.Certificate, now time.Time) (assertion, SAMLResult, error) {
	root, err := parseXML(raw)
	if err != nil {
		return assertion{}, SAMLResult{}, err
	}
	return verifyResponseNode(root, f, p, certs, now)
}

// verifyResponseNode checks a parsed Response: the document's root for
// the POST binding, or the one inside an ArtifactResponse.
func verifyResponseNode(root *xmlNode, f samlFlow, p Provider, certs []*x509.Certificate, now time.Time) (assertion, SAMLResult, error) {
	var res SAMLResult
	var err error
	if !root.is(nsSAMLP, "Response") {
		return assertion{}, res, errors.New("the message is not a SAML Response")
	}
	var assertions, encrypted []*xmlNode
	root.walk(func(n *xmlNode) {
		if n.is(nsSAML, "EncryptedAssertion") {
			encrypted = append(encrypted, n)
		}
		if n.is(nsSAML, "Assertion") {
			assertions = append(assertions, n)
		}
	})
	if st := root.child(nsSAMLP, "Status"); st != nil {
		if code := st.child(nsSAMLP, "StatusCode"); code != nil && code.attr("Value") != statusSuccess {
			msg := shortURN(code.attr("Value"))
			if sub := code.child(nsSAMLP, "StatusCode"); sub != nil {
				msg += " / " + shortURN(sub.attr("Value"))
			}
			if m := st.child(nsSAMLP, "StatusMessage"); m != nil {
				msg += ": " + strings.TrimSpace(m.content())
			}
			return assertion{}, res, fmt.Errorf("the provider answered %s", msg)
		}
	} else {
		return assertion{}, res, errors.New("the response has no Status")
	}
	if irt := root.attr("InResponseTo"); f.unsolicited && irt != "" {
		return assertion{}, res, errors.New("the response answers a request no sign-in of this browser is waiting for")
	} else if irt != f.requestID {
		if irt == "" {
			return assertion{}, res, errors.New("the response answers no request of this engine (sign-ins started at the provider are accepted only when the provider allows them)")
		}
		return assertion{}, res, errors.New("the response answers another request than this sign-in's")
	}
	if d := root.attr("Destination"); d != "" && d != f.endpoints.ACS {
		return assertion{}, res, fmt.Errorf("the response is addressed to %s, not to this engine's %s", d, f.endpoints.ACS)
	}
	if iss := root.child(nsSAML, "Issuer"); iss != nil && strings.TrimSpace(iss.content()) != p.IdPEntityID {
		return assertion{}, res, fmt.Errorf("the response is from %q, not from the provider's entity %q", strings.TrimSpace(iss.content()), p.IdPEntityID)
	}
	// Signatures. A signed response covers all of it; otherwise the one
	// assertion must be signed itself. Either way there is exactly one
	// assertion in the document, a direct child of the response, so the
	// element the signature covers is the one the identity is read from.
	// An encrypted assertion counts as the one assertion: the response's
	// signature covers it as it came, and once opened it is checked as an
	// assertion in the clear is (D131-10).
	if n := len(assertions) + len(encrypted); n != 1 {
		return assertion{}, res, fmt.Errorf("the response holds %d assertions; one, directly inside the response, is expected", n)
	}
	var an *xmlNode
	if len(encrypted) == 1 {
		if encrypted[0].parent != root {
			return assertion{}, res, errors.New("the encrypted assertion is not directly inside the response")
		}
	} else {
		an = assertions[0]
		if an.parent != root {
			return assertion{}, res, errors.New("the assertion is not directly inside the response")
		}
		if p.WantEncrypted {
			return assertion{}, res, errors.New("the assertion arrived in the clear, and the provider is set to want it encrypted")
		}
	}
	if sig := signatureOf(root); sig != nil {
		if err := verifySignature(sig, root, certs, p.AllowSHA1); err != nil {
			return assertion{}, res, fmt.Errorf("the response's signature: %w", err)
		}
		res.Signed = "response"
	}
	if an == nil {
		dec, err := decryptAssertion(encrypted[0], p.spKeys())
		if err != nil {
			return assertion{}, res, err
		}
		an, res.Encrypted = dec, true
	}
	if sig := signatureOf(an); sig != nil {
		if err := verifySignature(sig, an, certs, p.AllowSHA1); err != nil {
			return assertion{}, res, fmt.Errorf("the assertion's signature: %w", err)
		}
		if res.Signed == "" {
			res.Signed = "assertion"
		} else {
			res.Signed = "both"
		}
	}
	if res.Signed == "" {
		return assertion{}, res, errors.New("neither the response nor the assertion is signed")
	}
	a, err := readAssertion(an, f, p, now)
	res.NameID, res.NameIDFormat, res.AssertionID, res.SessionIndex = a.nameID, a.nameIDFormat, a.id, a.sessionIndex
	return a, res, err
}

func shortURN(s string) string {
	if i := strings.LastIndex(s, ":"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// readAssertion checks the assertion's issuer, conditions and subject
// confirmation against the flow and returns what it says.
func readAssertion(an *xmlNode, f samlFlow, p Provider, now time.Time) (assertion, error) {
	a := assertion{id: an.attr("ID")}
	audienced := false
	if a.id == "" {
		return a, errors.New("the assertion has no ID")
	}
	if an.attr("Version") != "2.0" {
		return a, fmt.Errorf("the assertion is SAML %q, not 2.0", an.attr("Version"))
	}
	if iss := an.child(nsSAML, "Issuer"); iss == nil || strings.TrimSpace(iss.content()) != p.IdPEntityID {
		return a, errors.New("the assertion's issuer is not the provider's entity id")
	}
	if cond := an.child(nsSAML, "Conditions"); cond != nil {
		if nb := cond.attr("NotBefore"); nb != "" {
			t, err := samlTime(nb)
			if err != nil {
				return a, err
			}
			if now.Add(ClockSkew).Before(t) {
				return a, fmt.Errorf("the assertion is not valid before %s (the clocks differ?)", t.Format(time.RFC3339))
			}
		}
		if na := cond.attr("NotOnOrAfter"); na != "" {
			t, err := samlTime(na)
			if err != nil {
				return a, err
			}
			if !now.Add(-ClockSkew).Before(t) {
				return a, fmt.Errorf("the assertion expired at %s", t.Format(time.RFC3339))
			}
			a.notOnOrAfter = t
		}
		if ars := cond.elems(nsSAML, "AudienceRestriction"); len(ars) > 0 {
			ok := false
			var seen []string
			for _, ar := range ars {
				for _, au := range ar.elems(nsSAML, "Audience") {
					v := strings.TrimSpace(au.content())
					seen = append(seen, v)
					if v == f.endpoints.EntityID {
						ok = true
					}
				}
			}
			if !ok {
				return a, fmt.Errorf("the assertion is for %s, not for this engine's entity id %s", strings.Join(seen, ", "), f.endpoints.EntityID)
			}
			audienced = true
		}
	}
	subj := an.child(nsSAML, "Subject")
	if subj == nil {
		return a, errors.New("the assertion has no Subject")
	}
	if nid := subj.child(nsSAML, "NameID"); nid != nil {
		a.nameID, a.nameIDFormat = strings.TrimSpace(nid.content()), nid.attr("Format")
	}
	confirmed, recipient := false, false
	var why error
	for _, sc := range subj.elems(nsSAML, "SubjectConfirmation") {
		if sc.attr("Method") != confirmBearer {
			continue
		}
		scd := sc.child(nsSAML, "SubjectConfirmationData")
		if scd == nil {
			why = errors.New("the bearer confirmation carries no data")
			continue
		}
		if r := scd.attr("Recipient"); r != "" && r != f.endpoints.ACS {
			why = fmt.Errorf("the assertion was meant for %s, not for this engine's %s", r, f.endpoints.ACS)
			continue
		}
		if irt := scd.attr("InResponseTo"); irt != "" && irt != f.requestID {
			why = errors.New("the assertion answers another request than this sign-in's")
			continue
		}
		if na := scd.attr("NotOnOrAfter"); na != "" {
			t, err := samlTime(na)
			if err != nil {
				return a, err
			}
			if !now.Add(-ClockSkew).Before(t) {
				why = fmt.Errorf("the subject confirmation expired at %s", t.Format(time.RFC3339))
				continue
			}
			if a.notOnOrAfter.IsZero() || t.After(a.notOnOrAfter) {
				a.notOnOrAfter = t
			}
		}
		confirmed = true
		if scd.attr("Recipient") != "" {
			recipient = true
		}
	}
	a.addressed = audienced && recipient
	if !confirmed {
		if why == nil {
			why = errors.New("the assertion has no bearer subject confirmation")
		}
		return a, why
	}
	as := an.child(nsSAML, "AuthnStatement")
	if as == nil {
		return a, errors.New("the assertion has no authentication statement")
	}
	a.sessionIndex = as.attr("SessionIndex")
	for _, as := range an.elems(nsSAML, "AttributeStatement") {
		for _, at := range as.elems(nsSAML, "Attribute") {
			sa := samlAttr{name: at.attr("Name"), friendly: at.attr("FriendlyName")}
			for _, v := range at.elems(nsSAML, "AttributeValue") {
				if s := strings.TrimSpace(v.content()); s != "" {
					sa.values = append(sa.values, s)
				}
			}
			a.attrs = append(a.attrs, sa)
		}
	}
	return a, nil
}

// samlTime reads a SAML timestamp (xs:dateTime in UTC).
func samlTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("the assertion carries a time %q that could not be read", s)
}

// ---- the provider's certificates and metadata ---------------------------------

// IdPCerts parses the provider's signing certificates.
func (p Provider) IdPCerts() ([]*x509.Certificate, error) {
	return parseCerts(p.IdPCertPEM)
}

// parseCerts reads certificates from PEM blocks, or from bare base64
// DER as metadata carries them, one per block or line.
func parseCerts(s string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := []byte(strings.TrimSpace(s))
	if len(rest) == 0 {
		return nil, errors.New("the provider has no signing certificate")
	}
	if !bytes.Contains(rest, []byte("-----BEGIN")) {
		der, err := decodeBase64(string(rest))
		if err != nil {
			return nil, errors.New("the certificate is neither PEM nor base64 DER")
		}
		rest = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("a certificate could not be parsed: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate in the PEM given")
	}
	return certs, nil
}

// IdPMetadataInfo is what an identity provider's metadata says.
type IdPMetadataInfo struct {
	EntityID       string   `json:"entity_id"`
	SSOURL         string   `json:"sso_url"`
	SLOURL         string   `json:"slo_url,omitempty"`
	SLOResponseURL string   `json:"slo_response_url,omitempty"`
	ArtifactURL    string   `json:"artifact_url,omitempty"`
	Certificates   []string `json:"-"` // PEM
	NameIDFormats  []string `json:"name_id_formats"`
}

// ParseIdPMetadata reads an EntityDescriptor (or the first identity
// provider in an EntitiesDescriptor): the entity id, the HTTP-Redirect
// single sign-on URL and the signing certificates.
func ParseIdPMetadata(data []byte) (IdPMetadataInfo, error) {
	var info IdPMetadataInfo
	root, err := parseXML(data)
	if err != nil {
		return info, fmt.Errorf("the metadata: %w", err)
	}
	ed := root
	if root.is(nsMD, "EntitiesDescriptor") {
		ed = nil
		for _, c := range root.elems(nsMD, "EntityDescriptor") {
			if c.child(nsMD, "IDPSSODescriptor") != nil {
				ed = c
				break
			}
		}
		if ed == nil {
			return info, errors.New("the metadata names no identity provider")
		}
	}
	if !ed.is(nsMD, "EntityDescriptor") {
		return info, errors.New("the metadata is not a SAML EntityDescriptor")
	}
	info.EntityID = strings.TrimSpace(ed.attr("entityID"))
	if info.EntityID == "" {
		return info, errors.New("the metadata has no entityID")
	}
	idp := ed.child(nsMD, "IDPSSODescriptor")
	if idp == nil {
		return info, errors.New("the metadata describes no identity provider (no IDPSSODescriptor); is it the service provider's?")
	}
	for _, kd := range idp.elems(nsMD, "KeyDescriptor") {
		if use := kd.attr("use"); use != "" && use != "signing" {
			continue
		}
		if ki := kd.child(nsDS, "KeyInfo"); ki != nil {
			for _, xd := range ki.elems(nsDS, "X509Data") {
				for _, xc := range xd.elems(nsDS, "X509Certificate") {
					der, err := decodeBase64(xc.content())
					if err != nil {
						return info, errors.New("a certificate in the metadata is not base64")
					}
					if _, err := x509.ParseCertificate(der); err != nil {
						return info, fmt.Errorf("a certificate in the metadata could not be parsed: %w", err)
					}
					info.Certificates = append(info.Certificates, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
				}
			}
		}
	}
	if len(info.Certificates) == 0 {
		return info, errors.New("the metadata carries no signing certificate")
	}
	for _, sso := range idp.elems(nsMD, "SingleSignOnService") {
		if sso.attr("Binding") == bindingRedirect {
			info.SSOURL = strings.TrimSpace(sso.attr("Location"))
			break
		}
	}
	if info.SSOURL == "" {
		return info, errors.New("the metadata offers no HTTP-Redirect single sign-on endpoint")
	}
	for _, nf := range idp.elems(nsMD, "NameIDFormat") {
		info.NameIDFormats = append(info.NameIDFormats, strings.TrimSpace(nf.content()))
	}
	for _, slo := range idp.elems(nsMD, "SingleLogoutService") {
		if slo.attr("Binding") == bindingRedirect {
			info.SLOURL = strings.TrimSpace(slo.attr("Location"))
			info.SLOResponseURL = strings.TrimSpace(slo.attr("ResponseLocation"))
			break
		}
	}
	for _, ars := range idp.elems(nsMD, "ArtifactResolutionService") {
		if ars.attr("Binding") == bindingSOAP {
			info.ArtifactURL = strings.TrimSpace(ars.attr("Location"))
			break
		}
	}
	return info, nil
}

// FetchIdPMetadata reads the metadata at a URL (https, or http on
// localhost).
func FetchIdPMetadata(ctx context.Context, rawURL string, timeout time.Duration) ([]byte, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("the metadata URL must be https://...")
	}
	if u.Scheme == "http" && !localHost(u.Hostname()) {
		return nil, errors.New("the metadata URL must use https (http is allowed for localhost only); or paste the metadata XML")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
	resp, err := egress.Client(egress.PurposeSSO, 0).Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching the metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching the metadata: the server answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxXML+1))
	if err != nil {
		return nil, fmt.Errorf("reading the metadata: %w", err)
	}
	if len(data) > maxXML {
		return nil, errors.New("the metadata is larger than 1 MiB")
	}
	return data, nil
}

// CertInfo describes a signing certificate for the provider test.
type CertInfo struct {
	Subject     string    `json:"subject"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"` // SHA-256, hex
	KeyBits     int       `json:"key_bits"`
}

// SAMLCheck is what the provider test reports for a SAML provider.
type SAMLCheck struct {
	EntityID      string        `json:"idp_entity_id"`
	SSOURL        string        `json:"idp_sso_url"`
	Certificates  []CertInfo    `json:"certificates"`
	Endpoints     SAMLEndpoints `json:"endpoints"`
	NameIDFormat  string        `json:"name_id_format"`
	MetadataURL   string        `json:"metadata_url,omitempty"`
	MetadataFresh bool          `json:"metadata_fresh"`
}

// CheckSAML examines a SAML provider as stored: its certificates and
// their lifetimes, and, when it has a metadata URL, whether the
// metadata there still matches (a rotated certificate or a moved
// endpoint shows up here before a sign-in fails).
func CheckSAML(ctx context.Context, p Provider, e SAMLEndpoints) (SAMLCheck, []string, error) {
	out := SAMLCheck{EntityID: p.IdPEntityID, SSOURL: p.IdPSSOURL, Endpoints: e, NameIDFormat: p.NameIDFormat, MetadataURL: p.IdPMetadataURL, MetadataFresh: true}
	var warnings []string
	certs, err := p.IdPCerts()
	if err != nil {
		return out, warnings, err
	}
	now := time.Now()
	for _, c := range certs {
		sum := sha256.Sum256(c.Raw)
		ci := CertInfo{Subject: c.Subject.String(), NotBefore: c.NotBefore, NotAfter: c.NotAfter, Fingerprint: hex.EncodeToString(sum[:])}
		switch pk := c.PublicKey.(type) {
		case *rsa.PublicKey:
			ci.KeyBits = pk.Size() * 8
		case *ecdsa.PublicKey:
			ci.KeyBits = pk.Curve.Params().BitSize
		default:
			warnings = append(warnings, fmt.Sprintf("the certificate %s has neither an RSA nor an EC key; signatures made with it will not verify", c.Subject.String()))
		}
		out.Certificates = append(out.Certificates, ci)
		switch {
		case now.After(c.NotAfter):
			warnings = append(warnings, fmt.Sprintf("the certificate %s expired on %s; signatures made with it still verify, but the provider has probably rotated it", c.Subject.String(), c.NotAfter.Format("2006-01-02")))
		case now.Add(30 * 24 * time.Hour).After(c.NotAfter):
			warnings = append(warnings, fmt.Sprintf("the certificate %s expires on %s; take the provider's new one in time", c.Subject.String(), c.NotAfter.Format("2006-01-02")))
		}
	}
	if u, err := url.Parse(p.IdPSSOURL); err == nil && u.Scheme == "http" && !localHost(u.Hostname()) {
		warnings = append(warnings, "the single sign-on URL is http: passwords typed at the provider travel in the clear")
	}
	if p.AllowSHA1 {
		warnings = append(warnings, "SHA-1 signatures are allowed for this provider; turn that off once the provider signs with SHA-256")
	}
	if p.IdPMetadataURL != "" {
		data, err := FetchIdPMetadata(ctx, p.IdPMetadataURL, p.Timeout())
		if err != nil {
			return out, warnings, err
		}
		info, err := ParseIdPMetadata(data)
		if err != nil {
			return out, warnings, err
		}
		stored := strings.Join(pemList(p.IdPCertPEM), "")
		if info.EntityID != p.IdPEntityID || info.SSOURL != p.IdPSSOURL || strings.Join(info.Certificates, "") != stored {
			out.MetadataFresh = false
			warnings = append(warnings, "the metadata at the URL differs from what is stored (a new certificate or endpoint); save the provider again to take it")
		}
	}
	return out, warnings, nil
}

// pemOf renders certificates as PEM, one block each.
func pemOf(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.String()
}

// pemList splits concatenated PEM into normalized blocks.
func pemList(s string) []string {
	var out []string
	rest := []byte(s)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		out = append(out, string(pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})))
	}
}
