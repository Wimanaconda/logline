// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ssotest

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/sso"
)

// SAMLIdP is a SAML 2.0 identity provider for tests: a signing key and
// certificate, metadata, and responses signed over XML written in its
// canonical form by hand, so the engine's canonicalizer is checked
// against a text it did not produce.
type SAMLIdP struct {
	EntityID string
	SSOURL   string
	// SLOURL and ArtifactURL, when set, go into the metadata as the
	// HTTP-Redirect SingleLogoutService and the SOAP
	// ArtifactResolutionService.
	SLOURL, ArtifactURL string
	key                 *rsa.PrivateKey
	ecKey               *ecdsa.PrivateKey
	cert                *x509.Certificate
	certPEM             string
	// What the next response says.
	NameID, NameIDFormat string
	Attributes           []Attribute
	// Now is the response's clock.
	Now func() time.Time
}

// Attribute is one attribute statement entry.
type Attribute struct {
	Name, FriendlyName string
	Values             []string
}

// NewSAML makes an identity provider with a fresh key.
func NewSAML(t *testing.T) *SAMLIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "test idp"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der) // cannot fail: CreateCertificate just made the DER
	return &SAMLIdP{EntityID: "https://idp.test/metadata", SSOURL: "https://idp.test/sso", key: key, cert: cert,
		certPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		NameID:  "jane.doe@example.com", NameIDFormat: sso.NameIDEmail,
		Attributes: []Attribute{{Name: "displayName", Values: []string{"Jane Doe"}}, {Name: "mail", Values: []string{"jane@example.com"}}, {Name: "groups", Values: []string{"Logline Admins", "Everyone"}}},
		Now:        time.Now}
}

// NewSAMLEC makes an identity provider that signs with an ECDSA P-256
// key (ecdsa-sha256).
func NewSAMLEC(t *testing.T) *SAMLIdP {
	t.Helper()
	f := NewSAML(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(8), Subject: pkix.Name{CommonName: "test idp ec"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	f.cert, _ = x509.ParseCertificate(der) // cannot fail: CreateCertificate just made the DER
	f.certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	f.ecKey, f.key = key, nil
	return f
}

// CertPEM is the signing certificate.
func (f *SAMLIdP) CertPEM() string { return f.certPEM }

// CertBase64 is the certificate as metadata carries it.
func (f *SAMLIdP) CertBase64() string { return base64.StdEncoding.EncodeToString(f.cert.Raw) }

// Metadata is the provider's metadata document, with an encryption key
// descriptor the engine must ignore and a POST endpoint before the
// Redirect one.
func (f *SAMLIdP) Metadata() string {
	return `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="` + f.EntityID + `">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
` + f.CertBase64() + `
</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + f.CertBase64() + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:transient</md:NameIDFormat>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
` + f.extraServices() + `    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="` + f.SSOURL + `-post"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + f.SSOURL + `"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>
`
}

// Provider is a SAML provider set up from the metadata, validated.
func (f *SAMLIdP) Provider() sso.Provider {
	p := sso.Provider{ID: "saml", Kind: sso.KindSAML, Name: "Test SAML", Enabled: true, Preset: sso.PresetSAML, IdPMetadata: f.Metadata()}
	if err := p.Validate(); err != nil {
		panic(err)
	}
	return p
}

// Request is what an AuthnRequest the engine sent says.
type Request struct {
	ID, ACS, Issuer, Destination, NameIDFormat, RelayState string
}

// ParseRequest reads the redirect URL the engine sends the browser to:
// the deflated, base64 AuthnRequest and the relay state.
func ParseRequest(t *testing.T, redirect string) Request {
	t.Helper()
	u, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("SAMLRequest is not base64: %v", err)
	}
	inflated, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatalf("SAMLRequest is not deflated: %v", err)
	}
	var req struct {
		ID           string `xml:"ID,attr"`
		ACS          string `xml:"AssertionConsumerServiceURL,attr"`
		Destination  string `xml:"Destination,attr"`
		Issuer       string `xml:"Issuer"`
		NameIDPolicy struct {
			Format string `xml:"Format,attr"`
		} `xml:"NameIDPolicy"`
	}
	if err := xml.Unmarshal(inflated, &req); err != nil {
		t.Fatalf("AuthnRequest: %v\n%s", err, inflated)
	}
	return Request{ID: req.ID, ACS: req.ACS, Issuer: req.Issuer, Destination: req.Destination, NameIDFormat: req.NameIDPolicy.Format, RelayState: u.Query().Get("RelayState")}
}

// ResponseOptions shape a response.
type ResponseOptions struct {
	// SignResponse signs the whole response; SignAssertion the assertion.
	// Both false gives an unsigned response.
	SignResponse, SignAssertion bool
	// SHA1 signs with RSA-SHA1 and SHA-1 digests.
	SHA1 bool
	// InResponseTo and Recipient override what the request said;
	// Audience overrides the request's issuer.
	InResponseTo, Recipient, Audience string
	// Status overrides the success status code.
	Status string
	// Expired dates the assertion an hour back; Early an hour ahead.
	Expired, Early bool
	// ExtraAssertion adds a second, unsigned assertion (a wrapping
	// attempt) for a different user before the real one.
	ExtraAssertion bool
	// Tamper changes the first attribute's value after signing.
	Tamper bool
	// Key signs with another key than the certificate's.
	Key *rsa.PrivateKey
	// NoAuthnStatement leaves the authentication statement out.
	NoAuthnStatement bool
	// Encrypted puts an empty EncryptedAssertion in place of the
	// assertion.
	Encrypted bool
	// EncryptTo encrypts the assertion for this key: the content with
	// AES-256-GCM, or AES-128-CBC with CBC, the key with RSA-OAEP
	// (MGF1-SHA1), the 1.1 form with SHA-256 with OAEP11, or PKCS#1 v1.5
	// with RSA15.
	EncryptTo          *rsa.PublicKey
	CBC, OAEP11, RSA15 bool
	// Unsolicited answers no request: no InResponseTo anywhere, as a
	// sign-in started at the provider is.
	Unsolicited bool
	// NoAudience leaves the AudienceRestriction out of the conditions;
	// NoRecipient the Recipient out of the subject confirmation.
	NoAudience, NoRecipient bool
}

// Response builds the base64 SAMLResponse for a request, signed as the
// options say.
func (f *SAMLIdP) Response(req Request, opt ResponseOptions) string {
	return base64.StdEncoding.EncodeToString([]byte(f.ResponseXML(req, opt)))
}

// ResponseXML is Response before base64.
func (f *SAMLIdP) ResponseXML(req Request, opt ResponseOptions) string {
	now := f.Now().UTC()
	if opt.Expired {
		now = now.Add(-time.Hour)
	}
	if opt.Early {
		now = now.Add(time.Hour)
	}
	ts := func(t time.Time) string { return t.Format("2006-01-02T15:04:05Z") }
	irt, recipient, audience, status := req.ID, req.ACS, req.Issuer, "urn:oasis:names:tc:SAML:2.0:status:Success"
	if opt.InResponseTo != "" {
		irt = opt.InResponseTo
	}
	irtAttr := func(sp string) string {
		if opt.Unsolicited {
			return ""
		}
		return sp + `InResponseTo="` + irt + `"`
	}
	if opt.Recipient != "" {
		recipient = opt.Recipient
	}
	if opt.Audience != "" {
		audience = opt.Audience
	}
	if opt.Status != "" {
		status = opt.Status
	}
	respID, asID := "_r"+randomHex(), "_a"+randomHex()
	assertion := func(id, nameID string, attrs []Attribute, extra string) string {
		var b strings.Builder
		// Canonical form: namespace declarations first, attributes in
		// name order, no whitespace between elements.
		b.WriteString(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + id + `" IssueInstant="` + ts(now) + `" Version="2.0">`)
		b.WriteString(`<saml:Issuer>` + f.EntityID + `</saml:Issuer>`)
		b.WriteString(extra)
		b.WriteString(`<saml:Subject><saml:NameID Format="` + f.NameIDFormat + `">` + nameID + `</saml:NameID>`)
		recipientAttr := ` Recipient="` + recipient + `"`
		if opt.NoRecipient {
			recipientAttr = ""
		}
		b.WriteString(`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData` + irtAttr(" ") + ` NotOnOrAfter="` + ts(now.Add(5*time.Minute)) + `"` + recipientAttr + `></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>`)
		restriction := `<saml:AudienceRestriction><saml:Audience>` + audience + `</saml:Audience></saml:AudienceRestriction>`
		if opt.NoAudience {
			restriction = ""
		}
		b.WriteString(`<saml:Conditions NotBefore="` + ts(now.Add(-time.Minute)) + `" NotOnOrAfter="` + ts(now.Add(5*time.Minute)) + `">` + restriction + `</saml:Conditions>`)
		if !opt.NoAuthnStatement {
			b.WriteString(`<saml:AuthnStatement AuthnInstant="` + ts(now) + `" SessionIndex="` + id + `s"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`)
		}
		if len(attrs) > 0 {
			b.WriteString(`<saml:AttributeStatement>`)
			for _, a := range attrs {
				if a.FriendlyName != "" {
					b.WriteString(`<saml:Attribute FriendlyName="` + a.FriendlyName + `" Name="` + a.Name + `" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">`)
				} else {
					b.WriteString(`<saml:Attribute Name="` + a.Name + `" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">`)
				}
				for _, v := range a.Values {
					// A declared-but-unused prefix: exclusive canonicalization
					// must drop it, as the signer's did.
					b.WriteString(`<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">` + v + `</saml:AttributeValue>`)
				}
				b.WriteString(`</saml:Attribute>`)
			}
			b.WriteString(`</saml:AttributeStatement>`)
		}
		b.WriteString(`</saml:Assertion>`)
		return b.String()
	}
	// The assertion's canonical form is the text itself when the signer
	// drops the unused xs prefix; the signature goes in after the Issuer.
	canonicalAssertion := strings.ReplaceAll(assertion(asID, f.NameID, f.Attributes, ""), ` xmlns:xs="http://www.w3.org/2001/XMLSchema"`, "")
	var signedAssertion string
	if opt.SignAssertion {
		sig := f.sign(asID, canonicalAssertion, opt)
		signedAssertion = assertion(asID, f.NameID, f.Attributes, sig)
	} else {
		signedAssertion = assertion(asID, f.NameID, f.Attributes, "")
	}
	// Tamper changes the first attribute's value after everything that
	// covers it is signed.
	tamper := func(s string) string {
		if opt.Tamper && len(f.Attributes) > 0 && len(f.Attributes[0].Values) > 0 {
			return strings.Replace(s, ">"+f.Attributes[0].Values[0]+"<", ">Evil Jane<", 1)
		}
		return s
	}
	if !opt.SignResponse {
		signedAssertion = tamper(signedAssertion)
	}
	if opt.Encrypted {
		signedAssertion = `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"></xenc:EncryptedData></saml:EncryptedAssertion>`
	}
	if opt.EncryptTo != nil {
		signedAssertion = encryptAssertion(signedAssertion, opt)
	}
	body := signedAssertion
	if opt.ExtraAssertion {
		body = assertion("_x"+randomHex(), "mallory@example.com", []Attribute{{Name: "groups", Values: []string{"Logline Admins"}}}, "") + body
	}
	response := func(extra string) string {
		return `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination="` + recipient + `" ID="` + respID + `"` + irtAttr(" ") + ` IssueInstant="` + ts(now) + `" Version="2.0">` +
			`<saml:Issuer>` + f.EntityID + `</saml:Issuer>` + extra +
			`<samlp:Status><samlp:StatusCode Value="` + status + `"></samlp:StatusCode></samlp:Status>` + body + `</samlp:Response>`
	}
	if opt.SignResponse {
		// The response's canonical form: the response element uses only
		// the samlp prefix, so exclusive canonicalization moves the saml
		// declaration down to the first element that uses it (the
		// issuer) and the assertion keeps its own.
		canonical := response("")
		canonical = strings.Replace(canonical, ` xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination=`, ` Destination=`, 1)
		canonical = strings.Replace(canonical, `<saml:Issuer>`, `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">`, 1)
		canonical = strings.ReplaceAll(canonical, ` xmlns:xs="http://www.w3.org/2001/XMLSchema"`, "")
		return tamper(response(f.sign(respID, canonical, opt)))
	}
	return response("")
}

// sign makes the ds:Signature element for an element with the given
// canonical form, in canonical form itself.
func (f *SAMLIdP) sign(id, canonical string, opt ResponseOptions) string {
	digestAlg, sigAlg, h := "http://www.w3.org/2001/04/xmlenc#sha256", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", crypto.SHA256
	if opt.SHA1 {
		digestAlg, sigAlg, h = "http://www.w3.org/2000/09/xmldsig#sha1", "http://www.w3.org/2000/09/xmldsig#rsa-sha1", crypto.SHA1
	}
	hash := func(data string) []byte {
		hh := h.New()
		hh.Write([]byte(data))
		return hh.Sum(nil)
	}
	digest := base64.StdEncoding.EncodeToString(hash(canonical))
	signedInfo := `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>` +
		`<ds:SignatureMethod Algorithm="` + sigAlg + `"></ds:SignatureMethod>` +
		`<ds:Reference URI="#` + id + `"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms>` +
		`<ds:DigestMethod Algorithm="` + digestAlg + `"></ds:DigestMethod><ds:DigestValue>` + digest + `</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	var sig []byte
	if f.ecKey != nil && opt.Key == nil {
		signedInfo = strings.Replace(signedInfo, sigAlg, "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", 1)
		r, s, err := ecdsa.Sign(rand.Reader, f.ecKey, hash(signedInfo))
		if err != nil {
			panic(err)
		}
		// XML-DSig 1.1: r and s, each padded to the curve's size.
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	} else {
		key := f.key
		if opt.Key != nil {
			key = opt.Key
		}
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, key, h, hash(signedInfo)); err != nil {
			panic(err)
		}
	}
	// Inside the document the signature declares ds itself; the
	// SignedInfo's own xmlns:ds is redundant there and left out, and
	// comes back when SignedInfo is canonicalized on its own.
	return `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` + strings.Replace(signedInfo, ` xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`, "", 1) +
		`<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(sig) + `</ds:SignatureValue>` +
		`<ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + f.CertBase64() + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`
}

// encryptAssertion is an EncryptedAssertion holding the assertion,
// written in canonical form so a response signature over it verifies.
func encryptAssertion(assertion string, opt ResponseOptions) string {
	keyLen, dataAlg := 32, "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	if opt.CBC {
		keyLen, dataAlg = 16, "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
	}
	cek := make([]byte, keyLen)
	_, _ = rand.Read(cek) // cannot fail on Go 1.24+
	block, err := aes.NewCipher(cek)
	if err != nil {
		panic(err)
	}
	var ct []byte
	if opt.CBC {
		pad := 16 - len(assertion)%16
		plain := append([]byte(assertion), make([]byte, pad)...)
		plain[len(plain)-1] = byte(pad)
		iv := make([]byte, 16)
		_, _ = rand.Read(iv) // cannot fail on Go 1.24+
		ct = make([]byte, len(plain))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)
		ct = append(iv, ct...)
	} else {
		g, err := cipher.NewGCM(block)
		if err != nil {
			panic(err)
		}
		nonce := make([]byte, g.NonceSize())
		_, _ = rand.Read(nonce) // cannot fail on Go 1.24+
		ct = append(nonce, g.Seal(nil, nonce, []byte(assertion), nil)...)
	}
	var wrapped []byte
	keyMethod := `<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"><ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"></ds:DigestMethod></xenc:EncryptionMethod>`
	switch {
	case opt.RSA15:
		wrapped, err = rsa.EncryptPKCS1v15(rand.Reader, opt.EncryptTo, cek)
		keyMethod = `<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"></xenc:EncryptionMethod>`
	case opt.OAEP11:
		wrapped, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, opt.EncryptTo, cek, nil)
		keyMethod = `<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"></xenc11:MGF></xenc:EncryptionMethod>`
	default:
		wrapped, err = rsa.EncryptOAEP(sha1.New(), rand.Reader, opt.EncryptTo, cek, nil)
	}
	if err != nil {
		panic(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	return `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` +
		`<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element">` +
		`<xenc:EncryptionMethod Algorithm="` + dataAlg + `"></xenc:EncryptionMethod>` +
		`<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey>` + keyMethod +
		`<xenc:CipherData><xenc:CipherValue>` + b64(wrapped) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>` +
		`<xenc:CipherData><xenc:CipherValue>` + b64(ct) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>`
}

func randomHex() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // cannot fail on Go 1.24+
	return fmt.Sprintf("%x", b)
}

// Fingerprint is the certificate's SHA-256, for assertions in tests.
func (f *SAMLIdP) Fingerprint() string {
	sum := sha256.Sum256(f.cert.Raw)
	return fmt.Sprintf("%x", sum)
}

func (f *SAMLIdP) extraServices() string {
	out := ""
	if f.ArtifactURL != "" {
		out += `    <md:ArtifactResolutionService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="` + f.ArtifactURL + `" index="0"/>` + "\n"
	}
	if f.SLOURL != "" {
		out += `    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="` + f.SLOURL + `"/>` + "\n"
	}
	return out
}

// RedirectQuery is a message on the HTTP-Redirect binding, deflated and
// signed with the provider's key (RSA-SHA256) unless unsigned: the raw
// query the engine's SLO endpoint receives.
func (f *SAMLIdP) RedirectQuery(param, msg, relay string, unsigned bool) string {
	var b bytes.Buffer
	w, _ := flate.NewWriter(&b, flate.DefaultCompression) // cannot fail: a valid level
	w.Write([]byte(msg))
	w.Close()
	q := param + "=" + url.QueryEscape(base64.StdEncoding.EncodeToString(b.Bytes()))
	if relay != "" {
		q += "&RelayState=" + url.QueryEscape(relay)
	}
	if unsigned {
		return q
	}
	q += "&SigAlg=" + url.QueryEscape("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
	sum := sha256.Sum256([]byte(q))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return q + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
}

// LogoutRequest is the provider's LogoutRequest for a NameID and session
// index, addressed to dest.
func (f *SAMLIdP) LogoutRequest(id, nameID, sessionIndex, dest string) string {
	return `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination="` + dest + `" ID="` + id + `" IssueInstant="` + f.Now().UTC().Format("2006-01-02T15:04:05Z") + `" Version="2.0">` +
		`<saml:Issuer>` + f.EntityID + `</saml:Issuer><saml:NameID>` + nameID + `</saml:NameID><samlp:SessionIndex>` + sessionIndex + `</samlp:SessionIndex></samlp:LogoutRequest>`
}

// LogoutResponse is the provider's answer to a LogoutRequest of the
// engine's.
func (f *SAMLIdP) LogoutResponse(inResponseTo, dest string) string {
	return `<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination="` + dest + `" ID="_lr` + randomHex() + `" InResponseTo="` + inResponseTo + `" IssueInstant="` + f.Now().UTC().Format("2006-01-02T15:04:05Z") + `" Version="2.0">` +
		`<saml:Issuer>` + f.EntityID + `</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status></samlp:LogoutResponse>`
}

// SignedLogoutRequestXML is a LogoutRequest with an enveloped signature,
// for the POST binding: written in canonical form so it verifies.
func (f *SAMLIdP) SignedLogoutRequestXML(id, nameID, dest string) string {
	ts := f.Now().UTC().Format("2006-01-02T15:04:05Z")
	head := `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="` + dest + `" ID="` + id + `" IssueInstant="` + ts + `" Version="2.0">`
	issuer := `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` + f.EntityID + `</saml:Issuer>`
	tail := `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">` + nameID + `</saml:NameID></samlp:LogoutRequest>`
	return head + issuer + f.sign(id, head+issuer+tail, ResponseOptions{}) + tail
}

// Artifact is a SAML 2.0 artifact (type 0x0004) from this provider.
func (f *SAMLIdP) Artifact() string {
	b := []byte{0, 4, 0, 0}
	src := sha1.Sum([]byte(f.EntityID))
	b = append(b, src[:]...)
	h := make([]byte, 20)
	_, _ = rand.Read(h) // cannot fail on Go 1.24+
	return base64.StdEncoding.EncodeToString(append(b, h...))
}

// ArtifactResponse wraps a response in a SOAP ArtifactResponse answering
// the ArtifactResolve with id inResponseTo.
func (f *SAMLIdP) ArtifactResponse(inResponseTo, responseXML string) string {
	return `<soap11:Envelope xmlns:soap11="http://schemas.xmlsoap.org/soap/envelope/"><soap11:Body>` +
		`<samlp:ArtifactResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_ar` + randomHex() + `" InResponseTo="` + inResponseTo + `" IssueInstant="` + f.Now().UTC().Format("2006-01-02T15:04:05Z") + `" Version="2.0">` +
		`<saml:Issuer>` + f.EntityID + `</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>` +
		responseXML + `</samlp:ArtifactResponse></soap11:Body></soap11:Envelope>`
}
