// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// FuzzSAMLResponse posts changed copies of a real identity provider's
// signed response (testdata/saml, as TestSAMLRealResponse) to the
// verifier. Anyone can post to the ACS, so nothing may panic, and a
// response the verifier accepts must say exactly what the signed one
// said: the same assertion, subject and attributes. A change that is
// accepted and says something else is a signature-wrapping hole.
func FuzzSAMLResponse(f *testing.F) {
	read := func(name string) string {
		data, err := os.ReadFile("testdata/saml/" + name)
		if err != nil {
			f.Fatal(err)
		}
		return strings.TrimSpace(string(data))
	}
	raw, err := decodeBase64(read("simplesamlphp-response.b64"))
	if err != nil {
		f.Fatal(err)
	}
	p := Provider{ID: "lab", Kind: KindSAML, Name: "Lab", Enabled: true, IdPMetadata: read("simplesamlphp-idp-metadata.xml"), UsernameAttr: "email", EmailAttr: "email", GroupAttr: "eduPersonAffiliation", AllowSHA1: true}
	if err := p.Validate(); err != nil {
		f.Fatal(err)
	}
	certs, err := p.IdPCerts()
	if err != nil {
		f.Fatal(err)
	}
	e := SAMLEndpoints{ACS: "http://127.0.0.1:8086/acs", Metadata: "http://127.0.0.1:8086/metadata", EntityID: "http://127.0.0.1:8086/metadata"}
	now := time.Date(2026, 11, 9, 0, 14, 30, 0, time.UTC)
	flow := samlFlow{provider: p.ID, requestID: "_6562cae9a1b3d1a9128c50c0b92207a0ce8c1f9a71a0b822", endpoints: e, created: now}
	want, _, err := verifyResponse(raw, flow, p, certs, now)
	if err != nil {
		f.Fatalf("the captured response does not verify: %v", err)
	}
	f.Add(raw)
	// Classic wrapping shapes: a second assertion beside or inside the
	// signed one, and the signed one moved under an extension.
	s := string(raw)
	if i := strings.Index(s, "<saml:Assertion"); i > 0 {
		forged := strings.Replace(s[i:strings.Index(s, "</saml:Assertion>")+len("</saml:Assertion>")], "user1@example.com", "admin@example.com", -1)
		f.Add([]byte(s[:i] + forged + s[i:]))
		f.Add([]byte(s[:i] + "<samlp:Extensions>" + s[i:]))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, _, err := verifyResponse(data, flow, p, certs, now)
		if err != nil {
			return
		}
		if got.id != want.id || got.nameID != want.nameID || got.nameIDFormat != want.nameIDFormat || got.sessionIndex != want.sessionIndex || !reflect.DeepEqual(got.attrs, want.attrs) {
			t.Fatalf("a changed response verified and says something else:\n%+v\nnot\n%+v", got, want)
		}
	})
}

// FuzzSAMLXML reads XML as the SAML code does, then canonicalizes it
// both ways. Nothing may panic, and canonical XML read and canonicalized
// again must come out the same: the digest of a signed element depends
// on it.
func FuzzSAMLXML(f *testing.F) {
	for _, s := range []string{
		`<a xmlns="urn:x" xmlns:b="urn:b" b:z="1" y="2"><b:c>text &amp; more</b:c><!-- note --><?pi x?></a>`,
		`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#x"/></ds:SignedInfo></ds:Signature>`,
		`<a><b xmlns:p="urn:p"><p:c p:d="&lt;&quot;&#xD;"/></b></a>`,
		`<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`,
		`<a></b>`,
		`<a/><b/>`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		root, err := parseXML(data)
		if err != nil {
			return
		}
		for _, alg := range []string{algC14N, algExcC14N} {
			c, err := c14nFor(alg, nil)
			if err != nil {
				t.Fatal(err)
			}
			first, err := c.canonicalize(root, nil)
			if err != nil {
				continue
			}
			again, err := parseXML(first)
			if err != nil {
				t.Fatalf("%s: the canonical form does not read: %v\n%q\nfrom\n%q", alg, err, first, data)
			}
			second, err := c.canonicalize(again, nil)
			if err != nil || !bytes.Equal(first, second) {
				t.Fatalf("%s: canonicalizing twice differs (%v):\n%q\n%q\nfrom\n%q", alg, err, first, second, data)
			}
		}
	})
}

// FuzzIdPMetadata reads an identity provider's metadata, which an
// administrator pastes or the engine fetches.
func FuzzIdPMetadata(f *testing.F) {
	if data, err := os.ReadFile("testdata/saml/simplesamlphp-idp-metadata.xml"); err == nil {
		f.Add(data)
	}
	f.Add([]byte(`<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:EntityDescriptor entityID="x"><md:IDPSSODescriptor/></md:EntityDescriptor></md:EntitiesDescriptor>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ParseIdPMetadata(data) // best effort: only a panic is a finding
	})
}
