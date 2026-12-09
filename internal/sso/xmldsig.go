// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- SHA-1 signatures are refused unless a provider is set to allow them
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// XML signature verification (XML-DSig, the enveloped form SAML uses):
// a ds:Signature inside the element it signs, whose SignedInfo names
// one Reference to that element by its ID, the transforms that remove
// the signature and canonicalize what is left, and a digest; the
// signature itself is RSA over the canonical SignedInfo. The verifier
// is strict where SAML is: one reference, to the enveloping element,
// RSA with SHA-2 (SHA-1 only when the provider is marked as allowing
// it), and the certificates the administrator pinned, never the one the
// message carries.

// Signature and digest algorithms.
const (
	algRSASHA1   = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	algRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	algRSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	algRSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	// ECDSA (D131-11): the signature value is r and s back to back.
	algECDSASHA1   = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"
	algECDSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	algECDSASHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	algECDSASHA512 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
	algSHA1        = "http://www.w3.org/2000/09/xmldsig#sha1"
	algSHA256      = "http://www.w3.org/2001/04/xmlenc#sha256"
	algSHA384      = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	algSHA512      = "http://www.w3.org/2001/04/xmlenc#sha512"
)

// errSHA1 is the refusal of a SHA-1 signature or digest.
var errSHA1 = errors.New("the signature uses SHA-1, which is refused unless the provider is marked as allowing SHA-1")

// signatureHash is the hash of a signature algorithm and whether it is
// ECDSA (else RSA PKCS#1 v1.5).
func signatureHash(alg string, allowSHA1 bool) (crypto.Hash, bool, error) {
	switch alg {
	case algRSASHA256:
		return crypto.SHA256, false, nil
	case algRSASHA384:
		return crypto.SHA384, false, nil
	case algRSASHA512:
		return crypto.SHA512, false, nil
	case algECDSASHA256:
		return crypto.SHA256, true, nil
	case algECDSASHA384:
		return crypto.SHA384, true, nil
	case algECDSASHA512:
		return crypto.SHA512, true, nil
	case algRSASHA1, algECDSASHA1:
		if allowSHA1 {
			return crypto.SHA1, alg == algECDSASHA1, nil
		}
		return 0, false, errSHA1
	}
	return 0, false, fmt.Errorf("unsupported signature algorithm %q (RSA or ECDSA with SHA-256, SHA-384 or SHA-512 are)", alg)
}

// verifyWith checks a signature over digest with one of the certificates:
// RSA PKCS#1 v1.5, or ECDSA with r and s back to back (XML-DSig 1.1).
func verifyWith(certs []*x509.Certificate, hash crypto.Hash, ec bool, digest, sig []byte) bool {
	for _, cert := range certs {
		switch pub := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			if !ec && rsa.VerifyPKCS1v15(pub, hash, digest, sig) == nil {
				return true
			}
		case *ecdsa.PublicKey:
			if !ec || len(sig) == 0 || len(sig)%2 != 0 {
				continue
			}
			half := len(sig) / 2
			r, s := new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:])
			if ecdsa.Verify(pub, digest, r, s) {
				return true
			}
		}
	}
	return false
}

func digestHash(alg string, allowSHA1 bool) (crypto.Hash, error) {
	switch alg {
	case algSHA256:
		return crypto.SHA256, nil
	case algSHA384:
		return crypto.SHA384, nil
	case algSHA512:
		return crypto.SHA512, nil
	case algSHA1:
		if allowSHA1 {
			return crypto.SHA1, nil
		}
		return 0, errSHA1
	}
	return 0, fmt.Errorf("unsupported digest algorithm %q", alg)
}

func hashOf(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA1:
		s := sha1.Sum(data) // #nosec G401 -- SHA-1 signatures are refused unless a provider is set to allow them
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(data)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(data)
		return s[:]
	default:
		s := sha256.Sum256(data)
		return s[:]
	}
}

// signatureOf returns the enveloped signature of an element: its direct
// ds:Signature child, or nil.
func signatureOf(n *xmlNode) *xmlNode { return n.child(nsDS, "Signature") }

// verifySignature checks that sig, a direct child of signed, is a valid
// signature over signed by one of the certificates. The ID attribute of
// signed is what the reference must name.
func verifySignature(sig, signed *xmlNode, certs []*x509.Certificate, allowSHA1 bool) error {
	if sig.parent != signed {
		return errors.New("the signature is not inside the element it should sign")
	}
	id := signed.attr("ID")
	if id == "" {
		return errors.New("the signed element has no ID")
	}
	si := sig.child(nsDS, "SignedInfo")
	if si == nil {
		return errors.New("the signature has no SignedInfo")
	}
	cm := si.child(nsDS, "CanonicalizationMethod")
	if cm == nil {
		return errors.New("the signature names no canonicalization method")
	}
	siC14N, err := c14nFor(cm.attr("Algorithm"), cm)
	if err != nil {
		return err
	}
	sm := si.child(nsDS, "SignatureMethod")
	if sm == nil {
		return errors.New("the signature names no signature method")
	}
	hash, ec, err := signatureHash(sm.attr("Algorithm"), allowSHA1)
	if err != nil {
		return err
	}
	refs := si.elems(nsDS, "Reference")
	if len(refs) != 1 {
		return fmt.Errorf("the signature has %d references; SAML signatures have one", len(refs))
	}
	ref := refs[0]
	if ref.attr("URI") != "#"+id {
		return fmt.Errorf("the signature's reference %q is not the signed element (#%s)", ref.attr("URI"), id)
	}
	// Transforms: the enveloped one (required, or the digest would cover
	// the signature itself) and at most one canonicalization.
	enveloped := false
	refC14N := c14n{}
	if ts := ref.child(nsDS, "Transforms"); ts != nil {
		n := 0
		for _, t := range ts.elems(nsDS, "Transform") {
			alg := t.attr("Algorithm")
			if alg == algEnveloped {
				enveloped = true
				continue
			}
			c, err := c14nFor(alg, t)
			if err != nil {
				return fmt.Errorf("unsupported transform %q", alg)
			}
			refC14N = c
			n++
		}
		if n > 1 {
			return errors.New("the reference has more than one canonicalization transform")
		}
	}
	if !enveloped {
		return errors.New("the reference lacks the enveloped-signature transform")
	}
	dm := ref.child(nsDS, "DigestMethod")
	if dm == nil {
		return errors.New("the reference names no digest method")
	}
	dh, err := digestHash(dm.attr("Algorithm"), allowSHA1)
	if err != nil {
		return err
	}
	dv := ref.child(nsDS, "DigestValue")
	if dv == nil {
		return errors.New("the reference has no digest value")
	}
	want, err := decodeBase64(dv.content())
	if err != nil {
		return fmt.Errorf("the digest value is not base64: %w", err)
	}
	data, err := refC14N.canonicalize(signed, sig)
	if err != nil {
		return err
	}
	if got := hashOf(dh, data); subtle.ConstantTimeCompare(got, want) != 1 {
		return errors.New("the digest does not match: the signed content was changed")
	}
	sv := sig.child(nsDS, "SignatureValue")
	if sv == nil {
		return errors.New("the signature has no value")
	}
	sigBytes, err := decodeBase64(sv.content())
	if err != nil {
		return fmt.Errorf("the signature value is not base64: %w", err)
	}
	siBytes, err := siC14N.canonicalize(si, nil)
	if err != nil {
		return err
	}
	if verifyWith(certs, hash, ec, hashOf(hash, siBytes), sigBytes) {
		return nil
	}
	return errors.New("the signature does not verify with the provider's certificate")
}

// decodeBase64 reads base64 with the line breaks XML tools add.
func decodeBase64(s string) ([]byte, error) {
	s = strings.Join(strings.Fields(s), "")
	return base64.StdEncoding.DecodeString(s)
}
