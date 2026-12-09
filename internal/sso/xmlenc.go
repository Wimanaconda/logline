// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
)

// Encrypted assertions (XML Encryption; docs/AUTH.md, "SAML"; D131-10). An
// EncryptedAssertion holds an EncryptedData whose content key travels in
// an EncryptedKey, encrypted for the engine's certificate. The key is
// unwrapped with RSA-OAEP (never PKCS#1 v1.5, which is open to padding
// oracles) and the assertion decrypted with AES in CBC or GCM. The
// plaintext must be exactly one Assertion, which is then checked as an
// assertion in the clear would be.

const (
	nsXENC   = "http://www.w3.org/2001/04/xmlenc#"
	nsXENC11 = "http://www.w3.org/2009/xmlenc11#"

	algRSAOAEPMGF1P = nsXENC + "rsa-oaep-mgf1p"
	algRSAOAEP11    = nsXENC11 + "rsa-oaep"
	algRSA15        = nsXENC + "rsa-1_5"
	algAES128CBC    = nsXENC + "aes128-cbc"
	algAES192CBC    = nsXENC + "aes192-cbc"
	algAES256CBC    = nsXENC + "aes256-cbc"
	algAES128GCM    = nsXENC11 + "aes128-gcm"
	algAES192GCM    = nsXENC11 + "aes192-gcm"
	algAES256GCM    = nsXENC11 + "aes256-gcm"

	mgf1SHA1   = nsXENC11 + "mgf1sha1"
	mgf1SHA256 = nsXENC11 + "mgf1sha256"
	mgf1SHA384 = nsXENC11 + "mgf1sha384"
	mgf1SHA512 = nsXENC11 + "mgf1sha512"
)

// decryptAssertion opens an EncryptedAssertion with one of keys and
// returns the Assertion inside it, parsed with the namespaces in scope
// where the EncryptedAssertion stood.
func decryptAssertion(ea *xmlNode, keys []*rsa.PrivateKey) (*xmlNode, error) {
	if len(keys) == 0 {
		return nil, errors.New("the assertion is encrypted, and the engine has no key for this provider: make one (Renew the key on the provider) and give the provider this engine's metadata")
	}
	ed := ea.child(nsXENC, "EncryptedData")
	if ed == nil {
		return nil, errors.New("the encrypted assertion has no EncryptedData")
	}
	em := ed.child(nsXENC, "EncryptionMethod")
	if em == nil {
		return nil, errors.New("the encrypted assertion names no encryption method")
	}
	dataAlg := em.attr("Algorithm")
	keyLen, gcm, err := contentCipher(dataAlg)
	if err != nil {
		return nil, err
	}
	// The EncryptedKey sits in the EncryptedData's KeyInfo, or beside it
	// in the EncryptedAssertion.
	var ek *xmlNode
	if ki := ed.child(nsDS, "KeyInfo"); ki != nil {
		ek = ki.child(nsXENC, "EncryptedKey")
	}
	if ek == nil {
		ek = ea.child(nsXENC, "EncryptedKey")
	}
	if ek == nil {
		return nil, errors.New("the encrypted assertion carries no EncryptedKey")
	}
	wrapped, err := cipherValue(ek)
	if err != nil {
		return nil, fmt.Errorf("the encrypted key: %w", err)
	}
	ekm := ek.child(nsXENC, "EncryptionMethod")
	if ekm == nil {
		return nil, errors.New("the encrypted key names no method")
	}
	opts, err := oaepOptions(ekm)
	if err != nil {
		return nil, err
	}
	var cek []byte
	for _, k := range keys {
		if c, err := k.Decrypt(rand.Reader, wrapped, opts); err == nil {
			cek = c
			break
		}
	}
	if cek == nil {
		return nil, errors.New("the assertion's key does not open with the engine's key for this provider; the provider may have an older certificate of the engine's: give it the metadata again")
	}
	if len(cek) != keyLen {
		return nil, fmt.Errorf("the content key is %d bytes, %s takes %d", len(cek), shortURN(dataAlg), keyLen)
	}
	ct, err := cipherValue(ed)
	if err != nil {
		return nil, fmt.Errorf("the encrypted assertion: %w", err)
	}
	plain, err := decryptContent(cek, ct, gcm)
	if err != nil {
		return nil, err
	}
	return parseDecrypted(ea, plain)
}

// contentCipher is the AES key length of a data algorithm and whether it
// is GCM.
func contentCipher(alg string) (int, bool, error) {
	switch alg {
	case algAES128CBC:
		return 16, false, nil
	case algAES192CBC:
		return 24, false, nil
	case algAES256CBC:
		return 32, false, nil
	case algAES128GCM:
		return 16, true, nil
	case algAES192GCM:
		return 24, true, nil
	case algAES256GCM:
		return 32, true, nil
	}
	return 0, false, fmt.Errorf("unsupported encryption of the assertion %q (AES-128, -192 or -256 in CBC or GCM are)", alg)
}

// oaepOptions reads the key transport: RSA-OAEP with its digest and, for
// the XML Encryption 1.1 form, its mask generation function.
func oaepOptions(m *xmlNode) (*rsa.OAEPOptions, error) {
	alg := m.attr("Algorithm")
	switch alg {
	case algRSA15:
		return nil, errors.New("the assertion's key is encrypted with RSA PKCS#1 v1.5, which is refused (it is open to padding oracle attacks); set the provider to RSA-OAEP")
	case algRSAOAEPMGF1P, algRSAOAEP11:
	default:
		return nil, fmt.Errorf("unsupported key transport %q (RSA-OAEP is)", alg)
	}
	digest := crypto.SHA1
	if dm := m.child(nsDS, "DigestMethod"); dm != nil {
		h, err := digestHash(dm.attr("Algorithm"), true)
		if err != nil {
			return nil, err
		}
		digest = h
	}
	mgf := crypto.SHA1
	if alg == algRSAOAEP11 {
		if g := m.child(nsXENC11, "MGF"); g != nil {
			switch g.attr("Algorithm") {
			case mgf1SHA1:
			case mgf1SHA256:
				mgf = crypto.SHA256
			case mgf1SHA384:
				mgf = crypto.SHA384
			case mgf1SHA512:
				mgf = crypto.SHA512
			default:
				return nil, fmt.Errorf("unsupported mask generation %q", g.attr("Algorithm"))
			}
		}
	}
	var label []byte
	if p := m.child(nsXENC, "OAEPparams"); p != nil {
		l, err := decodeBase64(p.content())
		if err != nil {
			return nil, fmt.Errorf("the OAEP parameters: %w", err)
		}
		label = l
	}
	return &rsa.OAEPOptions{Hash: digest, MGFHash: mgf, Label: label}, nil
}

// cipherValue is the base64 CipherValue of an EncryptedData or
// EncryptedKey; a CipherReference is not followed.
func cipherValue(n *xmlNode) ([]byte, error) {
	cd := n.child(nsXENC, "CipherData")
	if cd == nil {
		return nil, errors.New("no CipherData")
	}
	cv := cd.child(nsXENC, "CipherValue")
	if cv == nil {
		return nil, errors.New("no CipherValue (a CipherReference is not followed)")
	}
	return decodeBase64(cv.content())
}

// decryptContent opens AES-CBC (the IV first, XML Encryption's padding:
// the last byte says how many to drop) or AES-GCM (a 12-byte IV first,
// the 16-byte tag last). Every failure reads the same, so the answer
// tells nothing about the padding.
func decryptContent(key, ct []byte, gcm bool) ([]byte, error) {
	errBad := errors.New("the encrypted assertion does not decrypt")
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errBad
	}
	if gcm {
		g, err := cipher.NewGCM(block)
		if err != nil || len(ct) < g.NonceSize()+g.Overhead() {
			return nil, errBad
		}
		out, err := g.Open(nil, ct[:g.NonceSize()], ct[g.NonceSize():], nil)
		if err != nil {
			return nil, errBad
		}
		return out, nil
	}
	bs := block.BlockSize()
	if len(ct) < 2*bs || len(ct)%bs != 0 {
		return nil, errBad
	}
	out := make([]byte, len(ct)-bs)
	cipher.NewCBCDecrypter(block, ct[:bs]).CryptBlocks(out, ct[bs:])
	pad := int(out[len(out)-1])
	if pad < 1 || pad > bs {
		return nil, errBad
	}
	return out[:len(out)-pad], nil
}

// parseDecrypted reads the plaintext as one Assertion. It is parsed
// inside an element that declares the namespaces in scope where the
// EncryptedAssertion stood, since the provider may have relied on them.
func parseDecrypted(ea *xmlNode, plain []byte) (*xmlNode, error) {
	var b strings.Builder
	b.WriteString("<decrypted")
	seen := map[string]bool{}
	for n := ea; n != nil; n = n.parent {
		for _, ns := range n.ns {
			if seen[ns.prefix] {
				continue
			}
			seen[ns.prefix] = true
			if ns.prefix == "" {
				b.WriteString(` xmlns="` + escapeAttr(ns.uri) + `"`)
			} else {
				b.WriteString(` xmlns:` + ns.prefix + `="` + escapeAttr(ns.uri) + `"`)
			}
		}
	}
	b.WriteString(">")
	b.Write(plain)
	b.WriteString("</decrypted>")
	root, err := parseXML([]byte(b.String()))
	if err != nil {
		return nil, fmt.Errorf("the decrypted assertion is not XML: %w", err)
	}
	var elems []*xmlNode
	for _, c := range root.children {
		switch {
		case c.kind == xmlElem:
			elems = append(elems, c)
		case c.kind == xmlText && strings.TrimSpace(c.text) != "":
			return nil, errors.New("the decrypted content is not one assertion")
		}
	}
	if len(elems) != 1 || !elems[0].is(nsSAML, "Assertion") {
		return nil, errors.New("the decrypted content is not one assertion")
	}
	an := elems[0]
	nested := false
	an.walk(func(n *xmlNode) {
		if n != an && (n.is(nsSAML, "Assertion") || n.is(nsSAML, "EncryptedAssertion")) {
			nested = true
		}
	})
	if nested {
		return nil, errors.New("the decrypted assertion holds another assertion")
	}
	return an, nil
}
