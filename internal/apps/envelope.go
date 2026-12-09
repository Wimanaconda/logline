// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package apps

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/signing"
)

// Envelope is an app version as the library on logline.cloud serves it
// (D117-7): the app's bytes as published, who published it, and the
// site's signature over both.
type Envelope struct {
	App       json.RawMessage `json:"app"`
	Meta      Meta            `json:"meta"`
	Signature string          `json:"signature"` // base64 Ed25519 over SignedText
}

// Meta is what the site vouches for.
type Meta struct {
	SHA256    string    `json:"sha256"`    // of App, hex
	Publisher string    `json:"publisher"` // the library account's name
	Official  bool      `json:"official"`  // published by Carbon Hammer
	Item      string    `json:"item"`      // the item's address in the library
	Version   int       `json:"version"`   // the library's version number
	Signed    time.Time `json:"signed"`
	// Reviewed and Reviewer say when the library's staff approved the
	// version and that it was staff (a role, never a person); the
	// signature covers both (D279-1). Absent on a version published
	// before the library reviewed apps, which installs as it did.
	Reviewed *time.Time `json:"reviewed,omitempty"`
	Reviewer string     `json:"reviewer,omitempty"`
}

// Reviewer is the word the library writes for who approved a version.
const Reviewer = "staff"

// signPrefix keeps an app signature from ever reading as a license or a
// lease, which the same key signs.
const signPrefix = "logline-app-v1"

// IsReviewed says whether the library's staff approved the version.
func (m Meta) IsReviewed() bool { return m.Reviewed != nil && !m.Reviewed.IsZero() }

// SignedText is the text the signature covers: one field a line, so the
// site (in Node) and the engine (in Go) agree on it without a JSON
// canonical form. Seven lines for a version published before review
// existed; a reviewed version adds the review's time and the reviewer as
// two more, so neither can be added to or taken from an envelope.
func (m Meta) SignedText() string {
	lines := []string{signPrefix, m.SHA256, m.Publisher, strconv.FormatBool(m.Official), m.Item, strconv.Itoa(m.Version), m.Signed.UTC().Format(time.RFC3339)}
	if m.IsReviewed() {
		lines = append(lines, m.Reviewed.UTC().Format(time.RFC3339), m.Reviewer)
	}
	return strings.Join(lines, "\n")
}

// ErrSignature is an envelope that does not verify.
var ErrSignature = errors.New("the app's signature does not verify")

// Open checks an envelope against the keys the engine trusts and the
// app's hash, and returns the app's bytes.
func (e *Envelope) Open() ([]byte, error) {
	for _, f := range []string{e.Meta.Publisher, e.Meta.Item} {
		if f == "" || strings.ContainsAny(f, "\r\n") || len(f) > 200 {
			return nil, fmt.Errorf("%w: the publisher and item are one line each", ErrSignature)
		}
	}
	if e.Meta.Reviewer != "" && (!e.Meta.IsReviewed() || strings.ContainsAny(e.Meta.Reviewer, "\r\n") || len(e.Meta.Reviewer) > 40) {
		// A reviewer without a review time would sit outside the signed
		// text, and so would say anything.
		return nil, fmt.Errorf("%w: the reviewer comes with the review's time, on one line", ErrSignature)
	}
	sum := sha256.Sum256(e.App)
	if hex.EncodeToString(sum[:]) != strings.ToLower(e.Meta.SHA256) {
		return nil, fmt.Errorf("%w: the app is not the one signed", ErrSignature)
	}
	sig, err := base64.StdEncoding.DecodeString(e.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrSignature
	}
	text := []byte(e.Meta.SignedText())
	for _, k := range signing.PublicKeys() {
		if ed25519.Verify(k, text, sig) {
			return e.App, nil
		}
	}
	return nil, ErrSignature
}

// Source is where an app from this envelope came from, as the installed
// list records it: the library, with the publisher and the review.
func (e *Envelope) Source() Source {
	s := Source{Kind: FromLibrary, Publisher: e.Meta.Publisher, Official: e.Meta.Official, Item: e.Meta.Item, Library: e.Meta.Version}
	if e.Meta.IsReviewed() {
		t := e.Meta.Reviewed.UTC()
		s.Reviewed, s.Reviewer = &t, e.Meta.Reviewer
	}
	return s
}

// Sign makes an envelope; the site signs in Node the same way, this is
// for tests and for the owner's tools.
func Sign(app []byte, m Meta, priv ed25519.PrivateKey) Envelope {
	sum := sha256.Sum256(app)
	m.SHA256 = hex.EncodeToString(sum[:])
	m.Signed = m.Signed.UTC().Truncate(time.Second)
	if m.IsReviewed() {
		t := m.Reviewed.UTC().Truncate(time.Second)
		m.Reviewed = &t
		if m.Reviewer == "" {
			m.Reviewer = Reviewer
		}
	}
	sig := ed25519.Sign(priv, []byte(m.SignedText()))
	return Envelope{App: app, Meta: m, Signature: base64.StdEncoding.EncodeToString(sig)}
}
