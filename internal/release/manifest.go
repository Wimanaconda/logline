// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package release is a Logline release as a host takes it in for an
// upgrade from the UI (docs/decisions/UPGRADE-UI.md): the manifest each
// release carries (its files' SHA-256 sums and its notes, signed with the
// offline release key, or for releases up to TransitionVersion with the
// issuer key in internal/signing, which signed licenses until 1.9.0), the client that fetches a manifest
// and a file, and the root-only staging directory a release waits in,
// verified, until `logline upgrade --staged` runs it.
package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/releasekey"
	"github.com/Wimanaconda/logline/internal/signing"
)

// Manifest is one release as its signer vouches for it: the version, the
// day it was released, its notes, and the SHA-256 sum of each file, as
// the release's SHA256SUMS lists them. A manifest signed with the release
// key (`logline release sign`) also says the oldest version that may
// upgrade straight to it and until when its signature holds.
type Manifest struct {
	Version  string `json:"version"`
	Released string `json:"released,omitempty"` // YYYY-MM-DD, "" when the site does not know it
	Notes    string `json:"notes,omitempty"`    // the release notes, Markdown
	// MinVersion is the oldest version that may upgrade straight to this
	// one; "" says nothing. Signed.
	MinVersion string `json:"min_version,omitempty"`
	// NotAfter is when the signature stops holding; zero is never. Signed.
	NotAfter time.Time `json:"not_after,omitzero"`
	// NotesURL is where the notes are read in full; not signed, a link.
	NotesURL  string    `json:"notes_url,omitempty"`
	Files     []File    `json:"files"`
	Signed    time.Time `json:"signed"`
	Signature string    `json:"signature"` // base64 Ed25519 over SignedText
}

// File is one file of a release.
type File struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	// Size is the file's size in bytes when the site knows it; not
	// signed (the sum is what is checked).
	Size int64 `json:"size,omitempty"`
}

// signPrefix keeps a release signature from ever reading as a license, a
// lease or an app, which the license key signs too; signPrefixV2 is the
// text of a manifest that says a minimum version or an expiry, so a
// signature over one can never be read as a signature over the other.
const (
	signPrefix   = "logline-release-v1"
	signPrefixV2 = "logline-release-v2"
)

// TransitionVersion is the last release a manifest signed with the
// license key alone may name, once the build carries a release key
// (D-SEC-6): a host on an older release reaches it through logline.cloud's
// signature as before, and every release after it carries the release
// key's.
const TransitionVersion = "1.6.0"

// BuildKey is one more Ed25519 public key (hex) a build trusts for
// releases besides the issuer's: empty in every release Carbon Hammer
// publishes, set with -ldflags "-X ...release.BuildKey=<hex>" by whoever
// builds a binary of their own (the tests, a rehearsal of the upgrade
// with builds that logline.cloud never signed). Whoever builds the binary
// decides what it trusts; nothing at run time can add a key.
var BuildKey string

var (
	versionRE = regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}([-+][0-9A-Za-z.-]{1,40})?$`)
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	sumRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dayRE     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// ValidVersion says whether v is a release version as the manifest and
// the staging directory take it: MAJOR.MINOR.PATCH with an optional
// suffix ("1.4.0", "1.4.1-rc.1").
func ValidVersion(v string) bool { return versionRE.MatchString(v) }

// BinaryName is the release's bare engine binary for an architecture.
func BinaryName(arch string) string { return "logline-linux-" + arch }

// NotesSum is the SHA-256 of the notes as the signature covers them.
func NotesSum(notes string) string {
	s := sha256.Sum256([]byte(notes))
	return hex.EncodeToString(s[:])
}

// SignedText is the text the signature covers, one field a line so the
// site (in Node) and the engine (in Go) build the same bytes without a
// canonical JSON form: the prefix, the version, the release day, the
// time of signing, the notes' sum, then each file as SHA256SUMS writes
// it ("<sum>  <name>"), sorted by name. A manifest with a minimum version
// or an expiry is signed as logline-release-v2, with those two after the
// time of signing (the expiry as RFC 3339 in UTC, "" when none).
func (m Manifest) SignedText() string {
	files := append([]File(nil), m.Files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	lines := []string{signPrefix, m.Version, m.Released, m.Signed.UTC().Format(time.RFC3339), NotesSum(m.Notes)}
	if m.MinVersion != "" || !m.NotAfter.IsZero() {
		notAfter := ""
		if !m.NotAfter.IsZero() {
			notAfter = m.NotAfter.UTC().Format(time.RFC3339)
		}
		lines = []string{signPrefixV2, m.Version, m.Released, m.Signed.UTC().Format(time.RFC3339), m.MinVersion, notAfter, NotesSum(m.Notes)}
	}
	for _, f := range files {
		lines = append(lines, strings.ToLower(f.SHA256)+"  "+f.Name)
	}
	return strings.Join(lines, "\n")
}

// ErrSignature is a manifest that does not verify.
var ErrSignature = errors.New("the release's signature does not verify")

// ErrExpired is a manifest whose signature's time is over (not_after).
var ErrExpired = errors.New("this release's signature has expired; download a newer one")

// LicenseSignedError is a manifest for a release after the transition
// that carries the license key's signature and not the release key's.
type LicenseSignedError struct{ Version string }

func (e *LicenseSignedError) Error() string {
	return fmt.Sprintf("release %s is signed with the license key alone, which vouches for releases up to %s; a later release must carry the release key's signature", e.Version, TransitionVersion)
}

// Is makes a LicenseSignedError an ErrSignature too.
func (e *LicenseSignedError) Is(target error) bool { return target == ErrSignature }

// now is the clock the expiry is judged by; a variable for tests.
var now = time.Now

// Keys are the keys a release may be signed with: the release key, the
// issuer's (internal/signing, the keys that signed licenses, which once
// there is a release key vouch
// only for releases up to TransitionVersion) and the build's own, if it
// has one.
func Keys() []ed25519.PublicKey {
	keys := releasekey.Keys()
	keys = append(keys, signing.PublicKeys()...)
	if k := buildKey(); k != nil {
		keys = append(keys, k)
	}
	return keys
}

func buildKey() ed25519.PublicKey {
	if b, err := hex.DecodeString(strings.TrimSpace(BuildKey)); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b)
	}
	return nil
}

// Check says whether the manifest's fields are well formed; Verify
// checks them first.
func (m Manifest) Check() error {
	if !ValidVersion(m.Version) {
		return fmt.Errorf("%q is not a release version", m.Version)
	}
	if m.Released != "" && !dayRE.MatchString(m.Released) {
		return fmt.Errorf("the release day %q is not YYYY-MM-DD", m.Released)
	}
	if len(m.Files) == 0 {
		return errors.New("the manifest lists no files")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		if !nameRE.MatchString(f.Name) {
			return fmt.Errorf("%q is not a release file's name", f.Name)
		}
		if !sumRE.MatchString(strings.ToLower(f.SHA256)) {
			return fmt.Errorf("%s: %q is not a SHA-256 sum", f.Name, f.SHA256)
		}
		if seen[f.Name] {
			return fmt.Errorf("%s is listed twice", f.Name)
		}
		seen[f.Name] = true
	}
	if m.Signed.IsZero() {
		return errors.New("the manifest has no time of signing")
	}
	if m.MinVersion != "" && !ValidVersion(m.MinVersion) {
		return fmt.Errorf("the minimum version %q is not a release version", m.MinVersion)
	}
	return nil
}

// Verify checks the manifest's fields and its signature against the
// keys the engine trusts: the release key, the build's own key, or the
// license key for a release up to TransitionVersion (any release, in a
// build without a release key). A signature past its not_after does not
// verify.
func (m Manifest) Verify() error {
	if err := m.Check(); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrSignature
	}
	text := []byte(m.SignedText())
	ok := false
	// Any release key this build carries: more than one while the key is
	// rotated (F-417-9, D417-29).
	for _, k := range append(releasekey.Keys(), buildKey()) {
		if k != nil && ed25519.Verify(k, text, sig) {
			ok = true
		}
	}
	if !ok {
		for _, k := range signing.PublicKeys() {
			if !ed25519.Verify(k, text, sig) {
				continue
			}
			if releasekey.Carried() && Less(TransitionVersion, m.Version) {
				return &LicenseSignedError{Version: m.Version}
			}
			ok = true
			break
		}
	}
	if !ok {
		return ErrSignature
	}
	if !m.NotAfter.IsZero() && now().After(m.NotAfter) {
		return ErrExpired
	}
	return nil
}

// DowngradeError is a release older than the version that runs.
type DowngradeError struct{ Running, Version string }

func (e *DowngradeError) Error() string {
	return fmt.Sprintf("release %s is older than %s, which this host runs", e.Version, e.Running)
}

// MinVersionError is a release a host must reach through an earlier one.
type MinVersionError struct{ Running, Version, MinVersion string }

func (e *MinVersionError) Error() string {
	return fmt.Sprintf("release %s upgrades hosts on %s or later, and this host runs %s: upgrade to %s first (sudo logline upgrade fetch --version %s, then sudo logline upgrade --staged %s), then to %s",
		e.Version, e.MinVersion, e.Running, e.MinVersion, e.MinVersion, e.MinVersion, e.Version)
}

// CheckFrom says whether a host running the version running may take
// this release: one whose minimum version is newer than running is a
// *MinVersionError, and one older than running a *DowngradeError. A
// running version that does not read as one is not judged.
func (m Manifest) CheckFrom(running string) error {
	if !ValidVersion(running) {
		return nil
	}
	if m.MinVersion != "" && Less(running, m.MinVersion) {
		return &MinVersionError{Running: running, Version: m.Version, MinVersion: m.MinVersion}
	}
	if Less(m.Version, running) {
		return &DowngradeError{Running: running, Version: m.Version}
	}
	return nil
}

// File finds a file by name.
func (m Manifest) File(name string) (File, bool) {
	for _, f := range m.Files {
		if f.Name == name {
			return f, true
		}
	}
	return File{}, false
}

// Sign signs a manifest: `logline release sign` with the release key,
// the tests, and a build of one's own (BuildKey); the site signs the
// releases up to TransitionVersion in Node the same way.
func Sign(m Manifest, priv ed25519.PrivateKey) Manifest {
	m.Signed = m.Signed.UTC().Truncate(time.Second)
	if !m.NotAfter.IsZero() {
		m.NotAfter = m.NotAfter.UTC().Truncate(time.Second)
	}
	for i := range m.Files {
		m.Files[i].SHA256 = strings.ToLower(m.Files[i].SHA256)
	}
	m.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(m.SignedText())))
	return m
}
