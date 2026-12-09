// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/releasekey"
)

// withReleaseKey makes a release key for the test and puts its public
// half in place of the build's.
func withReleaseKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(releasekey.SetForTest(pub))
	return priv
}

func at(t *testing.T, when time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return when }
	t.Cleanup(func() { now = old })
}

func plainManifest(version string) Manifest {
	return Manifest{Version: version, Released: "2026-11-20", Notes: "notes", Signed: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC),
		Files: []File{{Name: "logline-linux-amd64", SHA256: strings.Repeat("a", 64)}}}
}

// A manifest signed by the license key alone verifies up to the
// transition release once the build carries a release key, and not
// after; one signed by the release key verifies at any version.
func TestLicenseKeyUpToTheTransition(t *testing.T) {
	trustTestKey(t)
	relPriv := withReleaseKey(t)
	for _, v := range []string{"1.4.0", "1.5.1", TransitionVersion, "1.6.0-rc.1"} {
		if err := Sign(plainManifest(v), testKey()).Verify(); err != nil {
			t.Errorf("%s signed by the license key: %v", v, err)
		}
	}
	for _, v := range []string{"1.6.1", "1.7.0", "2.0.0"} {
		err := Sign(plainManifest(v), testKey()).Verify()
		var lic *LicenseSignedError
		if !errors.As(err, &lic) || !errors.Is(err, ErrSignature) {
			t.Errorf("%s signed by the license key: %v, want a LicenseSignedError", v, err)
		}
		if err := Sign(plainManifest(v), relPriv).Verify(); err != nil {
			t.Errorf("%s signed by the release key: %v", v, err)
		}
	}
	// Neither key: refused, as before.
	_, other, _ := ed25519.GenerateKey(rand.Reader) // cannot fail: crypto/rand
	if err := Sign(plainManifest("1.5.0"), other).Verify(); err != ErrSignature {
		t.Errorf("another key: %v", err)
	}
}

// Without a release key compiled in, the license key vouches for every
// release, as before the release key existed.
func TestNoReleaseKeyIsAsBefore(t *testing.T) {
	trustTestKey(t)
	t.Cleanup(releasekey.SetForTest(nil))
	for _, v := range []string{"1.5.0", "1.7.0", "3.0.0"} {
		if err := Sign(plainManifest(v), testKey()).Verify(); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}

func TestMinVersionAndExpirySigned(t *testing.T) {
	priv := withReleaseKey(t)
	m := plainManifest("1.7.0")
	m.MinVersion = "1.6.0"
	m.NotAfter = time.Date(2027, 11, 20, 12, 0, 0, 0, time.UTC)
	m = Sign(m, priv)
	if !strings.HasPrefix(m.SignedText(), "logline-release-v2\n1.7.0\n2026-11-20\n2026-11-20T12:00:00Z\n1.6.0\n2027-11-20T12:00:00Z\n") {
		t.Fatalf("signed text:\n%s", m.SignedText())
	}
	at(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	if err := m.Verify(); err != nil {
		t.Fatal(err)
	}
	// Either field changed or taken away breaks the signature.
	for name, change := range map[string]func(*Manifest){
		"min_version raised":  func(x *Manifest) { x.MinVersion = "1.6.5" },
		"min_version removed": func(x *Manifest) { x.MinVersion = "" },
		"not_after extended":  func(x *Manifest) { x.NotAfter = x.NotAfter.AddDate(5, 0, 0) },
		"not_after removed":   func(x *Manifest) { x.NotAfter = time.Time{} },
		"both removed":        func(x *Manifest) { x.MinVersion, x.NotAfter = "", time.Time{} },
	} {
		c := m
		change(&c)
		if err := c.Verify(); err != ErrSignature {
			t.Errorf("%s: %v, want ErrSignature", name, err)
		}
	}
	// Past not_after: refused with the words the issue asks for.
	at(t, time.Date(2027, 11, 20, 12, 0, 1, 0, time.UTC))
	err := m.Verify()
	if err != ErrExpired || err.Error() != "this release's signature has expired; download a newer one" {
		t.Fatalf("expired: %v", err)
	}
	if !strings.Contains(Explain(err).Error(), "sudo logline upgrade fetch") {
		t.Errorf("the explanation: %v", Explain(err))
	}
	// A bad minimum version is refused before the signature.
	bad := plainManifest("1.7.0")
	bad.MinVersion = "one"
	if err := Sign(bad, priv).Verify(); !errors.Is(err, ErrSignature) {
		t.Errorf("min_version %q: %v", bad.MinVersion, err)
	}
}

func TestCheckFrom(t *testing.T) {
	m := plainManifest("1.7.0")
	m.MinVersion = "1.6.0"
	for _, c := range []struct {
		running string
		want    string // "", "min", "down"
	}{
		{"1.6.0", ""}, {"1.6.2", ""}, {"1.7.0", ""}, {"1.7.0-dev", ""},
		{"1.5.1", "min"}, {"1.6.0-dev", "min"}, {"1.4.0", "min"},
		{"1.7.1", "down"}, {"1.8.0-dev", "down"}, {"2.0.0", "down"},
		{"dev", ""}, {"", ""},
	} {
		err := m.CheckFrom(c.running)
		var minV *MinVersionError
		var down *DowngradeError
		switch {
		case c.want == "" && err != nil, c.want == "min" && !errors.As(err, &minV), c.want == "down" && !errors.As(err, &down):
			t.Errorf("from %q: %v, want %s", c.running, err, c.want)
		}
	}
	err := m.CheckFrom("1.5.1")
	if !strings.Contains(err.Error(), "upgrade to 1.6.0 first (sudo logline upgrade fetch --version 1.6.0, then sudo logline upgrade --staged 1.6.0), then to 1.7.0") {
		t.Errorf("the message: %v", err)
	}
	if !strings.Contains(Explain(m.CheckFrom("1.8.0")).Error(), "sudo logline upgrade --staged 1.7.0 --force") {
		t.Errorf("the downgrade's explanation: %v", Explain(m.CheckFrom("1.8.0")))
	}
	// No minimum: any older host may take it.
	if err := plainManifest("1.7.0").CheckFrom("1.0.0"); err != nil {
		t.Error(err)
	}
}

// The manifest's JSON names the two new fields as the site's contract
// does, and leaves them out when unset, so a license-key manifest reads
// byte for byte as before.
func TestManifestJSONFields(t *testing.T) {
	m := plainManifest("1.7.0")
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "min_version") || strings.Contains(string(b), "not_after") {
		t.Fatalf("unset fields written: %s", b)
	}
	m.MinVersion, m.NotAfter = "1.6.0", time.Date(2027, 11, 20, 12, 0, 0, 0, time.UTC)
	b, _ = json.Marshal(m) // cannot fail: plain fields
	if !strings.Contains(string(b), `"min_version":"1.6.0"`) || !strings.Contains(string(b), `"not_after":"2027-11-20T12:00:00Z"`) {
		t.Fatalf("fields: %s", b)
	}
}
