// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package releasekey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// The committed file parses: empty until the owner made the key, then
// one key in hex, or more while the key is rotated.
func TestCommittedKeyFileParses(t *testing.T) {
	b, err := os.ReadFile("release.pub")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKeys(b); err != nil {
		t.Fatalf("release.pub: %v", err)
	}
}

func TestParse(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := hex.EncodeToString(pub)
	for _, in := range []string{h, h + "\n", "# the release key, made 2026-11-20\n" + h + "\n", "\xef\xbb\xbf" + h + "\r\n"} {
		k, err := Parse([]byte(in))
		if err != nil || !k.Equal(pub) {
			t.Fatalf("Parse(%q) = %x, %v", in, k, err)
		}
	}
	for _, in := range []string{"", "\n", "# nothing yet\n"} {
		if k, err := Parse([]byte(in)); err != nil || k != nil {
			t.Fatalf("Parse(%q) = %x, %v; want no key", in, k, err)
		}
	}
	for _, in := range []string{"zz", h[:62], h + "\n" + h, h + "00"} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Fatalf("Parse(%q) took it", in)
		}
	}
}

func TestAgentBuildSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := "AB" + hex.EncodeToString(make([]byte, 31))
	sig := SignAgentBuild(priv, "linux", "amd64", "1.6.0", sum)
	if err := VerifyAgentBuild(pub, sig, "linux", "amd64", "1.6.0", sum); err != nil {
		t.Fatal(err)
	}
	// The sum is compared in lower case, as the manifests carry it.
	if err := VerifyAgentBuild(pub, sig, "linux", "amd64", "1.6.0", "ab"+sum[2:]); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][4]string{{"darwin", "amd64", "1.6.0", sum}, {"linux", "arm64", "1.6.0", sum}, {"linux", "amd64", "1.6.1", sum}, {"linux", "amd64", "1.6.0", hex.EncodeToString(make([]byte, 32))}} {
		if err := VerifyAgentBuild(pub, sig, c[0], c[1], c[2], c[3]); err != ErrUnsigned {
			t.Fatalf("%v: %v, want ErrUnsigned", c, err)
		}
	}
	if err := VerifyAgentBuild(pub, "", "linux", "amd64", "1.6.0", sum); err != ErrUnsigned {
		t.Fatalf("no signature: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader) // cannot fail: crypto/rand
	if err := VerifyAgentBuild(other, sig, "linux", "amd64", "1.6.0", sum); err != ErrUnsigned {
		t.Fatalf("another key: %v", err)
	}
}

func TestDetached(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("0123  logline-linux-amd64\n")
	sig := SignDetached(priv, data)
	if sig[len(sig)-1] != '\n' {
		t.Fatal("no newline at the end")
	}
	if err := VerifyDetached(pub, data, sig); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDetached(pub, append(data, 'x'), sig); err == nil {
		t.Fatal("a changed file verified")
	}
}

func TestSetForTest(t *testing.T) {
	before := Hex()
	pub, _, _ := ed25519.GenerateKey(rand.Reader) // cannot fail: crypto/rand
	restore := SetForTest(pub)
	if ks := Keys(); len(ks) != 1 || !ks[0].Equal(pub) || len(Hex()) != 1 || Hex()[0] != hex.EncodeToString(pub) || !Has(pub) || !Carried() {
		t.Fatal("not set")
	}
	restore()
	if strings.Join(Hex(), ",") != strings.Join(before, ",") {
		t.Fatal("not restored")
	}
	defer SetForTest(nil)()
	if Carried() || len(Keys()) != 0 || Has(pub) {
		t.Fatal("SetForTest(nil) left a key")
	}
}

// TestParseKeys (F-417-9, D417-29): a file of several keys, one a line,
// with comments on their own lines and after a key, reads in order; the
// file of one key reads as before; a key twice or a line that is not a
// key is refused; Parse takes one key and no more.
func TestParseKeys(t *testing.T) {
	var hs []string
	var pubs []ed25519.PublicKey
	for i := 0; i < 3; i++ {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pubs, hs = append(pubs, pub), append(hs, hex.EncodeToString(pub))
	}
	file := "# release keys, one a line\n" + hs[0] + "  # the first, 2026-11-20\n\n# added in 1.7.0\n" + hs[1] + "\r\n" + hs[2] + "\n"
	ks, err := ParseKeys([]byte(file))
	if err != nil || len(ks) != 3 {
		t.Fatalf("ParseKeys: %d keys, %v", len(ks), err)
	}
	for i := range pubs {
		if !ks[i].Equal(pubs[i]) {
			t.Fatalf("key %d out of order", i)
		}
	}
	if ks, err := ParseKeys([]byte(hs[0] + "\n")); err != nil || len(ks) != 1 || !ks[0].Equal(pubs[0]) {
		t.Fatalf("the file of one key: %v %v", ks, err)
	}
	if ks, err := ParseKeys([]byte("# none yet\n")); err != nil || ks != nil {
		t.Fatalf("no key: %v %v", ks, err)
	}
	for _, in := range []string{hs[0] + "\n" + hs[0], hs[0] + "\nzz", hs[0] + " " + hs[1]} {
		if _, err := ParseKeys([]byte(in)); err == nil {
			t.Errorf("ParseKeys(%q) took it", in)
		}
	}
	if _, err := Parse([]byte(hs[0] + "\n" + hs[1])); err == nil || !strings.Contains(err.Error(), "more than one key") {
		t.Errorf("Parse of two keys: %v", err)
	}
}

// TestVerifyByAny: a build or a detached signature by either of two
// carried keys verifies, and the key that signed is named; one by a key
// not listed does not.
func TestVerifyByAny(t *testing.T) {
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader) // cannot fail: crypto/rand
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader) // cannot fail: crypto/rand
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)    // cannot fail: crypto/rand
	ks := []ed25519.PublicKey{oldPub, newPub}
	sum := hex.EncodeToString(make([]byte, 32))
	for _, priv := range []ed25519.PrivateKey{oldPriv, newPriv} {
		if err := VerifyAgentBuildByAny(ks, SignAgentBuild(priv, "linux", "amd64", "1.7.0", sum), "linux", "amd64", "1.7.0", sum); err != nil {
			t.Fatalf("a build signed by a listed key: %v", err)
		}
		data := []byte("sums\n")
		k, err := VerifyDetachedByAny(ks, data, SignDetached(priv, data))
		if err != nil || !k.Equal(priv.Public().(ed25519.PublicKey)) {
			t.Fatalf("detached: %v %v", k, err)
		}
	}
	if err := VerifyAgentBuildByAny(ks, SignAgentBuild(otherPriv, "linux", "amd64", "1.7.0", sum), "linux", "amd64", "1.7.0", sum); err != ErrUnsigned {
		t.Fatalf("a build by a key not listed: %v", err)
	}
	if _, err := VerifyDetachedByAny(ks, []byte("x"), SignDetached(otherPriv, []byte("x"))); err == nil {
		t.Fatal("a signature by a key not listed verified")
	}
	if err := VerifyAgentBuildByAny(nil, "", "linux", "amd64", "1.7.0", sum); err == nil || err == ErrUnsigned {
		t.Fatalf("no keys: %v", err)
	}
}
