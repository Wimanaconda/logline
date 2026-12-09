// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/releasekey"
	"github.com/Wimanaconda/logline/internal/signing"
)

// releaseKeyEnv names the file of the release's private key when --key
// is not given: a path, never the key itself.
const releaseKeyEnv = "LOGLINE_RELEASE_KEY"

// The files `release sign` writes beside the release (docs/VERSIONING.md,
// "The release key"): the detached signature of SHA256SUMS, and the
// signed manifest logline.cloud serves byte for byte.
const (
	sumsFile     = "SHA256SUMS"
	sumsSigFile  = "SHA256SUMS.sig"
	manifestFile = "manifest.json"
	notesFile    = "NOTES.md"
)

// releaseCmd is the owner's release tooling (D-SEC-6): the offline
// release key, and the signatures a release carries.
//
//	logline release key
//	logline release keygen --out FILE
//	logline release sign --dir DIR --version V --min-version M [--key FILE] [--days 365] [--released YYYY-MM-DD]
//	logline release verify --dir DIR [--pub FILE]
func releaseCmd(args []string) error {
	const use = "release needs a subcommand: key, keygen --out FILE, sign --dir DIR --version V --min-version M [--key FILE], verify --dir DIR"
	if len(args) == 0 {
		return usageErr(use)
	}
	fs := flag.NewFlagSet("release "+args[0], flag.ContinueOnError)
	out := fs.String("out", "", "keygen: the private key's file (the public key goes beside it as FILE.pub)")
	keyFile := fs.String("key", "", "sign: the release key's private file (default $"+releaseKeyEnv+")")
	dir := fs.String("dir", "", "sign, verify: the release's directory, holding SHA256SUMS and the files it lists")
	ver := fs.String("version", "", "sign: the release's version")
	minVersion := fs.String("min-version", "", "sign: the oldest version that may upgrade straight to this one")
	days := fs.Int("days", 365, "sign: how many days the manifest's signature holds (not_after)")
	released := fs.String("released", "", "sign: the release day, YYYY-MM-DD (default today, UTC)")
	pubFile := fs.String("pub", "", "verify: a public key file (hex) to verify with instead of the one this build carries")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usageErr("unexpected argument %q; %s", fs.Arg(0), use)
	}
	switch args[0] {
	case "key":
		// Every key this build carries, one a line: more than one while
		// the key is being rotated (docs/VERSIONING.md).
		if hs := releasekey.Hex(); len(hs) > 0 {
			for _, h := range hs {
				fmt.Println(h)
			}
			return nil
		}
		fmt.Println("none: this build carries no release key (internal/releasekey/release.pub is empty); releases verify against the license key, as before 1.6")
		return nil
	case "keygen":
		if *out == "" {
			return usageErr("release keygen needs --out FILE: where the private key is written, and nowhere else")
		}
		return releaseKeygen(*out)
	case "sign":
		if *keyFile == "" {
			*keyFile = os.Getenv(releaseKeyEnv)
		}
		if *keyFile == "" || *dir == "" || *ver == "" || *minVersion == "" {
			return usageErr("release sign needs --dir DIR, --version V, --min-version M and the key (--key FILE or $%s)", releaseKeyEnv)
		}
		return releaseSign(*keyFile, *dir, *ver, *minVersion, *released, *days, time.Now().UTC())
	case "verify":
		if *dir == "" {
			return usageErr("release verify needs --dir DIR")
		}
		return releaseVerify(*dir, *pubFile)
	}
	return usageErr("unknown release subcommand %q; %s", args[0], use)
}

// releaseKeygen makes the release key pair: the private key (PKCS#8 PEM)
// at path, mode 0600, never overwritten; the public key in hex at
// path.pub. Nothing secret is printed.
func releaseKeygen(path string) error {
	kp, err := signing.Keygen()
	if err != nil {
		return err
	}
	pubPath := path + ".pub"
	if _, err := os.Stat(pubPath); err == nil {
		return fmt.Errorf("%s exists; refusing to overwrite a key", pubPath)
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- the owner names where the key goes; O_EXCL never overwrites
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists; refusing to overwrite a key", path)
		}
		return err
	}
	if _, err := f.Write(kp.PrivatePEM); err != nil {
		f.Close()
		os.Remove(path) // best effort: a key half written is no key
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(kp.PublicHex+"\n"), 0o644); err != nil { // #nosec G306 -- a public key
		return err
	}
	fmt.Printf("public key:  %s (also in %s)\n", kp.PublicHex, pubPath)
	fmt.Printf("private key: %s; keep it offline and out of every repository\n", path)
	fmt.Printf("next:        copy %s to internal/releasekey/release.pub, commit it, and build the release from that commit;\n             sign with: logline release sign --key %s --dir dist/release --version V --min-version M\n", pubPath, path)
	return nil
}

// sumLine is a line of SHA256SUMS as sha256sum writes it.
var sumLine = regexp.MustCompile(`^([0-9a-fA-F]{64}) [ *](\S+)$`)

// readSums reads a release's SHA256SUMS and checks each file it lists
// against the file in dir.
func readSums(dir string) ([]byte, []release.File, error) {
	data, err := os.ReadFile(filepath.Join(dir, sumsFile)) // #nosec G304 -- the release directory the owner names
	if err != nil {
		return nil, nil, err
	}
	var files []release.File
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		m := sumLine.FindStringSubmatch(line)
		if m == nil {
			return nil, nil, fmt.Errorf("%s line %d is not \"<sha256>  <name>\"", sumsFile, n)
		}
		name := strings.TrimPrefix(m[2], "./")
		if strings.ContainsAny(name, `/\`) || seen[name] {
			return nil, nil, fmt.Errorf("%s line %d: %q is not a file of this directory, or is listed twice", sumsFile, n, name)
		}
		seen[name] = true
		f, err := os.Open(filepath.Join(dir, name)) // #nosec G304 G703 -- a name SHA256SUMS lists, without a separator, in the owner's directory
		if err != nil {
			return nil, nil, fmt.Errorf("%s lists %s: %w", sumsFile, name, err)
		}
		h := sha256.New()
		size, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			return nil, nil, err
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != strings.ToLower(m[1]) {
			return nil, nil, fmt.Errorf("%s: its SHA-256 is %s, %s says %s", name, got, sumsFile, strings.ToLower(m[1]))
		}
		files = append(files, release.File{Name: name, SHA256: strings.ToLower(m[1]), Size: size})
	}
	if len(files) == 0 {
		return nil, nil, fmt.Errorf("%s lists no files", sumsFile)
	}
	return data, files, nil
}

// checkReleaseBuilds is checkBuilds over the files' own build
// information; the tests' fake releases, which hold no programs, put
// another check in its place.
var checkReleaseBuilds = func(dir, ver string, files []release.File) error {
	return checkBuilds(dir, ver, files, buildinfo.ReadFile)
}

// checkBuilds reads what the engine programs of a release say about how
// they were built, before the release key vouches for them: each must be
// a Go program built as this version (-X main.version=V), from a commit
// with nothing modified, and every one from the same commit. A program
// built from another tree, a dirty one, or as a development version is
// refused (#417, D417-19).
func checkBuilds(dir, ver string, files []release.File, read func(string) (*buildinfo.BuildInfo, error)) error {
	rev, n := "", 0
	for _, f := range files {
		if !strings.HasPrefix(f.Name, "logline-linux-") {
			continue
		}
		bi, err := read(filepath.Join(dir, f.Name))
		if err != nil {
			return fmt.Errorf("%s is not a Go program whose build can be read: %w", f.Name, err)
		}
		set := map[string]string{}
		for _, s := range bi.Settings {
			set[s.Key] = s.Value
		}
		switch {
		case slices.Contains(strings.Fields(set["-ldflags"]), "main.version="+ver):
		case set["-ldflags"] == "" && set["-trimpath"] == "true":
			// Go leaves -ldflags out of a -trimpath build's information,
			// so the version cannot be read there: the program must come
			// from the tag's own commit, and release-check.sh's rebuild of
			// the tag (with -X main.version=V) proves its bytes.
			tag, err := tagRevision(ver)
			if err != nil {
				return fmt.Errorf("%s is a -trimpath build, which does not record its -ldflags, and the tag v%s cannot be read to check it came from there: %w", f.Name, ver, err)
			}
			if set["vcs.revision"] != tag {
				return fmt.Errorf("%s was built from %q, not from the tag v%s (%s)", f.Name, set["vcs.revision"], ver, tag)
			}
		default:
			return fmt.Errorf("%s was not built as %s (its -ldflags are %q); build it again with -ldflags \"-X main.version=%s\"", f.Name, ver, set["-ldflags"], ver)
		}
		if set["vcs.revision"] == "" || set["vcs.modified"] != "false" {
			return fmt.Errorf("%s does not say it was built from a clean checkout (vcs.revision %q, vcs.modified %q); build it with -buildvcs=true from the tag, with nothing changed", f.Name, set["vcs.revision"], set["vcs.modified"])
		}
		if rev != "" && set["vcs.revision"] != rev {
			return fmt.Errorf("%s was built from %s, and another engine program of the release from %s", f.Name, set["vcs.revision"], rev)
		}
		rev = set["vcs.revision"]
		n++
	}
	if n == 0 {
		return errors.New("the release has no logline-linux-* program")
	}
	return nil
}

// tagRevision is the commit the tag vV names in the checkout the
// command runs in; a variable for the tests.
var tagRevision = func(ver string) (string, error) {
	out, err := exec.Command("git", "rev-parse", "--verify", "--quiet", "v"+ver+"^{commit}").Output() // #nosec G204 -- git with a checked release version, without a shell
	if err != nil {
		return "", fmt.Errorf("git rev-parse v%s: %w", ver, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// releaseSign signs a release in dir with the release key: SHA256SUMS
// (detached, SHA256SUMS.sig) and, for a release after the transition,
// the manifest logline.cloud serves (manifest.json). The transition
// release's manifest is the site's, signed with the license key, so the
// hosts before it can verify it; this writes none for it.
func releaseSign(keyFile, dir, ver, minVersion, released string, days int, at time.Time) error {
	if !release.ValidVersion(ver) {
		return fmt.Errorf("%q is not a release version", ver)
	}
	if !release.ValidVersion(minVersion) || release.Less(ver, minVersion) {
		return fmt.Errorf("--min-version %q is not a release version at or before %s", minVersion, ver)
	}
	if days < 1 || days > 3*366 {
		return fmt.Errorf("--days %d: the signature holds between 1 day and 3 years", days)
	}
	if released == "" {
		released = at.Format("2006-01-02")
	}
	if _, err := time.Parse("2006-01-02", released); err != nil {
		return fmt.Errorf("--released %q is not YYYY-MM-DD", released)
	}
	priv, err := signing.ReadPrivateKey(keyFile)
	if err != nil {
		return fmt.Errorf("the release key: %w", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	switch built := releasekey.Carried(); {
	case built && !releasekey.Has(pub):
		return fmt.Errorf("this is not a release key this build carries (%s): engines built from this tree would not verify what it signs", strings.Join(releasekey.Hex(), ", "))
	case !built && !release.Less(release.TransitionVersion, ver):
		fmt.Fprintf(os.Stderr, "warning: this build carries no release key, and %s is the transition release or before it: hosts on it could not verify a release after it. Put %s in internal/releasekey/release.pub and build the release again before publishing it.\n", ver, hex.EncodeToString(pub))
	case !built:
		fmt.Fprintf(os.Stderr, "warning: this build carries no release key; engines verify this release only if they carry %s\n", hex.EncodeToString(pub))
	}
	sums, files, err := readSums(dir)
	if err != nil {
		return err
	}
	if err := checkReleaseBuilds(dir, ver, files); err != nil {
		return err
	}
	sig := releasekey.SignDetached(priv, sums)
	if err := releasekey.VerifyDetached(pub, sums, sig); err != nil {
		return fmt.Errorf("self-check: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, sumsSigFile), sig, 0o644); err != nil { // #nosec G306 -- a public signature
		return err
	}
	fmt.Printf("wrote %s: %s's %d files, signed with the release key %s\n", filepath.Join(dir, sumsSigFile), sumsFile, len(files), hex.EncodeToString(pub)[:16])
	if !release.Less(release.TransitionVersion, ver) {
		fmt.Printf("no %s: %s is the transition release or before it, whose manifest logline.cloud signs with the license key so that older hosts verify it; upload %s and %s beside the files, and no %s\n",
			manifestFile, ver, sumsFile, sumsSigFile, manifestFile)
		return nil
	}
	// The notes are signed into the manifest, and logline.cloud serves
	// the manifest as signed: notes added after signing never reach the
	// Upgrade page, so a release without them is refused here.
	notes := ""
	if b, err := os.ReadFile(filepath.Join(dir, notesFile)); err == nil { // #nosec G304 -- the release directory the owner names
		notes = strings.TrimSpace(string(b))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if notes == "" {
		return fmt.Errorf("no %s in %s, or it is empty: the manifest signs the release notes the Upgrade page shows, and they cannot be added after signing; write the notes (from Upgrading down) to %s and sign again", notesFile, dir, filepath.Join(dir, notesFile))
	}
	m := release.Sign(release.Manifest{Version: ver, Released: released, Notes: notes, MinVersion: minVersion,
		NotAfter: at.AddDate(0, 0, days), Files: files, Signed: at}, priv)
	if err := m.Check(); err != nil {
		return err
	}
	if !ed25519.Verify(pub, []byte(m.SignedText()), mustB64(m.Signature)) {
		return errors.New("self-check: the manifest's signature does not verify")
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, manifestFile), append(data, '\n'), 0o644); err != nil { // #nosec G306 -- a public manifest
		return err
	}
	fmt.Printf("wrote %s: %s for hosts on %s or later, signed until %s\n", filepath.Join(dir, manifestFile), ver, minVersion, m.NotAfter.Format("2006-01-02"))
	fmt.Printf("upload %s, %s and %s beside the files; check first with: logline release verify --dir %s\n", sumsFile, sumsSigFile, manifestFile, dir)
	return nil
}

// releaseVerify checks a release directory as a host would: SHA256SUMS
// against its signature, each file against SHA256SUMS, and the manifest,
// when there is one, against the release key and the sums.
func releaseVerify(dir, pubFile string) error {
	keys := releasekey.Keys()
	if pubFile != "" {
		b, err := os.ReadFile(pubFile) // #nosec G304 -- a public key file the owner names
		if err != nil {
			return err
		}
		if keys, err = releasekey.ParseKeys(b); err != nil {
			return fmt.Errorf("%s: %w", pubFile, err)
		}
	}
	if len(keys) == 0 {
		return errors.New("no release key to verify with: this build carries none; give the public key with --pub FILE")
	}
	sums, files, err := readSums(dir)
	if err != nil {
		return err
	}
	fmt.Printf("%s: %d files, each matches its sum\n", sumsFile, len(files))
	sig, err := os.ReadFile(filepath.Join(dir, sumsSigFile)) // #nosec G304 -- the release directory the owner names
	if err != nil {
		return err
	}
	key, err := releasekey.VerifyDetachedByAny(keys, sums, sig)
	if err != nil {
		return fmt.Errorf("%s: %w", sumsSigFile, err)
	}
	fmt.Printf("%s: signed by the release key %s\n", sumsSigFile, releasekey.Fingerprint(key))
	data, err := os.ReadFile(filepath.Join(dir, manifestFile)) // #nosec G304 -- the release directory the owner names
	if errors.Is(err, os.ErrNotExist) {
		fmt.Printf("%s: none (the transition release and those before it have the site's)\n", manifestFile)
		return nil
	}
	if err != nil {
		return err
	}
	var m release.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("%s: %w", manifestFile, err)
	}
	if err := m.Check(); err != nil {
		return fmt.Errorf("%s: %w", manifestFile, err)
	}
	var signer ed25519.PublicKey
	for _, k := range keys {
		if ed25519.Verify(k, []byte(m.SignedText()), mustB64(m.Signature)) {
			signer = k
			break
		}
	}
	if signer == nil {
		return fmt.Errorf("%s: the signature does not verify with the release key", manifestFile)
	}
	want := map[string]string{}
	for _, f := range files {
		want[f.Name] = f.SHA256
	}
	for _, f := range m.Files {
		if want[f.Name] != strings.ToLower(f.SHA256) {
			return fmt.Errorf("%s: %s's sum is not the one %s gives", manifestFile, f.Name, sumsFile)
		}
	}
	if len(m.Files) != len(files) {
		return fmt.Errorf("%s lists %d files and %s %d", manifestFile, len(m.Files), sumsFile, len(files))
	}
	until := "no expiry"
	if !m.NotAfter.IsZero() {
		until = "signed until " + m.NotAfter.Format("2006-01-02")
		if time.Now().After(m.NotAfter) {
			return fmt.Errorf("%s: %v", manifestFile, release.ErrExpired)
		}
	}
	fmt.Printf("%s: release %s for hosts on %s or later, %s, signed by the release key %s\n", manifestFile, m.Version, anyVersion(m.MinVersion), until, releasekey.Fingerprint(signer))
	return nil
}

func anyVersion(s string) string {
	if s == "" {
		return "any version"
	}
	return s
}

// mustB64 decodes a signature; one that does not decode is no
// signature, which fails the check it goes to.
func mustB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}
