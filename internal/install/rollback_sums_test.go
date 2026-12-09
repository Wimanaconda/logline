// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// artifactListing is `install --artifacts` as cmd/logline prints it.
func artifactListing(chName, chSum, vecName, vecSum string) string {
	return fmt.Sprintf("# amd64\n%s\n  https://example.test/%s\n  sha512 %s\n%s\n  https://example.test/%s\n  sha256 %s\n# arm64\nother.tgz\n  https://example.test/other.tgz\n  sha512 \n",
		chName, chName, chSum, vecName, vecName, vecSum)
}

func TestParseArtifactList(t *testing.T) {
	ch, vec, _ := ArtifactsFor("amd64", "25.3.1.1", "0.50.0")
	chSum, vecSum := strings.Repeat("ab", 64), strings.Repeat("CD", 32)
	sums := parseArtifactList(artifactListing(ch.Name, chSum, vec.Name, vecSum))
	got, ok := withKeptSum(ch, sums)
	if !ok || got.SHA512 != chSum || got.SHA256 != "" {
		t.Fatalf("clickhouse: %+v %v", got, ok)
	}
	got, ok = withKeptSum(vec, sums)
	if !ok || got.SHA256 != strings.ToLower(vecSum) || got.SHA512 != "" {
		t.Fatalf("vector: %+v %v", got, ok)
	}
	// A file the kept binary pins nothing for, or with an empty sum.
	if _, ok := withKeptSum(Artifact{Name: "other.tgz"}, sums); ok {
		t.Fatal("an empty sum was taken")
	}
	if _, ok := withKeptSum(Artifact{Name: "missing.tgz"}, sums); ok {
		t.Fatal("a file not listed was taken")
	}
	// The listing of this very binary reads back to its own pins.
	for _, arch := range []string{"amd64", "arm64"} {
		c, v, _ := Artifacts(arch)
		s := parseArtifactList(artifactListing(c.Name, c.SHA512, v.Name, v.SHA256))
		if a, ok := withKeptSum(c, s); !ok || a.SHA512 != c.SHA512 {
			t.Errorf("%s clickhouse: %+v", arch, a)
		}
	}
}

// A rollback downloads the previous ClickHouse checked against the sum
// the kept binary pins: a tarball that is not that one is refused,
// cached or downloaded, and the one that is goes through.
func TestRollbackChecksTheKeptSums(t *testing.T) {
	good, bad := []byte("the ClickHouse 25.3 release tarball"), []byte("something else entirely")
	s512 := sha512.Sum512(good)
	s256 := sha256.Sum256([]byte("vector"))
	ch, vec, _ := ArtifactsFor("amd64", "25.3.1.1", "0.50.0")
	bin := filepath.Join(t.TempDir(), "logline.previous")
	if err := os.WriteFile(bin, []byte("ENGINE 1.5.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := keptArtifacts
	t.Cleanup(func() { keptArtifacts = old })
	keptArtifacts = func(_ context.Context, b string) (string, error) {
		if b != bin {
			t.Errorf("asked %s", b)
		}
		return artifactListing(ch.Name, hex.EncodeToString(s512[:]), vec.Name, hex.EncodeToString(s256[:])), nil
	}
	serve := bad
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(serve) }))
	defer srv.Close()

	art, pinned := withKeptSum(ch, keptSums(context.Background(), bin))
	if !pinned {
		t.Fatal("no sum from the kept binary")
	}
	art.URL = srv.URL + "/" + art.Name
	var out bytes.Buffer
	log := &Log{Out: &out}

	// Downloaded, and not the release: refused, nothing left in the cache.
	cache := t.TempDir()
	if _, err := Fetch(context.Background(), log, art, cache); err == nil || !strings.Contains(err.Error(), "checksum mismatch") || !strings.Contains(err.Error(), "refusing to install it") {
		t.Fatalf("a wrong download: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cache, art.Name)); !os.IsNotExist(err) {
		t.Fatalf("the wrong download was kept: %v", err)
	}
	// Cached and not the release: rejected, fetched again, refused again.
	if err := os.WriteFile(filepath.Join(cache, art.Name), bad, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Fetch(context.Background(), log, art, cache); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("a wrong cached copy: %v", err)
	}
	if !strings.Contains(out.String(), "cached copy rejected") {
		t.Errorf("the log: %s", out.String())
	}
	// The release itself: taken.
	serve = good
	if path, err := Fetch(context.Background(), log, art, cache); err != nil || filepath.Base(path) != art.Name {
		t.Fatalf("the right tarball: %v", err)
	}

	// A kept binary that does not run (a rehearsal's stand-in) pins
	// nothing, and the rollback says so instead of failing.
	keptArtifacts = func(context.Context, string) (string, error) { return "", fmt.Errorf("exec format error") }
	if _, pinned := withKeptSum(ch, keptSums(context.Background(), bin)); pinned {
		t.Fatal("a sum from a binary that does not run")
	}
}
