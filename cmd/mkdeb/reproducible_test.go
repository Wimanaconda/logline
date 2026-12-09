// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBuildTime(t *testing.T) {
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	if got, err := buildTime("", now); err != nil || !got.Equal(now) {
		t.Fatalf("unset: %v %v", got, err)
	}
	if got, err := buildTime("1763640000", now); err != nil || got.Unix() != 1763640000 {
		t.Fatalf("set: %v %v", got, err)
	}
	for _, bad := range []string{"yesterday", "-1", "1.5"} {
		if _, err := buildTime(bad, now); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}

// Two builds of the same binary at the same SOURCE_DATE_EPOCH make the
// same bytes (scripts/release-check.sh compares them).
func TestBuildReproducible(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "logline")
	readme := filepath.Join(dir, "README.md")
	lic := filepath.Join(dir, "LICENSE")
	os.WriteFile(bin, append([]byte{0x7f, 'E', 'L', 'F'}, []byte("a program")...), 0o755)
	os.WriteFile(readme, []byte("# Logline\n"), 0o644)
	os.WriteFile(lic, []byte("terms\n"), 0o644)
	at, _ := buildTime("1763640000", time.Now()) // cannot fail: a number
	var debs [][]byte
	for _, out := range []string{"a", "b"} {
		path, err := Build(bin, "amd64", "1.7.0", filepath.Join(dir, out), readme, lic, at)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		debs = append(debs, b)
	}
	if !bytes.Equal(debs[0], debs[1]) {
		t.Fatal("two builds at the same time differ")
	}
}
