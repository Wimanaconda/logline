// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentbuilds

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A build's signature is read from <file>.sig beside it; a build without
// one has none, and a file that is not a signature fails the load.
func TestLoadSignatures(t *testing.T) {
	dir := fakeDir(t, map[string]string{"linux/amd64": "linux program", "windows/amd64": "windows program"})
	if err := os.WriteFile(filepath.Join(dir, "logline-agent-linux-amd64.gz"+SigSuffix), []byte("c2lnbmF0dXJl\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := s.Find("linux", "amd64"); b.Signature != "c2lnbmF0dXJl" {
		t.Errorf("linux/amd64 signature %q", b.Signature)
	}
	if b, _ := s.Find("windows", "amd64"); b.Signature != "" {
		t.Errorf("windows/amd64 signature %q", b.Signature)
	}
	if err := os.WriteFile(filepath.Join(dir, "logline-agent-windows-amd64.exe.gz"+SigSuffix), []byte("two words"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "is not a signature") {
		t.Fatalf("a bad signature file: %v", err)
	}
}
