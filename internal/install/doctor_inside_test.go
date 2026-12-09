// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/saved"
)

// TestDoctorDoesNotFollowEngineLinks: doctor, which root runs, reads the
// files the engine's user writes inside an os.Root, regular files only
// (F-417-8, D417-26). With every one of them a link to a file root alone
// may read, holding text that would show in a JSON error, no check's
// message carries that text, and each says the file is not a regular one
// or reads as missing.
func TestDoctorDoesNotFollowEngineLinks(t *testing.T) {
	_, p := rehearsalInstall(t)
	data := p.EngineData()
	secret := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(secret, []byte("TOPSECRET:x:0:0"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{confgit.StatusFile, saved.FileName, "inputs.json", "retention.json"} {
		os.Remove(filepath.Join(data, name))
		if err := os.Symlink(secret, filepath.Join(data, name)); err != nil {
			t.Skipf("cannot make a symbolic link here: %v", err)
		}
	}
	acme := filepath.Join(data, "acme")
	if err := os.MkdirAll(acme, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(acme, "current.crt")); err != nil {
		t.Fatal(err)
	}
	c := &checker{p: p, sys: &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}}
	c.configGit(data, time.Now())
	c.scheduled(data, time.Now())
	c.cert(acme)
	if in := loadInputs(p, data); len(in) != 0 {
		t.Errorf("inputs read through a link: %v", in)
	}
	if len(c.r) == 0 {
		t.Fatal("no checks ran")
	}
	for _, r := range c.r {
		if strings.Contains(r.Message+r.Fix, "TOPSECRET") {
			t.Errorf("%s carries the linked file's text: %s", r.Name, r.Message)
		}
		t.Logf("%s: %s %s", r.Name, r.Status, r.Message)
	}
}
