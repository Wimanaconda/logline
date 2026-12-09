// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
)

// TestEgressSettingsInsideTheDataDirectory: root reads the engine's copy
// of the outbound setting as a regular file inside the engine's data
// directory; a link the engine's user put in its place is refused, not
// followed to whatever root may read.
func TestEgressSettingsInsideTheDataDirectory(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	if s, err := EgressSettings(p); err != nil || s.Proxy.Mode != egress.ModeEnvironment {
		t.Fatalf("no data directory: %v %v", s.Proxy.Mode, err)
	}
	if err := os.MkdirAll(p.EngineData(), 0o750); err != nil {
		t.Fatal(err)
	}
	if s, err := EgressSettings(p); err != nil || s.Proxy.Mode != egress.ModeEnvironment {
		t.Fatalf("no copy: %v %v", s.Proxy.Mode, err)
	}
	set := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeManual, URL: "http://proxy.example:3128"}}
	if err := egress.WriteCache(p.EgressCache(), set); err != nil {
		t.Fatal(err)
	}
	if s, err := EgressSettings(p); err != nil || s.Proxy.Mode != egress.ModeManual || s.Proxy.URL != set.Proxy.URL {
		t.Fatalf("the copy: %+v %v", s.Proxy, err)
	}
	outside := filepath.Join(t.TempDir(), "secret.json")
	writeFile(t, outside, `{"proxy":{"mode":"manual","url":"http://elsewhere.example:1"}}`)
	if err := os.Remove(p.EgressCache()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, p.EgressCache()); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	if s, err := EgressSettings(p); err == nil {
		t.Errorf("a link in place of the copy was followed: %+v", s.Proxy)
	}
}
