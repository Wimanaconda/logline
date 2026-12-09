// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestApplyInsideNeverFollowsALink is the installer's apply, which root
// runs into the engine's data directory (F-417-11, D417-27): with Inside
// set the Vector directory is made inside it; a link in its place is
// refused; and links the engine's user left in place of vector.yaml,
// secrets.json and the staged names are replaced, never written
// through, so what they point at stays as it was.
func TestApplyInsideNeverFollowsALink(t *testing.T) {
	data := t.TempDir()
	s, err := NewStore(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddInput(Input{ID: "syslog", Type: InputSyslog, Enabled: true, Port: 5514, Sourcetype: "syslog"}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(data, "vector")
	opts := ApplyOptions{RenderOptions: RenderOptions{ConfigDir: "/etc/vector"}, Password: "pw", OutDir: out, Inside: data, SecretsMode: 0o640}
	if _, cfg, err := Apply(context.Background(), s, opts); err != nil || cfg != filepath.Join(out, "vector.yaml") {
		t.Fatalf("apply: %v %q", err, cfg)
	}
	if b, err := os.ReadFile(filepath.Join(out, "vector.yaml")); err != nil || !strings.Contains(string(b), "5514") {
		t.Fatalf("vector.yaml: %v %s", err, b)
	}
	// Outside OutDir's tree is refused.
	if _, _, err := Apply(context.Background(), s, ApplyOptions{Password: "pw", OutDir: t.TempDir(), Inside: data}); err == nil {
		t.Fatal("an OutDir outside Inside was taken")
	}

	outside := t.TempDir()
	victim := filepath.Join(outside, "shadow")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"vector.yaml", SecretsFileName, stagedConfigName, stagedSecretsName} {
		os.Remove(filepath.Join(out, name))
		if err := os.Symlink(victim, filepath.Join(out, name)); err != nil {
			t.Skipf("cannot make a symbolic link here: %v", err)
		}
	}
	if _, _, err := Apply(context.Background(), s, opts); err != nil {
		t.Fatalf("apply over links: %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("a link's target was written: %q", b)
	}
	for _, name := range []string{"vector.yaml", SecretsFileName} {
		if st, err := os.Lstat(filepath.Join(out, name)); err != nil || !st.Mode().IsRegular() {
			t.Errorf("%s after the apply: %v %v", name, st, err)
		}
	}

	// The Vector directory itself swapped for a link: refused, and
	// nothing is written where it leads.
	if err := os.RemoveAll(out); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, out); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Apply(context.Background(), s, opts); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("a link in place of the Vector directory: %v", err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Fatalf("written through the linked directory: %v", entries)
	}
}
