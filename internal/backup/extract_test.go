// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestExtractLeavesAnUnstagedTreeOut: with a staging directory for one
// tree alone (a restore that keeps /etc/logline, D417-25), the other
// tree's entries are read and checked but written nowhere, chown is asked
// about the staged entries alone, and a changed entry in the unstaged
// tree still fails the extraction.
func TestExtractLeavesAnUnstagedTreeOut(t *testing.T) {
	etc, eng := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(etc, "master.key"), []byte("the-master-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(eng, "users.json"), []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	m := &Manifest{Name: "logline-test", Created: time.Now().UTC()}
	if err := Write(&buf, m, []Tree{{Name: "etc", Dir: etc}, {Name: "engine", Dir: eng}}); err != nil {
		t.Fatal(err)
	}
	got, err := Verify(bytes.NewReader(buf.Bytes()), []string{"etc", "engine"})
	if err != nil {
		t.Fatal(err)
	}
	stageAt := func() (string, map[string]string) {
		dst := t.TempDir()
		stage := map[string]string{"engine": filepath.Join(dst, "engine")}
		if err := os.Mkdir(stage["engine"], 0o700); err != nil {
			t.Fatal(err)
		}
		return dst, stage
	}
	dst, stage := stageAt()
	var chowned []string
	if err := Extract(bytes.NewReader(buf.Bytes()), got, stage, func(p, o, g string) error { chowned = append(chowned, p); return nil }); err != nil {
		t.Fatalf("extract: %v", err)
	}
	if have := readAll(t, stage["engine"]); !equal(readAll(t, eng), have) {
		t.Fatalf("engine: %v", have)
	}
	if entries, _ := os.ReadDir(dst); len(entries) != 1 {
		t.Fatalf("written beside the staged tree: %v", entries)
	}
	if len(chowned) == 0 {
		t.Fatal("chown was not asked about the staged entries")
	}
	for _, p := range chowned {
		if !strings.HasPrefix(p, stage["engine"]) {
			t.Fatalf("chown asked about %s, which was not staged", p)
		}
	}
	// The unstaged tree is still checked: a changed entry there fails.
	bad := bytes.Replace(buf.Bytes(), []byte("the-master-key"), []byte("the-master-kez"), 1)
	if bytes.Equal(bad, buf.Bytes()) {
		// The archive is compressed: change the manifest's sum instead.
		got.Files = append([]File(nil), got.Files...)
		for i := range got.Files {
			if got.Files[i].Path == "etc/master.key" {
				got.Files[i].SHA256 = strings.Repeat("0", 64)
			}
		}
		bad = buf.Bytes()
	}
	_, stage = stageAt()
	if err := Extract(bytes.NewReader(bad), got, stage, nil); err == nil {
		t.Fatal("a changed entry in the unstaged tree was taken")
	}
}
