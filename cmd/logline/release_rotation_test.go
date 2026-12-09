// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/releasekey"
)

// TestReleaseKeyRotation (F-417-9, D417-29): a build carrying two
// release keys signs and verifies with either, `release key` prints both,
// and `release verify --pub` takes a file of several keys; once the old
// key is dropped from the build, what it signed no longer verifies.
func TestReleaseKeyRotation(t *testing.T) {
	oldKey := keygen(t)
	newKey := keygen(t)
	pubOf := func(path string) string {
		b, err := os.ReadFile(path + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	oldPub, newPub := pubOf(oldKey), pubOf(newKey)
	both, err := releasekey.ParseKeys([]byte("# the old key\n" + oldPub + "\n" + newPub + " # added in 1.7.0\n"))
	if err != nil || len(both) != 2 {
		t.Fatalf("two keys: %v", err)
	}
	t.Cleanup(releasekey.SetForTest(both...))

	out := captureStdout(t, func() error { return releaseCmd([]string{"key"}) })
	if strings.TrimSpace(out) != oldPub+"\n"+newPub {
		t.Fatalf("release key printed:\n%s", out)
	}

	dirs := map[string]string{}
	for name, key := range map[string]string{"old": oldKey, "new": newKey} {
		dir := fakeRelease(t)
		if err := releaseCmd([]string{"sign", "--key", key, "--dir", dir, "--version", "1.7.0", "--min-version", "1.6.0"}); err != nil {
			t.Fatalf("signed with the %s key: %v", name, err)
		}
		out := captureStdout(t, func() error { return releaseCmd([]string{"verify", "--dir", dir}) })
		pub := map[string]string{"old": oldPub, "new": newPub}[name]
		if !strings.Contains(out, "signed by the release key "+pub[:16]) {
			t.Errorf("verify does not name the %s key:\n%s", name, out)
		}
		dirs[name] = dir
	}
	pubs := filepath.Join(t.TempDir(), "release.pub")
	if err := os.WriteFile(pubs, []byte(oldPub+"\n"+newPub+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := releaseCmd([]string{"verify", "--dir", dirs["old"], "--pub", pubs}); err != nil {
		t.Fatalf("verify --pub with two keys: %v", err)
	}

	// The release that drops the old key.
	t.Cleanup(releasekey.SetForTest(both[1]))
	if err := releaseCmd([]string{"verify", "--dir", dirs["new"]}); err != nil {
		t.Fatalf("the new key's release, the old key dropped: %v", err)
	}
	if err := releaseCmd([]string{"verify", "--dir", dirs["old"]}); err == nil {
		t.Fatal("the old key's release verified after the old key was dropped")
	}
	if err := releaseCmd([]string{"sign", "--key", oldKey, "--dir", fakeRelease(t), "--version", "1.8.0", "--min-version", "1.7.0"}); err == nil || !strings.Contains(err.Error(), "not a release key this build carries") {
		t.Fatalf("signing with the dropped key: %v", err)
	}
}
