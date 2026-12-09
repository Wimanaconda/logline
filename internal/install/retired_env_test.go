// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/limits"
)

// TestRetiredLicenseEnv: the installer no longer writes LOGLINE_LICENSE
// (Logline needs no license since 1.9.0), but a rewrite keeps the line a
// 1.8 install wrote, under its own comment and not among the operator's
// settings, so a rollback to 1.8 still finds its license file; the 1.8
// comment goes; a second rewrite changes nothing; and the doctor neither
// calls the line drift nor lists it as the operator's.
func TestRetiredLicenseEnv(t *testing.T) {
	rendered := "# Written by the installer.\nLOGLINE_ADDR=0.0.0.0:443\n"
	old := strings.Join([]string{
		"# Written by the installer.",
		"LOGLINE_ADDR=0.0.0.0:443",
		"# The license file (docs/LICENSING.md); `logline license install <file>` writes it.",
		"LOGLINE_LICENSE=/etc/logline/logline.license",
		"LOGLINE_UPDATE_CHECK=off",
	}, "\n") + "\n"
	merged, kept := keepOperatorEnv(old, rendered)
	want := rendered + retiredEnvComment + "\nLOGLINE_LICENSE=/etc/logline/logline.license\n" + keptEnvHeader + "\nLOGLINE_UPDATE_CHECK=off\n"
	if merged != want {
		t.Fatalf("merged:\n%s\nwant:\n%s", merged, want)
	}
	if len(kept) != 1 || kept[0] != "LOGLINE_UPDATE_CHECK" {
		t.Fatalf("kept: %v", kept)
	}
	if again, _ := keepOperatorEnv(merged, rendered); again != merged {
		t.Fatalf("a second rewrite changed it:\n%s", again)
	}
	// A file without the line gets none.
	if merged, _ := keepOperatorEnv(rendered, rendered); strings.Contains(merged, "LOGLINE_LICENSE") {
		t.Fatalf("a line appeared:\n%s", merged)
	}
	drift, kept := engineEnvDrift(merged, rendered)
	if len(drift) != 0 || len(kept) != 1 || kept[0] != "LOGLINE_UPDATE_CHECK" {
		t.Fatalf("drift %v, kept %v", drift, kept)
	}
	if strings.Contains(EngineEnvFile(Paths{Root: t.TempDir()}, "", "0.0.0.0:443", Profile{}, "", "", limits.Defaults(), "files"), "LOGLINE_LICENSE") {
		t.Fatal("the installer still writes LOGLINE_LICENSE")
	}
}

// TestInstallLicenseFlagIgnored: install --license FILE says the file is
// not needed and copies nothing; a license file already on the host is
// left as it is, for a rollback to 1.8.
func TestInstallLicenseFlagIgnored(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	given := filepath.Join(t.TempDir(), "logline.license")
	if err := os.WriteFile(given, []byte("-----BEGIN LOGLINE LICENSE-----\nx\n-----END LOGLINE LICENSE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	inst := New(Options{Root: root, Yes: true, Out: io.MultiWriter(&out, testWriter{t}), Profile: "small", License: given, AcceptLicense: true}, "test")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	if !strings.Contains(out.String(), LicenseFileNote(given)) {
		t.Errorf("the run does not say the file is not needed:\n%s", out.String())
	}
	if exists(p.License()) {
		t.Fatal("the license file was copied")
	}
	// A 1.8 host's file stays, byte for byte, through a re-run.
	if err := os.WriteFile(p.License(), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	// And the LOGLINE_LICENSE line a 1.8 install wrote stays in engine.env.
	env, err := os.ReadFile(p.EngineEnv())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.EngineEnv(), append(env, []byte("LOGLINE_LICENSE=/etc/logline/logline.license"+string(rune(10)))...), 0o640); err != nil {
		t.Fatal(err)
	}
	again := New(Options{Root: root, Yes: true, Out: io.Discard, Profile: "small"}, "test")
	if err := again.Run(context.Background()); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	if b, err := os.ReadFile(p.License()); err != nil || string(b) != "kept" {
		t.Fatalf("the host's license file: %q %v", b, err)
	}
	if env, _ := os.ReadFile(p.EngineEnv()); !strings.Contains(string(env), retiredEnvComment+string(rune(10))+"LOGLINE_LICENSE=/etc/logline/logline.license") {
		t.Fatalf("engine.env after the re-run:%s", env)
	}
	for _, c := range Doctor(context.Background(), p, again.sys) {
		if c.Name == "license" || c.Name == "license agreement" {
			t.Errorf("doctor still checks %s: %+v", c.Name, c)
		}
		if c.Name == "engine.env" && c.Status != health.OK && strings.Contains(c.Message, "LOGLINE_LICENSE") {
			t.Errorf("engine.env: %+v", c)
		}
	}
}
