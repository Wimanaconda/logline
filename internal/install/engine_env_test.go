// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/health"
)

// TestKeepOperatorEnv: a rewrite of engine.env keeps the operator's own
// lines (set or commented out, with their comments) after the rendered
// file, drops hand edits of the installer's variables and the
// installer's old comments, and a second rewrite changes nothing (#366).
func TestKeepOperatorEnv(t *testing.T) {
	rendered := "# Written by the installer.\nLOGLINE_ADDR=0.0.0.0:443\nLOGLINE_SEARCH_TIMEOUT=60\n"
	old := strings.Join([]string{
		"# Written by `logline install`. Edit, then: systemctl restart logline",
		"LOGLINE_ADDR=0.0.0.0:443",
		"LOGLINE_SEARCH_TIMEOUT=60",
		"",
		"# No update check on this host.",
		"LOGLINE_UPDATE_CHECK=off",
		"#LOGLINE_RELEASE_SERVER=https://mirror.example.test",
		"LOGLINE_ADDR=0.0.0.0:8443",
		"# A note on its own goes with the old file.",
		"",
		"LOGLINE_ACME_DIRECTORY=https://acme.example.test/directory",
		"LOGLINE_ACME_EMAIL=ops@example.test",
		"LOGLINE_SEARCH_MAX_THREADS=2",
	}, "\n") + "\n"
	merged, kept := keepOperatorEnv(old, rendered)
	want := rendered + keptEnvHeader + "\n" + strings.Join([]string{
		"# No update check on this host.",
		"LOGLINE_UPDATE_CHECK=off",
		"#LOGLINE_RELEASE_SERVER=https://mirror.example.test",
		"LOGLINE_ACME_DIRECTORY=https://acme.example.test/directory",
	}, "\n") + "\n"
	if merged != want {
		t.Errorf("merged:\n%s\nwant:\n%s", merged, want)
	}
	if !reflect.DeepEqual(kept, []string{"LOGLINE_UPDATE_CHECK", "LOGLINE_ACME_DIRECTORY"}) {
		t.Errorf("kept %v", kept)
	}
	again, kept2 := keepOperatorEnv(merged, rendered)
	if again != merged || !reflect.DeepEqual(kept2, kept) {
		t.Errorf("a second rewrite changed the file:\n%s", again)
	}
	if same, none := keepOperatorEnv(rendered, rendered); same != rendered || none != nil {
		t.Errorf("a file with nothing of the operator's: %q %v", same, none)
	}
	for line, want := range map[string]string{"FOO=1": "FOO", "export FOO=1": "FOO", "# FOO=1": "FOO", "# A note = text": "", "1FOO=x": "", "FOO": ""} {
		if got, _ := envLineName(line); got != want {
			t.Errorf("envLineName(%q) = %q, want %q", line, got, want)
		}
	}
}

// TestEngineEnvKeptAcrossInstalls: on a host, the operator's lines in
// engine.env survive a re-run of the installer (as an upgrade or tune
// runs it) and the engine reads them; a hand edit of the installer's
// address is replaced. The doctor warns about that edit before the
// rewrite and lists the operator's settings.
func TestEngineEnvKeptAcrossInstalls(t *testing.T) {
	root := t.TempDir()
	var printed bytes.Buffer
	run := func() *Installer {
		inst := New(Options{Root: root, Yes: true, Names: []string{"logs.example.test"}, ACMEEmail: "ops@example.test",
			Out: io.MultiWriter(&printed, testWriter{t}), Profile: "small"}, "test")
		if err := inst.Run(context.Background()); err != nil {
			t.Fatalf("install: %v", err)
		}
		return inst
	}
	p := run().Paths()
	doctor := func() health.Check {
		c := &checker{p: p}
		c.engineEnv()
		if len(c.r) != 1 {
			t.Fatalf("doctor: %+v", c.r)
		}
		return c.r[0]
	}
	if got := doctor(); got.Status != health.OK || !strings.Contains(got.Message, "no settings of your own") {
		t.Fatalf("a fresh install: %+v", got)
	}
	before, err := os.ReadFile(p.EngineEnv())
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := rawEnv(string(before))
	edited := string(before) + "LOGLINE_UPDATE_CHECK=off\nLOGLINE_ADDR=0.0.0.0:9999\n"
	if err := os.WriteFile(p.EngineEnv(), []byte(edited), 0o640); err != nil {
		t.Fatal(err)
	}
	got := doctor()
	if got.Status != health.Warn || !strings.Contains(got.Message, "LOGLINE_ADDR=0.0.0.0:9999 (the installer writes "+addr["LOGLINE_ADDR"]+")") ||
		!strings.Contains(got.Message, "1 setting(s) of your own, kept by every rewrite: LOGLINE_UPDATE_CHECK") {
		t.Fatalf("after the edits: %+v", got)
	}

	printed.Reset()
	run()
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		t.Fatal(err)
	}
	if env["LOGLINE_UPDATE_CHECK"] != "off" || env["LOGLINE_ADDR"] != addr["LOGLINE_ADDR"] || env["LOGLINE_ACME_EMAIL"] != "ops@example.test" {
		t.Errorf("after a re-run: update check %q, address %q, ACME %q", env["LOGLINE_UPDATE_CHECK"], env["LOGLINE_ADDR"], env["LOGLINE_ACME_EMAIL"])
	}
	if !strings.Contains(printed.String(), "engine.env keeps 1 setting(s) of your own: LOGLINE_UPDATE_CHECK") {
		t.Errorf("the installer did not say what it kept:\n%s", printed.String())
	}
	if got := doctor(); got.Status != health.OK || !strings.Contains(got.Message, "LOGLINE_UPDATE_CHECK") {
		t.Errorf("after the re-run: %+v", got)
	}
}
