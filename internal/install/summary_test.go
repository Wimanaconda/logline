// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
)

// The installer leaves install-summary.json in the engine's data
// directory; the engine logs it once as msg=install and removes it. A
// re-run with another engine version is an upgrade; a failed run says
// the phase it failed in.
func TestInstallSummary(t *testing.T) {
	root := t.TempDir()
	run := func(version, addr string) error {
		return New(Options{Root: root, Yes: true, Out: io.Discard, Profile: "small", Addr: addr}, version).Run(context.Background())
	}
	p := Paths{Root: root}
	readSummary := func() InstallSummary {
		t.Helper()
		var s InstallSummary
		if err := readJSON(p.InstallSummary(), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if err := run("v1", ""); err != nil {
		t.Fatal(err)
	}
	s := readSummary()
	if s.Command != "install" || s.Version != "v1" || s.Outcome != "ok" || s.Upgrade || s.PreviousVersion != "" || !s.Rehearsal || s.Error != "" || s.FailedPhase != "" {
		t.Errorf("first install: %+v", s)
	}
	names := make([]string, len(s.Phases))
	for i, ph := range s.Phases {
		names[i] = ph.Name
	}
	if got := strings.Join(names, ","); !strings.HasPrefix(got, "Looking at this host,Preflight,System users,Directories,Master key,Binaries,") || !strings.HasSuffix(got, ",Doctor") {
		t.Errorf("phases %s", got)
	}

	// The engine logs it and removes it; a second start finds nothing.
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	if found, err := LogInstallSummary(logger, p.InstallSummary()); !found || err != nil {
		t.Fatalf("found %v, %v", found, err)
	}
	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("%v:\n%s", err, logs.String())
	}
	if line["msg"] != "install" || line["level"] != "INFO" || line["command"] != "install" || line["version"] != "v1" || line["outcome"] != "ok" || line["upgrade"] != false {
		t.Errorf("log line: %s", logs.String())
	}
	if phases, ok := line["phases"].([]any); !ok || len(phases) != len(s.Phases) || phases[0].(map[string]any)["name"] != "Looking at this host" {
		t.Errorf("phases in the log line: %s", logs.String())
	}
	if _, err := os.Stat(p.InstallSummary()); !os.IsNotExist(err) {
		t.Errorf("the marker was not removed: %v", err)
	}
	logs.Reset()
	if found, err := LogInstallSummary(logger, p.InstallSummary()); found || err != nil || logs.Len() != 0 {
		t.Errorf("second start: found %v, %v, logged %q", found, err, logs.String())
	}

	// A re-run with a newer binary is an upgrade.
	if err := run("v2", ""); err != nil {
		t.Fatal(err)
	}
	if s := readSummary(); !s.Upgrade || s.PreviousVersion != "v1" || s.Version != "v2" || s.Outcome != "ok" {
		t.Errorf("upgrade: %+v", s)
	}
	// A failed run records the phase and the error, and the engine logs
	// them at INFO with the outcome.
	if err := run("v2", "no-port"); err == nil {
		t.Fatal("a malformed --addr installed")
	}
	s = readSummary()
	if s.Outcome != "failed" || s.FailedPhase != "Preflight" || s.Error != "preflight failed" || s.Upgrade || s.PreviousVersion != "v2" {
		t.Errorf("failed run: %+v", s)
	}
	logs.Reset()
	if _, err := LogInstallSummary(logger, p.InstallSummary()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), `"outcome":"failed"`) || !strings.Contains(logs.String(), `"failed_phase":"Preflight"`) || !strings.Contains(logs.String(), `"err":"preflight failed"`) {
		t.Errorf("log line: %s", logs.String())
	}

	// A marker that is not JSON is reported and left in place.
	if err := os.WriteFile(p.InstallSummary(), []byte("{"), 0o640); err != nil {
		t.Fatal(err)
	}
	if found, err := LogInstallSummary(logger, p.InstallSummary()); !found || err == nil {
		t.Errorf("a broken marker: found %v, %v", found, err)
	}
	if _, err := os.Stat(p.InstallSummary()); err != nil {
		t.Error("a broken marker was removed")
	}
}
