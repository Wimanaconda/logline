// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

// TestRehearsalTune: logline tune keeps the forced profile, applies
// another one asked for, writes the overrides on top, and an override
// cleared goes back to the derived value; the overrides take only the
// limit variables, as whole numbers (D135-1, 2).
func TestRehearsalTune(t *testing.T) {
	root := t.TempDir()
	out := io.MultiWriter(&bytes.Buffer{}, testWriter{t})
	inst := New(Options{Root: root, Yes: true, Names: []string{"logs.example.test"}, Out: out, Profile: "small"}, "0.1.0")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := inst.Paths()
	concurrency := func() string {
		t.Helper()
		env, err := ReadEnv(p.EngineEnv())
		if err != nil {
			t.Fatal(err)
		}
		return env["LOGLINE_SEARCH_CONCURRENCY"]
	}
	state := func() State {
		t.Helper()
		var st State
		if err := readJSON(p.State(), &st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if got := concurrency(); got != "3" || state().ForcedProfile != "small" {
		t.Fatalf("after install: concurrency %s, forced %q", got, state().ForcedProfile)
	}
	tune := func(profile string) {
		t.Helper()
		if err := RunTune(context.Background(), TuneOptions{Root: root, Profile: profile, Yes: true, Out: out}, "0.1.0"); err != nil {
			t.Fatalf("tune %q: %v", profile, err)
		}
	}
	// No profile keeps small, whatever the machine's RAM.
	tune("")
	if got := concurrency(); got != "3" || state().TunedAt.IsZero() {
		t.Errorf("tune keeping the profile: concurrency %s", got)
	}
	tune("medium")
	if got := concurrency(); got != "8" || state().ForcedProfile != "medium" {
		t.Errorf("tune --profile medium: concurrency %s, forced %q", got, state().ForcedProfile)
	}
	// An override on top, then cleared.
	if err := WriteLimitOverrides(p, map[string]string{"LOGLINE_SEARCH_CONCURRENCY": "5", "LOGLINE_SEARCH_PER_USER": "2"}); err != nil {
		t.Fatal(err)
	}
	tune("")
	if got := concurrency(); got != "5" {
		t.Errorf("with the override: concurrency %s", got)
	}
	users, err := os.ReadFile(p.ClickHouseUsers())
	if err != nil || !strings.Contains(string(users), "<max_memory_usage_for_user>") {
		t.Errorf("users.xml has no bound over all searches: %v", err)
	}
	if over, err := LimitOverrides(p); err != nil || over["LOGLINE_SEARCH_CONCURRENCY"] != "5" || over["LOGLINE_SEARCH_PER_USER"] != "2" || len(over) != 2 {
		t.Errorf("overrides read back: %v %v", over, err)
	}
	if err := WriteLimitOverrides(p, map[string]string{"LOGLINE_SEARCH_CONCURRENCY": ""}); err != nil {
		t.Fatal(err)
	}
	tune("")
	if got := concurrency(); got != "8" {
		t.Errorf("override cleared: concurrency %s", got)
	}
	for _, bad := range []map[string]string{{"LOGLINE_CH_PASSWORD": "x"}, {"LOGLINE_SEARCH_CONCURRENCY": "-1"}, {"LOGLINE_SEARCH_CONCURRENCY": "lots"}} {
		if err := WriteLimitOverrides(p, bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	tune("auto")
	if state().ForcedProfile != "" {
		t.Errorf("auto keeps a forced profile: %q", state().ForcedProfile)
	}
}
