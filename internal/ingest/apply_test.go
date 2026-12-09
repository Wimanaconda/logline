// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestApplyStagesBothFiles checks the sequence Apply follows without a
// Vector: both files are staged, validation sees the staged secrets, a
// refusal leaves the live files untouched and no staged copy behind, and
// success swaps both in.
func TestApplyStagesBothFiles(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "vector")
	opts := ApplyOptions{RenderOptions: RenderOptions{ConfigDir: "/etc/vector"}, Password: "pw", OutDir: out}
	if err := s.AddInput(Input{ID: "syslog", Type: InputSyslog, Enabled: true, Port: 5514, Sourcetype: "syslog"}); err != nil {
		t.Fatal(err)
	}
	// The first apply, validated, writes both files.
	opts.Validate = func(_ context.Context, staged string) error { return nil }
	if _, cfg, err := Apply(context.Background(), s, opts); err != nil || cfg != filepath.Join(out, "vector.yaml") {
		t.Fatalf("first apply: %v, %q", err, cfg)
	}
	before, err := os.ReadFile(filepath.Join(out, SecretsFileName))
	if err != nil || strings.Contains(string(before), "hec_") {
		t.Fatalf("secrets after the first apply: %v %s", err, before)
	}
	cfgBefore, _ := os.ReadFile(filepath.Join(out, "vector.yaml"))

	// A new HEC input brings a new secret. Validation must find it in
	// the staged secrets file, named by the staged config, while the live
	// files still hold the previous apply.
	token := NewToken()
	if err := s.AddInput(Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Token: token}); err != nil {
		t.Fatal(err)
	}
	seen := 0
	opts.Validate = func(_ context.Context, staged string) error {
		seen++
		if staged != filepath.Join(out, stagedConfigName) {
			t.Errorf("validate got %q", staged)
		}
		yaml, err := os.ReadFile(staged)
		if err != nil || !strings.Contains(string(yaml), "/etc/vector/"+stagedSecretsName) || !strings.Contains(string(yaml), "SECRET[logline.hec_hec_default]") {
			t.Errorf("staged config: %v\n%s", err, yaml)
		}
		secrets, err := os.ReadFile(filepath.Join(out, stagedSecretsName))
		if err != nil || !strings.Contains(string(secrets), token) {
			t.Errorf("staged secrets: %v\n%s", err, secrets)
		}
		if live, _ := os.ReadFile(filepath.Join(out, SecretsFileName)); string(live) != string(before) {
			t.Error("the live secrets changed before validation passed")
		}
		if live, _ := os.ReadFile(filepath.Join(out, "vector.yaml")); string(live) != string(cfgBefore) {
			t.Error("the live config changed before validation passed")
		}
		return errors.New("sources.in_hec: refused")
	}
	if _, _, err := Apply(context.Background(), s, opts); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("refused apply: %v", err)
	}
	if seen != 1 {
		t.Fatalf("validate ran %d times", seen)
	}
	if live, _ := os.ReadFile(filepath.Join(out, SecretsFileName)); string(live) != string(before) {
		t.Error("a refused apply rewrote secrets.json")
	}
	if live, _ := os.ReadFile(filepath.Join(out, "vector.yaml")); string(live) != string(cfgBefore) {
		t.Error("a refused apply rewrote vector.yaml")
	}
	for _, name := range []string{stagedConfigName, stagedSecretsName} {
		if _, err := os.Stat(filepath.Join(out, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind: %v", name, err)
		}
	}

	// Accepted: both files change, the live config names the live
	// secrets file, and nothing staged remains.
	opts.Validate = func(_ context.Context, staged string) error { return nil }
	if _, _, err := Apply(context.Background(), s, opts); err != nil {
		t.Fatal(err)
	}
	secrets, _ := os.ReadFile(filepath.Join(out, SecretsFileName))
	yaml, _ := os.ReadFile(filepath.Join(out, "vector.yaml"))
	if !strings.Contains(string(secrets), token) {
		t.Errorf("secrets.json lacks the new token:\n%s", secrets)
	}
	if !strings.Contains(string(yaml), "/etc/vector/"+SecretsFileName) || strings.Contains(string(yaml), stagedSecretsName) {
		t.Errorf("vector.yaml names the wrong secrets file:\n%s", yaml)
	}
	for _, name := range []string{stagedConfigName, stagedSecretsName} {
		if _, err := os.Stat(filepath.Join(out, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left behind: %v", name, err)
		}
	}
}

// TestApplyOneAtATime runs several applies at once: the staged paths are
// shared, so validations must not overlap, and each must still find its
// staged files in place.
func TestApplyOneAtATime(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddInput(Input{ID: "syslog", Type: InputSyslog, Enabled: true, Port: 5514, Sourcetype: "syslog"}); err != nil {
		t.Fatal(err)
	}
	var inFlight, overlaps atomic.Int32
	opts := ApplyOptions{RenderOptions: RenderOptions{ConfigDir: "/etc/vector"}, Password: "pw", OutDir: filepath.Join(dir, "vector"),
		Validate: func(_ context.Context, staged string) error {
			if inFlight.Add(1) > 1 {
				overlaps.Add(1)
			}
			defer inFlight.Add(-1)
			time.Sleep(20 * time.Millisecond)
			if _, err := os.Stat(staged); err != nil {
				return err
			}
			_, err := os.Stat(filepath.Join(filepath.Dir(staged), stagedSecretsName))
			return err
		}}
	const n = 4
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			_, _, err := Apply(context.Background(), s, opts)
			errs <- err
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if overlaps.Load() != 0 {
		t.Errorf("%d validations overlapped", overlaps.Load())
	}
}
