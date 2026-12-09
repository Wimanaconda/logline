// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package detections

import (
	"errors"
	"testing"

	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// A built-in detection is put on the page off, runs as its own saved
// search with its own defaults, cannot run while its query has
// problems, is never taken by an import of the same title, and is not
// deleted.
func TestBuiltinDetection(t *testing.T) {
	ready := false
	RegisterBuiltin(Builtin{ID: "test-builtin", Kind: "test", Title: "Shadow file read", Level: "high", SearchID: "test-match", Every: 5, ThrottleFields: []string{"ioc_value"},
		Query: func(d Detection) (string, []string) {
			if !ready {
				return "index=* | ioc only=true src", []string{"no indicators yet"}
			}
			return "index=* | ioc only=true src", nil
		}})
	defer func() { builtinMu.Lock(); delete(builtins, "test-builtin"); builtinMu.Unlock() }()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sv, err := saved.OpenStore(st, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := Open(st, sv)
	if err := s.EnsureBuiltins("system"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureBuiltins("system"); err != nil {
		t.Fatal(err)
	}
	d, err := s.Get("test-builtin")
	if err != nil || d.Enabled || d.Kind != "test" || !d.IsBuiltin() {
		t.Fatalf("seeded: %v %+v", err, d)
	}
	if e := d.Effective(); e.Every != 5 || e.ThrottleFields[0] != "ioc_value" {
		t.Fatalf("defaults: %+v", e)
	}
	on := true
	var re *RefusedError
	if _, err := s.Update(d.ID, Change{Enabled: &on}, "ann"); !errors.As(err, &re) {
		t.Fatalf("enabled with problems: %v", err)
	}
	ready = true
	if _, err := s.Update(d.ID, Change{Enabled: &on}, "ann"); err != nil {
		t.Fatal(err)
	}
	got, err := sv.Get("test-match")
	if err != nil || got.Query != "index=* | ioc only=true src" || got.Detection != "test-builtin" || got.Tags[0] != "test" || got.Schedule.Cron != "*/5 * * * *" {
		t.Fatalf("its saved search: %v %+v", err, got)
	}
	// An imported rule of the same title is a rule of its own.
	res, err := s.Import([]Rule{{YAML: rule}}, "ann", "")
	if err != nil || res[0].Action != "created" || res[0].ID == "test-builtin" {
		t.Fatalf("import beside the built-in: %v %+v", err, res)
	}
	yaml := rule
	if _, err := s.Update("test-builtin", Change{YAML: &yaml}, "ann"); err == nil {
		t.Fatal("a built-in took a rule's text")
	}
	if err := s.Delete("test-builtin"); err == nil {
		t.Fatal("a built-in was deleted")
	}
	// What its search is made from changed: with problems again, it is
	// turned off.
	ready = false
	if err := s.ResyncOne("test-builtin", "system"); !errors.As(err, &re) {
		t.Fatalf("resync with problems: %v", err)
	}
	if d, _ := s.Get("test-builtin"); d.Enabled {
		t.Fatal("still on")
	}
}
