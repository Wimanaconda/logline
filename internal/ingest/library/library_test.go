// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package library

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// The library loads, and every entry holds together without Vector: it
// validates, links its documentation, its regexes match its own samples,
// and every field it documents comes out of some sample (the Vector test
// checks the values).
func TestEntries(t *testing.T) {
	all := All()
	if len(all) < 15 {
		t.Fatalf("%d entries", len(all))
	}
	builtins := map[string]ingest.Sourcetype{}
	for _, st := range ingest.Builtins() {
		builtins[st.Name] = st
	}
	for _, e := range all {
		if err := e.Validate(); err != nil {
			t.Errorf("%s: %v", e.Name, err)
		}
		for _, d := range e.Docs {
			if !strings.HasPrefix(d, "https://") {
				t.Errorf("%s: doc link %q", e.Name, d)
			}
		}
		if e.Shipped {
			b := builtins[e.Name]
			if ingest.SourcetypeVRL(&b) != ingest.SourcetypeVRL(&e.Sourcetype) {
				t.Errorf("%s: differs from the built-in it describes", e.Name)
			}
		}
		if e.Decoder == "regex" && !e.SampleEvents {
			re := regexp.MustCompile(e.Regex)
			for i, s := range e.Samples {
				if !re.MatchString(s) {
					t.Errorf("%s: the regex does not match sample %d", e.Name, i+1)
				}
			}
		}
		produced := map[string]bool{}
		for _, x := range e.Expect {
			for f := range x.Fields {
				produced[f] = true
			}
		}
		for _, f := range e.Fields {
			if !produced[f] {
				t.Errorf("%s documents %s but no sample produces it", e.Name, f)
			}
		}
	}
}

// Samples are split into events the way Vector's file source would with
// the entry's multiline pattern: a line matching it starts an event and
// the rest continue the one before. A file not starting with a match is
// an error, and entries with a pattern hold at least one event of
// several lines, or the pattern is not tested.
func TestSplitEvents(t *testing.T) {
	start := regexp.MustCompile(`^\d{4}-`)
	got, err := SplitEvents(start, []string{"2026-11-05 a", "  at b", "  at c", "2026-11-05 d", "2026-11-05 e", "Caused by: f"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"2026-11-05 a\n  at b\n  at c", "2026-11-05 d", "2026-11-05 e\nCaused by: f"}
	if !slices.Equal(got, want) {
		t.Errorf("events = %q, want %q", got, want)
	}
	if _, err := SplitEvents(start, []string{"  at b", "2026-11-05 a"}); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("leading continuation: %v", err)
	}
	for _, e := range All() {
		multi := false
		for _, s := range e.Samples {
			if strings.Contains(s, "\n") {
				multi = true
			}
		}
		if (e.Multiline != "") != multi {
			t.Errorf("%s: multiline %q but a sample of several lines: %v", e.Name, e.Multiline, multi)
		}
	}
}

// The file-input entries whose fields come from the path have a sample
// path for pasted lines to run under; the others have none.
func TestSampleSource(t *testing.T) {
	for _, e := range All() {
		src := e.SampleSource()
		switch {
		case e.Input == ingest.InputFile && src == "":
			t.Errorf("%s reads files but has no sample path", e.Name)
		case e.Input != ingest.InputFile && src != "":
			t.Errorf("%s has a sample path %q but is not a file input", e.Name, src)
		}
	}
	if e, _ := Get("docker:json"); !strings.Contains(e.SampleSource(), "/containers/") {
		t.Errorf("docker:json sample path: %q", e.SampleSource())
	}
}

// The starter set of #31 is all there.
func TestStarterSet(t *testing.T) {
	for _, name := range []string{"nginx:access", "nginx:error", "apache:access", "apache:error", "syslog", "journald",
		"linux_secure", "docker:json", "kubernetes:container", "haproxy:http", "postgresql", "mysql:error",
		"windows:event:json", "aws:cloudtrail", "gcp:audit"} {
		if _, ok := Get(name); !ok {
			t.Errorf("%s is missing", name)
		}
	}
}

// memStore is a sourcetype store in memory, with the built-ins merged in
// as ingest.Store does.
type memStore struct{ custom []ingest.Sourcetype }

func (m *memStore) Sourcetypes() ([]ingest.Sourcetype, error) {
	out := ingest.Builtins()
	for _, c := range m.custom {
		out = slices.DeleteFunc(out, func(b ingest.Sourcetype) bool { return b.Name == c.Name })
		out = append(out, c)
	}
	return out, nil
}

func (m *memStore) SaveSourcetype(st ingest.Sourcetype) error {
	if err := st.Validate(); err != nil {
		return err
	}
	m.custom = slices.DeleteFunc(m.custom, func(c ingest.Sourcetype) bool { return c.Name == st.Name })
	m.custom = append(m.custom, st)
	return nil
}

func TestImport(t *testing.T) {
	s := &memStore{}
	st, err := Import(s, "postgresql", "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Library == nil || st.Library.Name != "postgresql" || st.Library.Version < 1 {
		t.Errorf("library reference: %+v", st.Library)
	}
	if _, err := Import(s, "postgresql", ""); !errors.Is(err, ErrImported) {
		t.Errorf("twice: %v", err)
	}
	if _, err := Import(s, "postgresql", "pg:prod"); err != nil {
		t.Errorf("under another name: %v", err)
	}
	// A built-in entry imports as a copy that overrides the built-in...
	if _, err := Import(s, "nginx:access", ""); err != nil {
		t.Errorf("built-in entry: %v", err)
	}
	// ...but no entry may take another built-in's name.
	if _, err := Import(s, "mysql:error", "syslog"); !errors.Is(err, ErrImported) {
		t.Errorf("onto another built-in: %v", err)
	}
	if _, err := Import(s, "nope", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}

func TestUpgradeAndKeep(t *testing.T) {
	s := &memStore{}
	st, err := Import(s, "mysql:error", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Pending(s, "mysql:error"); !errors.Is(err, ErrUpToDate) {
		t.Errorf("fresh import pending: %v", err)
	}
	if state := StateOf(st); state == nil || state.Update {
		t.Errorf("fresh state: %+v", state)
	}
	// Pretend the tenant imported an older version and changed it.
	st.Library.Version = 0
	st.Description = "our MySQL"
	if err := s.SaveSourcetype(st); err != nil {
		t.Fatal(err)
	}
	if state := StateOf(st); !state.Update || len(state.Changes) == 0 {
		t.Errorf("older state: %+v", state)
	}
	_, next, diff, err := Pending(s, "mysql:error")
	if err != nil || !Changed(diff) || next.Description == "our MySQL" {
		t.Fatalf("pending: %v %v", err, diff)
	}
	saw := false
	for _, l := range diff {
		if l.Op == "-" && strings.Contains(l.Text, "our MySQL") {
			saw = true
		}
	}
	if !saw {
		t.Errorf("the diff does not show the tenant's change: %v", diff)
	}
	kept, err := Upgrade(s, "mysql:error", true)
	if err != nil || kept.Description != "our MySQL" || kept.Library.Kept != next.Library.Version {
		t.Errorf("keep: %+v %v", kept, err)
	}
	if state := StateOf(kept); state.Update {
		t.Errorf("a kept version is offered again: %+v", state)
	}
	up, err := Upgrade(s, "mysql:error", false)
	if err != nil || up.Description == "our MySQL" || up.Library.Version != next.Library.Version {
		t.Errorf("upgrade: %+v %v", up, err)
	}
	if _, err := Upgrade(s, "syslog", false); err == nil {
		t.Error("a built-in upgraded")
	}
}

func TestDiff(t *testing.T) {
	a := ingest.Sourcetype{Name: "x", Decoder: "json", VRL: ".a = 1\n.b = 2"}
	b := a
	b.VRL = ".a = 1\n.b = 3"
	d := Diff(a, b)
	var changed []string
	for _, l := range d {
		if l.Op != " " {
			changed = append(changed, l.Op+l.Text)
		}
	}
	if len(changed) != 2 || !strings.Contains(changed[0], ".b = 2") || !strings.Contains(changed[1], ".b = 3") {
		t.Errorf("diff: %v", changed)
	}
	if Changed(Diff(a, a)) {
		t.Error("no change reported as one")
	}
}
