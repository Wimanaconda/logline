// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package library is the sourcetype library: parsing recipes for common
// log formats that ship with the engine, each with sample events of our
// own, the fields it extracts, its CIM mapping, and a test that the
// samples parse through Vector. A tenant imports an entry as a copy of
// its own (ingest.Sourcetype.Library records which entry and version),
// changes it as it likes, and is offered the newer version when the
// library moves.
//
// The entries are written from the public documentation of each format,
// linked in the entry, and from our own samples; nothing is taken from
// another product's add-ons (CONTRIBUTING.md).
//
// An entry's samples.log holds one sample per line, except for an entry
// whose sourcetype has a multiline pattern: its lines are split into
// events the way Vector's file source does with that pattern (a line
// that matches it starts an event, every other line continues the one
// before it), so a stack trace is tested as one event. The first line
// must match. Blank lines are skipped either way.
package library

import (
	"bufio"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/Wimanaconda/logline/internal/ingest"
)

//go:embed entries
var files embed.FS

// Entry is one library sourcetype with what documents and tests it.
type Entry struct {
	ingest.Sourcetype
	// Version goes up by one whenever the definition changes.
	Version  int    `json:"version"`
	Title    string `json:"title"`
	Category string `json:"category"`
	// Docs are the public pages the entry was written from.
	Docs []string `json:"docs"`
	// Fields are the fields the entry extracts, as documentation; the
	// tests check every one appears in some sample's expected result.
	Fields []string `json:"fields"`
	// Changes says what each version changed, newest first.
	Changes []Change `json:"changes"`
	// Shipped marks an entry describing a sourcetype that already ships
	// built in (ingest.Builtins): the definition comes from there, the
	// entry adds the samples, the tests and the documentation, and
	// importing it makes a copy that overrides the built-in one.
	Shipped bool `json:"builtin,omitempty"`
	// Input is the input type the samples arrive through, for the input
	// stage of the test (default tcp). SampleEvents says each sample line
	// is a JSON object holding the event as that input delivers it
	// (journald's fields, say) rather than a line of text.
	Input        ingest.InputType `json:"input,omitempty"`
	SampleEvents bool             `json:"sample_events,omitempty"`
	// Samples are the sample events, one per line.
	Samples []string `json:"samples"`
	// Expect is what each sample must parse to; tests only.
	Expect []Expect `json:"-"`
	// Dir is the entry's directory under entries/; tests only.
	Dir string `json:"-"`
}

// Change is one version's note.
type Change struct {
	Version int    `json:"version"`
	Note    string `json:"note"`
}

// Expect is what one sample must parse to, written from a real run
// through Vector (`go test -tags integration -update`) and reviewed: the
// fields exactly, the event time, the host, and _raw when the entry
// changes it. Source is the event's source as the input would set it (a
// file path, say), for entries that read it; it is input, not output.
type Expect struct {
	Fields map[string]any `json:"fields"`
	Time   string         `json:"time,omitempty"`
	Host   string         `json:"host,omitempty"`
	Raw    string         `json:"raw,omitempty"`
	Source string         `json:"source,omitempty"`
}

var (
	loadOnce sync.Once
	entries  []Entry
	loadErr  error
)

// All returns every entry, by category and name. The entries are part
// of the binary, so an error is a bug the tests catch; All panics on it.
func All() []Entry {
	loadOnce.Do(func() { entries, loadErr = load(files) })
	if loadErr != nil {
		panic("sourcetype library: " + loadErr.Error())
	}
	out := make([]Entry, len(entries))
	copy(out, entries)
	return out
}

// Get returns one entry by name.
func Get(name string) (Entry, bool) {
	for _, e := range All() {
		if e.Name == name {
			return e, true
		}
	}
	return Entry{}, false
}

func load(fsys fs.FS) ([]Entry, error) {
	dirs, err := fs.ReadDir(fsys, "entries")
	if err != nil {
		return nil, err
	}
	builtins := map[string]ingest.Sourcetype{}
	for _, st := range ingest.Builtins() {
		builtins[st.Name] = st
	}
	var out []Entry
	seen := map[string]string{}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		dir := path.Join("entries", d.Name())
		e, err := loadEntry(fsys, dir, builtins)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		if other, dup := seen[e.Name]; dup {
			return nil, fmt.Errorf("%s and %s both define %s", other, dir, e.Name)
		}
		seen[e.Name] = dir
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func loadEntry(fsys fs.FS, dir string, builtins map[string]ingest.Sourcetype) (Entry, error) {
	var e Entry
	raw, err := fs.ReadFile(fsys, path.Join(dir, "entry.json"))
	if err != nil {
		return e, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return e, fmt.Errorf("entry.json: %w", err)
	}
	if vrl, err := fs.ReadFile(fsys, path.Join(dir, "parse.vrl")); err == nil {
		if e.VRL != "" {
			return e, errors.New("the VRL is in both entry.json and parse.vrl")
		}
		e.VRL = strings.TrimSpace(string(vrl))
	}
	if e.Shipped {
		b, ok := builtins[e.Name]
		if !ok {
			return e, fmt.Errorf("%s is marked built in but is not one", e.Name)
		}
		if e.Decoder != "" || e.Regex != "" || len(e.Extract) > 0 || e.VRL != "" || e.CIM != nil || e.Timestamp != nil {
			return e, errors.New("a built-in entry takes its definition from the built-in sourcetype; leave it out")
		}
		b.Builtin = false
		e.Sourcetype = b
	} else if _, clash := builtins[e.Name]; clash {
		return e, fmt.Errorf("%s is a built-in sourcetype; mark the entry builtin", e.Name)
	}
	if err := e.Sourcetype.Validate(); err != nil {
		return e, err
	}
	switch {
	case e.Version < 1:
		return e, errors.New("version must be 1 or more")
	case e.Title == "" || e.Category == "" || e.Description == "":
		return e, errors.New("title, category and description are required")
	case len(e.Docs) == 0:
		return e, errors.New("docs must link the public format documentation the entry was written from")
	case len(e.Changes) == 0 || e.Changes[0].Version != e.Version:
		return e, errors.New("changes must start with a note for the current version")
	}
	samples, err := fs.ReadFile(fsys, path.Join(dir, "samples.log"))
	if err != nil {
		return e, err
	}
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(string(samples)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if line := strings.TrimRight(sc.Text(), "\r"); strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return e, errors.New("samples.log has no samples")
	}
	if e.Multiline != "" {
		// Validate compiled it already.
		e.Samples, err = SplitEvents(regexp.MustCompile(e.Multiline), lines)
		if err != nil {
			return e, fmt.Errorf("samples.log: %w", err)
		}
	} else {
		e.Samples = lines
	}
	exp, err := fs.ReadFile(fsys, path.Join(dir, "expect.json"))
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(exp, &e.Expect); err != nil {
		return e, fmt.Errorf("expect.json: %w", err)
	}
	e.Dir = dir
	if len(e.Expect) != len(e.Samples) {
		return e, fmt.Errorf("%d samples but %d expectations", len(e.Samples), len(e.Expect))
	}
	return e, nil
}

// CheckEntry checks an entry that arrives written out, as an app carries
// one (internal/apps): what loading an entry's directory checks, with its
// samples already split. It may not stand for a built-in sourcetype.
func CheckEntry(e *Entry) error {
	if e.Shipped {
		return errors.New("an entry written out cannot be a built-in's")
	}
	for _, st := range ingest.Builtins() {
		if st.Name == e.Name {
			return fmt.Errorf("%s is a built-in sourcetype", e.Name)
		}
	}
	e.Sourcetype.Builtin = false
	e.Sourcetype.Library = nil
	if err := e.Sourcetype.Validate(); err != nil {
		return err
	}
	switch {
	case e.Version < 1:
		return errors.New("version must be 1 or more")
	case e.Title == "" || e.Category == "" || e.Description == "":
		return errors.New("title, category and description are required")
	case len(e.Docs) == 0:
		return errors.New("docs must link the public format documentation the entry was written from")
	case len(e.Changes) == 0 || e.Changes[0].Version != e.Version:
		return errors.New("changes must start with a note for the current version")
	case len(e.Samples) == 0:
		return errors.New("samples: at least one")
	}
	return nil
}

// SplitEvents groups lines into events the way Vector's file source does
// with a multiline start pattern: a line matching start begins an event
// and every other line is appended to the event before it, joined with
// newlines. The first line must match; a file whose first line does not
// is a mistake in a sample or in the pattern, and is an error.
func SplitEvents(start *regexp.Regexp, lines []string) ([]string, error) {
	var events []string
	for i, line := range lines {
		if start.MatchString(line) {
			events = append(events, line)
			continue
		}
		if len(events) == 0 {
			return nil, fmt.Errorf("line %d does not match the multiline pattern %q, and no line before it did", i+1, start)
		}
		events[len(events)-1] += "\n" + line
	}
	return events, nil
}

// Copy is the sourcetype a tenant gets on import: the entry's
// definition, tied to the entry and its version.
func (e Entry) Copy() ingest.Sourcetype {
	st := e.Sourcetype
	st.Builtin = false
	st.Library = &ingest.LibraryRef{Name: e.Name, Version: e.Version}
	st.Extract = append([]string(nil), st.Extract...)
	st.Numeric = append([]string(nil), st.Numeric...)
	return st
}

// ---- import and upgrade ------------------------------------------------------

// Errors the CLI and the API map to answers.
var (
	ErrNotFound   = errors.New("no such library entry")
	ErrImported   = errors.New("a sourcetype of that name already exists")
	ErrNotLibrary = errors.New("the sourcetype was not imported from the library")
	ErrUpToDate   = errors.New("the sourcetype is up to date with the library")
)

// Store is what import and upgrade need of the sourcetype store.
type Store interface {
	Sourcetypes() ([]ingest.Sourcetype, error)
	SaveSourcetype(ingest.Sourcetype) error
}

// Import copies an entry into the tenant's sourcetypes, under its own
// name or as. It refuses a name a custom sourcetype already has, and a
// built-in name other than the entry's own (which would silently replace
// a different built-in).
func Import(s Store, name, as string) (ingest.Sourcetype, error) {
	e, ok := Get(name)
	if !ok {
		return ingest.Sourcetype{}, ErrNotFound
	}
	st := e.Copy()
	if as != "" {
		st.Name = as
	}
	all, err := s.Sourcetypes()
	if err != nil {
		return ingest.Sourcetype{}, err
	}
	for _, x := range all {
		if x.Name != st.Name {
			continue
		}
		if !x.Builtin || !e.Shipped || st.Name != e.Name {
			return ingest.Sourcetype{}, fmt.Errorf("%w: %s", ErrImported, st.Name)
		}
	}
	if err := s.SaveSourcetype(st); err != nil {
		return ingest.Sourcetype{}, err
	}
	return st, nil
}

// State is where an imported sourcetype stands against the library.
type State struct {
	Entry string `json:"entry"`
	// Imported is the version the copy came from; Latest the library's.
	Imported int `json:"imported"`
	Latest   int `json:"latest"`
	// Update is set when a newer version is there and was not kept.
	Update bool `json:"update"`
	// Changes are the notes of the versions after Imported.
	Changes []Change `json:"changes,omitempty"`
	// Missing is set when the entry is no longer in the library.
	Missing bool `json:"missing,omitempty"`
}

// StateOf reports how an imported sourcetype stands; nil when it was not
// imported.
func StateOf(st ingest.Sourcetype) *State {
	if st.Library == nil {
		return nil
	}
	e, ok := Get(st.Library.Name)
	if !ok {
		return &State{Entry: st.Library.Name, Imported: st.Library.Version, Missing: true}
	}
	s := &State{Entry: e.Name, Imported: st.Library.Version, Latest: e.Version}
	s.Update = e.Version > st.Library.Version && e.Version > st.Library.Kept
	for _, c := range e.Changes {
		if c.Version > st.Library.Version {
			s.Changes = append(s.Changes, c)
		}
	}
	return s
}

func find(s Store, name string) (ingest.Sourcetype, error) {
	all, err := s.Sourcetypes()
	if err != nil {
		return ingest.Sourcetype{}, err
	}
	for _, x := range all {
		if x.Name == name && !x.Builtin {
			return x, nil
		}
	}
	return ingest.Sourcetype{}, fmt.Errorf("no custom sourcetype %s", name)
}

// Pending returns an imported sourcetype, the library's newer version of
// it (under the tenant's name) and the diff between them, for a review
// before Upgrade. It answers ErrUpToDate when there is nothing newer.
func Pending(s Store, name string) (have, next ingest.Sourcetype, diff []Line, err error) {
	have, err = find(s, name)
	if err != nil {
		return
	}
	if have.Library == nil {
		err = ErrNotLibrary
		return
	}
	e, ok := Get(have.Library.Name)
	if !ok {
		err = fmt.Errorf("%w: %s", ErrNotFound, have.Library.Name)
		return
	}
	if e.Version <= have.Library.Version {
		err = ErrUpToDate
		return
	}
	next = e.Copy()
	next.Name = have.Name
	diff = Diff(have, next)
	return
}

// Upgrade replaces an imported sourcetype with the library's newer
// version, dropping the tenant's changes to it (the diff from Pending
// shows them), or with keep records that version as declined and leaves
// the sourcetype as it is.
func Upgrade(s Store, name string, keep bool) (ingest.Sourcetype, error) {
	have, next, _, err := Pending(s, name)
	if err != nil {
		return ingest.Sourcetype{}, err
	}
	if keep {
		have.Library.Kept = next.Library.Version
		return have, s.SaveSourcetype(have)
	}
	return next, s.SaveSourcetype(next)
}

// ---- diff ---------------------------------------------------------------------

// Line is one line of a diff: Op is ' ' (both), '-' (only in the old)
// or '+' (only in the new).
type Line struct {
	Op   string `json:"op"`
	Text string `json:"text"`
}

// Diff compares two sourcetypes as their indented JSON, without the
// library reference, line by line.
func Diff(old, new ingest.Sourcetype) []Line {
	return diffLines(lines(old), lines(new))
}

func lines(st ingest.Sourcetype) []string {
	st.Library = nil
	b, _ := json.MarshalIndent(st, "", "  ") // cannot fail: Sourcetype is plain data
	out := strings.Split(string(b), "\n")
	// The VRL is one JSON string; show it a line at a time.
	var expanded []string
	for _, l := range out {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, `"vrl": `) {
			var v string
			if json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(trimmed, `"vrl": `), ",")), &v) == nil {
				expanded = append(expanded, `  "vrl":`)
				for _, vl := range strings.Split(v, "\n") {
					expanded = append(expanded, "    | "+vl)
				}
				continue
			}
		}
		expanded = append(expanded, l)
	}
	return expanded
}

// diffLines is a longest-common-subsequence diff; sourcetypes are a few
// dozen lines, so the quadratic table is fine.
func diffLines(a, b []string) []Line {
	n, m := len(a), len(b)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []Line
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			out = append(out, Line{" ", a[i]})
			i, j = i+1, j+1
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, Line{"-", a[i]})
			i++
		default:
			out = append(out, Line{"+", b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, Line{"-", a[i]})
	}
	for ; j < m; j++ {
		out = append(out, Line{"+", b[j]})
	}
	return out
}

// Changed reports whether a diff has any change.
func Changed(d []Line) bool {
	for _, l := range d {
		if l.Op != " " {
			return true
		}
	}
	return false
}
