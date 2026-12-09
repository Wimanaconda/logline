// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package lookup holds the lookup tables: CSV files under the data
// directory that searches enrich events from (docs/LOOKUPS.md). Each
// table is also a ClickHouse table, so `lookup` pushes down as a join;
// sync.go keeps the two the same.
package lookup

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Dir is the directory under the data directory that holds the CSV
	// files; MetaFile the list beside it.
	Dir      = "lookups"
	MetaFile = "lookups.json"
	// Limits: a lookup is read whole into memory by an in-process lookup
	// and sent whole to ClickHouse.
	MaxBytes       = 50 << 20
	MaxRows        = 500000
	MaxFields      = 100
	MaxDescription = 2000
	// TablePrefix is what the ClickHouse table of a lookup is called.
	TablePrefix = "lookup_"
)

var (
	nameRe  = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]{0,62}$`)
	fieldRe = regexp.MustCompile(`^[^\s"',|=\[\]()]{1,200}$`)
)

// Errors.
var (
	ErrNotFound = errors.New("no such lookup")
)

// ValidationError is a lookup the store refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// Meta describes one lookup as the list shows it.
type Meta struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Fields      []string  `json:"fields"`
	Rows        int       `json:"rows"`
	Bytes       int       `json:"bytes"`
	Hash        string    `json:"hash"` // sha256 of the CSV, what the ClickHouse table carries as its comment
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
	// WrittenFrom are the indexes the search that last wrote the lookup
	// with outputlookup could read (#412): every account that can search
	// reads a lookup, so the page says where its rows came from. An
	// upload or an edit clears it.
	WrittenFrom []string `json:"written_from,omitempty"`
	// Definition is how `lookup` matches the table (definition.go); nil
	// for the plain lookup.
	Definition *Definition `json:"definition,omitempty"`
	// Kind is "" for a lookup written whole (a CSV), KindKV for a KV
	// store lookup, whose rows have keys and are written one at a time,
	// KindURL for one fetched from a URL (Source).
	Kind   string  `json:"kind,omitempty"`
	Source *Source `json:"source,omitempty"`
}

// TableName is the ClickHouse table a lookup is kept in, unqualified.
func TableName(name string) string { return TablePrefix + name }

// Table is a lookup's contents: a header and rows of strings, as a CSV
// holds them.
type Table struct {
	Name   string
	Fields []string
	Rows   [][]string
	// Def is the lookup's definition when the table came from a store
	// (or a test's definition file); nil for the plain lookup.
	Def *Definition
}

// CleanName takes a lookup name as typed, with or without .csv, and
// checks it.
func CleanName(name string) (string, error) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".csv"))
	if !nameRe.MatchString(name) {
		return "", invalid("a lookup name is 1 to 63 of a-z, 0-9, _ and -, starting with a letter, digit or _ (%q)", name)
	}
	return name, nil
}

// Parse reads a CSV: the first row is the header, every other row has at
// most that many fields (short rows are padded, as Splunk reads them).
func Parse(name string, r io.Reader) (*Table, error) {
	name, err := CleanName(name)
	if err != nil {
		return nil, err
	}
	lr := &io.LimitedReader{R: r, N: MaxBytes + 1}
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBytes {
		return nil, invalid("the CSV is over %d MiB", MaxBytes>>20)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = false
	records, err := cr.ReadAll()
	if err != nil {
		return nil, invalid("not a CSV: %v", err)
	}
	if len(records) == 0 {
		return nil, invalid("the CSV is empty; the first line names the fields")
	}
	header := records[0]
	if len(header) > MaxFields {
		return nil, invalid("the CSV has %d fields; the most is %d", len(header), MaxFields)
	}
	seen := map[string]bool{}
	fields := make([]string, len(header))
	for i, h := range header {
		h = strings.TrimSpace(h)
		if !fieldRe.MatchString(h) {
			return nil, invalid("field %d of the header, %q, is not a field name", i+1, h)
		}
		if seen[h] {
			return nil, invalid("the header names %s twice", h)
		}
		seen[h] = true
		fields[i] = h
	}
	rows := make([][]string, 0, len(records)-1)
	for i, rec := range records[1:] {
		if len(rec) == 1 && rec[0] == "" {
			continue // a blank line
		}
		if len(rec) > len(fields) {
			return nil, invalid("line %d has %d values for %d fields", i+2, len(rec), len(fields))
		}
		row := make([]string, len(fields))
		copy(row, rec)
		rows = append(rows, row)
	}
	if len(rows) > MaxRows {
		return nil, invalid("the CSV has %d rows; the most is %d", len(rows), MaxRows)
	}
	return &Table{Name: name, Fields: fields, Rows: rows}, nil
}

// CSV renders the table, the header first.
func (t *Table) CSV() []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.UseCRLF = false
	w.Write(t.Fields) // cannot fail: a bytes.Buffer never errors
	for _, r := range t.Rows {
		w.Write(r) // cannot fail: a bytes.Buffer never errors
	}
	w.Flush()
	return buf.Bytes()
}

// Index returns, for the key fields named, the first row of each distinct
// key; keys are the values joined so the in-process lookup finds them.
func (t *Table) Index(keys []string) (map[string][]string, error) {
	idx := make([]int, len(keys))
	for i, k := range keys {
		pos := -1
		for j, f := range t.Fields {
			if f == k {
				pos = j
			}
		}
		if pos < 0 {
			return nil, fmt.Errorf("lookup %s has no field %s", t.Name, k)
		}
		idx[i] = pos
	}
	out := make(map[string][]string, len(t.Rows))
	for _, r := range t.Rows {
		parts := make([]string, len(idx))
		for i, p := range idx {
			parts[i] = r[p]
		}
		k := Key(parts)
		if _, dup := out[k]; !dup {
			out[k] = r
		}
	}
	return out, nil
}

// Key joins key values the way Index does.
func Key(parts []string) string { return strings.Join(parts, "\x00") }

// Col is the position of a field, or -1.
func (t *Table) Col(name string) int {
	for i, f := range t.Fields {
		if f == name {
			return i
		}
	}
	return -1
}

// Hash is the sha256 of the table as CSV, what Meta.Hash holds.
func (t *Table) Hash() string { return hashOf(t.CSV()) }

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Store keeps the lookups as documents: the list in lookups.json and
// each table as lookups/<name>.csv.
type Store struct {
	st  state.Store
	mu  sync.Mutex
	Now func() time.Time
	// Key seals what a URL lookup's source keeps secret (its header
	// value); nil keeps it in the clear.
	Key secrets.Key
}

// Open opens the store in the data directory dir: the files backend.
func Open(dir string) (*Store, error) {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil, err
	}
	return OpenStore(st)
}

// OpenStore is Open on the documents in st.
func OpenStore(st state.Store) (*Store, error) {
	s := &Store{st: st, Now: time.Now}
	if _, err := s.read(); err != nil {
		return nil, err
	}
	return s, nil
}

func csvDoc(n string) string { return Dir + "/" + n + ".csv" }

func (s *Store) read() ([]Meta, error) {
	var all []Meta
	if err := state.Get(s.st, MetaFile, &all); err != nil {
		return nil, fmt.Errorf("%s: %w", MetaFile, err)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	return all, nil
}

func (s *Store) write(all []Meta) error {
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	if all == nil {
		all = []Meta{}
	}
	return state.Put(s.st, MetaFile, all)
}

// List is every lookup, by name.
func (s *Store) List() ([]Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if all == nil {
		all = []Meta{}
	}
	return all, err
}

// Get is one lookup's description.
func (s *Store) Get(name string) (Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.get(name)
}

func (s *Store) get(name string) (Meta, error) {
	all, err := s.read()
	if err != nil {
		return Meta{}, err
	}
	for _, m := range all {
		if m.Name == name {
			return m, nil
		}
	}
	return Meta{}, ErrNotFound
}

// Read loads a lookup's contents.
func (s *Store) Read(name string) (*Table, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.get(name); err != nil {
		return nil, err
	}
	m, _ := s.get(name) // cannot fail: checked above, under the same lock
	data, _, err := s.st.Read(csvDoc(name))
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", name, err)
	}
	t, err := Parse(name, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	t.Def = m.Definition
	return t, nil
}

// Bytes is a lookup's CSV as stored, for a download.
func (s *Store) Bytes(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.get(name); err != nil {
		return nil, err
	}
	data, _, err := s.st.Read(csvDoc(name))
	return data, err
}

// Put creates or replaces a lookup from its contents. The description
// is kept when the new one is empty.
func (s *Store) Put(t *Table, description, by string) (Meta, error) {
	description = strings.TrimSpace(description)
	if len(description) > MaxDescription {
		return Meta{}, invalid("the description is over %d characters", MaxDescription)
	}
	return s.PutAs(t, description, by, "")
}

// PutAs is Put with the lookup's kind: "" keeps the kind it has (a
// plain CSV lookup when it is new), KindKV makes it a KV store lookup.
func (s *Store) PutAs(t *Table, description, by, kind string) (Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.put(t, description, by, kind)
}

// put is PutAs under the store's lock. A KV store lookup's rows get
// their keys (Table.EnsureKeys) first.
func (s *Store) put(t *Table, description, by, kind string) (Meta, error) {
	if kind == "" {
		if old, err := s.get(t.Name); err == nil {
			kind = old.Kind
		}
	}
	if kind == KindKV {
		if err := t.EnsureKeys(); err != nil {
			return Meta{}, err
		}
	}
	all, err := s.read()
	if err != nil {
		return Meta{}, err
	}
	data := t.CSV()
	now := s.Now().UTC().Truncate(time.Millisecond)
	m := Meta{Name: t.Name, Description: description, Fields: t.Fields, Rows: len(t.Rows), Bytes: len(data), Hash: hashOf(data), CreatedAt: now, UpdatedAt: now, UpdatedBy: by, Kind: kind}
	replaced := false
	for i, old := range all {
		if old.Name == t.Name {
			m.CreatedAt = old.CreatedAt
			if description == "" {
				m.Description = old.Description
			}
			m.Source = old.Source // a URL lookup's source stays
			// The definition stays, as long as the new fields have what
			// it names.
			if old.Definition != nil {
				def, err := old.Definition.Normalize(t.Fields)
				if err != nil {
					return Meta{}, invalid("the new contents do not fit the lookup's definition: %v", err)
				}
				m.Definition = def
			}
			all[i] = m
			replaced = true
		}
	}
	if !replaced {
		all = append(all, m)
	}
	if _, err := s.st.Write(csvDoc(t.Name), data, state.Any); err != nil {
		return Meta{}, err
	}
	if err := s.write(all); err != nil {
		return Meta{}, err
	}
	return m, nil
}

// Edit changes cells and rows of a lookup (Edit), refused with
// ErrChanged when the lookup's hash is no longer the one the edit was
// made against. It returns the new description and the table.
func (s *Store) Edit(name string, e Edit, by string) (Meta, *Table, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.get(name)
	if err != nil {
		return Meta{}, nil, err
	}
	if e.Hash != m.Hash {
		return Meta{}, nil, ErrChanged
	}
	data, _, err := s.st.Read(csvDoc(name))
	if err != nil {
		return Meta{}, nil, fmt.Errorf("lookup %s: %w", name, err)
	}
	t, err := Parse(name, bytes.NewReader(data))
	if err != nil {
		return Meta{}, nil, err
	}
	t.Def = m.Definition
	nt, err := t.Apply(e)
	if err != nil {
		return Meta{}, nil, err
	}
	nm, err := s.put(nt, "", by, "")
	return nm, nt, err
}

// ReplaceIf replaces a lookup's contents whole, as an upload does, only
// while its hash is still the one the caller read: ErrChanged when the
// lookup changed since, ErrNotFound when it is gone. The page's table
// editor saves with it when the columns change (Edit changes rows and
// cells only). The kind, description, source and definition stay, as
// they do for an upload.
func (s *Store) ReplaceIf(t *Table, hash, by string) (Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.get(t.Name)
	if err != nil {
		return Meta{}, err
	}
	if hash != m.Hash {
		return Meta{}, ErrChanged
	}
	return s.put(t, "", by, "")
}

// Describe changes the description alone.
func (s *Store) Describe(name, description, by string) (Meta, error) {
	description = strings.TrimSpace(description)
	if len(description) > MaxDescription {
		return Meta{}, invalid("the description is over %d characters", MaxDescription)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return Meta{}, err
	}
	for i := range all {
		if all[i].Name == name {
			all[i].Description = description
			all[i].UpdatedAt, all[i].UpdatedBy = s.Now().UTC().Truncate(time.Millisecond), by
			return all[i], s.write(all)
		}
	}
	return Meta{}, ErrNotFound
}

// SetWrittenFrom records the indexes of the search that just wrote the
// lookup with outputlookup.
func (s *Store) SetWrittenFrom(name string, indexes []string) (Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return Meta{}, err
	}
	for i := range all {
		if all[i].Name == name {
			all[i].WrittenFrom = append([]string{}, indexes...)
			return all[i], s.write(all)
		}
	}
	return Meta{}, ErrNotFound
}

// Define sets how `lookup` matches the table; nil or the zero definition
// makes it the plain lookup again.
func (s *Store) Define(name string, def *Definition, by string) (Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return Meta{}, err
	}
	for i := range all {
		if all[i].Name != name {
			continue
		}
		var norm *Definition
		if def != nil {
			if norm, err = def.Normalize(all[i].Fields); err != nil {
				return Meta{}, err
			}
		}
		all[i].Definition = norm
		all[i].UpdatedAt, all[i].UpdatedBy = s.Now().UTC().Truncate(time.Millisecond), by
		return all[i], s.write(all)
	}
	return Meta{}, ErrNotFound
}

// Delete removes a lookup and its file.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.read()
	if err != nil {
		return err
	}
	kept := all[:0]
	found := false
	for _, m := range all {
		if m.Name == name {
			found = true
			continue
		}
		kept = append(kept, m)
	}
	if !found {
		return ErrNotFound
	}
	if err := s.write(kept); err != nil {
		return err
	}
	return s.st.Remove(csvDoc(name))
}
