// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// ---- KV store lookups (docs/LOOKUPS.md, "KV store lookups") -------------------

const (
	// KindKV is a lookup whose rows have a key and are written one at a
	// time; KeyField is the field that holds the key.
	KindKV   = "kv"
	KeyField = "_key"
)

// Errors of the row API.
var (
	ErrNoRow     = errors.New("no row with that key")
	ErrKeyExists = errors.New("a row with that key exists")
	ErrNotKV     = errors.New("the lookup is not a KV store lookup")
)

// NewKey is a fresh row key: 24 hexadecimal characters.
func NewKey() string {
	var b [12]byte
	rand.Read(b[:]) // cannot fail: crypto/rand reads the OS source
	return hex.EncodeToString(b[:])
}

// EnsureKeys makes a table a KV lookup's: a _key field first, a key for
// every row that has none, and no key twice.
func (t *Table) EnsureKeys() error {
	col := t.Col(KeyField)
	if col < 0 {
		t.Fields = append([]string{KeyField}, t.Fields...)
		for i, r := range t.Rows {
			t.Rows[i] = append([]string{""}, r...)
		}
		col = 0
	}
	seen := map[string]bool{}
	for _, r := range t.Rows {
		k := strings.TrimSpace(r[col])
		if k == "" {
			continue
		}
		if seen[k] {
			return invalid("the key %s is on two rows", k)
		}
		seen[k] = true
	}
	for _, r := range t.Rows {
		if strings.TrimSpace(r[col]) == "" {
			k := NewKey()
			for seen[k] {
				k = NewKey()
			}
			r[col], seen[k] = k, true
		}
	}
	return nil
}

// Row is one row as field -> value.
func (t *Table) Row(i int) map[string]string {
	out := make(map[string]string, len(t.Fields))
	for j, f := range t.Fields {
		out[f] = t.Rows[i][j]
	}
	return out
}

// find is the row with the key, or -1.
func (t *Table) find(key string) int {
	col := t.Col(KeyField)
	for i, r := range t.Rows {
		if r[col] == key {
			return i
		}
	}
	return -1
}

// CreateKV makes an empty KV store lookup with the fields given (_key is
// added first).
func (s *Store) CreateKV(name string, fields []string, description, by string) (Meta, error) {
	if len(fields) == 0 {
		return Meta{}, invalid("a KV store lookup needs at least one field besides _key")
	}
	seen := map[string]bool{KeyField: true}
	t := &Table{Name: name, Fields: []string{KeyField}}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if !fieldRe.MatchString(f) {
			return Meta{}, invalid("%q is not a field name", f)
		}
		if seen[f] {
			continue
		}
		seen[f] = true
		t.Fields = append(t.Fields, f)
	}
	if len(t.Fields) > MaxFields {
		return Meta{}, invalid("a lookup has at most %d fields", MaxFields)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.get(name); err == nil {
		return Meta{}, invalid("a lookup named %s exists", name)
	}
	return s.put(t, description, by, KindKV)
}

// KVRow is the row with the key.
func (s *Store) KVRow(name, key string) (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, _, err := s.readKV(name)
	if err != nil {
		return nil, err
	}
	i := t.find(key)
	if i < 0 {
		return nil, ErrNoRow
	}
	return t.Row(i), nil
}

// How KVWrite treats a row.
const (
	KVInsert  = "insert"  // a new row; the key given or a new one, refused when it exists
	KVReplace = "replace" // the row with the key becomes the values (made when missing)
	KVMerge   = "merge"   // the values given change the row with the key, which must exist
)

// KVWrite writes one row of a KV store lookup and returns the lookup, the
// row's key and whether the row is new. A field the lookup does not have
// is added to it.
func (s *Store) KVWrite(name, key, mode string, values map[string]string, by string) (Meta, string, bool, error) {
	key = strings.TrimSpace(key)
	if v, ok := values[KeyField]; ok {
		if key == "" {
			key = strings.TrimSpace(v)
		} else if strings.TrimSpace(v) != key {
			return Meta{}, "", false, invalid("the row's _key (%s) is not the key in the path (%s)", v, key)
		}
		delete(values, KeyField)
	}
	if key != "" && (len(key) > 200 || strings.ContainsAny(key, "\r\n")) {
		return Meta{}, "", false, invalid("a key is at most 200 characters, on one line")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t, m, err := s.readKV(name)
	if err != nil {
		return Meta{}, "", false, err
	}
	for f := range values {
		if t.Col(f) >= 0 {
			continue
		}
		if !fieldRe.MatchString(f) {
			return Meta{}, "", false, invalid("%q is not a field name", f)
		}
		if len(t.Fields) == MaxFields {
			return Meta{}, "", false, invalid("a lookup has at most %d fields", MaxFields)
		}
		t.Fields = append(t.Fields, f)
		for i := range t.Rows {
			t.Rows[i] = append(t.Rows[i], "")
		}
	}
	i := -1
	if key != "" {
		i = t.find(key)
	}
	created := false
	switch mode {
	case KVInsert:
		if i >= 0 {
			return Meta{}, "", false, ErrKeyExists
		}
		if key == "" {
			key = NewKey()
		}
	case KVReplace:
		if key == "" {
			return Meta{}, "", false, invalid("replacing a row needs its key")
		}
	case KVMerge:
		if i < 0 {
			return Meta{}, "", false, ErrNoRow
		}
	default:
		return Meta{}, "", false, fmt.Errorf("unknown row write %q", mode)
	}
	if i < 0 {
		if len(t.Rows) >= MaxRows {
			return Meta{}, "", false, invalid("the lookup has %d rows, the most", MaxRows)
		}
		t.Rows = append(t.Rows, make([]string, len(t.Fields)))
		i, created = len(t.Rows)-1, true
		t.Rows[i][t.Col(KeyField)] = key
	}
	row := t.Rows[i]
	for j, f := range t.Fields {
		if f == KeyField {
			continue
		}
		v, given := values[f]
		switch {
		case given:
			row[j] = v
		case mode == KVReplace:
			row[j] = ""
		}
	}
	nm, err := s.put(t, m.Description, by, KindKV)
	return nm, key, created, err
}

// KVDelete removes the row with the key.
func (s *Store) KVDelete(name, key, by string) (Meta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, m, err := s.readKV(name)
	if err != nil {
		return Meta{}, err
	}
	i := t.find(key)
	if i < 0 {
		return Meta{}, ErrNoRow
	}
	t.Rows = append(t.Rows[:i], t.Rows[i+1:]...)
	return s.put(t, m.Description, by, KindKV)
}

// readKV loads a KV store lookup under the lock.
func (s *Store) readKV(name string) (*Table, Meta, error) {
	m, err := s.get(name)
	if err != nil {
		return nil, Meta{}, err
	}
	if m.Kind != KindKV {
		return nil, Meta{}, ErrNotKV
	}
	data, _, err := s.st.Read(csvDoc(name))
	if err != nil {
		return nil, Meta{}, fmt.Errorf("lookup %s: %w", name, err)
	}
	t, err := Parse(name, bytes.NewReader(data))
	if err != nil {
		return nil, Meta{}, err
	}
	t.Def = m.Definition
	return t, m, nil
}
