// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package history keeps each account's search history: the searches
// they ran from the search page, newest first, so that one click runs
// one again. One JSON file per account under history/ in the data
// directory, like the dashboards and the users; an entry is a query
// with its range, and running the same query over the same range
// again moves its entry to the top rather than adding another.
package history

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/Wimanaconda/logline/internal/state"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Keep is how many entries an account's history holds; the oldest
// fall off the end.
const Keep = 200

// ErrNotFound is returned for an entry id the account's history lacks.
var ErrNotFound = errors.New("no such history entry")

// Entry is one search as the account last ran it.
type Entry struct {
	ID       string    `json:"id"`
	Query    string    `json:"query"`
	Earliest string    `json:"earliest"`
	Latest   string    `json:"latest"`
	RanAt    time.Time `json:"ran_at"`
	// Runs counts how often the same query ran over the same range.
	Runs int `json:"runs"`
	// What the last run returned.
	Count     int     `json:"count"`
	Events    bool    `json:"events"`
	Limited   bool    `json:"limited"`
	ElapsedMS float64 `json:"elapsed_ms"`
}

// Store is the history: one document per account under history/.
type Store struct {
	st  state.Store
	dir string // history/ under the data directory when opened from one, for tests
	mu  sync.Mutex
	// Now is the clock, replaceable in tests.
	Now func() time.Time
}

// Open opens or creates history/ under the data directory: the files
// backend.
func Open(dataDir string) (*Store, error) {
	st, err := state.OpenFiles(dataDir)
	if err != nil {
		return nil, fmt.Errorf("creating history dir: %w", err)
	}
	s := OpenStore(st)
	s.dir = filepath.Join(dataDir, prefix)
	return s, nil
}

// OpenStore opens the store on the documents in st.
func OpenStore(st state.Store) *Store { return &Store{st: st, Now: time.Now} }

// prefix is the documents' directory.
const prefix = "history"

// path is the account's document. Account names are letters, digits and
// ._- (auth validates them), so they are safe names; anything else is
// refused rather than resolved.
func (s *Store) path(user string) (string, error) {
	if user == "" || user == "." || user == ".." || strings.ContainsAny(user, `/\`) {
		return "", fmt.Errorf("bad account name %q", user)
	}
	return prefix + "/" + user + ".json", nil
}

func (s *Store) load(user string) ([]Entry, error) {
	p, err := s.path(user)
	if err != nil {
		return nil, err
	}
	var all []Entry
	if err := state.Get(s.st, p, &all); err != nil {
		return nil, err
	}
	return all, nil
}

func (s *Store) save(user string, all []Entry) error {
	p, err := s.path(user)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return s.st.Remove(p)
	}
	return state.Put(s.st, p, all)
}

// List returns the account's history, newest first.
func (s *Store) List(user string) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load(user)
	if err != nil {
		return nil, err
	}
	if all == nil {
		all = []Entry{}
	}
	return all, nil
}

// Record puts a search at the top of the account's history: a new
// entry, or the existing one for the same query and range with its
// runs counted up and the result figures replaced.
func (s *Store) Record(user string, e Entry) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load(user)
	if err != nil {
		return Entry{}, err
	}
	e.Query = strings.TrimSpace(e.Query)
	e.RanAt = s.Now().UTC()
	e.Runs = 1
	for i, old := range all {
		if old.Query == e.Query && old.Earliest == e.Earliest && old.Latest == e.Latest {
			e.ID = old.ID
			e.Runs = old.Runs + 1
			all = append(all[:i], all[i+1:]...)
			break
		}
	}
	if e.ID == "" {
		e.ID = newID()
	}
	all = append([]Entry{e}, all...)
	if len(all) > Keep {
		all = all[:Keep]
	}
	return e, s.save(user, all)
}

// Delete removes one entry.
func (s *Store) Delete(user, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load(user)
	if err != nil {
		return err
	}
	for i, e := range all {
		if e.ID == id {
			return s.save(user, append(all[:i], all[i+1:]...))
		}
	}
	return ErrNotFound
}

// Clear empties the account's history.
func (s *Store) Clear(user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save(user, nil)
}

func newID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
