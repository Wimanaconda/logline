// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"fmt"
	"github.com/Wimanaconda/logline/internal/fsutil"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
	"os"
	"sort"
	"sync"
	"time"
)

// Store persists inputs and custom sourcetypes as JSON files in a data
// directory. It is deliberately simple; the design calls for SQLite once
// there are more object types to keep. Writes are read-modify-write of a
// whole file, so they take mu: two admins saving at once from the Inputs
// page must not lose one another's change. Reads need no lock, as every
// write is an atomic rename.
type Store struct {
	// Dir is the data directory when the store was opened from one, for
	// the Health and Settings pages; "" on another backend.
	Dir  string
	st   state.Store
	once sync.Once
	// Key, when set, encrypts the HEC token secrets in inputs.json as
	// they are written and decrypts them as they are read; Inputs
	// answers the clear secrets either way. Without a key the secrets
	// are stored in the clear, and a file holding encrypted ones is
	// refused.
	Key secrets.Key
	// mu serializes the read-modify-write of each file, so two writes
	// arriving together (two admins importing from the library, say) do
	// not each read the file without the other's change and lose one.
	mu sync.Mutex
}

// NewStore opens or creates the data directory: the files backend.
func NewStore(dir string) (*Store, error) {
	st, err := state.OpenFiles(dir)
	if err != nil {
		return nil, fmt.Errorf("creating data dir: %w", err)
	}
	s := NewStoreOn(st)
	s.Dir = dir
	return s, nil
}

// NewStoreOn opens the store on the documents in st.
func NewStoreOn(st state.Store) *Store { return &Store{st: st} }

// The documents.
const (
	inputsDoc      = "inputs.json"
	sourcetypesDoc = "sourcetypes.json"
)

// Inputs loads every configured input, sorted by id.
func (s *Store) Inputs() ([]Input, error) {
	var inputs []Input
	if err := s.readJSON(inputsDoc, &inputs); err != nil {
		return nil, err
	}
	for i := range inputs {
		inputs[i].normalizeTokens()
		if _, err := s.unsealTokens(&inputs[i]); err != nil {
			return nil, fmt.Errorf("inputs.json: %w", err)
		}
	}
	sort.Slice(inputs, func(i, j int) bool { return inputs[i].ID < inputs[j].ID })
	return inputs, nil
}

// unsealTokens decrypts an input's token secrets in place and says how
// many were stored in the clear.
func (s *Store) unsealTokens(in *Input) (inClear int, err error) {
	for k, v := range in.Secrets {
		if !secrets.IsSealed(v) {
			if v != "" {
				inClear++
			}
			continue
		}
		open, err := s.Key.Open(secrets.PurposeConnector, v)
		if err != nil {
			return 0, fmt.Errorf("input %s, secret %s: %w", in.ID, k, err)
		}
		in.Secrets[k] = open
	}
	for t := range in.Tokens {
		tok := &in.Tokens[t]
		if !secrets.IsSealed(tok.Secret) {
			if tok.Secret != "" {
				inClear++
			}
			continue
		}
		v, err := s.Key.Open(secrets.PurposeHECToken, tok.Secret)
		if err != nil {
			return 0, fmt.Errorf("input %s, token %s: %w", in.ID, tok.Name, err)
		}
		tok.Secret = v
	}
	return inClear, nil
}

// sealed is a copy of the inputs with every token secret encrypted (when
// there is a key), for writing; the callers' inputs stay clear.
func (s *Store) sealed(inputs []Input) ([]Input, error) {
	out := make([]Input, len(inputs))
	copy(out, inputs)
	for i := range out {
		// An input added with the single Token of the old form is written
		// in the named form, so the file never holds a clear token.
		out[i].normalizeTokens()
		if len(out[i].Secrets) > 0 {
			sealed := make(map[string]string, len(out[i].Secrets))
			for k, v := range out[i].Secrets {
				sv, err := s.Key.Seal(secrets.PurposeConnector, v)
				if err != nil {
					return nil, err
				}
				sealed[k] = sv
			}
			out[i].Secrets = sealed
		}
		if len(out[i].Tokens) == 0 {
			continue
		}
		toks := make([]HECToken, len(out[i].Tokens))
		copy(toks, out[i].Tokens)
		for t := range toks {
			v, err := s.Key.Seal(secrets.PurposeHECToken, toks[t].Secret)
			if err != nil {
				return nil, err
			}
			toks[t].Secret = v
		}
		out[i].Tokens = toks
	}
	return out, nil
}

// ResetTokens replaces every token of a HEC input with one new default
// token, for a master key that was lost: the stored secrets cannot be
// read any more, so the input gets a new one, which the caller shows
// once. The file is read without decrypting, and the other inputs are
// written back as they stand.
func (s *Store) ResetTokens(id string) (HECToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var raw []Input
	if err := s.readJSON(inputsDoc, &raw); err != nil {
		return HECToken{}, err
	}
	idx := -1
	for i := range raw {
		if raw[i].ID == id {
			idx = i
		}
	}
	if idx < 0 {
		return HECToken{}, fmt.Errorf("no input %s", id)
	}
	if raw[idx].Type != InputHEC {
		return HECToken{}, fmt.Errorf("input %s is not a HEC input", id)
	}
	tok := HECToken{Name: DefaultTokenName, Enabled: true, Secret: NewToken(), Created: time.Now().UTC().Truncate(time.Second)}
	raw[idx].Token, raw[idx].Tokens = "", []HECToken{tok}
	return tok, s.saveInputs(raw)
}

// EncryptSecrets rewrites inputs.json when it holds token secrets in the
// clear and the store has a key, and answers how many inputs it
// encrypted. The engine and the installer call it when they start, so a
// file from before the key arrived does not stay clear.
func (s *Store) EncryptSecrets() (int, error) {
	if s.Key == nil {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var raw []Input
	if err := s.readJSON(inputsDoc, &raw); err != nil {
		return 0, err
	}
	n := 0
	for i := range raw {
		raw[i].normalizeTokens()
		inClear, err := s.unsealTokens(&raw[i])
		if err != nil {
			return 0, fmt.Errorf("inputs.json: %w", err)
		}
		if inClear > 0 {
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	return n, s.saveInputs(raw)
}

// SaveInputs validates and writes the full input set.
func (s *Store) SaveInputs(inputs []Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveInputs(inputs)
}

// saveInputs is SaveInputs for a caller that holds mu.
func (s *Store) saveInputs(inputs []Input) error {
	if err := ValidateAll(inputs); err != nil {
		return err
	}
	sort.Slice(inputs, func(i, j int) bool { return inputs[i].ID < inputs[j].ID })
	out, err := s.sealed(inputs)
	if err != nil {
		return err
	}
	return s.writeJSON(inputsDoc, out) // HEC tokens live here, encrypted when there is a key
}

// Input finds one input by id.
func (s *Store) Input(id string) (*Input, error) {
	inputs, err := s.Inputs()
	if err != nil {
		return nil, err
	}
	for i := range inputs {
		if inputs[i].ID == id {
			return &inputs[i], nil
		}
	}
	return nil, fmt.Errorf("no input named %q", id)
}

// AddInput appends a new input after validating it against the others.
func (s *Store) AddInput(in Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inputs, err := s.Inputs()
	if err != nil {
		return err
	}
	for _, existing := range inputs {
		if existing.ID == in.ID {
			return fmt.Errorf("an input named %q already exists", in.ID)
		}
	}
	return s.saveInputs(append(inputs, in))
}

// UpdateInput replaces an input in place.
func (s *Store) UpdateInput(in Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inputs, err := s.Inputs()
	if err != nil {
		return err
	}
	for i := range inputs {
		if inputs[i].ID == in.ID {
			inputs[i] = in
			return s.saveInputs(inputs)
		}
	}
	return fmt.Errorf("no input named %q", in.ID)
}

// RemoveInput deletes an input.
func (s *Store) RemoveInput(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	inputs, err := s.Inputs()
	if err != nil {
		return err
	}
	kept := inputs[:0]
	found := false
	for _, in := range inputs {
		if in.ID == id {
			found = true
			continue
		}
		kept = append(kept, in)
	}
	if !found {
		return fmt.Errorf("no input named %q", id)
	}
	return s.saveInputs(kept)
}

// Sourcetypes returns built-in sourcetypes merged with custom ones. A custom
// definition with a built-in name replaces it.
func (s *Store) Sourcetypes() ([]Sourcetype, error) {
	var custom []Sourcetype
	if err := s.readJSON(sourcetypesDoc, &custom); err != nil {
		return nil, err
	}
	byName := map[string]Sourcetype{}
	for _, st := range Builtins() {
		byName[st.Name] = st
	}
	for _, st := range custom {
		byName[st.Name] = st
	}
	out := make([]Sourcetype, 0, len(byName))
	for _, st := range byName {
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Sourcetype finds one by name.
func (s *Store) Sourcetype(name string) (*Sourcetype, error) {
	sts, err := s.Sourcetypes()
	if err != nil {
		return nil, err
	}
	for i := range sts {
		if sts[i].Name == name {
			return &sts[i], nil
		}
	}
	return nil, fmt.Errorf("no sourcetype named %q", name)
}

// SaveSourcetype adds or replaces a custom sourcetype.
func (s *Store) SaveSourcetype(st Sourcetype) error {
	if err := st.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var custom []Sourcetype
	if err := s.readJSON(sourcetypesDoc, &custom); err != nil {
		return err
	}
	replaced := false
	for i := range custom {
		if custom[i].Name == st.Name {
			custom[i] = st
			replaced = true
		}
	}
	if !replaced {
		custom = append(custom, st)
	}
	sort.Slice(custom, func(i, j int) bool { return custom[i].Name < custom[j].Name })
	return s.writeJSON(sourcetypesDoc, custom)
}

// RemoveSourcetype deletes a custom sourcetype. Built-ins cannot be removed,
// only overridden.
func (s *Store) RemoveSourcetype(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var custom []Sourcetype
	if err := s.readJSON(sourcetypesDoc, &custom); err != nil {
		return err
	}
	kept := custom[:0]
	found := false
	for _, st := range custom {
		if st.Name == name {
			found = true
			continue
		}
		kept = append(kept, st)
	}
	if !found {
		return fmt.Errorf("no custom sourcetype named %q", name)
	}
	return s.writeJSON(sourcetypesDoc, kept)
}

// store is the state the documents live in: the one given, or the
// files backend on Dir for a Store built with Dir alone.
func (s *Store) store() state.Store {
	s.once.Do(func() {
		if s.st == nil {
			s.st, _ = state.OpenFiles(s.Dir) // best effort: a directory that cannot be made fails the first read instead
		}
	})
	return s.st
}

func (s *Store) readJSON(name string, v any) error {
	st := s.store()
	if st == nil {
		return fmt.Errorf("the data directory %s cannot be opened", s.Dir)
	}
	return state.Get(st, name, v)
}

// writeJSON replaces a document; the files backend writes it atomically
// (a temp file in the same directory, then rename) with inputs.json
// readable by the engine alone, since the HEC tokens live there.
func (s *Store) writeJSON(name string, v any) error {
	st := s.store()
	if st == nil {
		return fmt.Errorf("the data directory %s cannot be opened", s.Dir)
	}
	return state.Put(st, name, v)
}

// WriteAtomic writes a file so readers never see a partial write.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	return fsutil.WriteAtomic(path, data, mode)
}

// ReplaceInputs writes the whole input list, for a restore from the
// configuration history: every input validated against the others, the
// HEC token secrets sealed as AddInput seals them.
func (s *Store) ReplaceInputs(inputs []Input) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range inputs {
		inputs[i].normalizeTokens()
	}
	return s.saveInputs(inputs)
}

// ReplaceSourcetypes writes the whole list of custom sourcetypes, for a
// restore from the configuration history, each validated.
func (s *Store) ReplaceSourcetypes(custom []Sourcetype) error {
	seen := map[string]bool{}
	for i := range custom {
		if err := custom[i].Validate(); err != nil {
			return err
		}
		if seen[custom[i].Name] {
			return fmt.Errorf("sourcetype %q twice", custom[i].Name)
		}
		seen[custom[i].Name] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sort.Slice(custom, func(i, j int) bool { return custom[i].Name < custom[j].Name })
	return s.writeJSON(sourcetypesDoc, custom)
}
