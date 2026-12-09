// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// Identity is what enrollment gave the agent; identity.json, mode 0600.
type Identity struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
	Name   string `json:"name"`
}

// State is the agent's directory: identity.json, positions.json (what the
// engine has acknowledged, per input and source), config.json (the last
// configuration the engine sent) and status.json (the last status, for
// `logline-agent status`).
type State struct {
	Dir string

	mu        sync.Mutex
	positions map[string]map[string]json.RawMessage // input -> source -> position
	dirty     bool
	lastSave  time.Time
}

// OpenState makes the directory (0700) and reads the positions.
func OpenState(dir string) (*State, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &State{Dir: dir, positions: map[string]map[string]json.RawMessage{}}
	b, err := os.ReadFile(filepath.Join(dir, "positions.json")) // #nosec G304 -- a fixed name in the agent's own state directory
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &s.positions); err != nil {
			// A position file that does not read is set aside, not fatal:
			// the inputs start as for the first time, and the operator
			// sees why in the log.
			os.Rename(filepath.Join(dir, "positions.json"), filepath.Join(dir, "positions.json.bad")) // best effort: kept for a look
			s.positions = map[string]map[string]json.RawMessage{}
			return s, fmt.Errorf("positions.json did not read and was set aside: %w", err)
		}
	}
	return s, nil
}

// writeFile writes a file atomically: a temporary file beside it, synced,
// then renamed over it.
func writeFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // best effort: gone after the rename
	if err := tmp.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		// Windows ignores the mode bits; elsewhere a failure matters.
		if !isWindows() {
			tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (s *State) readJSON(name string, v any) (bool, error) {
	b, err := os.ReadFile(filepath.Join(s.Dir, name)) // #nosec G304 -- a fixed name in the agent's own state directory
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal(b, v)
}

func (s *State) writeJSON(name string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(s.Dir, name), append(b, '\n'), mode)
}

// Identity reads identity.json; nil when the agent has not enrolled.
func (s *State) Identity() (*Identity, error) {
	var id Identity
	ok, err := s.readJSON("identity.json", &id)
	if err != nil || !ok {
		return nil, err
	}
	if id.ID == "" || id.Secret == "" {
		return nil, errors.New("identity.json has no id or secret")
	}
	return &id, nil
}

// SaveIdentity writes identity.json, readable by the agent alone.
func (s *State) SaveIdentity(id *Identity) error { return s.writeJSON("identity.json", id, 0o600) }

// Config reads the last configuration the engine sent; nil when none.
func (s *State) Config() (*agent.Config, error) {
	var c agent.Config
	ok, err := s.readJSON("config.json", &c)
	if err != nil || !ok {
		return nil, err
	}
	return &c, nil
}

// SaveConfig keeps the configuration for the next start.
func (s *State) SaveConfig(c *agent.Config) error { return s.writeJSON("config.json", c, 0o600) }

// SaveStatus writes status.json for `logline-agent status`, with the
// proxy in use for `logline-agent proxy show`.
func (s *State) SaveStatus(st *agent.Status, proxy agent.ProxyReport) error {
	return s.writeJSON("status.json", statusFile{Status: st, Proxy: proxy}, 0o644)
}

// statusFile is status.json: the status and the proxy report beside it.
type statusFile struct {
	*agent.Status
	Proxy agent.ProxyReport `json:"proxy,omitzero"`
}

// Position is an input's acknowledged position for one of its sources; ok
// false when there is none.
func (s *State) Position(input, source string, v any) bool {
	s.mu.Lock()
	raw, ok := s.positions[input][source]
	s.mu.Unlock()
	if !ok {
		return false
	}
	return json.Unmarshal(raw, v) == nil
}

// Positions are every position an input has, by source.
func (s *State) Positions(input string) map[string]json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]json.RawMessage, len(s.positions[input]))
	for k, v := range s.positions[input] {
		out[k] = v
	}
	return out
}

// SetPosition records an acknowledged position; Flush writes them.
func (s *State) SetPosition(input, source string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.positions[input] == nil {
		s.positions[input] = map[string]json.RawMessage{}
	}
	s.positions[input][source] = b
	s.dirty = true
}

// DropPosition forgets a source (a file gone for good).
func (s *State) DropPosition(input, source string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.positions[input][source]; ok {
		delete(s.positions[input], source)
		s.dirty = true
	}
}

// KeepInputs forgets the positions of inputs no longer configured.
func (s *State) KeepInputs(ids map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.positions {
		if !ids[id] {
			delete(s.positions, id)
			s.dirty = true
		}
	}
}

// Flush writes the positions when they changed, at most every minGap
// unless force.
func (s *State) Flush(minGap time.Duration, force bool) error {
	s.mu.Lock()
	if !s.dirty || (!force && time.Since(s.lastSave) < minGap) {
		s.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(s.positions)
	s.dirty = false
	s.lastSave = time.Now()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(s.Dir, "positions.json"), b, 0o600); err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		return err
	}
	return nil
}
