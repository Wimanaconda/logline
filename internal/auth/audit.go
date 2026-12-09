// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEvent is one line of the audit log: who did what to what, from
// where, and whether it worked. Details must never carry secrets.
type AuditEvent struct {
	Time      time.Time      `json:"time"`
	Event     string         `json:"event"`
	Actor     string         `json:"actor,omitempty"`
	Via       string         `json:"via,omitempty"` // session, token, cli
	IP        string         `json:"ip,omitempty"`
	Target    string         `json:"target,omitempty"`
	OK        bool           `json:"ok"`
	Error     string         `json:"error,omitempty"`
	RequestID string         `json:"request_id,omitempty"` // ties the line to the engine's request log
	Details   map[string]any `json:"details,omitempty"`
}

// Audit appends JSON lines to audit/audit.jsonl under the data directory.
// It is the source the self-monitoring input tails into index=_audit; the
// file is the record of truth so entries survive a storage outage. The
// file sits in its own directory so an installed host can let Vector read
// it (the directory is setgid to Vector's group) without exposing the rest
// of the engine's state.
type Audit struct {
	path string
	mu   sync.Mutex
	Now  func() time.Time
	// OnError is called when a line cannot be written; logging is the
	// usual choice. Writes never fail the action they record.
	OnError func(error)
}

// AuditPath is where NewAudit(dir) writes.
func AuditPath(dir string) string { return filepath.Join(dir, "audit", "audit.jsonl") }

// NewAudit returns an audit log under dir. A file left at the old
// location, dir/audit.jsonl, is moved into place.
func NewAudit(dir string) *Audit {
	a := &Audit{path: AuditPath(dir), Now: time.Now}
	if old := filepath.Join(dir, "audit.jsonl"); fileExists(old) && !fileExists(a.path) {
		if err := os.MkdirAll(filepath.Dir(a.path), 0o750); err == nil {
			_ = os.Rename(old, a.path) // best effort: a one-time move from the old layout; if it fails the old file stays and a new one starts
		}
	}
	return a
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Path is the file being written.
func (a *Audit) Path() string { return a.path }

// Log writes one event.
func (a *Audit) Log(ev AuditEvent) {
	if a == nil || a.path == "" {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = a.Now()
	}
	ev.Time = ev.Time.UTC()
	line, err := json.Marshal(ev)
	if err != nil {
		a.fail(err)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(a.path), 0o750); err != nil {
		a.fail(err)
		return
	}
	// Group-readable: on an installed host the directory's group is
	// Vector's, so the self-audit input can tail the file.
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		a.fail(err)
		return
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		a.fail(err)
	}
}

func (a *Audit) fail(err error) {
	if a.OnError != nil {
		a.OnError(err)
	}
}
