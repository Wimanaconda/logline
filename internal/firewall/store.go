// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// Read returns the document in the store and the store's version of
// it; a store without one has an empty document (no rules) and
// state.Absent.
func Read(st state.Store) (*Document, string, error) {
	data, ver, err := st.Read(Doc)
	if errors.Is(err, state.ErrNotFound) {
		return &Document{Scopes: map[string]Scope{}}, state.Absent, nil
	}
	if err != nil {
		return nil, "", err
	}
	d, err := Parse(data)
	if err != nil {
		return nil, "", err
	}
	return d, ver, nil
}

// ErrInvalid is a document in the store that does not parse or
// validate: written by hand, since every writer here validates.
var ErrInvalid = errors.New("the firewall rules in the store are not valid")

// Parse reads and validates a document's bytes; empty bytes are an
// empty document.
func Parse(data []byte) (*Document, error) {
	d := &Document{}
	if len(data) > 0 {
		if err := json.Unmarshal(data, d); err != nil {
			return nil, fmt.Errorf("%w: %s is not valid JSON: %v", ErrInvalid, Doc, err)
		}
	}
	if err := d.Normalize(); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInvalid, Doc, err)
	}
	return d, nil
}

// InvalidCopy is where Reset keeps a document that did not parse.
const InvalidCopy = "firewall/invalid.json"

// Reset replaces a document that does not parse with no rules, keeping
// its bytes under InvalidCopy: the host's break-glass when the rules
// cannot even be read (`logline firewall disable`), since every engine
// keeps enforcing the last good rules it had until the store holds a
// document it can read.
func Reset(st state.Store, by string, now time.Time) error {
	data, _, err := st.Read(Doc)
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		return err
	}
	if len(data) > 0 {
		if _, err := st.Write(InvalidCopy, data, state.Any); err != nil {
			return err
		}
	}
	_, err = Write(st, &Document{Scopes: map[string]Scope{}, Updated: now.UTC(), UpdatedBy: by}, state.Any)
	return err
}

// Write stores d over the store's version expect (state.Absent for a
// store without one); another write since is ErrStale.
func Write(st state.Store, d *Document, expect string) (string, error) {
	ver, err := state.WriteJSON(st, Doc, d, expect)
	if errors.Is(err, state.ErrConflict) {
		return "", ErrStale
	}
	return ver, err
}

// Change is a request to replace the rules, from the API or a restore.
type Change struct {
	// Version is the document version the writer read; another is
	// ErrStale. Negative skips the check (a restore, which is the
	// operator's choice of a whole earlier state).
	Version int
	Scopes  map[string]Scope
	By      string
}

// Prepare is the next document for a change to cur at now: the version
// checked, an expired trial settled first, a scope's first allow list
// in monitor unless the change names a mode for it, and a trial
// started when the change tightens ui or all against the last rules
// known to let the administrator in (the trial's previous ones while a
// trial runs, D-FW-13). It returns the document to write and whether
// it runs as a trial; nothing is written.
func Prepare(cur *Document, c Change, now time.Time) (*Document, error) {
	if cur == nil {
		cur = &Document{Scopes: map[string]Scope{}}
	}
	if c.Version >= 0 && c.Version != cur.Version {
		return nil, ErrStale
	}
	settled, _ := cur.Settled(now)
	baseline := settled.Scopes
	if cur.TrialAt(now) == TrialRunning {
		baseline = cur.Trial.Previous
	}
	next := &Document{Version: cur.Version + 1, Scopes: cloneScopes(c.Scopes), Updated: now.UTC(), UpdatedBy: c.By}
	for name, s := range next.Scopes {
		old := settled.Scopes[name]
		if s.Mode == "" {
			// Monitor first (safeguard 4): a scope's first allow list
			// starts in monitor; otherwise an unnamed mode keeps the
			// current one.
			if len(s.Allow) > 0 && len(old.Allow) == 0 && old.ModeOf() != Enforce {
				s.Mode = Monitor
			} else {
				s.Mode = old.Mode
			}
		}
		if s.ModeOf() == old.ModeOf() && old.Disabled != nil && s.Disabled == nil {
			s.Disabled = old.Disabled // still off from the host; a mode change clears it
		}
		if s.ModeOf() != Off {
			s.Disabled = nil
		}
		next.Scopes[name] = s
	}
	if err := next.Normalize(); err != nil {
		return nil, err
	}
	if Tightens(baseline, next.Scopes) {
		next.Trial = &Trial{Until: now.Add(TrialLength).UTC(), By: c.By, Previous: cloneScopes(baseline)}
	}
	return next, nil
}

// Confirm is the document with its running trial ended: the new rules
// stay. An expired trial cannot be confirmed (its rules are no longer
// in force), nor a document without one.
func Confirm(cur *Document, by string, now time.Time) (*Document, error) {
	switch cur.TrialAt(now) {
	case NoTrial:
		return nil, errors.New("no change is on trial")
	case TrialExpired:
		return nil, fmt.Errorf("the trial ended at %s without a confirm and the rules went back; make the change again", cur.Trial.Until.UTC().Format(time.RFC3339))
	}
	next := cur.Clone()
	next.Trial = nil
	next.Version++
	next.Updated, next.UpdatedBy = now.UTC(), by
	return next, nil
}

// Update is a change from the host's command (`logline firewall`): no
// trial and no self-check, since the operator is on the host. Any trial
// is settled first (an expired one reverted, a running one's rules
// kept), so a break-glass change is never undone by a trial ending
// after it. fn changes the scopes; the write retries on a conflict.
func Update(st state.Store, by string, now func() time.Time, fn func(scopes map[string]Scope) error) (before, after *Document, err error) {
	for try := 0; try < 5; try++ {
		cur, ver, err := Read(st)
		if err != nil {
			return nil, nil, err
		}
		t := now()
		next, _ := cur.Settled(t)
		if err := fn(next.Scopes); err != nil {
			return nil, nil, err
		}
		if err := next.Normalize(); err != nil {
			return nil, nil, err
		}
		next.Version = cur.Version + 1
		next.Updated, next.UpdatedBy = t.UTC(), by
		if _, err := Write(st, next, ver); errors.Is(err, ErrStale) {
			continue
		} else if err != nil {
			return nil, nil, err
		}
		return cur, next, nil
	}
	return nil, nil, ErrStale
}

// Disable turns scopes off from the host: the named ones, or every
// scope in the document when none is named. It also puts the TLS
// minimum back to 1.2 and lifts the connection limit, since a client
// too old for TLS 1.3 is as locked out as a refused address (D401-3).
// The entries stay, so turning the scope on again needs no retyping.
// It returns the scopes it changed.
func Disable(scopes map[string]Scope, names []string, d Disabled) []string {
	if len(names) == 0 {
		for name := range scopes {
			names = append(names, name)
		}
		sort.Strings(names)
	}
	var out []string
	for _, name := range names {
		s := scopes[name]
		if s.ModeOf() == Off && s.TLSMin == "" && s.MaxConnections == 0 {
			continue
		}
		s.Mode, s.TLSMin, s.MaxConnections = Off, "", 0
		dd := d
		s.Disabled = &dd
		scopes[name] = s
		out = append(out, name)
	}
	return out
}
