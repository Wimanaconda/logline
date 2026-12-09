// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package dashboard

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// ---- embeds ----------------------------------------------------------------------
// An embed is a secret link that draws one panel without a sign-in
// (D132-13). The link is "<id>.<secret>"; the store keeps the id and a
// hash of the secret, never the secret, so a link is shown once.

// Embed is one panel's link, as the store keeps it.
type Embed struct {
	ID        string    `json:"id"`
	Hash      string    `json:"hash"` // hex SHA-256 of the secret
	Dashboard string    `json:"dashboard"`
	Panel     string    `json:"panel"`
	CreatedBy string    `json:"created_by"`
	Created   time.Time `json:"created"`
	// Draws counts the searches the link ran (a draw within a minute of
	// the last one is answered from the engine's cache and not counted).
	Draws    int64     `json:"draws"`
	LastDraw time.Time `json:"last_draw,omitempty"`
}

// MaxEmbeds bounds one dashboard's links.
const MaxEmbeds = 20

// ErrEmbedNotFound is a link that does not exist, or whose secret is wrong.
var ErrEmbedNotFound = errors.New("no such embed")

func (s *Store) loadEmbeds() ([]Embed, error) {
	var all []Embed
	if err := state.Get(s.st, embedsDoc, &all); err != nil {
		return nil, err
	}
	return all, nil
}

func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// CreateEmbed makes a link to a panel of a dashboard and returns it with
// its token, "<id>.<secret>", which is not kept.
func (s *Store) CreateEmbed(dash, panel, by string) (Embed, string, error) {
	d, err := s.Get(dash)
	if err != nil {
		return Embed{}, "", err
	}
	if d.Builtin {
		return Embed{}, "", ErrBuiltin
	}
	if !slices.ContainsFunc(d.Panels, func(p Panel) bool { return p.ID == panel }) {
		return Embed{}, "", invalid("panel %q does not exist", panel)
	}
	var idb [6]byte
	var sec [32]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return Embed{}, "", err
	}
	if _, err := rand.Read(sec[:]); err != nil {
		return Embed{}, "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(sec[:])
	e := Embed{ID: hex.EncodeToString(idb[:]), Hash: hashSecret(secret), Dashboard: dash, Panel: panel, CreatedBy: by, Created: s.Now().UTC().Truncate(time.Second)}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadEmbeds()
	if err != nil {
		return Embed{}, "", err
	}
	n := 0
	for _, x := range all {
		if x.Dashboard == dash {
			n++
		}
	}
	if n >= MaxEmbeds {
		return Embed{}, "", invalid("a dashboard has at most %d embed links; revoke one first", MaxEmbeds)
	}
	all = append(all, e)
	if err := state.Put(s.st, embedsDoc, all); err != nil {
		return Embed{}, "", err
	}
	return e, e.ID + "." + secret, nil
}

// Embeds lists a dashboard's links.
func (s *Store) Embeds(dash string) ([]Embed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadEmbeds()
	if err != nil {
		return nil, err
	}
	out := []Embed{}
	for _, e := range all {
		if e.Dashboard == dash {
			out = append(out, e)
		}
	}
	return out, nil
}

// DeleteEmbed revokes a dashboard's link.
func (s *Store) DeleteEmbed(dash, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadEmbeds()
	if err != nil {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(all), func(e Embed) bool { return e.Dashboard == dash && e.ID == id })
	if len(kept) == len(all) {
		return ErrEmbedNotFound
	}
	return state.Put(s.st, embedsDoc, kept)
}

// FindEmbed is the link a token names when its secret matches, compared
// in constant time.
func (s *Store) FindEmbed(token string) (Embed, error) {
	id, secret, ok := strings.Cut(token, ".")
	if !ok || id == "" || secret == "" {
		return Embed{}, ErrEmbedNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadEmbeds()
	if err != nil {
		return Embed{}, err
	}
	for _, e := range all {
		if e.ID == id {
			if subtle.ConstantTimeCompare([]byte(e.Hash), []byte(hashSecret(secret))) == 1 {
				return e, nil
			}
			break
		}
	}
	return Embed{}, ErrEmbedNotFound
}

// CountDraw records that a link ran its search.
func (s *Store) CountDraw(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadEmbeds()
	if err != nil {
		return err
	}
	for i := range all {
		if all[i].ID == id {
			all[i].Draws++
			all[i].LastDraw = s.Now().UTC().Truncate(time.Second)
			return state.Put(s.st, embedsDoc, all)
		}
	}
	return ErrEmbedNotFound
}

// forgetEmbeds drops a deleted dashboard's links. The caller holds the
// lock.
func (s *Store) forgetEmbeds(dash string) error {
	all, err := s.loadEmbeds()
	if err != nil {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(all), func(e Embed) bool { return e.Dashboard == dash })
	if len(kept) == len(all) {
		return nil
	}
	return state.Put(s.st, embedsDoc, kept)
}

// ---- report runs ------------------------------------------------------------------

// ReportState is how a scheduled report last ran.
type ReportState struct {
	// LastDue is the minute the report last ran for, so a minute is not
	// run twice; LastRun when that run ended.
	LastDue time.Time `json:"last_due"`
	LastRun time.Time `json:"last_run"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	// Bytes is the size of the file the last good run attached.
	Bytes int `json:"bytes,omitempty"`
}

// ReportKey names a dashboard's report in the states.
func ReportKey(dash, report string) string { return dash + "/" + report }

// ReportStates are every report's last run, by ReportKey.
func (s *Store) ReportStates() (map[string]ReportState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]ReportState{}
	if err := state.Get(s.st, reportsDoc, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]ReportState{}
	}
	return out, nil
}

// SetReportState records a report's run.
func (s *Store) SetReportState(key string, st ReportState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := map[string]ReportState{}
	if err := state.Get(s.st, reportsDoc, &all); err != nil {
		return err
	}
	if all == nil {
		all = map[string]ReportState{}
	}
	all[key] = st
	return state.Put(s.st, reportsDoc, all)
}

// TakeReportMinute claims a report's minute: it records due as the
// report's LastDue and reports true, unless that minute was taken
// already (by this engine, or by the one that led before it).
func (s *Store) TakeReportMinute(key string, due time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := map[string]ReportState{}
	if err := state.Get(s.st, reportsDoc, &all); err != nil {
		return false, err
	}
	if all == nil {
		all = map[string]ReportState{}
	}
	st := all[key]
	if !due.After(st.LastDue) {
		return false, nil
	}
	st.LastDue = due
	all[key] = st
	if err := state.Put(s.st, reportsDoc, all); err != nil {
		return false, fmt.Errorf("recording the report's minute: %w", err)
	}
	return true, nil
}
