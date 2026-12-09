// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/support"
)

// Support cases from the UI (docs/SELF-LOGGING.md, "Sending a bundle"):
// Prepare builds the bundle (the root helper on an installed host, the
// engine itself in development) and keeps it for an hour under a token;
// the page lists its files and reads any of them through the token;
// Send posts the case to logline.cloud from the bundle's path, so the
// browser never holds the archive, and removes the bundle. The cases the
// host sent, from the page or `logline support-bundle --send`, are kept
// with their claim codes in support.SentDoc for Settings, About.

// bundleTTL is how long a prepared bundle waits to be sent.
const bundleTTL = time.Hour

// preparedBundle is one built bundle waiting on the About page.
type preparedBundle struct {
	token   string
	res     *support.Result
	since   time.Duration
	parts   []string
	created time.Time
	timer   *time.Timer
}

// sentCase is one case this host sent (support.SentCase).
type sentCase = support.SentCase

// supportState is what the server keeps about support between requests.
type supportState struct {
	mu      sync.Mutex
	bundles map[string]*preparedBundle
	// sent is the list when there is no state store (development).
	sent []sentCase
}

func (s *Server) sender() support.Sender {
	return support.Sender{URL: s.cfg.SupportServer, Version: s.cfg.Version}
}

// supportDir is where the engine itself writes bundles when there is no
// helper: under the data directory, else the system's temporary
// directory.
func (s *Server) supportDir() string {
	if s.cfg.Store != nil && s.cfg.Store.Dir != "" {
		return filepath.Join(s.cfg.Store.Dir, "support-bundles")
	}
	return filepath.Join(os.TempDir(), "logline-support")
}

// handleSupportPrepare is POST /api/support/prepare {since, parts}: the
// bundle is built and kept for an hour; the answer is the token to send
// or read it by, and the manifest the page lists.
func (s *Server) handleSupportPrepare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Since string   `json:"since"`
		Parts []string `json:"parts"`
	}
	if !decode(w, r, &req) {
		return
	}
	since, err := support.ParseSince(req.Since)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	parts, err := support.NormalizeParts(req.Parts)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), support.HelperTimeout)
	defer cancel()
	var res *support.Result
	details := map[string]any{"since": since.String(), "parts": parts}
	if s.paths().Installed() {
		res, err = support.ViaHelper(ctx, s.helper(), since, parts, s.cfg.Version)
		if err != nil {
			s.audit(r, "support.prepare", "", err, details)
			status := http.StatusBadGateway
			if errors.Is(err, install.ErrNoHelper) {
				status = http.StatusServiceUnavailable
			}
			writeError(w, status, err.Error())
			return
		}
	} else {
		res, err = support.Build(ctx, support.Options{Paths: s.paths(), Since: since, Parts: parts, Client: s.cfg.Client, DB: s.cfg.Database, Version: s.cfg.Version, Dir: s.supportDir()})
		if err != nil {
			s.audit(r, "support.prepare", "", err, details)
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		os.Remove(res.Path) // best effort: the bundle cannot be reached without a token
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	b := &preparedBundle{token: hex.EncodeToString(rnd[:]), res: res, since: since, parts: parts, created: time.Now()}
	b.timer = time.AfterFunc(bundleTTL, func() { s.dropBundle(b.token) })
	s.support.mu.Lock()
	if s.support.bundles == nil {
		s.support.bundles = map[string]*preparedBundle{}
	}
	s.support.bundles[b.token] = b
	s.support.mu.Unlock()
	details["files"], details["bytes"] = len(res.Manifest.Files), res.Manifest.Bytes
	s.audit(r, "support.prepare", "", nil, details)
	writeJSON(w, http.StatusOK, map[string]any{"token": b.token, "manifest": res.Manifest, "expires": b.created.Add(bundleTTL).UTC()})
}

// lookupBundle finds a prepared bundle that has not expired.
func (s *Server) lookupBundle(token string) (*preparedBundle, bool) {
	s.support.mu.Lock()
	defer s.support.mu.Unlock()
	b, ok := s.support.bundles[token]
	if !ok {
		return nil, false
	}
	if time.Since(b.created) > bundleTTL {
		delete(s.support.bundles, token)
		os.Remove(b.res.Path) // best effort: the timer or the next prepare removes what is left
		return nil, false
	}
	return b, true
}

// dropBundle forgets a bundle and removes its archive: after a send, or
// when its hour is up.
func (s *Server) dropBundle(token string) {
	s.support.mu.Lock()
	b, ok := s.support.bundles[token]
	delete(s.support.bundles, token)
	s.support.mu.Unlock()
	if !ok {
		return
	}
	b.timer.Stop()
	if err := os.Remove(b.res.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.cfg.Logger.Warn("support: cannot remove the bundle", "path", b.res.Path, "err", err.Error())
	}
}

// handleSupportBundleFile is GET /api/support/bundle/{token}/file?name=:
// one text file of a prepared bundle, so the person sees exactly what
// goes out.
func (s *Server) handleSupportBundleFile(w http.ResponseWriter, r *http.Request) {
	b, ok := s.lookupBundle(r.PathValue("token"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such bundle: it was sent, or it expired after an hour; prepare it again")
		return
	}
	name := r.URL.Query().Get("name")
	if !b.res.Manifest.Has(name) {
		writeError(w, http.StatusNotFound, "the bundle has no file named "+name)
		return
	}
	data, err := support.ReadFile(b.res.Path, name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !support.IsText(data) {
		writeError(w, http.StatusUnsupportedMediaType, name+" is not a text file")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data) // #nosec G705 -- served as text/plain with nosniff, never HTML; best effort: a client that went away gets no file
}

// handleSupportSend is POST /api/support/send {token?, kind, subject,
// text}: the case goes to the service, with the bundle when a token
// names one. The answer is the case id, its link and its claim code. A
// refusal is the service's message with its status.
func (s *Server) handleSupportSend(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token   string `json:"token"`
		Kind    string `json:"kind"`
		Subject string `json:"subject"`
		Text    string `json:"text"`
	}
	if !decode(w, r, &req) {
		return
	}
	c := support.Case{Kind: req.Kind, Subject: req.Subject, Text: req.Text}
	var b *preparedBundle
	if req.Token != "" {
		var ok bool
		if b, ok = s.lookupBundle(req.Token); !ok {
			writeError(w, http.StatusNotFound, "no such bundle: it was sent, or it expired after an hour; prepare it again")
			return
		}
		c.Bundle, c.Parts = b.res.Path, b.parts
	}
	details := map[string]any{"kind": c.Kind}
	if b != nil {
		details["parts"], details["bytes"] = b.parts, b.res.Manifest.Bytes
	}
	if _, err := support.Validate(c); err != nil {
		s.audit(r, "support.send", "", err, details)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	rc, err := s.sender().Send(ctx, c)
	var ue *support.UploadError
	if err != nil && !errors.As(err, &ue) {
		s.audit(r, "support.send", "", err, details)
		status := http.StatusBadGateway
		var se *support.ServerError
		if errors.As(err, &se) && se.Status < 500 {
			status = se.Status
		}
		writeError(w, status, err.Error())
		return
	}
	if b != nil {
		s.dropBundle(b.token)
	}
	a := actorOf(r)
	sent := sentCase{ID: rc.ID, URL: rc.URL, Claim: rc.Claim, Kind: c.Kind, Subject: c.Subject, At: time.Now().UTC(), Parts: c.Parts, Actor: a.user}
	if b != nil && ue == nil {
		sent.Bytes = b.res.Manifest.Bytes
	}
	if ue != nil {
		// The case is open without its bundle: said as a 409 that names
		// the case, and recorded as a send that failed.
		sent.Parts = nil
		s.recordSent(sent)
		s.kickSupportSync()
		s.audit(r, "support.send", rc.ID, err, details)
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "upload", "id": rc.ID, "url": rc.URL, "claim": rc.Claim, "claim_sentence": claimSentence(rc.Claim)})
		return
	}
	s.recordSent(sent)
	s.kickSupportSync()
	s.audit(r, "support.send", rc.ID, nil, details)
	writeJSON(w, http.StatusOK, map[string]any{"id": rc.ID, "url": rc.URL, "claim": rc.Claim, "claim_sentence": claimSentence(rc.Claim)})
}

func claimSentence(claim string) string {
	if claim == "" {
		return ""
	}
	return support.ClaimSentence
}

// recordSent adds a case to the sent list, newest first, in the state
// store when there is one.
func (s *Server) recordSent(c sentCase) {
	if s.cfg.State == nil {
		s.support.mu.Lock()
		s.support.sent = support.PrependSent(s.support.sent, c)
		s.support.mu.Unlock()
		return
	}
	if err := support.RecordSent(s.cfg.State, c); err != nil {
		s.cfg.Logger.Warn("support: cannot record the sent case", "case", c.ID, "err", err.Error())
	}
}

// sentCases is the sent list, newest first.
func (s *Server) sentCases() []sentCase {
	if s.cfg.State == nil {
		s.support.mu.Lock()
		defer s.support.mu.Unlock()
		return append([]sentCase(nil), s.support.sent...)
	}
	list, err := support.ReadSent(s.cfg.State)
	if err != nil {
		s.cfg.Logger.Warn("support: cannot read the sent cases", "err", err.Error())
	}
	return list
}

// handleSupportCases is GET /api/support/cases: the cases this host sent
// (with their claim codes) joined with the conversations the engine
// keeps (support_threads.go). Since 1.9.0 there is no check-in: "changes"
// is always empty, "last_checkin" null, and "licensed", "mode" and
// "required" say no license is needed; the fields stay until 2.0.
func (s *Server) handleSupportCases(w http.ResponseWriter, r *http.Request) {
	type row struct {
		sentCase
		State     string          `json:"state,omitempty"`
		UpdatedAt *time.Time      `json:"updated_at,omitempty"`
		Replies   []support.Reply `json:"replies"`
	}
	byID := map[string]*row{}
	var rows []*row
	for _, c := range s.sentCases() {
		x := &row{sentCase: c}
		byID[c.ID] = x
		rows = append(rows, x)
	}
	th := s.readThreads()
	for _, t := range th.Cases {
		x, ok := byID[t.ID]
		if !ok {
			x = &row{sentCase: sentCase{ID: t.ID, URL: t.URL, Subject: t.Subject, At: t.UpdatedAt}}
			byID[t.ID] = x
			rows = append(rows, x)
		}
		x.State = t.State
		if x.URL == "" {
			x.URL = t.URL
		}
		if x.Subject == "" {
			x.Subject = t.Subject
		}
		if !t.UpdatedAt.IsZero() {
			at := t.UpdatedAt
			x.UpdatedAt = &at
		}
		x.Replies = t.Replies
	}
	for _, x := range rows {
		if x.Replies == nil {
			x.Replies = []support.Reply{}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].At.After(rows[j].At) })
	if rows == nil {
		rows = []*row{}
	}
	conv := map[string]any{"poll_seconds": int(th.poll() / time.Second)}
	if !th.CheckedAt.IsZero() {
		conv["checked_at"] = th.CheckedAt
	}
	if !th.SyncedAt.IsZero() {
		conv["synced_at"] = th.SyncedAt
	}
	if th.Error != "" {
		conv["error"] = th.Error
	}
	if !th.RetryAt.IsZero() && time.Now().Before(th.RetryAt) {
		conv["retry_at"] = th.RetryAt
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"licensed": true, "mode": "licensed", "required": false, "cases": rows, "changes": []any{},
		"last_checkin": nil, "claim_sentence": support.ClaimSentence, "server": s.sender().Server(),
		"conversation": conv,
	})
}
