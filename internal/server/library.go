// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/ingest/library"
	"github.com/Wimanaconda/logline/internal/vector"
)

// ---- the sourcetype library -----------------------------------------------------
// The library's entries, importing one as the tenant's own sourcetype,
// upgrading an imported one, and trying a sourcetype or an entry on lines
// the caller pastes: the core of the sourcetype workbench. A change to the
// sourcetypes reaches Vector when its configuration is applied, as with
// the CLI.

// Trying runs Vector, so the API bounds it: few lines, short ones, one
// trial at a time across the engine, and a timeout.
const (
	tryMaxLines = 50
	tryMaxLine  = 16 << 10
	tryTimeout  = 30 * time.Second
)

var trySlot = make(chan struct{}, 1)

// libraryView is an entry in the list: what it is, and where the tenant
// stands with it.
type libraryView struct {
	Name        string           `json:"name"`
	Title       string           `json:"title"`
	Category    string           `json:"category"`
	Description string           `json:"description"`
	Version     int              `json:"version"`
	Builtin     bool             `json:"builtin"`
	CIM         []string         `json:"cim,omitempty"`
	ImportedAs  []string         `json:"imported_as,omitempty"`
	Updates     []string         `json:"updates,omitempty"` // copies with a newer version waiting
	Changes     []library.Change `json:"changes,omitempty"`
}

func (s *Server) libraryCopies() (map[string][]ingest.Sourcetype, error) {
	out := map[string][]ingest.Sourcetype{}
	if s.cfg.Store == nil {
		return out, nil
	}
	sts, err := s.cfg.Store.Sourcetypes()
	if err != nil {
		return nil, err
	}
	for _, st := range sts {
		if st.Library != nil {
			out[st.Library.Name] = append(out[st.Library.Name], st)
		}
	}
	return out, nil
}

func (s *Server) handleLibrary(w http.ResponseWriter, r *http.Request) {
	copies, err := s.libraryCopies()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var out []libraryView
	for _, e := range library.All() {
		v := libraryView{Name: e.Name, Title: e.Title, Category: e.Category, Description: e.Description, Version: e.Version, Builtin: e.Shipped, Changes: e.Changes}
		if e.CIM != nil {
			v.CIM = e.CIM.Models
		}
		for _, st := range copies[e.Name] {
			v.ImportedAs = append(v.ImportedAs, st.Name)
			if state := library.StateOf(st); state != nil && state.Update {
				v.Updates = append(v.Updates, st.Name)
			}
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

func (s *Server) handleLibraryEntry(w http.ResponseWriter, r *http.Request) {
	e, ok := library.Get(r.PathValue("name"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such library entry", "kind": "not_found"})
		return
	}
	copies, err := s.libraryCopies()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var imported []map[string]any
	for _, st := range copies[e.Name] {
		imported = append(imported, map[string]any{"name": st.Name, "state": library.StateOf(st)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entry": e, "vrl": ingest.SourcetypeVRL(&e.Sourcetype), "imported": imported})
}

func (s *Server) handleLibraryImport(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Store == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return
	}
	name := r.PathValue("name")
	var req struct {
		As string `json:"as"`
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	as := strings.TrimSpace(req.As)
	st, err := library.Import(s.cfg.Store, name, as)
	target := as
	if target == "" {
		target = name
	}
	details := map[string]any{"entry": name}
	if err == nil {
		details["version"] = st.Library.Version
	}
	s.audit(r, "sourcetype.import", target, err, details)
	if err != nil {
		writeError(w, libraryStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"sourcetype": st, "apply": true})
}

func (s *Server) handlePendingUpgrade(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Store == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return
	}
	have, next, diff, err := library.Pending(s.cfg.Store, r.PathValue("name"))
	if err != nil {
		writeError(w, libraryStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": have.Name, "state": library.StateOf(have), "next": next, "diff": diff})
}

func (s *Server) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Store == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return
	}
	name := r.PathValue("name")
	var req struct {
		Keep bool `json:"keep"`
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	before, _, _, perr := library.Pending(s.cfg.Store, name)
	st, err := library.Upgrade(s.cfg.Store, name, req.Keep)
	details := map[string]any{"keep": req.Keep}
	if perr == nil {
		details["from_version"] = before.Library.Version
	}
	if err == nil {
		details["version"] = st.Library.Version
	}
	s.audit(r, "sourcetype.upgrade", name, err, details)
	if err != nil {
		writeError(w, libraryStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sourcetype": st, "apply": !req.Keep})
}

// TryRequest is the body of POST /api/sourcetypes/try: the lines to try,
// and either a sourcetype of the tenant's (Sourcetype) or a library entry
// (Library), whose own samples are used when Lines is empty.
type TryRequest struct {
	Sourcetype string `json:"sourcetype"`
	Library    string `json:"library"`
	// Definition is a sourcetype written out in the request, for the
	// workbench: tried as it is, saved or not.
	Definition *ingest.Sourcetype `json:"definition"`
	Lines      []string           `json:"lines"`
	Host       string             `json:"host"`
}

func (s *Server) handleTry(w http.ResponseWriter, r *http.Request) {
	var req TryRequest
	if !decode(w, r, &req) {
		return
	}
	var st *ingest.Sourcetype
	var samples []library.Sample
	// The entry, when one is known (named, or the one an imported copy
	// came from): its input type and sample path apply to the lines.
	var entry *library.Entry
	switch {
	case req.Definition != nil && req.Library == "" && req.Sourcetype == "":
		st = req.Definition
		if st.Name == "" {
			st.Name = "workbench"
		}
		if err := st.Validate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
			return
		}
		if st.Library != nil {
			if e, ok := library.Get(st.Library.Name); ok {
				entry = &e
			}
		}
	case req.Library != "" && req.Sourcetype == "" && req.Definition == nil:
		e, ok := library.Get(req.Library)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such library entry", "kind": "not_found"})
			return
		}
		st, entry = &e.Sourcetype, &e
		if len(req.Lines) == 0 {
			var err error
			if samples, err = e.SampleList(); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	case req.Sourcetype != "" && req.Library == "" && req.Definition == nil:
		if s.cfg.Store == nil {
			writeError(w, http.StatusNotFound, "no data directory configured")
			return
		}
		var err error
		if st, err = s.cfg.Store.Sourcetype(req.Sourcetype); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error(), "kind": "not_found"})
			return
		}
		if st.Library != nil {
			if e, ok := library.Get(st.Library.Name); ok {
				entry = &e
			}
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name a sourcetype, a library entry or send a definition: one of the three", "kind": "invalid"})
		return
	}
	// Pasted lines run through the entry's input type, and for a file
	// input under the entry's sample path, so the fields the path gives
	// (a container id, a pod) appear; the answer names the path. The
	// entry's own samples carry their own.
	inputType, source := ingest.InputType(""), ""
	if entry != nil {
		inputType, source = entry.Input, entry.SampleSource()
	}
	if samples != nil {
		source = ""
	} else {
		if len(req.Lines) == 0 || len(req.Lines) > tryMaxLines {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "send 1 to 50 lines", "kind": "invalid"})
			return
		}
		var lines []string
		for _, l := range req.Lines {
			if len(l) > tryMaxLine {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a line is longer than 16 KiB", "kind": "invalid"})
				return
			}
			if strings.TrimSpace(l) != "" || st.Multiline != "" {
				lines = append(lines, strings.TrimRight(l, "\r"))
			}
		}
		// A multiline sourcetype's pasted text is split into events the
		// way its file input splits a file, not one event a line; blank
		// lines inside an event stay.
		if st.Multiline != "" {
			for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
				lines = lines[:len(lines)-1]
			}
			start, err := regexp.Compile(st.Multiline)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "multiline: " + err.Error(), "kind": "invalid"})
				return
			}
			if lines, err = library.SplitEvents(start, lines); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
				return
			}
		}
		for _, l := range lines {
			samples = append(samples, library.Sample{Line: l, Source: source})
		}
	}
	// Only the binary the engine is configured with: a request must not
	// pick up whatever vector the PATH has, nor start a container.
	runner, err := vector.Installed()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Vector is not available to try sourcetypes: " + err.Error(), "kind": "unavailable"})
		return
	}
	select {
	case trySlot <- struct{}{}:
		defer func() { <-trySlot }()
	default:
		w.Header().Set("Retry-After", "2")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "another trial is running; try again in a moment", "kind": "busy"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), tryTimeout)
	defer cancel()
	trials, err := library.Run(ctx, runner, st, inputType, samples, req.Host)
	if err != nil {
		// A sourcetype that does not compile is the caller's to fix.
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "kind": "vector"})
		return
	}
	// What the search-time half adds when the events are searched, so
	// the workbench shows both halves of the sourcetype on one event.
	if !st.SearchTime.Empty() {
		for i := range trials {
			trials[i].SearchTime = searchTimePreview(st.SearchTime, trials[i].Event)
		}
	}
	out := map[string]any{"sourcetype": st.Name, "events": trials}
	if source != "" {
		out["input"], out["source"] = inputType, source
	}
	if req.Definition != nil {
		out["vrl"] = ingest.SourcetypeVRL(st)
	}
	writeJSON(w, http.StatusOK, out)
}

// handleSourcetypeSave creates or replaces one of the host's own
// sourcetypes from its JSON definition (the workbench's Save, and the
// API's way to write one). Saving under a built-in's name overrides it;
// an imported copy keeps the entry it came from, so a newer library
// version is still offered and the upgrade diff shows the edit.
func (s *Server) handleSourcetypeSave(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Store == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return
	}
	name := r.PathValue("name")
	var st ingest.Sourcetype
	if !decode(w, r, &st) {
		return
	}
	if st.Name == "" {
		st.Name = name
	}
	if st.Name != name {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("the path names %s and the definition %s", name, st.Name), "kind": "invalid"})
		return
	}
	st.Builtin = false
	created := true
	if have, err := s.cfg.Store.Sourcetype(name); err == nil {
		created = have.Builtin
		if st.Library == nil && !have.Builtin {
			st.Library = have.Library
		}
	}
	if err := st.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	err := s.cfg.Store.SaveSourcetype(st)
	s.audit(r, "sourcetype.save", name, err, map[string]any{"decoder": st.Decoder, "created": created})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"sourcetype": st, "created": created, "apply": true})
}

// handleSourcetypeDelete removes one of the host's own sourcetypes. A
// built-in cannot go (only be overridden), and one an input or a HEC
// token still gives its events stays until they are changed.
func (s *Server) handleSourcetypeDelete(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Store == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return
	}
	name := r.PathValue("name")
	inputs, err := s.cfg.Store.Inputs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var users []string
	for _, in := range inputs {
		if in.Sourcetype == name {
			users = append(users, "input "+in.ID)
		}
		for _, t := range in.Tokens {
			if t.Sourcetype == name {
				users = append(users, "token "+in.ID+"/"+t.Name)
			}
		}
	}
	if len(users) > 0 {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "still in use by " + strings.Join(users, ", ") + "; point them at another sourcetype first", "kind": "conflict", "used_by": users})
		return
	}
	err = s.cfg.Store.RemoveSourcetype(name)
	s.audit(r, "sourcetype.delete", name, err, nil)
	if err != nil {
		if have, lookErr := s.cfg.Store.Sourcetype(name); lookErr == nil && have.Builtin {
			writeJSON(w, http.StatusConflict, map[string]any{"error": name + " ships built in; it cannot be deleted, only overridden by a sourcetype of the same name", "kind": "conflict"})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error(), "kind": "not_found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": name, "apply": true})
}

func libraryStatus(err error) int {
	switch {
	case errors.Is(err, library.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, library.ErrImported), errors.Is(err, library.ErrUpToDate), errors.Is(err, library.ErrNotLibrary):
		return http.StatusConflict
	}
	return http.StatusBadRequest
}

// handleGuess ranks the sourcetypes that fit pasted lines: the host's own
// and the library's. No Vector runs; library.Guess applies each decoder
// and extraction regex here, so it answers at once.
func (s *Server) handleGuess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Lines []string `json:"lines"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Lines) == 0 || len(req.Lines) > library.GuessMaxLines {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("send 1 to %d lines", library.GuessMaxLines), "kind": "invalid"})
		return
	}
	for _, l := range req.Lines {
		if len(l) > tryMaxLine {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a line is longer than 16 KiB", "kind": "invalid"})
			return
		}
	}
	var own []ingest.Sourcetype
	if s.cfg.Store != nil {
		var err error
		if own, err = s.cfg.Store.Sourcetypes(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	candidates := library.Guess(req.Lines, own)
	if candidates == nil {
		candidates = []library.Candidate{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"candidates": candidates, "lines": len(req.Lines)})
}
