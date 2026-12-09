// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/geoip"
)

// ---- the GeoIP database (docs/LOOKUPS.md, "GeoIP") ----------------------------
//
// Anyone who can search sees which database is loaded and its
// attribution; lookups.write, the capability that changes lookups,
// uploads, loads, replaces and removes it. An upload is kept and read
// whole first (the review), and loaded only on a yes, in the
// background, with its progress on GET /api/geoip. PUT /api/geoip does
// both at once for a script.

func (s *Server) registerGeoIPRoutes() {
	read := needs(auth.CapSearch)
	write := needs(auth.CapLookupsWrite)
	s.mux.HandleFunc("GET /api/geoip", s.require(read, s.handleGeoIP))
	s.mux.HandleFunc("PUT /api/geoip", s.require(write, s.handlePutGeoIP))
	s.mux.HandleFunc("DELETE /api/geoip", s.require(write, s.handleDeleteGeoIP))
	s.mux.HandleFunc("POST /api/geoip/uploads", s.require(write, s.handleGeoIPUpload))
	s.mux.HandleFunc("GET /api/geoip/uploads/{id}", s.require(write, s.handleGeoIPStaged))
	s.mux.HandleFunc("DELETE /api/geoip/uploads/{id}", s.require(write, s.handleGeoIPDiscard))
	s.mux.HandleFunc("POST /api/geoip/uploads/{id}/load", s.require(write, s.handleGeoIPLoad))
}

func (s *Server) geoipOn(w http.ResponseWriter) bool {
	if s.cfg.GeoIP == nil {
		writeError(w, http.StatusNotFound, "no GeoIP database can be loaded here: the engine has no state store or ClickHouse")
		return false
	}
	return true
}

// geoipNodes are the data nodes searches run on, through the engine's
// own account: the local ClickHouse, or every data node of a cluster.
func (s *Server) geoipNodes() []geoip.Node {
	if s.cfg.Replicas != nil {
		var out []geoip.Node
		for _, r := range s.cfg.Replicas.DataReplicas() {
			if r.Client != nil {
				out = append(out, geoip.Node{Name: r.Node, Client: r.Client, Search: r.Search})
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if s.cfg.Client == nil {
		return nil
	}
	return []geoip.Node{{Name: "local", Client: s.cfg.Client}}
}

// geoipResolver is what a search's iplocation reads: the loaded
// database, checked on the nodes the search runs on (every data node
// when it reads the shards, else the replica it is bound to).
func (s *Server) geoipResolver(ctx context.Context, client, searches *ch.Client, node string, shards bool) func() (*chsql.GeoIPDef, error) {
	return func() (*chsql.GeoIPDef, error) {
		if s.cfg.GeoIP == nil {
			return nil, chsql.ErrNoGeoIP
		}
		nodes := []geoip.Node{{Name: node, Client: client, Search: searches}}
		if node == "" {
			nodes[0].Name = "local"
		}
		if shards {
			nodes = s.geoipNodes()
		}
		return s.cfg.GeoIP.Resolve(ctx, nodes)
	}
}

type geoipView struct {
	Database *geoip.Meta       `json:"database"`
	Load     *geoip.LoadStatus `json:"load,omitempty"`
	MaxBytes int64             `json:"max_bytes"`
}

func (s *Server) handleGeoIP(w http.ResponseWriter, r *http.Request) {
	if !s.geoipOn(w) {
		return
	}
	meta, err := s.cfg.GeoIP.Current()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, geoipView{Database: meta, Load: s.cfg.GeoIP.Status(), MaxBytes: geoip.MaxUpload})
}

// uploadName is the file's name as the client gives it (?name=), for
// the review and for a DB-IP file's date.
func uploadName(r *http.Request) string {
	if n := r.URL.Query().Get("name"); n != "" {
		return filepath.Base(n)
	}
	return "upload"
}

func (s *Server) stageGeoIP(w http.ResponseWriter, r *http.Request) (*geoip.Review, bool) {
	extendUpload(w)
	rv, err := s.cfg.GeoIP.Stage(http.MaxBytesReader(w, r.Body, geoip.MaxUpload), uploadName(r))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "the file is larger than 4 GiB")
			return nil, false
		}
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "kind": "invalid"})
		return nil, false
	}
	return rv, true
}

// handleGeoIPUpload keeps the uploaded file (the body, any content
// type) and answers its review; nothing is loaded.
func (s *Server) handleGeoIPUpload(w http.ResponseWriter, r *http.Request) {
	if !s.geoipOn(w) {
		return
	}
	rv, ok := s.stageGeoIP(w, r)
	if !ok {
		return
	}
	cur, _ := s.cfg.GeoIP.Current() // best effort: the review says what it replaces when the document reads
	writeJSON(w, http.StatusCreated, map[string]any{"upload": rv, "replaces": cur})
}

func (s *Server) handleGeoIPStaged(w http.ResponseWriter, r *http.Request) {
	if !s.geoipOn(w) {
		return
	}
	rv, _, err := s.cfg.GeoIP.Staged(r.PathValue("id"))
	if err != nil {
		writeGeoIPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"upload": rv})
}

func (s *Server) handleGeoIPDiscard(w http.ResponseWriter, r *http.Request) {
	if !s.geoipOn(w) {
		return
	}
	if err := s.cfg.GeoIP.Discard(r.PathValue("id")); err != nil {
		writeGeoIPError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleGeoIPLoad loads a kept upload in the background (202, then GET
// /api/geoip follows it), or with ?wait=1 answers when it is done.
func (s *Server) handleGeoIPLoad(w http.ResponseWriter, r *http.Request) {
	if !s.geoipOn(w) {
		return
	}
	id := r.PathValue("id")
	rv, file, err := s.cfg.GeoIP.Staged(id)
	if err != nil {
		writeGeoIPError(w, err)
		return
	}
	p, _ := principalFrom(r.Context())
	details := map[string]any{"source": rv.Title, "file": rv.File, "date": rv.Date, "rows": rv.Rows}
	if r.URL.Query().Get("wait") == "1" {
		meta, err := s.cfg.GeoIP.LoadFile(r.Context(), file, rv.File, p.User.Name)
		s.audit(r, "geoip.load", rv.Title, err, details)
		if err != nil {
			writeGeoIPError(w, err)
			return
		}
		s.cfg.GeoIP.Discard(id) // best effort: a day's expiry takes it otherwise
		writeJSON(w, http.StatusOK, map[string]any{"database": meta})
		return
	}
	st, err := s.cfg.GeoIP.Start(id, p.User.Name)
	s.audit(r, "geoip.load", rv.Title, err, details)
	if err != nil {
		writeGeoIPError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"load": st})
}

// handlePutGeoIP is the one call a script makes: the file in the body,
// kept, reviewed and loaded before the answer. ?check=1 keeps and
// reviews it only, as POST /api/geoip/uploads does.
func (s *Server) handlePutGeoIP(w http.ResponseWriter, r *http.Request) {
	if !s.geoipOn(w) {
		return
	}
	rv, ok := s.stageGeoIP(w, r)
	if !ok {
		return
	}
	if r.URL.Query().Get("check") == "1" {
		writeJSON(w, http.StatusOK, map[string]any{"upload": rv})
		return
	}
	_, file, err := s.cfg.GeoIP.Staged(rv.ID)
	if err != nil {
		writeGeoIPError(w, err)
		return
	}
	defer s.cfg.GeoIP.Discard(rv.ID) // best effort: a day's expiry takes it otherwise
	p, _ := principalFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Hour)
	defer cancel()
	meta, err := s.cfg.GeoIP.LoadFile(ctx, file, rv.File, p.User.Name)
	s.audit(r, "geoip.load", rv.Title, err, map[string]any{"source": rv.Title, "file": rv.File, "date": rv.Date, "rows": rv.Rows})
	if err != nil {
		writeGeoIPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"database": meta, "upload": rv})
}

func (s *Server) handleDeleteGeoIP(w http.ResponseWriter, r *http.Request) {
	if !s.geoipOn(w) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	was, err := s.cfg.GeoIP.Remove(ctx)
	target := ""
	if was != nil {
		target = was.Title
	}
	s.audit(r, "geoip.remove", target, err, nil)
	if err != nil {
		writeGeoIPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"removed": was})
}

func writeGeoIPError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, geoip.ErrNoUpload), errors.Is(err, geoip.ErrNone):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, geoip.ErrBusy):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "busy"})
	case errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}
