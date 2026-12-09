// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// The Files and Journal pages look at the host before an input is saved:
// which files a glob matches, and which systemd units there are to pick
// from. Both run as the engine's user, so what they see is what the
// engine may read; Vector runs as its own user and may see more or
// less, which the pages say.

const globMatchesMax = 50

func (s *Server) handleInputGlob(w http.ResponseWriter, r *http.Request) {
	pattern := strings.TrimSpace(r.URL.Query().Get("path"))
	if pattern == "" {
		writeError(w, http.StatusBadRequest, "path is required")
		return
	}
	if !filepath.IsAbs(pattern) {
		writeError(w, http.StatusBadRequest, "path must be absolute")
		return
	}
	matches, err := filepath.Glob(pattern)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad glob: "+err.Error())
		return
	}
	sort.Strings(matches)
	type match struct {
		Path     string    `json:"path"`
		Size     int64     `json:"size"`
		Modified time.Time `json:"modified"`
		Dir      bool      `json:"dir,omitempty"`
	}
	out := []match{}
	for _, m := range matches {
		if len(out) == globMatchesMax {
			break
		}
		st, err := os.Stat(m) // #nosec G703 -- an administrator's glob, read as the engine's user, absolute paths only
		if err != nil {
			continue // vanished or unreadable since the glob; not a file to show
		}
		out = append(out, match{Path: m, Size: st.Size(), Modified: st.ModTime().UTC(), Dir: st.IsDir()})
	}
	writeJSON(w, http.StatusOK, map[string]any{"matches": out, "count": len(matches), "truncated": len(matches) > len(out)})
}

// listUnits names the service units on the host; a test replaces it.
var listUnits = func(ctx context.Context) ([]string, error) {
	cmd := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager")
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return nil, &unitsError{strings.TrimSpace(string(ee.Stderr))}
		}
		return nil, err
	}
	var units []string
	for _, line := range bytes.Split(out, []byte("\n")) {
		f := bytes.Fields(line)
		if len(f) > 0 && bytes.HasSuffix(f[0], []byte(".service")) {
			units = append(units, string(f[0]))
		}
	}
	sort.Strings(units)
	return units, nil
}

type unitsError struct{ msg string }

func (e *unitsError) Error() string { return e.msg }

func (s *Server) handleInputUnits(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	units, err := listUnits(ctx)
	if err != nil {
		// Not an error for the page: a host without systemd, or one where
		// the engine may not ask, still takes units typed by hand.
		writeJSON(w, http.StatusOK, map[string]any{"units": []string{}, "error": "the host's units could not be listed: " + err.Error()})
		return
	}
	if units == nil {
		units = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"units": units})
}
