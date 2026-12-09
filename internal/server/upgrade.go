// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/release"
)

// The Upgrade page (Settings, Upgrade; docs/decisions/UPGRADE-UI.md):
// what this host runs, the newest release with its notes, the releases
// staged, the last upgrade and the history. The steps themselves are
// the helper's jobs (ops: upgrade-fetch, upgrade-stage,
// upgrade-staged-check, upgrade, upgrade-rollback-check,
// upgrade-rollback); the engine only reads, keeps an upload until the
// helper stages it, and asks the release server for the newest release.

// latestEvery is how often the page's view of the newest release is
// asked for again; ?refresh=1 asks at once.
const latestEvery = 15 * time.Minute

// maxUploads is how many uploads the engine keeps waiting to be staged;
// uploadTTL how long one waits.
const (
	maxUploads = 2
	uploadTTL  = 24 * time.Hour
)

func (s *Server) releaseClient() release.Client {
	return release.Client{URL: s.cfg.ReleaseServer, Version: s.cfg.Version, HTTP: egress.Client(egress.PurposeRelease, 15*time.Second)}
}

// latestRelease is the newest release, as last asked. With the update
// check turned off (the switch, or LOGLINE_UPDATE_CHECK=off) the page
// does not ask on its own; refresh (the page's "Ask now") asks anyway,
// as someone chose to. An answer is kept for the
// update notice too, and the last kept answer stands in until this
// engine asks.
func (s *Server) latestRelease(ctx context.Context, refresh bool) (*release.Manifest, string, time.Time) {
	now := time.Now().UTC()
	_, kept, set, _ := s.noticeState(now)
	s.latestMu.Lock()
	ask := refresh || (!s.turnedOff(set) && (s.latestAt.IsZero() || now.Sub(s.latestAt) > latestEvery))
	if !ask {
		if s.latest == nil {
			if m := kept.verified(); m != nil {
				s.latest, s.latestAt = m, kept.Checked
			}
		}
		defer s.latestMu.Unlock()
		return s.latest, s.latestErr, s.latestAt
	}
	m, err := s.releaseClient().Manifest(ctx, "latest")
	s.latestAt = now
	if err != nil {
		// The last good answer stays shown, with the error beside it.
		s.latestErr = release.Explain(err).Error()
		if s.latest == nil {
			s.latest = kept.verified()
		}
	} else {
		s.latest, s.latestErr = m, ""
	}
	latest, lerr, at := s.latest, s.latestErr, s.latestAt
	s.latestMu.Unlock()
	if err == nil {
		if serr := s.storeLatest(m, nil, now); serr != nil {
			s.cfg.Logger.Warn("the newest release was not kept for the update notice", "err", serr.Error())
		}
	}
	return latest, lerr, at
}

// upgradeRollback says whether the last upgrade can be rolled back, as
// far as the engine can tell; the rollback's own check says for certain.
type upgradeRollback struct {
	Possible bool      `json:"possible"`
	To       string    `json:"to,omitempty"`   // the version it goes back to
	From     string    `json:"from,omitempty"` // the version the upgrade went to
	At       time.Time `json:"at,omitzero"`
	Backup   string    `json:"backup,omitempty"`
	Why      string    `json:"why,omitempty"` // why not
	// Recorded is the version upgrade.json named when the kept binary
	// reports another (To).
	Recorded string `json:"recorded,omitempty"`
}

// keptVersion is the version the kept engine binary reports, asked once
// per file (its size and time) rather than on every look at the page.
var keptVersion = func() func(ctx context.Context, path string) string {
	var mu sync.Mutex
	seen := map[string]string{}
	return func(ctx context.Context, path string) string {
		fi, err := os.Stat(path)
		if err != nil {
			return ""
		}
		key := fmt.Sprintf("%s|%d|%d", path, fi.Size(), fi.ModTime().UnixNano())
		mu.Lock()
		v, ok := seen[key]
		mu.Unlock()
		if ok {
			return v
		}
		v = install.BinaryVersion(ctx, path)
		mu.Lock()
		seen[key] = v
		mu.Unlock()
		return v
	}
}()

func (s *Server) handleUpgradeState(w http.ResponseWriter, r *http.Request) {
	p := s.paths()
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	out := map[string]any{
		"version":   s.cfg.Version,
		"arch":      runtime.GOARCH,
		"os":        runtime.GOOS,
		"installed": p.Installed(),
		"server":    s.releaseClient().URL,
		"helper":    s.helper().Ping(ctx) == nil,
	}
	if out["server"] == "" {
		out["server"] = release.Server()
	}
	// Every host may fetch a release since 1.9.0; the field stays for
	// the page until 2.0.
	out["licensed"] = true
	staged, err := release.Staging{Dir: p.Upgrades()}.List()
	if err != nil {
		out["staged_error"] = err.Error()
	}
	if staged == nil {
		staged = []release.Staged{}
	}
	out["staged"] = staged
	hist, err := install.ReadUpgradeHistory(p, 50)
	if err != nil {
		out["history_error"] = err.Error()
	}
	if hist == nil {
		hist = []install.HistoryEntry{}
	}
	out["history"] = hist
	out["uploads"] = s.listUploads()
	rb := upgradeRollback{}
	if rec, err := install.ReadUpgradeRecord(p); err == nil {
		// The rollback goes back to what the kept binary reports, which
		// its check says too; a record written before #361 may name
		// install.json's version instead.
		if rec.Outcome != "rolled-back" {
			if kept := keptVersion(ctx, rec.PreviousBinary); kept != "" && kept != rec.FromEngine {
				rb.Recorded = rec.FromEngine
				if rec.FromEngineRecorded == "" {
					rec.FromEngineRecorded = rec.FromEngine
				}
				rec.FromEngine = kept
			}
		}
		out["record"] = rec
		rb.To, rb.From, rb.At, rb.Backup = rec.FromEngine, rec.ToEngine, rec.At, filepath.Base(rec.Backup)
		if rec.Backup == "" {
			rb.Backup = ""
		}
		_, perr := os.Stat(rec.PreviousBinary)
		switch {
		case rec.Outcome == "rolled-back":
			rb.Why = fmt.Sprintf("the upgrade of %s was rolled back already", rec.At.Format(time.RFC3339))
		case rec.PreviousBinary == "" || perr != nil:
			rb.Why = "the engine binary of before the upgrade is not kept on this host"
		case rec.FromEngine == "":
			rb.Why = "the upgrade does not say which version it came from"
		default:
			rb.Possible = true
		}
	} else {
		rb.Why = "no upgrade has run on this host since its install"
	}
	out["rollback"] = rb
	refresh := r.URL.Query().Get("refresh") == "1"
	if m, lerr, at := s.latestRelease(ctx, refresh); m != nil || lerr != "" {
		out["latest"], out["latest_error"], out["latest_checked"] = m, lerr, at
		if m != nil {
			out["newer"] = release.Less(s.cfg.Version, m.Version)
		}
	}
	if loc, ok, err := install.LoadCluster(p); err == nil && ok {
		out["cluster"] = map[string]any{"name": loc.Name, "this": loc.This}
	}
	out["check"] = s.checkView(time.Now().UTC())
	writeJSON(w, http.StatusOK, out)
}

// listUploads is the uploads waiting to be staged, newest first; old
// ones and the ones past maxUploads are removed.
func (s *Server) listUploads() []release.UploadMeta {
	dir := s.paths().UpgradeUploads()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []release.UploadMeta{}
	}
	var out []release.UploadMeta
	for _, e := range entries {
		if !e.IsDir() || !release.ValidUploadID(e.Name()) {
			continue
		}
		var m release.UploadMeta
		data, err := os.ReadFile(filepath.Join(dir, e.Name(), release.UploadMetaFile)) // #nosec G304 -- an upload's record under the data directory, named by a checked id
		if err != nil || json.Unmarshal(data, &m) != nil || time.Since(m.At) > uploadTTL {
			os.RemoveAll(filepath.Join(dir, e.Name())) // best effort: an unreadable or old upload goes
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	for len(out) > maxUploads {
		os.RemoveAll(filepath.Join(dir, out[len(out)-1].ID)) // best effort: the next listing tries again
		out = out[:len(out)-1]
	}
	if out == nil {
		out = []release.UploadMeta{}
	}
	return out
}

// handleUpgradeUpload is POST /api/upgrade/uploads?name=FILE: the body
// is a release's binary or a tarball holding it, kept until the helper
// stages it (the upgrade-stage step), which verifies it; the engine only
// says what it is and its sum.
func (s *Server) handleUpgradeUpload(w http.ResponseWriter, r *http.Request) {
	dir := s.paths().UpgradeUploads()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.listUploads() // prunes
	now := time.Now().UTC()
	id := release.NewUploadID(now)
	updir := filepath.Join(dir, id)
	if err := os.Mkdir(updir, 0o750); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(updir) // best effort: a failed upload leaves nothing
		}
	}()
	f, err := os.OpenFile(filepath.Join(updir, release.UploadFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640) // #nosec G304 -- a new upload's file under the data directory, named by a random id, O_EXCL
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h := sha256.New()
	var head [4]byte
	hw := &headWriter{buf: head[:0:4]}
	extendUpload(w)
	n, err := io.Copy(io.MultiWriter(f, h, hw), http.MaxBytesReader(w, r.Body, release.MaxBinary))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "the file is larger than a release's binary is (1 GiB)")
			return
		}
		writeError(w, http.StatusBadRequest, "the upload stopped: "+err.Error())
		return
	}
	kind := ""
	switch b := hw.buf; {
	case len(b) == 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F':
		kind = "binary"
	case len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b:
		kind = "tarball"
	default:
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("this is neither a Linux binary nor a .tar.gz: upload %s as logline.cloud lists it, or a tarball that holds it", release.BinaryName(runtime.GOARCH)))
		return
	}
	a := actorOf(r)
	meta := release.UploadMeta{ID: id, Name: uploadName(r), Size: n, SHA256: hex.EncodeToString(h.Sum(nil)), Kind: kind, At: now, Actor: a.user}
	data, _ := json.MarshalIndent(meta, "", "  ") // cannot fail: plain fields
	if err := os.WriteFile(filepath.Join(updir, release.UploadMetaFile), data, 0o640); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ok = true
	s.audit(r, "upgrade.upload", meta.Name, nil, map[string]any{"upload": id, "size": n, "sha256": meta.SHA256, "kind": kind})
	writeJSON(w, http.StatusCreated, map[string]any{"upload": meta, "match": s.matchRelease(r.Context(), meta.SHA256)})
}

// matchRelease names the release whose binary for this host has the
// sum, among the newest and the staged ones, when one does: the page
// then knows the version without asking.
func (s *Server) matchRelease(ctx context.Context, sum string) string {
	name := release.BinaryName(runtime.GOARCH)
	if m, _, _ := s.latestRelease(ctx, false); m != nil {
		if f, ok := m.File(name); ok && strings.EqualFold(f.SHA256, sum) {
			return m.Version
		}
	}
	return ""
}

// headWriter keeps the first bytes written to it.
type headWriter struct{ buf []byte }

func (h *headWriter) Write(b []byte) (int, error) {
	if room := cap(h.buf) - len(h.buf); room > 0 {
		if len(b) < room {
			room = len(b)
		}
		h.buf = append(h.buf, b[:room]...)
	}
	return len(b), nil
}

// handleUpgradeManifest is PUT /api/upgrade/uploads/{id}/manifest: the
// release's signed manifest for an upload, for a host that does not
// reach logline.cloud. It is verified here for the page's sake, and
// again by the helper when it stages.
func (s *Server) handleUpgradeManifest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !release.ValidUploadID(id) {
		writeError(w, http.StatusNotFound, "no such upload")
		return
	}
	updir := filepath.Join(s.paths().UpgradeUploads(), id)
	metaPath := filepath.Join(updir, release.UploadMetaFile)
	raw, err := os.ReadFile(metaPath) // #nosec G304 G703 -- the id passed release.ValidUploadID (a timestamp and hex, no separator or dot) and the path is under the upgrade uploads directory
	if err != nil {
		writeError(w, http.StatusNotFound, "no such upload")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m, err := release.ParseManifest(data)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	var meta release.UploadMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f, ok := m.File(release.BinaryName(runtime.GOARCH)); meta.Kind == "binary" && (!ok || !strings.EqualFold(f.SHA256, meta.SHA256)) {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("the upload is not release %s's %s: its SHA-256 differs from the manifest's", m.Version, release.BinaryName(runtime.GOARCH)))
		return
	}
	if err := os.WriteFile(filepath.Join(updir, release.UploadManifestFile), data, 0o640); err != nil { // #nosec G703 -- the id passed release.ValidUploadID (a timestamp and hex, no separator or dot) and the path is under the upgrade uploads directory
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	meta.Manifest = true
	out, _ := json.MarshalIndent(meta, "", "  ") // cannot fail: plain fields
	err = os.WriteFile(metaPath, out, 0o640)     // #nosec G703 -- the id passed release.ValidUploadID (a timestamp and hex, no separator or dot) and the path is under the upgrade uploads directory
	s.audit(r, "upgrade.manifest", meta.Name, err, map[string]any{"upload": id, "version": m.Version})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"upload": meta, "version": m.Version})
}
