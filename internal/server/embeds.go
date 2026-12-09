// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"html"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/render"
)

// ---- embedded panels ---------------------------------------------------------------
// A secret link draws one panel without a sign-in (D132-13): its search
// runs as the dashboard's owner with the inputs at their defaults, at
// most once a minute, and the drawing is SVG.

// embedTTL is how long a drawing answers before the search runs again.
const embedTTL = time.Minute

type embedEntry struct {
	mu  sync.Mutex
	svg []byte
	at  time.Time
}

type embedCache struct {
	mu sync.Mutex
	m  map[string]*embedEntry
}

func (c *embedCache) entry(id string) *embedEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*embedEntry{}
	}
	e := c.m[id]
	if e == nil {
		e = &embedEntry{}
		c.m[id] = e
	}
	return e
}

func (c *embedCache) drop(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.m, id)
}

// embedView is a link as its dashboard's editors see it: never the
// secret, which only the answer to its creation carries.
type embedView struct {
	ID         string    `json:"id"`
	Panel      string    `json:"panel"`
	PanelTitle string    `json:"panel_title"`
	CreatedBy  string    `json:"created_by"`
	Created    time.Time `json:"created"`
	Draws      int64     `json:"draws"`
	LastDraw   time.Time `json:"last_draw,omitempty"`
}

func viewEmbed(d dashboard.Dashboard, e dashboard.Embed) embedView {
	v := embedView{ID: e.ID, Panel: e.Panel, CreatedBy: e.CreatedBy, Created: e.Created, Draws: e.Draws, LastDraw: e.LastDraw}
	for _, p := range d.Panels {
		if p.ID == e.Panel {
			v.PanelTitle = p.Title
		}
	}
	return v
}

// editableDashboard finds a dashboard the caller can edit, or answers.
func (s *Server) editableDashboard(w http.ResponseWriter, r *http.Request) (principal, dashboard.Dashboard, bool) {
	p, _ := principalFrom(r.Context())
	if !s.dashboards(w) {
		return p, dashboard.Dashboard{}, false
	}
	d, ok := s.visible(w, p, r.PathValue("id"))
	if !ok {
		return p, d, false
	}
	if !canEdit(p, d) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only those who can edit the dashboard manage its embed links", "kind": "forbidden"})
		return p, d, false
	}
	return p, d, true
}

func (s *Server) handleEmbeds(w http.ResponseWriter, r *http.Request) {
	_, d, ok := s.editableDashboard(w, r)
	if !ok {
		return
	}
	all, err := s.cfg.Dashboards.Embeds(d.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]embedView, len(all))
	for i, e := range all {
		out[i] = viewEmbed(d, e)
	}
	writeJSON(w, http.StatusOK, map[string]any{"embeds": out})
}

// handleCreateEmbed makes a link to a panel. Anyone with the link sees
// what the owner sees in that panel, so it is a share decision: it needs
// dashboards.share as well as the right to edit the dashboard.
func (s *Server) handleCreateEmbed(w http.ResponseWriter, r *http.Request) {
	p, d, ok := s.editableDashboard(w, r)
	if !ok {
		return
	}
	if !p.can(auth.CapDashboardsShare) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "an embed link shows the panel to anyone who has it; making one needs the " + string(auth.CapDashboardsShare) + " capability", "kind": "forbidden", "capability": []string{string(auth.CapDashboardsShare)}})
		return
	}
	var req struct {
		Panel string `json:"panel"`
	}
	if !decode(w, r, &req) {
		return
	}
	// The link draws the panel as the dashboard's owner (#412).
	if !s.coversOwner(p, d.Owner, dashboardOwnerCaps...) {
		s.audit(r, "dashboard.embed.create", d.ID, errOwnerAccess, map[string]any{"owner": d.Owner, "panel": req.Panel})
		writeOwnerAccess(w, d.Owner)
		return
	}
	e, token, err := s.cfg.Dashboards.CreateEmbed(d.ID, req.Panel, p.User.Name)
	s.audit(r, "dashboard.embed.create", d.ID, err, map[string]any{"embed": e.ID, "panel": req.Panel})
	if err != nil {
		writeDashboardError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"embed": viewEmbed(d, e), "url": "/embed/" + token, "image": "/embed/" + token + ".svg"})
}

func (s *Server) handleDeleteEmbed(w http.ResponseWriter, r *http.Request) {
	_, d, ok := s.editableDashboard(w, r)
	if !ok {
		return
	}
	id := r.PathValue("eid")
	err := s.cfg.Dashboards.DeleteEmbed(d.ID, id)
	s.audit(r, "dashboard.embed.delete", d.ID, err, map[string]any{"embed": id})
	if errors.Is(err, dashboard.ErrEmbedNotFound) {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.embeds.drop(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleEmbed answers /embed/<token> (a page with the panel) and
// /embed/<token>.svg (the drawing), without a sign-in. Any framing site
// may show them; nothing else of the UI may be framed.
func (s *Server) handleEmbed(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Del("X-Frame-Options")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors *; form-action 'none'; base-uri 'none'")
	h.Set("Cache-Control", "no-store")
	token := r.PathValue("token")
	image := strings.HasSuffix(token, ".svg")
	token = strings.TrimSuffix(token, ".svg")
	notFound := func() {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("This embed link does not exist, or was revoked.\n")) // best effort
	}
	if s.cfg.Dashboards == nil {
		notFound()
		return
	}
	e, err := s.cfg.Dashboards.FindEmbed(token)
	if err != nil {
		notFound()
		return
	}
	d, err := s.cfg.Dashboards.Get(e.Dashboard)
	if err != nil {
		notFound()
		return
	}
	var panel *dashboard.Panel
	for i := range d.Panels {
		if d.Panels[i].ID == e.Panel {
			panel = &d.Panels[i]
		}
	}
	if panel == nil {
		notFound()
		return
	}
	// The owner's account must still exist, be enabled, hold what the
	// drawing needs and read some index: a link outlives none of them,
	// and the dashboard's page says why (#412).
	if s.ownerIssue(d.Owner, dashboardOwnerCaps...) != nil {
		notFound()
		return
	}
	svg := s.embedSVG(r.Context(), d, *panel, e)
	if image {
		h.Set("Content-Type", "image/svg+xml")
		_, _ = w.Write(svg) // #nosec G705 -- the engine's own drawing, every text escaped (render.escapeXML), no colour from options, served with default-src 'none'; best effort: a client that went away gets nothing
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	title := panel.Title
	if title == "" {
		title = d.Title
	}
	page := `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="refresh" content="60">` +
		`<title>` + html.EscapeString(title) + `</title><style>html,body{margin:0;background:#f6f7f9}svg{display:block;width:100%;height:auto}</style></head><body>` +
		string(svg) + `</body></html>`
	_, _ = w.Write([]byte(page)) // #nosec G705 -- the title is escaped and the drawing's text too, and the page is served with default-src 'none'; best effort: a client that went away gets nothing
}

// embedSVG is the panel's drawing, from the cache when it is younger
// than embedTTL; otherwise its search runs as the owner, and the run is
// counted. One link runs one search at a time.
func (s *Server) embedSVG(ctx context.Context, d dashboard.Dashboard, p dashboard.Panel, e dashboard.Embed) []byte {
	ent := s.embeds.entry(e.ID)
	ent.mu.Lock()
	defer ent.mu.Unlock()
	if ent.svg != nil && time.Since(ent.at) < embedTTL {
		return ent.svg
	}
	results := s.drawPanels(ctx, d, drawRequest{User: d.Owner, Via: "embed", Panels: []string{p.ID}, Timeout: 30 * time.Second})
	pr := render.PanelResult{Panel: p, Err: "the panel did not run"}
	if len(results) == 1 {
		pr = results[0]
	}
	ent.svg, ent.at = render.PanelSVG(pr, s.renderOptions(d), 800), time.Now()
	if err := s.cfg.Dashboards.CountDraw(e.ID); err != nil {
		s.cfg.Logger.Warn("embed draw not counted", "embed", e.ID, "err", err.Error())
	}
	return ent.svg
}
