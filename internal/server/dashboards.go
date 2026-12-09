// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
)

// ---- dashboards ---------------------------------------------------------------
// dashboards.read views every shared dashboard, the private ones of the
// account's own, and the private ones shared with it by name or role;
// dashboards.write creates one and changes or deletes
// the ones the account owns; dashboards.share makes one shared (a
// dashboard made without it is private); dashboards.admin sees, changes
// or deletes any. A private dashboard another account asks for is 404,
// as if it did not exist, so its id confirms nothing.

// dashboardSummary is a list entry: what the Dashboards page shows.
type dashboardSummary struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description,omitempty"`
	Owner       string    `json:"owner"`
	Panels      int       `json:"panels"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
	CanEdit     bool      `json:"can_edit"`
	Private     bool      `json:"private,omitempty"`
	Builtin     bool      `json:"builtin,omitempty"`
	Reads       []string  `json:"reads,omitempty"`
	Tags        []string  `json:"tags,omitempty"`
	Favorite    bool      `json:"favorite"`
	Home        bool      `json:"home,omitempty"`
	Folder      string    `json:"folder,omitempty"`
	// SharedWith is listed to those who can edit the dashboard; the rest
	// see Shared, that a private dashboard reached them by name or role.
	SharedWith *dashboard.Share `json:"shared_with,omitempty"`
	Shared     bool             `json:"shared,omitempty"`
	// First is the first panel's search with the inputs at their
	// defaults and its range, for a sparkline the viewer may ask for.
	First *firstSearch `json:"first,omitempty"`
	// Thumbnail is the panels' places and types, for a picture of the
	// layout on the list; drawing it costs no search.
	Thumbnail []thumbPanel `json:"thumbnail"`
}

type firstSearch struct {
	Type     string `json:"type"`
	Query    string `json:"query"`
	Earliest string `json:"earliest"`
	Latest   string `json:"latest"`
	TZ       string `json:"tz,omitempty"`
}

// firstOf is the dashboard's first panel (top row, then leftmost) as a
// search: its query with the inputs at their defaults, over its own
// range, else its base's, else the dashboard's (a range that follows a
// time input takes the input's default, else the dashboard's).
func firstOf(d dashboard.Dashboard) *firstSearch {
	if len(d.Panels) == 0 {
		return nil
	}
	p := d.Panels[0]
	for _, x := range d.Panels[1:] {
		if x.Layout.Y < p.Layout.Y || (x.Layout.Y == p.Layout.Y && x.Layout.X < p.Layout.X) {
			p = x
		}
	}
	earliest, latest := d.Earliest, d.Latest
	pick := func(e, l string) bool {
		if e == "" {
			return false
		}
		if id := dashboard.RangeToken(e); id != "" {
			for _, in := range d.Inputs {
				if in.ID == id && in.Earliest != "" {
					earliest, latest = in.Earliest, in.Latest
				}
			}
			return true
		}
		earliest, latest = e, l
		if latest == "" {
			latest = d.Latest
		}
		return true
	}
	if !pick(p.Earliest, p.Latest) {
		if base, ok := d.Search(p.Base); ok {
			pick(base.Earliest, base.Latest)
		}
	}
	if latest == "" {
		latest = "now"
	}
	return &firstSearch{Type: p.Type, Query: d.Substitute(d.PanelQuery(p), nil), Earliest: earliest, Latest: latest, TZ: d.TZ}
}

type thumbPanel struct {
	Type string `json:"type"`
	X    int    `json:"x"`
	Y    int    `json:"y"`
	W    int    `json:"w"`
	H    int    `json:"h"`
}

func (s *Server) dashboards(w http.ResponseWriter) bool {
	if s.cfg.Dashboards == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

func canEdit(p principal, d dashboard.Dashboard) bool {
	if d.Builtin {
		return false
	}
	return p.can(auth.CapDashboardsAdmin) || (p.can(auth.CapDashboardsWrite) && d.Owner == p.User.Name)
}

// canSee reports whether the account may know the dashboard exists: every
// shared one, its own private ones, the private ones shared with it or
// one of its roles, and all of them with dashboards.admin.
func canSee(p principal, d dashboard.Dashboard) bool {
	return !d.Private || d.Owner == p.User.Name || p.can(auth.CapDashboardsAdmin) || d.SharedWith.Has(p.User.Name, rolesOf(p))
}

// rolesOf is the account's roles as names: every role its directory
// groups mapped to, or its one role.
func rolesOf(p principal) []string {
	out := []string{string(p.User.Role)}
	for _, r := range p.User.Roles {
		out = append(out, string(r))
	}
	return out
}

// visible finds a dashboard the account may see, or answers 404 (a
// private dashboard of someone else's is as good as missing to them).
func (s *Server) visible(w http.ResponseWriter, p principal, id string) (dashboard.Dashboard, bool) {
	d, err := s.cfg.Dashboards.Get(id)
	if err == nil && !canSee(p, d) {
		err = dashboard.ErrNotFound
	}
	if err != nil {
		writeError(w, dashboardStatus(err), err.Error())
		return dashboard.Dashboard{}, false
	}
	return d, true
}

// maySetSharing refuses, with 403, a dashboard shared by an account
// without dashboards.share: with everyone, or with an account or role
// its saved copy was not shared with. A dashboard that is already shared
// may stay so under its owner's edits; making one private, or narrowing
// its list, never needs the capability.
func maySetSharing(w http.ResponseWriter, p principal, d dashboard.Dashboard, existing *dashboard.Dashboard) bool {
	if p.can(auth.CapDashboardsShare) {
		return true
	}
	var old *dashboard.Share
	if existing != nil {
		old = existing.SharedWith
	}
	if d.SharedWith.Widens(old) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "sharing a dashboard with accounts or roles requires the " + string(auth.CapDashboardsShare) + " capability", "kind": "forbidden", "capability": []string{string(auth.CapDashboardsShare)}})
		return false
	}
	if d.Private || (existing != nil && !existing.Private) {
		return true
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "sharing a dashboard requires the " + string(auth.CapDashboardsShare) + " capability; mark it private", "kind": "forbidden", "capability": []string{string(auth.CapDashboardsShare)}})
	return false
}

func (s *Server) handleDashboards(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	all, err := s.cfg.Dashboards.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, _ := principalFrom(r.Context())
	// Favorites are a convenience: a favorites file that cannot be read
	// is logged and the list shows without stars, rather than not at all.
	favs, err := s.cfg.Dashboards.Favorites(p.User.Name)
	if err != nil {
		s.cfg.Logger.Error("dashboard favorites unreadable", "request_id", RequestID(r.Context()), "user", p.User.Name, "err", err.Error())
		favs = nil
	}
	home, err := s.cfg.Dashboards.Home(p.User.Name)
	if err != nil {
		s.cfg.Logger.Error("dashboard home unreadable", "request_id", RequestID(r.Context()), "user", p.User.Name, "err", err.Error())
		home = ""
	}
	// A built-in the viewer can read none of the indexes of is left out
	// (opened by its URL, its panels find nothing, as any search there),
	// and so is another account's private dashboard.
	visible := all[:0:0]
	for _, d := range all {
		if d.Builtin && !readsAny(p.Access.Indexes, d.Reads) {
			continue
		}
		if !canSee(p, d) {
			continue
		}
		visible = append(visible, d)
	}
	all = visible
	out := make([]dashboardSummary, len(all))
	for i, d := range all {
		out[i] = dashboardSummary{ID: d.ID, Title: d.Title, Description: d.Description, Owner: d.Owner, Panels: len(d.Panels),
			UpdatedAt: d.UpdatedAt, UpdatedBy: d.UpdatedBy, CanEdit: canEdit(p, d), Private: d.Private, Builtin: d.Builtin, Reads: d.Reads, Tags: d.Tags,
			Favorite: slices.Contains(favs, d.ID), Home: d.ID == home, Folder: d.Folder, First: firstOf(d), Thumbnail: make([]thumbPanel, len(d.Panels))}
		if d.Builtin {
			out[i].Folder = "Logline"
		}
		if out[i].CanEdit {
			out[i].SharedWith = d.SharedWith
		} else if d.Private && d.Owner != p.User.Name && d.SharedWith.Has(p.User.Name, rolesOf(p)) {
			out[i].Shared = true
		}
		for j, pn := range d.Panels {
			out[i].Thumbnail[j] = thumbPanel{pn.Type, pn.Layout.X, pn.Layout.Y, pn.Layout.W, pn.Layout.H}
		}
	}
	// The home is only named when the viewer can still see it.
	visibleHome := ""
	for _, d := range out {
		if d.Home {
			visibleHome = d.ID
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"dashboards": out, "types": dashboard.Types, "home": visibleHome})
}

// handleHome answers the caller's home dashboard: GET /api/dashboard-home
// gives {"id": ...} ("" with none, or when the caller can no longer see
// it); PUT with {"id": ...} sets it, "" clears it.
func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	if r.Method == http.MethodGet {
		id, err := s.cfg.Dashboards.Home(p.User.Name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if id != "" {
			if d, err := s.cfg.Dashboards.Get(id); err != nil || !canSee(p, d) {
				id = ""
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id})
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.ID != "" {
		if _, ok := s.visible(w, p, req.ID); !ok {
			return
		}
	}
	if err := s.cfg.Dashboards.SetHome(p.User.Name, req.ID); err != nil {
		writeError(w, dashboardStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": req.ID})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	d, ok := s.visible(w, p, r.PathValue("id"))
	if !ok {
		return
	}
	out := map[string]any{"dashboard": d, "can_edit": canEdit(p, d)}
	// Reports and embed links that no longer draw as the owner, said on
	// the dashboard (#412).
	if prob := s.dashboardOwnerProblem(d); prob != nil {
		out["owner_problem"] = prob
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	var d dashboard.Dashboard
	if !decode(w, r, &d) {
		return
	}
	p, _ := principalFrom(r.Context())
	d.Owner, d.UpdatedBy = p.User.Name, p.User.Name
	if !maySetSharing(w, p, d, nil) || !mayChangeReports(w, p, d, nil) {
		return
	}
	if err := checkPanelOptions(d); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	created, err := s.cfg.Dashboards.Create(d)
	s.audit(r, "dashboard.create", created.ID, err, map[string]any{"title": d.Title, "panels": len(d.Panels), "searches": len(d.Searches), "private": d.Private, "shared_with": d.SharedWith})
	if err != nil {
		writeDashboardError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"dashboard": created, "can_edit": true})
}

// handleUpdateDashboard replaces a dashboard. The body's updated_at, when
// set, is the version the caller edited; a dashboard that changed since
// answers 409 so nobody's work is overwritten unseen.
func (s *Server) handleUpdateDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	id := r.PathValue("id")
	p, _ := principalFrom(r.Context())
	existing, ok := s.visible(w, p, id)
	if !ok {
		return
	}
	if !canEdit(p, existing) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the owner or an admin can change this dashboard", "kind": "forbidden"})
		return
	}
	var d dashboard.Dashboard
	if !decode(w, r, &d) {
		return
	}
	d.ID, d.UpdatedBy = id, p.User.Name
	if !maySetSharing(w, p, d, &existing) || !mayChangeReports(w, p, d, &existing) || !s.dashboardOwnerChange(w, r, p, existing, d) {
		return
	}
	if err := checkPanelOptions(d); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	updated, err := s.cfg.Dashboards.Update(d, d.UpdatedAt)
	s.audit(r, "dashboard.update", id, err, map[string]any{"title": d.Title, "panels": len(d.Panels), "searches": len(d.Searches), "owner": existing.Owner, "private": d.Private, "shared_with": d.SharedWith})
	if err != nil {
		writeDashboardError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dashboard": updated, "can_edit": true})
}

func (s *Server) handleDeleteDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	id := r.PathValue("id")
	p, _ := principalFrom(r.Context())
	existing, ok := s.visible(w, p, id)
	if !ok {
		return
	}
	if !canEdit(p, existing) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the owner or an admin can delete this dashboard", "kind": "forbidden"})
		return
	}
	err := s.cfg.Dashboards.Delete(id)
	s.audit(r, "dashboard.delete", id, err, map[string]any{"title": existing.Title, "owner": existing.Owner, "private": existing.Private})
	if err != nil {
		writeDashboardError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleFavorite marks or unmarks a dashboard as one of the caller's
// favorites: PUT /api/dashboards/{id}/favorite {"favorite": true}.
func (s *Server) handleFavorite(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	var req struct {
		Favorite bool `json:"favorite"`
	}
	if !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	if _, ok := s.visible(w, p, r.PathValue("id")); !ok {
		return
	}
	if err := s.cfg.Dashboards.SetFavorite(p.User.Name, r.PathValue("id"), req.Favorite); err != nil {
		writeError(w, dashboardStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"favorite": req.Favorite})
}

func dashboardStatus(err error) int {
	switch {
	case errors.Is(err, dashboard.ErrBuiltin):
		return http.StatusForbidden
	case errors.Is(err, dashboard.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, dashboard.ErrExists), errors.Is(err, dashboard.ErrConflict):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func writeDashboardError(w http.ResponseWriter, err error) {
	var ve *dashboard.ValidationError
	switch {
	case errors.Is(err, dashboard.ErrReserved):
		// Its own kind, so an import that carried a built-in's id can
		// drop the id and try again.
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "reserved"})
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
	case errors.Is(err, dashboard.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
	case errors.Is(err, dashboard.ErrExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "exists"})
	default:
		writeError(w, dashboardStatus(err), err.Error())
	}
}

// readsAny reports whether the patterns reach any of the indexes a
// built-in reads.
func readsAny(mine, reads []string) bool {
	for _, r := range reads {
		if auth.IndexesCover(mine, []string{r}) {
			return true
		}
	}
	return false
}
