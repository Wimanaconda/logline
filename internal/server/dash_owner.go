// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
)

// The run-as rules for dashboards (#412, D-SEC-2): a dashboard's
// scheduled reports and embed links draw it as its owner, so a change
// by someone else to what it runs, while it has either, needs access
// that covers the owner's.

// dashboardOwnerCaps are what drawing a dashboard as its owner needs of
// the owner, and of someone who changes it for them.
var dashboardOwnerCaps = []auth.Capability{auth.CapSearch, auth.CapDashboardsRead}

// hasEmbeds reports whether the dashboard has an embed link; an error
// reading them counts as yes, so the check is not skipped.
func (s *Server) hasEmbeds(id string) bool {
	all, err := s.cfg.Dashboards.Embeds(id)
	return err != nil || len(all) > 0
}

// dashboardActsChanged reports whether an update changes what the
// dashboard runs: its base searches, inputs, range, time zone, or a
// panel's search or range. Titles, layout and drawing options do not.
func dashboardActsChanged(old, up dashboard.Dashboard) bool {
	type run struct{ ID, Base, Query, Earliest, Latest string }
	runs := func(d dashboard.Dashboard) any {
		ps := make([]run, len(d.Panels))
		for i, p := range d.Panels {
			ps[i] = run{p.ID, p.Base, strings.TrimSpace(p.Query), p.Earliest, p.Latest}
		}
		return []any{d.Searches, d.Inputs, d.Earliest, d.Latest, d.TZ, ps}
	}
	return !sameJSON(runs(old), runs(up))
}

// dashboardOwnerChange refuses, with 403 owner_access, a change by an
// account other than the owner to what a dashboard with reports or
// embed links runs, or to its reports, when the account's access does
// not cover the owner's. It answers and returns false when refused.
func (s *Server) dashboardOwnerChange(w http.ResponseWriter, r *http.Request, p principal, existing, up dashboard.Dashboard) bool {
	if existing.Owner == p.User.Name {
		return true
	}
	runsAsOwner := len(existing.Reports) > 0 || len(up.Reports) > 0 || s.hasEmbeds(existing.ID)
	if !runsAsOwner || (!dashboardActsChanged(existing, up) && reportsEqual(up.Reports, existing.Reports)) {
		return true
	}
	if s.coversOwner(p, existing.Owner, dashboardOwnerCaps...) {
		return true
	}
	s.audit(r, "dashboard.update", existing.ID, errOwnerAccess, map[string]any{"owner": existing.Owner, "title": existing.Title})
	writeOwnerAccess(w, existing.Owner)
	return false
}

// dashboardOwnerProblem is why the dashboard's reports and embed links
// do not draw as its owner now; nil when they do or it has neither.
func (s *Server) dashboardOwnerProblem(d dashboard.Dashboard) *ownerProblem {
	if len(d.Reports) == 0 && !s.hasEmbeds(d.ID) {
		return nil
	}
	return s.ownerIssue(d.Owner, dashboardOwnerCaps...)
}

// ---- panel options that reach the drawing ---------------------------------------

var (
	hexColorRe = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)
	// paletteColors are the named colours a panel option may use: the
	// UI's own palette.
	paletteColors = map[string]bool{"ok": true, "warn": true, "bad": true, "accent": true, "muted": true, "text": true,
		"chart-1": true, "chart-2": true, "chart-3": true, "chart-4": true, "chart-5": true, "chart-6": true, "chart-7": true, "chart-8": true, "chart-9": true, "chart-10": true}
)

// validColor reports whether v is a colour a panel may name.
func validColor(v string) bool { return hexColorRe.MatchString(v) || paletteColors[v] }

// checkPanelOptions refuses a panel option that would reach the drawing
// (internal/render, the PDF and SVG exports and embeds) as markup: a
// colour option (any key naming a colour) must be #rgb, #rrggbb or one
// of the palette's names, alone or in a list.
func checkPanelOptions(d dashboard.Dashboard) error {
	for _, p := range d.Panels {
		for k, v := range p.Options {
			key := strings.ToLower(k)
			if !strings.Contains(key, "color") && !strings.Contains(key, "colour") && key != "palette" {
				continue
			}
			var list []any
			switch x := v.(type) {
			case nil:
				continue
			case string:
				list = []any{x}
			case []any:
				list = x
			case map[string]any:
				for _, y := range x {
					list = append(list, y)
				}
			default:
				return fmt.Errorf("panel %q: option %s must be a colour (#rgb, #rrggbb or a palette name)", p.Title, k)
			}
			for _, c := range list {
				s, ok := c.(string)
				if !ok || !validColor(strings.TrimSpace(s)) {
					return fmt.Errorf("panel %q: option %s must be a colour (#rgb, #rrggbb or a palette name), not %v", p.Title, k, c)
				}
			}
		}
	}
	return nil
}
