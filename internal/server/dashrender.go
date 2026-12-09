// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/jobs"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/render"
	"github.com/Wimanaconda/logline/internal/saved"
)

// ---- drawing a dashboard on the server ----------------------------------------------
// Reports, exports and embeds draw a dashboard where no browser runs
// (docs/DASHBOARDS.md, "Reports", "Embedding a panel"; D132-11 to 13):
// each panel's search runs as an account, as a job under the caps, and
// internal/render draws the results.

var (
	worldOnce sync.Once
	world     *render.World
	worldErr  error
)

// worldMap is the map panels' countries, read once from the UI's copy.
func worldMap() (*render.World, error) {
	worldOnce.Do(func() {
		b, err := fs.ReadFile(ui, "ui/vendor/world-110m.json")
		if err != nil {
			worldErr = err
			return
		}
		world, worldErr = render.LoadWorld(b)
	})
	return world, worldErr
}

// panelRange is the range a panel runs over: its own, else its base
// search's, else the view's (the dashboard's when the view sets none). A
// range that follows a time input takes the input's value from values
// ("earliest,latest"), else its default, else the view's.
func panelRange(d dashboard.Dashboard, p dashboard.Panel, earliest, latest string, values map[string]string) (string, string) {
	if earliest == "" {
		earliest, latest = d.Earliest, d.Latest
	}
	if latest == "" {
		latest = "now"
	}
	own := func(e, l string) (string, string, bool) {
		if e == "" {
			return "", "", false
		}
		if id := dashboard.RangeToken(e); id != "" {
			if v := values[id]; v != "" {
				if a, b, ok := strings.Cut(v, ","); ok && a != "" {
					if b == "" {
						b = "now"
					}
					return a, b, true
				}
			}
			for _, in := range d.Inputs {
				if in.ID == id && in.Earliest != "" {
					l := in.Latest
					if l == "" {
						l = "now"
					}
					return in.Earliest, l, true
				}
			}
			return earliest, latest, true
		}
		if l == "" {
			l = latest
		}
		return e, l, true
	}
	if e, l, ok := own(p.Earliest, p.Latest); ok {
		return e, l
	}
	if base, ok := d.Search(p.Base); ok {
		if e, l, ok := own(base.Earliest, base.Latest); ok {
			return e, l
		}
	}
	return earliest, latest
}

func panelLimit(p dashboard.Panel, max int) int {
	n := 1000
	if v, ok := p.Options["rows"].(float64); ok && v > 0 && (p.Type == "table" || p.Type == "events") {
		n = int(v)
	} else if p.Type == "table" {
		n = 200
	} else if p.Type == "events" {
		n = 50
	}
	if max > 0 && n > max {
		n = max
	}
	return n
}

// drawRequest is one drawing of a dashboard: as whom, over which range
// and input values, and which panels (all when empty).
type drawRequest struct {
	User             string
	Via              string
	Earliest, Latest string
	Values           map[string]string
	Panels           []string
	Timeout          time.Duration
	// Indexes is a token's own index list, cutting down User's access
	// as for any search the token runs (#412); nil leaves it whole.
	Indexes []string
}

// drawPanels runs the panels' searches as req.User, two at a time, and
// returns them with their results in the dashboard's order.
func (s *Server) drawPanels(ctx context.Context, d dashboard.Dashboard, req drawRequest) []render.PanelResult {
	var panels []dashboard.Panel
	for _, p := range d.Panels {
		if len(req.Panels) == 0 || containsString(req.Panels, p.ID) {
			panels = append(panels, p)
		}
	}
	out := make([]render.PanelResult, len(panels))
	if req.Timeout <= 0 {
		req.Timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for i, p := range panels {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			earliest, latest := panelRange(d, p, req.Earliest, req.Latest, req.Values)
			sr := SearchRequest{Query: d.Substitute(d.PanelQuery(p), req.Values), Earliest: earliest, Latest: latest, TZ: d.TZ, Limit: panelLimit(p, s.cfg.MaxEvents)}
			res, err := s.searchAs(ctx, req.User, req.Via, req.Indexes, sr)
			out[i] = render.PanelResult{Panel: p}
			if err != nil {
				out[i].Err = err.Error()
				return
			}
			out[i].Result = &render.Result{Columns: res.Columns, Rows: res.Rows, Events: res.Events, Limited: res.Limited}
		}()
	}
	wg.Wait()
	return out
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// searchAs runs one search as an account, cut down to indexes when it
// is a token's own list, as a job so it queues under that account's
// and the host's caps, and waits for it.
func (s *Server) searchAs(ctx context.Context, user, via string, indexes []string, req SearchRequest) (*SearchResponse, error) {
	if _, err := s.normalizeSearch(&req, 0); err != nil {
		return nil, err
	}
	owner := jobs.Owner{User: user, Via: via, RequestID: newRequestID(), Indexes: indexes}
	j, err := s.jobs.Submit(owner, req.Query, req, time.Minute)
	if err != nil {
		return nil, err
	}
	defer s.jobs.Delete(j.ID)
	snap, ok := s.jobs.Wait(ctx, j.ID)
	if !ok {
		return nil, errors.New("the search job went away")
	}
	switch snap.State {
	case jobs.Done:
		return snap.Result.(*SearchResponse), nil
	case jobs.Failed:
		return nil, snap.Err
	default:
		s.jobs.Cancel(j.ID)
		return nil, fmt.Errorf("the search did not finish in time (%s)", snap.State)
	}
}

func (s *Server) renderOptions(d dashboard.Dashboard) render.Options {
	o := render.Options{}
	if d.TZ != "" {
		if loc, err := time.LoadLocation(d.TZ); err == nil {
			o.Loc = loc
		}
	}
	if w, err := worldMap(); err == nil {
		o.World = w
	}
	return o
}

// reportFile draws the dashboard whole, as PDF or SVG.
func (s *Server) reportFile(ctx context.Context, d dashboard.Dashboard, req drawRequest, format string) ([]byte, string) {
	panels := s.drawPanels(ctx, d, req)
	o := s.renderOptions(d)
	earliest, latest := req.Earliest, req.Latest
	if earliest == "" {
		earliest, latest = d.Earliest, d.Latest
	}
	zone := d.TZ
	if zone == "" {
		zone = "UTC"
	}
	now := time.Now().UTC()
	if o.Loc != nil {
		now = now.In(o.Loc)
	}
	rep := render.Report{Title: d.Title, Subtitle: fmt.Sprintf("%s to %s, %s, generated %s by Logline", earliest, latest, zone, now.Format("2006-01-02 15:04")), Panels: panels}
	if format == dashboard.FormatSVG {
		return render.DashboardSVG(rep, o), "image/svg+xml"
	}
	return render.DashboardPDF(rep, o), "application/pdf"
}

// handleExportDashboard draws the dashboard as the caller, over the range
// and input values in the query (as the view's URL has them), and answers
// the file: GET /api/dashboards/{id}/export?format=pdf|svg.
func (s *Server) handleExportDashboard(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	d, ok := s.visible(w, p, r.PathValue("id"))
	if !ok {
		return
	}
	q := r.URL.Query()
	format := q.Get("format")
	if format == "" {
		format = dashboard.FormatPDF
	}
	if format != dashboard.FormatPDF && format != dashboard.FormatSVG {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "format is pdf or svg", "kind": "invalid"})
		return
	}
	values := map[string]string{}
	for k, v := range q {
		if strings.HasPrefix(k, "in.") && len(v) > 0 {
			values[strings.TrimPrefix(k, "in.")] = v[0]
		}
	}
	req := drawRequest{User: p.User.Name, Via: p.Via, Earliest: q.Get("earliest"), Latest: q.Get("latest"), Values: values, Indexes: p.Token.Indexes}
	file, ctype := s.reportFile(r.Context(), d, req, format)
	s.audit(r, "dashboard.export", d.ID, nil, map[string]any{"format": format, "bytes": len(file)})
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.%s"`, d.ID, time.Now().UTC().Format("20060102-1504"), format))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(file) // #nosec G705 -- a PDF or the engine's escaped SVG as an attachment with nosniff; best effort: a client that went away gets nothing
}

// ---- scheduled reports ---------------------------------------------------------------

// maxReportBytes bounds a report's attachment, as an alert's CSV is.
const maxReportBytes = 5 << 20

// mayChangeReports refuses, with 403, a change to a dashboard's reports
// by an account that may not schedule searches and send email: a report
// is both.
func mayChangeReports(w http.ResponseWriter, p principal, d dashboard.Dashboard, existing *dashboard.Dashboard) bool {
	var before []dashboard.Report
	if existing != nil {
		before = existing.Reports
	}
	if reportsEqual(d.Reports, before) || (p.can(auth.CapSearchesSchedule) && p.can(auth.CapAlertsWrite)) {
		return true
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "scheduling a report needs the " + string(auth.CapSearchesSchedule) + " and " + string(auth.CapAlertsWrite) + " capabilities", "kind": "forbidden",
		"capability": []string{string(auth.CapSearchesSchedule), string(auth.CapAlertsWrite)}})
	return false
}

func reportsEqual(a, b []dashboard.Report) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.ID != y.ID || x.Cron != y.Cron || x.Format != y.Format || x.Subject != y.Subject || x.Earliest != y.Earliest || x.Latest != y.Latest || x.Paused != y.Paused || strings.Join(x.To, ",") != strings.Join(y.To, ",") {
			return false
		}
	}
	return true
}

// RunDashboardReports runs the dashboards' scheduled reports at their
// minutes until ctx ends, on the leader only. A minute is claimed in the
// store before its run, so an engine that takes over the lead does not
// send it again; a missed minute is not caught up.
func (s *Server) RunDashboardReports(ctx context.Context) {
	if s.cfg.Dashboards == nil {
		return
	}
	for {
		now := time.Now()
		next := now.Truncate(time.Minute).Add(time.Minute)
		select {
		case <-ctx.Done():
			return
		case <-time.After(next.Sub(now)):
		}
		// The timer may fire a little early; the minute is the one it
		// was set for.
		s.dueReports(ctx, next)
	}
}

func (s *Server) dueReports(ctx context.Context, minute time.Time) {
	if s.cfg.Leader != nil && !s.cfg.Leader() {
		return
	}
	all, err := s.cfg.Dashboards.List()
	if err != nil {
		s.cfg.Logger.Warn("dashboard reports: cannot list the dashboards", "err", err.Error())
		return
	}
	for _, d := range all {
		loc := time.UTC
		if d.TZ != "" {
			if l, err := time.LoadLocation(d.TZ); err == nil {
				loc = l
			}
		}
		for _, rep := range d.Reports {
			if rep.Paused {
				continue
			}
			c, err := saved.ParseCron(rep.Cron)
			if err != nil || !c.Matches(minute.In(loc)) {
				continue
			}
			key := dashboard.ReportKey(d.ID, rep.ID)
			if ok, err := s.cfg.Dashboards.TakeReportMinute(key, minute); err != nil || !ok {
				if err != nil {
					s.cfg.Logger.Warn("dashboard report not run", "dashboard", d.ID, "report", rep.ID, "err", err.Error())
				}
				continue
			}
			s.goBackground(func(bg context.Context) {
				// Stopped by the reports' loop or by Close, whichever
				// comes first.
				rctx, cancel := context.WithCancel(ctx)
				defer cancel()
				defer context.AfterFunc(bg, cancel)()
				s.runReport(rctx, d, rep, minute)
			})
		}
	}
}

// runReport draws a report as the dashboard's owner and mails it.
func (s *Server) runReport(ctx context.Context, d dashboard.Dashboard, rep dashboard.Report, due time.Time) {
	key := dashboard.ReportKey(d.ID, rep.ID)
	st := dashboard.ReportState{LastDue: due}
	a := actor{user: d.Owner, via: "report", reqID: newRequestID()}
	err := func() error {
		if prob := s.ownerIssue(d.Owner, dashboardOwnerCaps...); prob != nil {
			return prob
		}
		if s.cfg.Mail == nil {
			return errors.New("email is not set up: Settings, Email")
		}
		file, ctype := s.reportFile(ctx, d, drawRequest{User: d.Owner, Via: "report", Earliest: rep.Earliest, Latest: rep.Latest}, rep.Format)
		if len(file) > maxReportBytes {
			return fmt.Errorf("the report is %d bytes, over the %d a message carries", len(file), maxReportBytes)
		}
		subject := rep.Subject
		if subject == "" {
			subject = "Logline report: " + d.Title
		}
		body := fmt.Sprintf("%s, drawn %s.\n", d.Title, time.Now().UTC().Format("2006-01-02 15:04 UTC"))
		if base := s.alertBaseURL(); base != "" {
			body += "\nOpen it: " + strings.TrimRight(base, "/") + "/#dashboards/" + d.ID + "\n"
		}
		body += fmt.Sprintf("\nThis report is scheduled on the dashboard (%s) by %s.\n", rep.Cron, d.Owner)
		name := fmt.Sprintf("%s-%s.%s", d.ID, due.UTC().Format("20060102-1504"), rep.Format)
		st.Bytes = len(file)
		return s.cfg.Mail.Send(ctx, rep.To, subject, body, notify.Attachment{Name: name, ContentType: ctype, Data: file})
	}()
	st.LastRun = time.Now().UTC()
	st.OK = err == nil
	if err != nil {
		st.Error = err.Error()
		s.cfg.Logger.Warn("dashboard report failed", "dashboard", d.ID, "report", rep.ID, "err", err.Error())
	}
	if serr := s.cfg.Dashboards.SetReportState(key, st); serr != nil {
		s.cfg.Logger.Warn("dashboard report state not saved", "dashboard", d.ID, "report", rep.ID, "err", serr.Error())
	}
	s.auditAs(a, "dashboard.report", d.ID, err, map[string]any{"report": rep.ID, "to": rep.To, "format": rep.Format, "bytes": st.Bytes})
}

// handleReportStates answers the last run of each of a dashboard's
// reports, for those who can edit it.
func (s *Server) handleReportStates(w http.ResponseWriter, r *http.Request) {
	if !s.dashboards(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	d, ok := s.visible(w, p, r.PathValue("id"))
	if !ok {
		return
	}
	if !canEdit(p, d) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only those who can edit the dashboard see its reports", "kind": "forbidden"})
		return
	}
	all, err := s.cfg.Dashboards.ReportStates()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{}
	for _, rep := range d.Reports {
		entry := map[string]any{}
		if st, ok := all[dashboard.ReportKey(d.ID, rep.ID)]; ok {
			entry["last"] = st
		}
		if c, err := saved.ParseCron(rep.Cron); err == nil && !rep.Paused {
			loc := time.UTC
			if d.TZ != "" {
				if l, err := time.LoadLocation(d.TZ); err == nil {
					loc = l
				}
			}
			if next := c.Next(time.Now().In(loc)); !next.IsZero() {
				entry["next"] = next.UTC()
			}
			entry["schedule"] = c.Describe()
		}
		out[rep.ID] = entry
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": out})
}
