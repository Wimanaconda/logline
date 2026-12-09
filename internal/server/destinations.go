// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/saved"
)

// ---- chat and paging destinations (docs/NOTIFICATIONS.md) -------------------------
// settings.write defines them (Settings, Chat and paging); alerts.write
// picks them in an alert's actions, previews and tests a message;
// inbox.admin picks one for the inbox's notices. The secrets go in and
// never come out.

func (s *Server) registerDestinationRoutes() {
	use := needs(auth.CapSettingsWrite, auth.CapAlertsWrite, auth.CapSearchesAdmin, auth.CapInboxAdmin)
	admin := needs(auth.CapSettingsWrite)
	s.mux.HandleFunc("GET /api/destinations", s.require(use, s.handleDestinations))
	s.mux.HandleFunc("POST /api/destinations", s.require(admin, s.handleCreateDestination))
	s.mux.HandleFunc("POST /api/destinations/preview", s.require(use, s.handlePreviewDestination))
	s.mux.HandleFunc("POST /api/destinations/test", s.require(use, s.handleTestDestination))
	s.mux.HandleFunc("GET /api/destinations/{id}", s.require(use, s.handleDestination))
	s.mux.HandleFunc("PUT /api/destinations/{id}", s.require(admin, s.handleUpdateDestination))
	s.mux.HandleFunc("DELETE /api/destinations/{id}", s.require(admin, s.handleDeleteDestination))
	s.mux.HandleFunc("GET /api/destinations/{id}/deliveries", s.require(use, s.handleDestinationLog))
}

func (s *Server) destinationsOn(w http.ResponseWriter) bool {
	if s.cfg.Destinations == nil || s.notifier == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

func destinationError(w http.ResponseWriter, err error) {
	var ve *destinations.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": ve.Msg, "kind": "invalid"})
	case errors.Is(err, destinations.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, destinations.ErrExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "exists"})
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// usedBy is what sends to a destination: the alerts with an action
// naming it, and the inbox's notices.
type usedBy struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Owner    string `json:"owner,omitempty"`
	Kind     string `json:"kind"`
	Severity string `json:"severity,omitempty"`
	Enabled  bool   `json:"enabled"`
}

func (s *Server) destinationUsers() (map[string][]usedBy, error) {
	out := map[string][]usedBy{}
	if s.cfg.Saved != nil {
		all, err := s.cfg.Saved.List()
		if err != nil {
			return nil, err
		}
		for _, sv := range all {
			if sv.Alert == nil {
				continue
			}
			seen := map[string]bool{}
			for _, a := range sv.Alert.Actions {
				if !saved.DestinationAction(a.Type) || seen[a.Destination] {
					continue
				}
				seen[a.Destination] = true
				kind := "alert"
				if sv.Detection != "" {
					kind = "detection"
				}
				out[a.Destination] = append(out[a.Destination], usedBy{ID: sv.ID, Title: sv.Title, Owner: sv.Owner, Kind: kind, Severity: sv.Alert.Severity, Enabled: sv.Scheduled()})
			}
		}
	}
	if s.cfg.Inbox != nil {
		if set, err := s.cfg.Inbox.Settings(); err == nil && set.Destination != "" {
			out[set.Destination] = append(out[set.Destination], usedBy{ID: "inbox", Title: "The alert inbox's notices (" + strings.Join(set.DestinationKinds, ", ") + ")", Kind: "inbox", Enabled: true})
		}
	}
	return out, nil
}

type destinationRow struct {
	destinations.View
	Stats  destinations.Stats `json:"stats"`
	UsedBy []usedBy           `json:"used_by"`
}

func (s *Server) handleDestinations(w http.ResponseWriter, r *http.Request) {
	if !s.destinationsOn(w) {
		return
	}
	all, err := s.cfg.Destinations.List()
	if err != nil {
		destinationError(w, err)
		return
	}
	users, err := s.destinationUsers()
	if err != nil {
		destinationError(w, err)
		return
	}
	p, _ := principalFrom(r.Context())
	now := time.Now()
	out := make([]destinationRow, 0, len(all))
	for _, d := range all {
		row := destinationRow{View: d.View(), UsedBy: users[d.ID]}
		if row.UsedBy == nil {
			row.UsedBy = []usedBy{}
		}
		if log, err := s.cfg.Destinations.Log(d.ID); err == nil {
			row.Stats = destinations.Summarize(log, now)
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"destinations": out, "types": destinations.Types, "type_names": destinations.TypeNames,
		"can_edit": p.can(auth.CapSettingsWrite), "public_url": s.alertBaseURL(), "severities": saved.Severities,
		"defaults": map[string]any{"per_minute": destinations.DefaultPerMin, "retries": destinations.DefaultRetries},
		"limits":   map[string]any{"per_minute": destinations.MaxPerMinute, "retries": destinations.MaxRetries, "rows": saved.MaxActionRows, "fields": saved.MaxActionFields}})
}

func (s *Server) handleDestination(w http.ResponseWriter, r *http.Request) {
	if !s.destinationsOn(w) {
		return
	}
	d, err := s.cfg.Destinations.Get(r.PathValue("id"))
	if err != nil {
		destinationError(w, err)
		return
	}
	users, err := s.destinationUsers()
	if err != nil {
		destinationError(w, err)
		return
	}
	log, err := s.cfg.Destinations.Log(d.ID)
	if err != nil {
		destinationError(w, err)
		return
	}
	row := destinationRow{View: d.View(), UsedBy: users[d.ID], Stats: destinations.Summarize(log, time.Now())}
	if row.UsedBy == nil {
		row.UsedBy = []usedBy{}
	}
	follows, _ := s.cfg.Destinations.Follows() // best effort: the open count is a detail
	open := 0
	for _, f := range follows {
		if f.Dest == d.ID {
			open++
		}
	}
	if len(log) > 100 {
		log = log[:100]
	}
	writeJSON(w, http.StatusOK, map[string]any{"destination": row, "deliveries": log, "following": open})
}

// handleDestinationLog is a destination's deliveries: ?status= one of
// sent, failed, rate_limited, skipped; ?alert=; ?limit= (100, at most
// 300).
func (s *Server) handleDestinationLog(w http.ResponseWriter, r *http.Request) {
	if !s.destinationsOn(w) {
		return
	}
	id := r.PathValue("id")
	if _, err := s.cfg.Destinations.Get(id); err != nil {
		destinationError(w, err)
		return
	}
	log, err := s.cfg.Destinations.Log(id)
	if err != nil {
		destinationError(w, err)
		return
	}
	q := r.URL.Query()
	limit := 100
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = min(n, destinations.MaxLog)
	}
	out := []destinations.Delivery{}
	for _, d := range log {
		if st := q.Get("status"); st != "" && d.Status != st {
			continue
		}
		if a := q.Get("alert"); a != "" && d.Alert != a {
			continue
		}
		out = append(out, d)
		if len(out) == limit {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": out, "total": len(log)})
}

func destinationAudit(d destinations.Destination) map[string]any {
	det := map[string]any{"name": d.Name, "type": d.Type, "secret_set": d.View().SecretSet}
	if d.Mode != "" {
		det["mode"] = d.Mode
	}
	if d.Channel != "" {
		det["channel"] = d.Channel
	}
	if len(d.Severities) > 0 {
		det["severities"] = d.Severities
	}
	if d.Disabled {
		det["disabled"] = true
	}
	return det
}

func (s *Server) handleCreateDestination(w http.ResponseWriter, r *http.Request) {
	if !s.destinationsOn(w) {
		return
	}
	var d destinations.Destination
	if !decode(w, r, &d) {
		return
	}
	p, _ := principalFrom(r.Context())
	out, err := s.cfg.Destinations.Create(d, p.User.Name)
	s.audit(r, "destination.create", out.ID, err, destinationAudit(out))
	if err != nil {
		destinationError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"destination": out.View()})
}

func (s *Server) handleUpdateDestination(w http.ResponseWriter, r *http.Request) {
	if !s.destinationsOn(w) {
		return
	}
	var d destinations.Destination
	if !decode(w, r, &d) {
		return
	}
	d.ID = r.PathValue("id")
	p, _ := principalFrom(r.Context())
	secretChanged := d.URL != "" || d.Token != "" || d.RoutingKey != ""
	out, err := s.cfg.Destinations.Update(d, p.User.Name)
	det := destinationAudit(out)
	det["secret_changed"] = secretChanged
	s.audit(r, "destination.update", d.ID, err, det)
	if err != nil {
		destinationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"destination": out.View()})
}

// handleDeleteDestination removes a destination. One that alerts or the
// inbox still send to is refused with 409 and the list, unless
// ?detach=1: then the actions naming it are taken off those alerts (and
// the inbox's notices off it) first, each a change of its own.
func (s *Server) handleDeleteDestination(w http.ResponseWriter, r *http.Request) {
	if !s.destinationsOn(w) {
		return
	}
	id := r.PathValue("id")
	d, err := s.cfg.Destinations.Get(id)
	if err != nil {
		destinationError(w, err)
		return
	}
	users, err := s.destinationUsers()
	if err != nil {
		destinationError(w, err)
		return
	}
	used := users[id]
	detach := r.URL.Query().Get("detach") == "1" || r.URL.Query().Get("detach") == "true"
	if len(used) > 0 && !detach {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("%s is in use by %d; take it off them first, or delete with detach", d.Name, len(used)), "kind": "in_use", "used_by": used})
		return
	}
	p, _ := principalFrom(r.Context())
	var detached []string
	for _, u := range used {
		if u.Kind == "inbox" {
			set, err := s.cfg.Inbox.Settings()
			if err == nil {
				set.Destination, set.DestinationKinds = "", nil
				_, err = s.cfg.Inbox.SetSettings(set, p.User.Name)
			}
			s.audit(r, "inbox.settings", "", err, map[string]any{"destination": "", "detached": id})
			if err == nil {
				detached = append(detached, "inbox")
			}
			continue
		}
		sv, err := s.cfg.Saved.Get(u.ID)
		if err != nil || sv.Alert == nil {
			continue
		}
		kept := sv.Alert.Actions[:0:0]
		for _, a := range sv.Alert.Actions {
			if saved.DestinationAction(a.Type) && a.Destination == id {
				continue
			}
			kept = append(kept, a)
		}
		sv.Alert.Actions = kept
		sv.UpdatedBy = p.User.Name
		_, err = s.cfg.Saved.Update(sv, time.Time{})
		s.audit(r, "savedsearch.update", sv.ID, err, map[string]any{"title": sv.Title, "detached": id})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": fmt.Sprintf("taking %s off %s: %v", d.Name, sv.Title, err), "detached": detached})
			return
		}
		detached = append(detached, sv.ID)
	}
	err = s.cfg.Destinations.Delete(id)
	s.audit(r, "destination.delete", id, err, map[string]any{"name": d.Name, "type": d.Type, "detached": detached})
	if err != nil {
		destinationError(w, err)
		return
	}
	if detached == nil {
		detached = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "detached": detached})
}

// ---- preview and test ------------------------------------------------------------------

// probeRequest is what a preview or a test is made from: a stored
// destination or a form's draft (whose empty secret is the stored
// one's), the action's options, and the alert as the editor has it or
// by id; neither is the made-up sample.
type probeRequest struct {
	Destination string                    `json:"destination"`
	Draft       *destinations.Destination `json:"draft"`
	Action      saved.Action              `json:"action"`
	Alert       string                    `json:"alert"`
	Search      *saved.Search             `json:"search"`
}

// probe resolves a request to the destination, the action, and a sample
// firing: the alert's newest inbox item and its kept rows when it has
// one the caller may read, made-up rows otherwise.
func (s *Server) probe(w http.ResponseWriter, r *http.Request, req probeRequest) (destinations.Destination, saved.Search, saved.Action, saved.Firing, []string, bool) {
	p, _ := principalFrom(r.Context())
	var d destinations.Destination
	var err error
	switch {
	case req.Draft != nil:
		if !p.can(auth.CapSettingsWrite) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "trying unsaved destination settings requires settings.write", "kind": "forbidden"})
			return d, saved.Search{}, saved.Action{}, saved.Firing{}, nil, false
		}
		d, err = s.cfg.Destinations.Probe(*req.Draft)
	default:
		id := req.Destination
		if id == "" {
			id = req.Action.Destination
		}
		d, err = s.cfg.Destinations.Get(id)
	}
	if err != nil {
		destinationError(w, err)
		return d, saved.Search{}, saved.Action{}, saved.Firing{}, nil, false
	}
	a := req.Action
	a.Type, a.Destination = d.Type, "probe"
	if d.ID != "" {
		a.Destination = d.ID
	}
	check := &saved.Alert{Actions: []saved.Action{a}}
	if err := (&saved.Search{Title: "x", Owner: "x", Health: "disk", Schedule: &saved.Schedule{Cron: "* * * * *"}, Alert: check}).Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return d, saved.Search{}, saved.Action{}, saved.Firing{}, nil, false
	}
	a = check.Actions[0]
	var sv saved.Search
	switch {
	case req.Search != nil:
		sv = *req.Search
		if req.Alert != "" && sv.ID == "" {
			sv.ID = req.Alert
		}
	case req.Alert != "":
		if x, err := s.cfg.Saved.Get(req.Alert); err == nil && canSeeSaved(p, x) {
			sv = x
		}
	}
	var notes []string
	if sv.Title == "" {
		sv.Title = "Failed sign-ins from one address"
		sv.Query = "index=auth action=failure | stats count by user, src_ip, host"
		notes = append(notes, "A made-up alert: open the preview from an alert to see its own.")
	}
	if sv.ID == "" {
		sv.ID = saved.Slug(sv.Title)
	}
	if sv.Alert == nil {
		sv.Alert = &saved.Alert{Condition: saved.CondResults, Severity: "high"}
		// The made-up alert is one the destination takes.
		if len(d.Severities) > 0 {
			sv.Alert.Severity = d.Severities[len(d.Severities)-1]
		}
	}
	if !slices.Contains(saved.Severities, sv.Alert.Severity) {
		sv.Alert.Severity = "medium"
	}
	if sv.Alert.Condition == "" {
		sv.Alert.Condition = saved.CondResults
	}
	var refs []saved.ItemRef
	var res saved.Result
	if s.cfg.Inbox != nil && p.can(auth.CapInboxRead) {
		if items, err := s.cfg.Inbox.Items(); err == nil {
			for _, it := range items {
				if it.Rule != sv.ID {
					continue
				}
				if !it.Open() && len(refs) > 0 {
					continue
				}
				full, err := s.cfg.Inbox.Item(it.ID)
				if err != nil {
					continue
				}
				refs = []saved.ItemRef{{ID: full.ID, Entity: full.Entity, Label: full.EntityLabel, Case: full.Case}}
				if rowsVisible(p, full) {
					res = saved.Result{Columns: full.Columns, Count: full.Events}
					for _, row := range full.Rows {
						res.Rows = append(res.Rows, row.Fields)
					}
				}
				if it.Open() {
					break
				}
			}
		}
	}
	if len(refs) > 0 {
		notes = append(notes, fmt.Sprintf("Linked to the alert's item #%d in the inbox, with its kept rows.", refs[0].ID))
	}
	if len(res.Rows) == 0 {
		res = sampleRows(a.Fields)
		notes = append(notes, "The rows are made up: the alert has no item in the inbox yet whose rows you may read.")
	}
	if res.Count < len(res.Rows) {
		res.Count = len(res.Rows)
	}
	if s.alertBaseURL() == "" {
		notes = append(notes, "No public URL is set (Settings, Authentication), so the message has no links back to Logline.")
	}
	f := saved.WithMessage(a, s.scheduler.Sample(sv, res, refs))
	return d, sv, a, f, notes, true
}

// sampleRows are made-up rows for a preview of an alert that has none:
// sign-in failures, with the action's fields among them.
func sampleRows(fields []string) saved.Result {
	cols := []string{"_time", "user", "src_ip", "host", "action", "count"}
	for _, f := range fields {
		if !slices.Contains(cols, f) {
			cols = append(cols, f)
		}
	}
	users := []string{"alice", "bob", "alice", "carol", "alice", "dave"}
	ips := []string{"203.0.113.24", "198.51.100.7", "203.0.113.24", "192.0.2.15", "203.0.113.24", "198.51.100.7"}
	hosts := []string{"web-1", "web-2", "web-1", "vpn-1", "web-1", "web-2"}
	now := time.Now().UTC().Truncate(time.Minute)
	var rows []map[string]any
	for i := range users {
		row := map[string]any{"_time": now.Add(-time.Duration(i*3) * time.Minute).Format("2006-01-02 15:04:05"), "user": users[i], "src_ip": ips[i], "host": hosts[i], "action": "failure", "count": 12 - i}
		for _, f := range fields {
			if _, ok := row[f]; !ok {
				row[f] = fmt.Sprintf("%s-%d", f, i%3+1)
			}
		}
		rows = append(rows, row)
	}
	return saved.Result{Columns: cols, Rows: rows, Count: 6}
}

func (s *Server) handlePreviewDestination(w http.ResponseWriter, r *http.Request) {
	if !s.destinationsOn(w) {
		return
	}
	var req probeRequest
	if !decode(w, r, &req) {
		return
	}
	d, sv, a, f, notes, ok := s.probe(w, r, req)
	if !ok {
		return
	}
	payload, m := s.notifier.Preview(d, sv, a, f, false)
	if d.Type == destinations.TypePagerDuty && len(f.Items) > 1 {
		notes = append(notes, fmt.Sprintf("PagerDuty gets one event per inbox item, %d here; the first is shown.", len(f.Items)))
	}
	if why := routedText(d, a, sv.Alert.Severity); why != "" {
		notes = append(notes, "Nothing would be sent: "+why+".")
	}
	if notes == nil {
		notes = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": d.Type, "mode": d.Mode, "format": d.Format, "name": d.Name, "channel": d.Channel, "payload": payload, "message": m, "notes": notes})
}

func routedText(d destinations.Destination, a saved.Action, sev string) string {
	if !a.Routes(sev) {
		return fmt.Sprintf("the action sends only at %s, and the alert is %s", strings.Join(a.Severities, ", "), sev)
	}
	if !d.Routes(sev) {
		return fmt.Sprintf("%s takes only %s, and the alert is %s", d.Name, strings.Join(d.Severities, ", "), sev)
	}
	return ""
}

// handleTestDestination sends a test message: the preview's, marked as
// a test, ignoring the severity routing. It is audited, not a change.
func (s *Server) handleTestDestination(w http.ResponseWriter, r *http.Request) {
	if !s.destinationsOn(w) {
		return
	}
	var req probeRequest
	if !decode(w, r, &req) {
		return
	}
	d, sv, a, f, notes, ok := s.probe(w, r, req)
	if !ok {
		return
	}
	p, _ := principalFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	out := s.notifier.Test(ctx, d, sv, a, f, p.User.Name)
	var err error
	if out.Status != destinations.StatusSent {
		err = errors.New(out.Error)
	}
	s.audit(r, "destination.test", d.ID, err, map[string]any{"name": d.Name, "type": d.Type, "alert": sv.ID, "attempts": out.Attempts, "code": out.Code})
	if notes == nil {
		notes = []string{}
	}
	status := http.StatusOK
	if err != nil {
		status = http.StatusBadGateway
	}
	writeJSON(w, status, map[string]any{"sent": out, "notes": notes, "error": out.Error, "kind": map[bool]string{true: "failure", false: ""}[err != nil]})
}

// ---- the actions' destinations, checked on save --------------------------------------

// checkActions refuses a chat or paging action whose destination is not
// there or is of another type.
func (s *Server) checkActions(sv saved.Search) error {
	if sv.Alert == nil {
		return nil
	}
	for i, a := range sv.Alert.Actions {
		t := strings.ToLower(strings.TrimSpace(a.Type))
		if !saved.DestinationAction(t) {
			continue
		}
		if s.cfg.Destinations == nil {
			return &saved.ValidationError{Msg: fmt.Sprintf("action %d: chat and paging need a data directory", i+1)}
		}
		d, err := s.cfg.Destinations.Get(strings.TrimSpace(a.Destination))
		if errors.Is(err, destinations.ErrNotFound) {
			return &saved.ValidationError{Msg: fmt.Sprintf("action %d: no destination %q under Settings, Chat and paging", i+1, a.Destination)}
		}
		if err != nil {
			return err
		}
		if d.Type != t {
			return &saved.ValidationError{Msg: fmt.Sprintf("action %d: %s is a %s destination, not %s", i+1, d.Name, destinations.TypeNames[d.Type], destinations.TypeNames[t])}
		}
	}
	return nil
}

// ---- following the inbox -------------------------------------------------------------------

// itemChanged follows a person's change to an inbox item to its
// incidents and threads, in the background.
func (s *Server) itemChanged(it inbox.Item, acts []inbox.Activity) {
	if s.notifier == nil {
		return
	}
	s.goBackground(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		s.notifier.ItemChanged(ctx, it, acts)
	})
}

// noticeToDestination posts an inbox notice to the destination the
// inbox settings name, when its kind is one they send.
func (s *Server) noticeToDestination(n inbox.Notice, set inbox.Settings) {
	if s.notifier == nil || set.Destination == "" || !slices.Contains(set.DestinationKinds, n.Kind) {
		return
	}
	d, err := s.cfg.Destinations.Get(set.Destination)
	if err != nil {
		s.cfg.Logger.Warn("inbox: the notices' destination does not read", "destination", set.Destination, "err", err.Error())
		return
	}
	link := ""
	if base := strings.TrimRight(s.alertBaseURL(), "/"); base != "" && n.Item > 0 {
		link = fmt.Sprintf("%s/#inbox/%d", base, n.Item)
	}
	s.goBackground(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		s.notifier.Notice(ctx, d, n, link)
	})
}

// RunDestinations follows the inbox items with open incidents and
// threads every minute on the leader: what was closed or removed
// without this engine's hearing of it is resolved (D333-3).
func (s *Server) RunDestinations(ctx context.Context) {
	if s.notifier == nil || s.cfg.Inbox == nil {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.cfg.Leader != nil && !s.cfg.Leader() {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 2*time.Minute)
		s.notifier.Reconcile(c, s.cfg.Inbox)
		cancel()
	}
}

// checkNoticeDestination refuses an inbox notices' destination that is
// not there or pages: a notice is a chat message, not an incident.
func (s *Server) checkNoticeDestination(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	if s.cfg.Destinations == nil {
		return &inbox.ValidationError{Msg: "chat destinations need a data directory"}
	}
	d, err := s.cfg.Destinations.Get(id)
	if errors.Is(err, destinations.ErrNotFound) {
		return &inbox.ValidationError{Msg: fmt.Sprintf("no destination %q under Settings, Chat and paging", id)}
	}
	if err != nil {
		return err
	}
	if d.Type == destinations.TypePagerDuty {
		return &inbox.ValidationError{Msg: d.Name + " is PagerDuty: the notices go to a chat destination (Slack, Teams or a chat webhook)"}
	}
	return nil
}
