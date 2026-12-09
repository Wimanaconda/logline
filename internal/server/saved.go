// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/jobs"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/schema"
)

// ---- saved searches and alerts (docs/ALERTS.md) --------------------------------
// search sees and runs the shared ones and one's own; searches.save
// creates and changes one's own; searches.share shares; searches.schedule
// schedules; alerts.write adds an alert; searches.admin does any of it to
// anyone's, the built-ins included.

// savedRunner is what the scheduler asks of the engine.
type savedRunner struct{ s *Server }

// RunSearch runs a saved search as its owner, as a search job so it
// queues under the caps like any other, and returns the rows. A
// built-in runs with every index.
func (r savedRunner) RunSearch(ctx context.Context, sv saved.Search, a saved.Actor) (saved.Result, error) {
	req := SearchRequest{Query: sv.Query, Earliest: sv.Earliest, Latest: sv.Latest, Limit: r.s.cfg.MaxEvents}
	if _, err := r.s.normalizeSearch(&req, 0); err != nil {
		return saved.Result{}, err
	}
	// A search runs as its owner only while the owner may: not deleted,
	// not disabled, still searching some index (#412).
	if !sv.Builtin {
		if prob := r.s.ownerIssue(sv.Owner, auth.CapSearch); prob != nil {
			return saved.Result{}, prob
		}
	}
	owner := jobs.Owner{User: sv.Owner, Via: a.Via, IP: a.IP, RequestID: a.RequestID, System: sv.Builtin}
	if owner.RequestID == "" {
		owner.RequestID = newRequestID()
	}
	j, err := r.s.jobs.Submit(owner, req.Query, req, time.Minute)
	if err != nil {
		return saved.Result{}, err
	}
	defer r.s.jobs.Delete(j.ID)
	snap, ok := r.s.jobs.Wait(ctx, j.ID)
	if !ok {
		return saved.Result{}, errors.New("the search job went away")
	}
	switch snap.State {
	case jobs.Done:
		res := snap.Result.(*SearchResponse)
		return saved.Result{Count: len(res.Rows), Columns: res.Columns, Rows: res.Rows, Elapsed: time.Duration(res.ElapsedMS * float64(time.Millisecond)), Indexes: res.Indexes}, nil
	case jobs.Failed:
		return saved.Result{}, snap.Err
	case jobs.Cancelled:
		return saved.Result{}, errors.New("the search was cancelled")
	default:
		if ctx.Err() != nil {
			return saved.Result{}, fmt.Errorf("the search did not finish in time (%s)", snap.State)
		}
		return saved.Result{}, errors.New("the search ended in state " + string(snap.State))
	}
}

// Health is the doctor's checks, for the health alerts.
func (r savedRunner) Health(ctx context.Context) health.Report {
	return r.s.statusReport(ctx).Checks
}

// Insert writes the index action's events.
func (r savedRunner) Insert(ctx context.Context, rows []map[string]any) error {
	table := r.s.cfg.EventsTable
	if table == "" {
		table = "events"
	}
	return r.s.cfg.Client.InsertWith(ctx, fmt.Sprintf("`%s`.`%s`", r.s.cfg.Database, table), rows, schema.InsertSettings(table))
}

// Audit records an event as the actor.
func (r savedRunner) Audit(a saved.Actor, event, target string, err error, details map[string]any) {
	r.s.auditAs(actor{user: a.User, via: a.Via, ip: a.IP, reqID: a.RequestID}, event, target, err, details)
}

// newScheduler wires the scheduler to the engine, when there is a store.
func (s *Server) newScheduler() *saved.Scheduler {
	if s.cfg.Saved == nil {
		return nil
	}
	host, _ := os.Hostname() // best effort: "" for a host without a name
	o := saved.Options{Store: s.cfg.Saved, Runner: savedRunner{s}, Logger: s.cfg.Logger, Hostname: host, BaseURL: s.alertBaseURL, Leader: s.cfg.Leader}
	if s.cfg.Guard != nil {
		// Resource protection sheds load while memory is critical: the
		// scheduled searches wait, the health alerts still run.
		o.Paused = s.cfg.Guard.Shedding
	}
	if s.cfg.Mail != nil {
		o.Mail = s.cfg.Mail
	}
	if s.cfg.Inbox != nil {
		o.Sink = inboxSink{s}
	}
	if s.notifier != nil {
		o.Notifier = s.notifier
	}
	return saved.New(o)
}

// Scheduler is the one the engine runs; nil without a store.
func (s *Server) Scheduler() *saved.Scheduler { return s.scheduler }

// alertBaseURL is the public URL alerts link to, as set on the
// Authentication page; "" when none is set, and the links are left out.
func (s *Server) alertBaseURL() string {
	if s.cfg.SSO == nil {
		return ""
	}
	return s.cfg.SSO.PublicURL()
}

func (s *Server) savedOn(w http.ResponseWriter) bool {
	if s.cfg.Saved == nil || s.scheduler == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

func canSeeSaved(p principal, sv saved.Search) bool {
	return sv.Shared || sv.Owner == p.User.Name || p.can(auth.CapSearchesAdmin)
}

func canEditSaved(p principal, sv saved.Search) bool {
	if p.can(auth.CapSearchesAdmin) {
		return true
	}
	return !sv.Builtin && sv.Owner == p.User.Name && p.can(auth.CapSearchesSave)
}

// savedView is a search as the API returns it: the webhook URLs out,
// with whether each is set, and the run state beside it.
type savedView struct {
	saved.Search
	Kind         string       `json:"kind"`
	ScheduleText string       `json:"schedule_text,omitempty"`
	NextRun      *time.Time   `json:"next_run,omitempty"`
	State        *saved.State `json:"state,omitempty"`
	Running      bool         `json:"running"`
	CanEdit      bool         `json:"can_edit"`
	// OwnerProblem says the search no longer runs as its owner, and why
	// (#412); nil while it does.
	OwnerProblem *ownerProblem `json:"owner_problem,omitempty"`
}

func (s *Server) savedView(p principal, sv saved.Search, st *saved.State, runs bool) savedView {
	if sv.Alert != nil {
		al := *sv.Alert
		al.Actions = make([]saved.Action, len(sv.Alert.Actions))
		for i, a := range sv.Alert.Actions {
			if a.Type == saved.ActionWebhook {
				a.URLSet = a.URL != ""
				a.URL = ""
			}
			al.Actions[i] = a
		}
		sv.Alert = &al
	}
	v := savedView{Search: sv, Kind: sv.Kind(), ScheduleText: sv.Schedule.Describe(), Running: s.scheduler.Running(sv.ID), CanEdit: canEditSaved(p, sv)}
	if !sv.Builtin {
		v.OwnerProblem = s.ownerIssue(sv.Owner, auth.CapSearch)
	}
	if sv.Scheduled() {
		if c, err := saved.ParseCron(sv.Schedule.Cron); err == nil {
			if next := c.Next(time.Now().In(sv.Schedule.Location())); !next.IsZero() {
				next = next.UTC()
				v.NextRun = &next
			}
		}
	}
	if st != nil {
		x := *st
		if !runs {
			x.Runs = nil
		}
		v.State = &x
	}
	return v
}

func (s *Server) handleSaved(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	all, err := s.cfg.Saved.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, _ := principalFrom(r.Context())
	states := s.scheduler.States()
	out := []savedView{}
	for _, sv := range all {
		if !canSeeSaved(p, sv) {
			continue
		}
		var st *saved.State
		if x, ok := states[sv.ID]; ok {
			st = &x
		}
		out = append(out, s.savedView(p, sv, st, false))
	}
	writeJSON(w, http.StatusOK, map[string]any{"searches": out, "mail_configured": s.cfg.Mail != nil && s.cfg.Mail.Configured(),
		"conditions": saved.Conditions, "severities": saved.Severities, "action_types": saved.ActionTypes, "ops": saved.Ops,
		"modes": saved.Modes, "alert_tokens": saved.AlertTokens(),
		"limits": map[string]int{"each_row_default": saved.DefaultEachRowMax, "ceiling": saved.SendCeiling, "window_max": saved.MaxWindowLimit, "allowed_domains": saved.MaxAllowedDomains}})
}

// handleSavedChecks lists the health checks a health alert can watch.
func (s *Server) handleSavedChecks(w http.ResponseWriter, r *http.Request) {
	rep := savedRunner{s}.Health(r.Context())
	names := make([]string, 0, len(rep))
	for _, c := range rep {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	writeJSON(w, http.StatusOK, map[string]any{"checks": names})
}

func (s *Server) handleSavedSearch(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	sv, err := s.cfg.Saved.Get(r.PathValue("id"))
	p, _ := principalFrom(r.Context())
	if err != nil || !canSeeSaved(p, sv) {
		writeError(w, http.StatusNotFound, saved.ErrNotFound.Error())
		return
	}
	var st *saved.State
	if x, ok := s.scheduler.States()[sv.ID]; ok {
		st = &x
	}
	writeJSON(w, http.StatusOK, map[string]any{"search": s.savedView(p, sv, st, true), "warnings": tokenWarnings(sv), "sent": s.sentCounts(sv)})
}

// tokenWarnings are the search's warnings about its actions' tokens,
// never null.
func tokenWarnings(sv saved.Search) []string {
	w := sv.TokenWarnings()
	if w == nil {
		w = []string{}
	}
	return w
}

// sentCounts are the sends of each counted action in the last hour and
// day, by its place (from 1), for its limits on the page.
func (s *Server) sentCounts(sv saved.Search) map[string]map[string]int {
	out := map[string]map[string]int{}
	for i, n := range s.scheduler.SentCounts(sv, time.Now()) {
		out[strconv.Itoa(i+1)] = map[string]int{"hour": n[0], "day": n[1]}
	}
	return out
}

// savedCaps refuses what the body asks for beyond the caller's
// capabilities: sharing, a schedule, an alert.
func savedCaps(w http.ResponseWriter, p principal, sv saved.Search, existing *saved.Search) bool {
	if p.can(auth.CapSearchesAdmin) {
		return true
	}
	need := func(cap auth.Capability, what string, had bool) bool {
		if had || p.can(cap) {
			return true
		}
		writeJSON(w, http.StatusForbidden, map[string]any{"error": what + " requires the " + string(cap) + " capability", "kind": "forbidden", "capability": []string{string(cap)}})
		return false
	}
	return need(auth.CapSearchesShare, "sharing a search", !sv.Shared || (existing != nil && existing.Shared)) &&
		need(auth.CapSearchesSchedule, "a schedule", sv.Schedule == nil || (existing != nil && existing.Schedule != nil)) &&
		need(auth.CapAlertsWrite, "an alert", sv.Alert == nil || (existing != nil && existing.Alert != nil))
}

func savedAuditDetails(sv saved.Search) map[string]any {
	d := map[string]any{"title": sv.Title, "kind": sv.Kind(), "shared": sv.Shared, "owner": sv.Owner}
	if sv.Query != "" {
		d["query"] = sv.Query
	}
	if sv.Health != "" {
		d["health"] = sv.Health
	}
	if sv.Schedule != nil {
		d["cron"], d["enabled"] = sv.Schedule.Cron, sv.Schedule.Enabled
	}
	if sv.Alert != nil {
		d["condition"], d["severity"], d["actions"] = sv.Alert.Condition, sv.Alert.Severity, len(sv.Alert.Actions)
	}
	return d
}

func (s *Server) handleCreateSaved(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	var sv saved.Search
	if !decode(w, r, &sv) {
		return
	}
	p, _ := principalFrom(r.Context())
	if !savedCaps(w, p, sv, nil) {
		return
	}
	sv.Owner, sv.UpdatedBy = p.User.Name, p.User.Name
	// Only the Detections page links a search to a rule, and only the
	// Unusual activity page to a baseline.
	sv.Detection, sv.Attack, sv.Baseline = "", nil, ""
	if err := s.checkActions(sv); err != nil {
		writeSavedError(w, err)
		return
	}
	created, err := s.cfg.Saved.Create(sv)
	s.audit(r, "savedsearch.create", created.ID, err, savedAuditDetails(sv))
	if err != nil {
		writeSavedError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"search": s.savedView(p, created, nil, true), "warnings": tokenWarnings(created)})
}

func (s *Server) handleUpdateSaved(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	id := r.PathValue("id")
	existing, err := s.cfg.Saved.Get(id)
	p, _ := principalFrom(r.Context())
	if err != nil || !canSeeSaved(p, existing) {
		writeError(w, http.StatusNotFound, saved.ErrNotFound.Error())
		return
	}
	if !canEditSaved(p, existing) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the owner or an admin can change this saved search", "kind": "forbidden"})
		return
	}
	var sv saved.Search
	if !decode(w, r, &sv) {
		return
	}
	if !savedCaps(w, p, sv, &existing) {
		return
	}
	sv.ID, sv.UpdatedBy = id, p.User.Name
	sv.Detection, sv.Attack, sv.Baseline = existing.Detection, existing.Attack, existing.Baseline
	// A built-in's search is the platform's and reads every index: it is
	// read-only; a changed copy is a new search of the editor's (D-SEC-2).
	if existing.Builtin && builtinSearchChanged(existing, sv) {
		s.audit(r, "savedsearch.update", id, errBuiltinSearch, map[string]any{"owner": existing.Owner, "builtin": true})
		writeJSON(w, http.StatusForbidden, map[string]any{"error": errBuiltinSearch.Error(), "kind": "builtin"})
		return
	}
	// Someone else's search runs as its owner: changing what it runs or
	// where its results go needs access that covers the owner's.
	if !existing.Builtin && savedActsChanged(existing, sv) && !s.coversOwner(p, existing.Owner, savedFeatureCaps(sv)...) {
		s.audit(r, "savedsearch.update", id, errOwnerAccess, map[string]any{"owner": existing.Owner, "title": existing.Title})
		writeOwnerAccess(w, existing.Owner)
		return
	}
	if err := s.checkActions(sv); err != nil {
		writeSavedError(w, err)
		return
	}
	updated, err := s.cfg.Saved.Update(sv, sv.UpdatedAt)
	s.audit(r, "savedsearch.update", id, err, savedAuditDetails(sv))
	if err != nil {
		writeSavedError(w, err)
		return
	}
	var st *saved.State
	if x, ok := s.scheduler.States()[id]; ok {
		st = &x
	}
	writeJSON(w, http.StatusOK, map[string]any{"search": s.savedView(p, updated, st, true), "warnings": tokenWarnings(updated)})
}

func (s *Server) handleDeleteSaved(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	id := r.PathValue("id")
	existing, err := s.cfg.Saved.Get(id)
	p, _ := principalFrom(r.Context())
	if err != nil || !canSeeSaved(p, existing) {
		writeError(w, http.StatusNotFound, saved.ErrNotFound.Error())
		return
	}
	if !canEditSaved(p, existing) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the owner or an admin can delete this saved search", "kind": "forbidden"})
		return
	}
	err = s.cfg.Saved.Delete(id)
	s.audit(r, "savedsearch.delete", id, err, map[string]any{"title": existing.Title, "owner": existing.Owner, "builtin": existing.Builtin})
	if err != nil {
		writeSavedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleRunSaved runs a saved search now, as its owner, with its alert's
// actions: for the owner or an admin, since the actions reach out.
func (s *Server) handleRunSaved(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	id := r.PathValue("id")
	sv, err := s.cfg.Saved.Get(id)
	p, _ := principalFrom(r.Context())
	if err != nil || !canSeeSaved(p, sv) {
		writeError(w, http.StatusNotFound, saved.ErrNotFound.Error())
		return
	}
	if !canEditSaved(p, sv) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "only the owner or an admin can run this saved search here; open it on the search page instead", "kind": "forbidden"})
		return
	}
	if !sv.Builtin && !s.coversOwner(p, sv.Owner, savedFeatureCaps(sv)...) {
		s.audit(r, "savedsearch.run", id, errOwnerAccess, map[string]any{"owner": sv.Owner, "title": sv.Title})
		writeOwnerAccess(w, sv.Owner)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Timeout+30*time.Second)
	defer cancel()
	run, err := s.scheduler.RunNow(ctx, sv, saved.Actor{User: p.User.Name, Via: "manual", IP: clientIP(r), RequestID: RequestID(r.Context())})
	details := map[string]any{"title": sv.Title, "owner": sv.Owner}
	if err == nil {
		details["count"], details["fired"], details["suppressed"] = run.Count, run.Fired, run.Suppressed
		if run.Error != "" {
			details["run_error"] = run.Error
		}
	}
	s.audit(r, "savedsearch.run", id, err, details)
	if errors.Is(err, saved.ErrRunning) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "running"})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run})
}

// handleSeedSaved puts back the built-in alerts that were deleted.
func (s *Server) handleSeedSaved(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	added, err := s.cfg.Saved.Seed(true)
	s.audit(r, "savedsearch.seed", "", err, map[string]any{"added": added})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if added == nil {
		added = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"added": added})
}

func writeSavedError(w http.ResponseWriter, err error) {
	var ve *saved.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
	case errors.Is(err, saved.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "conflict"})
	case errors.Is(err, saved.ErrExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "exists"})
	case errors.Is(err, saved.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

// ---- email settings (docs/ALERTS.md, "Email") ---------------------------------

func (s *Server) mailOn(w http.ResponseWriter) bool {
	if s.cfg.Mail == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

func (s *Server) handleMail(w http.ResponseWriter, r *http.Request) {
	if !s.mailOn(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mail": s.cfg.Mail.View(), "securities": notify.Securities})
}

// handlePutMail saves the SMTP settings; the password is write-only and
// an empty one keeps what is stored.
func (s *Server) handlePutMail(w http.ResponseWriter, r *http.Request) {
	if !s.mailOn(w) {
		return
	}
	var m notify.MailSettings
	if !decode(w, r, &m) {
		return
	}
	p, _ := principalFrom(r.Context())
	err := s.cfg.Mail.Set(m, p.User.Name)
	s.audit(r, "mail.update", "", err, map[string]any{"host": m.Host, "port": m.Port, "security": m.Security, "username": m.Username, "from": m.From, "password_changed": m.Password != ""})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mail": s.cfg.Mail.View(), "securities": notify.Securities})
}

// handleTestMail sends a test message with the stored settings.
func (s *Server) handleTestMail(w http.ResponseWriter, r *http.Request) {
	if !s.mailOn(w) {
		return
	}
	var req struct {
		To string `json:"to"`
	}
	if !decode(w, r, &req) {
		return
	}
	to := strings.TrimSpace(req.To)
	if to == "" {
		writeError(w, http.StatusBadRequest, "a recipient (to) is required")
		return
	}
	p, _ := principalFrom(r.Context())
	host, _ := os.Hostname() // best effort: "" for a host without a name
	body := fmt.Sprintf("This is a test from Logline on %s, sent by %s at %s.\n\nIf you read this, alerts can email you.\n", host, p.User.Name, time.Now().UTC().Format(time.RFC3339))
	err := s.cfg.Mail.Send(r.Context(), []string{to}, "[Logline] Test message", body)
	s.audit(r, "mail.test", to, err, nil)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "kind": "failure"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "to": to})
}

// handleSavedResults runs a saved search's query under the caller's
// access, as the search page would, and returns its rows; the alert's
// actions never fire from here. It is the one endpoint a token limited
// to a saved search may call, and only for that search (D131-4).
func (s *Server) handleSavedResults(w http.ResponseWriter, r *http.Request) {
	if !s.savedOn(w) {
		return
	}
	p, _ := principalFrom(r.Context())
	id := r.PathValue("id")
	if p.Via == "token" && p.Token.SavedSearch != "" && p.Token.SavedSearch != id {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "this token is limited to the results of the saved search " + p.Token.SavedSearch, "kind": "forbidden"})
		return
	}
	sv, err := s.cfg.Saved.Get(id)
	if err != nil || !canSeeSaved(p, sv) {
		writeError(w, http.StatusNotFound, saved.ErrNotFound.Error())
		return
	}
	if sv.Query == "" {
		writeError(w, http.StatusBadRequest, "this saved search watches a health check and has no results")
		return
	}
	req := SearchRequest{Query: sv.Query, Earliest: sv.Earliest, Latest: sv.Latest}
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 {
		req.Limit = n
	}
	s.serveSearch(w, r, req, map[string]any{"saved_search": sv.ID})
}
