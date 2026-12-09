// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- the alert inbox and cases (docs/INBOX.md) ---------------------------------
// inbox.read sees the items, cases and metrics; inbox.triage works them
// (power and admin); inbox.admin holds the settings and deletes. Every
// firing of a saved alert or a Sigma detection is filed by the
// scheduler through inboxSink.

func (s *Server) registerInboxRoutes() {
	read := needs(auth.CapInboxRead)
	triage := needs(auth.CapInboxTriage)
	admin := needs(auth.CapInboxAdmin)
	s.mux.HandleFunc("GET /api/inbox", s.require(read, s.handleInbox))
	s.mux.HandleFunc("GET /api/inbox/people", s.require(read, s.handleInboxPeople))
	s.mux.HandleFunc("GET /api/inbox/metrics", s.require(read, s.handleInboxMetrics))
	s.mux.HandleFunc("GET /api/inbox/views", s.require(read, s.handleInboxViews))
	s.mux.HandleFunc("POST /api/inbox/views", s.require(read, s.handleSaveInboxView))
	s.mux.HandleFunc("PUT /api/inbox/views/{id}", s.require(read, s.handleSaveInboxView))
	s.mux.HandleFunc("DELETE /api/inbox/views/{id}", s.require(read, s.handleDeleteInboxView))
	s.mux.HandleFunc("GET /api/inbox/settings", s.require(read, s.handleInboxSettings))
	s.mux.HandleFunc("PUT /api/inbox/settings", s.require(admin, s.handlePutInboxSettings))
	s.mux.HandleFunc("POST /api/inbox/bulk", s.require(triage, s.handleInboxBulk))
	s.mux.HandleFunc("GET /api/inbox/{id}", s.require(read, s.handleInboxItem))
	s.mux.HandleFunc("PATCH /api/inbox/{id}", s.require(triage, s.handleChangeInboxItem))
	s.mux.HandleFunc("POST /api/inbox/{id}/comments", s.require(triage, s.handleInboxComment))
	s.mux.HandleFunc("GET /api/inbox/{id}/events", s.require(read, s.handleInboxEvents))
	s.mux.HandleFunc("DELETE /api/inbox/{id}", s.require(admin, s.handleDeleteInboxItem))
	s.mux.HandleFunc("GET /api/cases", s.require(read, s.handleCases))
	s.mux.HandleFunc("POST /api/cases", s.require(triage, s.handleCreateCase))
	s.mux.HandleFunc("GET /api/cases/{id}", s.require(read, s.handleCase))
	s.mux.HandleFunc("PATCH /api/cases/{id}", s.require(triage, s.handleChangeCase))
	s.mux.HandleFunc("POST /api/cases/{id}/entries", s.require(triage, s.handleCaseEntry))
	s.mux.HandleFunc("DELETE /api/cases/{id}/entries/{entry}", s.require(triage, s.handleDeleteCaseEntry))
	s.mux.HandleFunc("POST /api/cases/{id}/items", s.require(triage, s.handleCaseItems))
	s.mux.HandleFunc("GET /api/cases/{id}/export", s.require(read, s.handleCaseExport))
	s.mux.HandleFunc("DELETE /api/cases/{id}", s.require(admin, s.handleDeleteCase))
	s.mux.HandleFunc("GET /api/notifications", s.require(guard{}, s.handleNotifications))
	s.mux.HandleFunc("POST /api/notifications/read", s.require(guard{}, s.handleNotificationsRead))
}

func (s *Server) inboxOn(w http.ResponseWriter) bool {
	if s.cfg.Inbox == nil {
		writeError(w, http.StatusNotFound, "no data directory configured")
		return false
	}
	return true
}

// inboxError answers an inbox error with its status.
func inboxError(w http.ResponseWriter, err error) {
	var ve *inbox.ValidationError
	switch {
	case errors.As(err, &ve):
		writeError(w, http.StatusBadRequest, ve.Msg)
	case errors.Is(err, inbox.ErrNotFound), errors.Is(err, inbox.ErrNoCase), errors.Is(err, inbox.ErrNoView):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, inbox.ErrBusy):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func pathID(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	v := strings.TrimPrefix(strings.TrimPrefix(strings.ToUpper(r.PathValue(name)), "C-"), "#")
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		writeError(w, http.StatusNotFound, "no such "+name)
		return 0, false
	}
	return n, true
}

// ---- the firings ------------------------------------------------------------------

// inboxSink files the scheduler's firings.
type inboxSink struct{ s *Server }

// Firing turns a run whose condition held into the inbox's firing, and
// answers the items it went to.
func (k inboxSink) Firing(ctx context.Context, sv saved.Search, run saved.Run, res saved.Result) []saved.ItemRef {
	in := k.s.cfg.Inbox
	if sv.Alert == nil {
		return nil
	}
	if in == nil {
		if sv.Detection == IntelDetection {
			_, fields := sv.Alert.InboxFields()
			k.s.recordIntelSightings(ctx, sv, run, res, intelGroupBy(fields, res), nil)
		}
		return nil
	}
	on, fields := sv.Alert.InboxFields()
	isIntel := sv.Detection == IntelDetection
	if isIntel {
		fields = intelGroupBy(fields, res)
	}
	if !on {
		if isIntel {
			k.s.recordIntelSightings(ctx, sv, run, res, fields, nil)
		}
		return nil
	}
	source := inbox.SourceAlert
	switch {
	case isIntel:
		source = inbox.SourceIntel
	case sv.Baseline != "":
		source = inbox.SourceBaseline
	case sv.Detection != "":
		source = inbox.SourceDetection
	case sv.Health != "":
		source = inbox.SourceHealth
	}
	host, _ := os.Hostname() // best effort: "" for a host without a name
	set, err := in.Settings()
	if err != nil {
		k.s.cfg.Logger.Warn("inbox: the settings do not read; using the defaults", "err", err.Error())
	}
	f := inbox.Firing{Source: source, Rule: sv.ID, RuleTitle: sv.Title, Detection: sv.Detection, Attack: sv.Attack, Severity: sv.Alert.Severity,
		Message: run.Message, At: run.At, Via: run.Via, Query: sv.Query, Earliest: sv.Earliest, Latest: sv.Latest, Health: sv.Health, Host: host,
		Columns: res.Columns, Rows: res.Rows, Count: res.Count, GroupBy: fields, MaxOpen: set.MaxOpen}
	if sv.Health == "" {
		f.Indexes = res.Indexes
		if f.Indexes == nil {
			f.Indexes = []string{}
		}
	}
	if k.s.scheduler != nil {
		f.Link = k.s.scheduler.Link(sv)
	}
	if c := sv.Correlation; c != nil {
		// A correlation rule's item says its group's count and window,
		// and Search again finds the events that made it rather than
		// running the count again.
		f.MessageField = saved.CorrSummary
		f.Query = c.Events
		if k.s.scheduler != nil {
			f.Link = k.s.scheduler.Link(saved.Search{Query: c.Events, Earliest: sv.Earliest, Latest: sv.Latest})
		}
	}
	rec, err := in.Record(f)
	if isIntel {
		k.s.recordIntelSightings(ctx, sv, run, res, fields, rec.Items)
	}
	if err != nil {
		k.s.cfg.Logger.Error("inbox: a firing was not filed", "rule", sv.ID, "err", err.Error())
		return nil
	}
	if len(rec.Created) > 0 {
		k.s.cfg.Logger.Info("inbox: new items", "rule", sv.ID, "items", rec.Created)
	}
	refs := make([]saved.ItemRef, 0, len(rec.Items))
	for _, it := range rec.Items {
		refs = append(refs, saved.ItemRef{ID: it.ID, Entity: it.Entity, Label: it.EntityLabel, Case: it.Case, New: it.New})
	}
	return refs
}

// RunInbox removes the closed items and cases past their retention,
// hourly, on the leader.
func (s *Server) RunInbox(ctx context.Context) {
	if s.cfg.Inbox == nil {
		return
	}
	t := time.NewTicker(time.Hour)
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
		gone, err := s.cfg.Inbox.Sweep(time.Now())
		if err != nil {
			s.cfg.Logger.Warn("inbox: the retention sweep failed", "err", err.Error())
			continue
		}
		if len(gone.Items)+len(gone.Cases) > 0 {
			s.auditAs(actor{user: saved.SystemOwner, via: "retention"}, "inbox.sweep", "", nil, map[string]any{"items": len(gone.Items), "cases": len(gone.Cases)})
		}
	}
}

// ---- notifications -----------------------------------------------------------------

// inboxNotify keeps a notice for each account it is for (every holder
// of a role, for a team) and mails it when the settings say so and
// Settings, Email has a server.
func (s *Server) inboxNotify(n inbox.Notice) {
	in := s.cfg.Inbox
	if in == nil || s.cfg.Auth == nil {
		return
	}
	var to []auth.User
	if role, ok := strings.CutPrefix(n.To, "role:"); ok {
		for _, u := range s.cfg.Auth.Users() {
			if !u.Disabled && (u.Role == auth.Role(role) || slices.Contains(u.Roles, auth.Role(role))) {
				to = append(to, u)
			}
		}
	} else if u, err := s.cfg.Auth.User(n.To); err == nil && !u.Disabled {
		to = append(to, u)
	}
	s.deliverNotice(n, to)
}

// deliverNotice keeps a notice for each of the accounts that reads the
// inbox, mails it when the settings say so, and posts it once to the
// notices' chat destination when its kind is ticked there.
func (s *Server) deliverNotice(n inbox.Notice, to []auth.User) {
	in := s.cfg.Inbox
	set, _ := in.Settings() // best effort: the defaults when unreadable
	s.noticeToDestination(n, set)
	for _, u := range to {
		if u.Name == n.By || slices.Contains(n.Skip, u.Name) {
			continue
		}
		if a, err := s.cfg.Auth.Access(u.Name); err != nil || !a.Can(auth.CapInboxRead) {
			continue
		}
		if err := in.AddNotification(u.Name, n); err != nil {
			s.cfg.Logger.Warn("inbox: a notification was not kept", "account", u.Name, "err", err.Error())
		}
		if set.Email && u.Email != "" && s.cfg.Mail != nil && s.cfg.Mail.Configured() {
			to := u.Email
			s.goBackground(func(ctx context.Context) { s.mailNotice(ctx, to, n) })
		}
	}
}

func (s *Server) mailNotice(ctx context.Context, to string, n inbox.Notice) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	subject := "[Logline] " + n.Title
	body := n.Text + "\n\n"
	if base := strings.TrimRight(s.alertBaseURL(), "/"); base != "" {
		if n.Item > 0 {
			body += fmt.Sprintf("Open: %s/#inbox/%d\n", base, n.Item)
		} else if n.Case > 0 {
			body += fmt.Sprintf("Open: %s/#inbox/cases/%d\n", base, n.Case)
		}
	}
	body += "\nYou get this because the alert inbox told you of it; the bell in Logline's top bar has every notification.\n"
	if err := s.cfg.Mail.Send(ctx, []string{to}, subject, body); err != nil {
		s.cfg.Logger.Warn("inbox: a notification email failed", "err", err.Error())
	}
}

func (s *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	out := map[string]any{"items": []inbox.Notification{}, "unread": 0}
	if s.cfg.Inbox == nil || !p.can(auth.CapInboxRead) {
		writeJSON(w, http.StatusOK, out)
		return
	}
	items, unread, err := s.cfg.Inbox.Notifications(p.User.Name)
	if err != nil {
		inboxError(w, err)
		return
	}
	out["items"], out["unread"] = items, unread
	if all, err := s.cfg.Inbox.Items(); err == nil {
		now := time.Now()
		fresh, mine := 0, 0
		for _, it := range all {
			if !it.Open() || it.SnoozedAt(now) {
				continue
			}
			if it.Status == inbox.StatusNew {
				fresh++
			}
			if it.Assignee == p.User.Name {
				mine++
			}
		}
		out["inbox_new"], out["inbox_mine"] = fresh, mine
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleNotificationsRead(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	var req struct {
		IDs []int64 `json:"ids"`
		All bool    `json:"all"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.cfg.Inbox.MarkRead(p.User.Name, req.IDs, req.All); err != nil {
		inboxError(w, err)
		return
	}
	s.handleNotifications(w, r)
}

// ---- people --------------------------------------------------------------------

type inboxPerson struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"display_name,omitempty"`
	Roles       []string `json:"roles"`
	Triage      bool     `json:"triage"`
}

// people are the accounts that read the inbox, and the roles, for the
// assignee picker and the @ mentions.
func (s *Server) inboxPeople() ([]inboxPerson, []string) {
	people := []inboxPerson{}
	roles := map[string]bool{}
	if s.cfg.Auth == nil {
		return people, nil
	}
	for _, u := range s.cfg.Auth.Users() {
		if u.Disabled {
			continue
		}
		a, err := s.cfg.Auth.Access(u.Name)
		if err != nil || !a.Can(auth.CapInboxRead) {
			continue
		}
		rs := []string{string(u.Role)}
		for _, r := range u.Roles {
			if !slices.Contains(rs, string(r)) {
				rs = append(rs, string(r))
			}
		}
		for _, r := range rs {
			roles[r] = true
		}
		people = append(people, inboxPerson{Name: u.Name, DisplayName: u.DisplayName, Roles: rs, Triage: a.Can(auth.CapInboxTriage)})
	}
	sort.Slice(people, func(i, j int) bool { return people[i].Name < people[j].Name })
	out := make([]string, 0, len(roles))
	for r := range roles {
		out = append(out, r)
	}
	sort.Strings(out)
	return people, out
}

func (s *Server) handleInboxPeople(w http.ResponseWriter, r *http.Request) {
	people, roles := s.inboxPeople()
	writeJSON(w, http.StatusOK, map[string]any{"people": people, "roles": roles})
}

// checkAssignee says who may be given an item or a case: an account
// that reads the inbox, or a role someone holds.
func (s *Server) checkAssignee(a string) error {
	if a == "" || s.cfg.Auth == nil {
		return nil
	}
	if role, ok := strings.CutPrefix(a, "role:"); ok {
		if !s.cfg.Auth.RoleExists(auth.Role(role)) {
			return &inbox.ValidationError{Msg: fmt.Sprintf("no role named %q", role)}
		}
		return nil
	}
	u, err := s.cfg.Auth.User(a)
	if err != nil || u.Disabled {
		return &inbox.ValidationError{Msg: fmt.Sprintf("no account named %q", a)}
	}
	acc, err := s.cfg.Auth.Access(a)
	if err != nil || !acc.Can(auth.CapInboxRead) {
		return &inbox.ValidationError{Msg: fmt.Sprintf("%s cannot see the inbox: their role lacks inbox.read", a)}
	}
	return nil
}

// ---- the list ---------------------------------------------------------------------

// inboxFilter reads the list's query string: status, severity,
// assignee (me, mine, none, an account or role:<name>), source, rule,
// tag, case, entity, snoozed, seen and q, each list comma-separated.
func inboxFilter(q url.Values, p principal) (inbox.Filter, error) {
	list := func(k string) []string {
		var out []string
		for _, v := range q[k] {
			for _, x := range strings.Split(v, ",") {
				if x = strings.TrimSpace(x); x != "" {
					out = append(out, x)
				}
			}
		}
		return out
	}
	f := inbox.Filter{Status: list("status"), Severity: list("severity"), Source: list("source"), Rule: list("rule"), Tag: list("tag"),
		Case: q.Get("case"), Entity: q.Get("entity"), Snoozed: q.Get("snoozed"), Q: q.Get("q")}
	if len(f.Status) == 0 && !q.Has("status") {
		f.Status = []string{"open"}
	}
	for _, a := range list("assignee") {
		switch a {
		case "me":
			f.Assignee = append(f.Assignee, p.User.Name)
		case "mine":
			// Mine is mine and my teams'.
			f.Assignee = append(f.Assignee, p.User.Name, "role:"+string(p.User.Role))
			for _, r := range p.User.Roles {
				f.Assignee = append(f.Assignee, "role:"+string(r))
			}
		case "none":
			f.Assignee = append(f.Assignee, "")
		default:
			f.Assignee = append(f.Assignee, a)
		}
	}
	var err error
	if f.Seen, err = inbox.ParseSeen(q.Get("seen")); err != nil {
		return f, err
	}
	return f, nil
}

func (s *Server) handleInbox(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	q := r.URL.Query()
	f, err := inboxFilter(q, p)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sortBy := q.Get("sort")
	if sortBy != "" && !slices.Contains(inbox.Sorts, sortBy) {
		writeError(w, http.StatusBadRequest, "sort: one of "+strings.Join(inbox.Sorts, ", "))
		return
	}
	offset, _ := strconv.Atoi(q.Get("offset")) // best effort: 0 when absent or not a number
	limit, _ := strconv.Atoi(q.Get("limit"))   // best effort: as above
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	all, err := s.cfg.Inbox.Items()
	if err != nil {
		inboxError(w, err)
		return
	}
	page := inbox.Query(all, f, sortBy, max(0, offset), limit, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{"items": page.Items, "total": page.Total, "facets": page.Facets, "open": page.Open, "snoozed": page.Snoozed,
		"unassigned": page.Unassigned, "me": p.User.Name, "statuses": inbox.Statuses, "severities": inbox.Severities, "sorts": inbox.Sorts,
		"can": s.inboxCan(p)})
}

func (s *Server) inboxCan(p principal) map[string]bool {
	return map[string]bool{"triage": p.can(auth.CapInboxTriage), "admin": p.can(auth.CapInboxAdmin), "search": p.can(auth.CapSearch),
		"rules": canWriteDetections(p), "saved": p.can(auth.CapSearchesAdmin) || p.can(auth.CapSearchesSave)}
}

// ---- one item ---------------------------------------------------------------------

// ruleInfo is what the item's page says of the rule that fired: whether
// it is still there and on, and where it is changed.
type ruleInfo struct {
	ID        string `json:"id"`
	Exists    bool   `json:"exists"`
	Title     string `json:"title,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Enabled   bool   `json:"enabled"`
	Schedule  string `json:"schedule,omitempty"`
	Severity  string `json:"severity,omitempty"`
	ThrottleS int    `json:"throttle_s,omitempty"`
	Detection string `json:"detection,omitempty"`
	Builtin   bool   `json:"builtin,omitempty"`
	CanEdit   bool   `json:"can_edit"`
	// GroupBy is what the rule's items group by now: nil the defaults.
	GroupBy []string `json:"group_by"`
}

func (s *Server) ruleOf(p principal, id string) ruleInfo {
	ri := ruleInfo{ID: id}
	if s.cfg.Saved == nil {
		return ri
	}
	sv, err := s.cfg.Saved.Get(id)
	if err != nil || !canSeeSaved(p, sv) {
		return ri
	}
	ri.Exists, ri.Title, ri.Kind, ri.Enabled, ri.Detection, ri.Builtin = true, sv.Title, sv.Kind(), sv.Scheduled(), sv.Detection, sv.Builtin
	if sv.Schedule != nil {
		ri.Schedule = sv.Schedule.Describe()
	}
	if sv.Alert != nil {
		ri.Severity, ri.ThrottleS = sv.Alert.Severity, sv.Alert.ThrottleS
		_, ri.GroupBy = sv.Alert.InboxFields()
	}
	if sv.Detection != "" {
		ri.CanEdit = canWriteDetections(p)
	} else {
		ri.CanEdit = canEditSaved(p, sv)
	}
	return ri
}

// rowsVisible says the reader may see the item's sample rows: its index
// list covers the one the rule ran with (a health check's rows read no
// index).
func rowsVisible(p principal, it inbox.Item) bool {
	if it.Indexes == nil {
		return true
	}
	return auth.IndexesCover(p.Access.Indexes, it.Indexes)
}

func (s *Server) handleInboxItem(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	it, err := s.cfg.Inbox.Item(id)
	if err != nil {
		inboxError(w, err)
		return
	}
	out := map[string]any{"rule": s.ruleOf(p, it.Rule), "can": s.inboxCan(p)}
	if rowsVisible(p, it) {
		out["entity_summary"] = inbox.EntitySummary(it.Rows)
	} else {
		it.Rows, it.Columns = nil, nil
		out["rows_hidden"] = true
		out["entity_summary"] = []inbox.FieldSummary{}
	}
	out["item"] = it
	if it.Case > 0 {
		if c, err := s.cfg.Inbox.Case(it.Case); err == nil {
			out["case"] = c.Summary()
		}
	}
	// Other items about the same entity, any rule: what else this user
	// or host has been up to.
	related := []inbox.Item{}
	if len(it.Entity) > 0 {
		if all, err := s.cfg.Inbox.Items(); err == nil {
			for _, o := range all {
				if o.ID == it.ID || len(related) >= 12 {
					continue
				}
				for k, v := range it.Entity {
					if o.Entity[k] == v {
						related = append(related, o.Summary())
						break
					}
				}
			}
		}
	}
	out["related"] = related
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleChangeInboxItem(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var c inbox.Change
	if !decode(w, r, &c) {
		return
	}
	if c.Assignee != nil {
		if err := s.checkAssignee(strings.TrimSpace(*c.Assignee)); err != nil {
			inboxError(w, err)
			return
		}
	}
	it, acts, err := s.cfg.Inbox.Change(id, c, p.User.Name)
	s.audit(r, "inbox.change", fmt.Sprintf("#%d", id), err, changeDetails(acts))
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": it.Summary(), "changes": len(acts)})
}

func changeDetails(acts []inbox.Activity) map[string]any {
	d := map[string]any{}
	for _, a := range acts {
		switch a.Kind {
		case "comment":
			d["comment"] = true
		default:
			d[a.Kind] = a.To
		}
	}
	return d
}

func (s *Server) handleInboxComment(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Text string `json:"text"`
	}
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		writeError(w, http.StatusBadRequest, "a comment needs text")
		return
	}
	it, acts, err := s.cfg.Inbox.Change(id, inbox.Change{Comment: req.Text}, p.User.Name)
	s.audit(r, "inbox.comment", fmt.Sprintf("#%d", id), err, nil)
	if err != nil {
		inboxError(w, err)
		return
	}
	var entry *inbox.Activity
	if len(acts) > 0 {
		entry = &acts[len(acts)-1]
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": it.Summary(), "activity": entry})
}

func (s *Server) handleDeleteInboxItem(w http.ResponseWriter, r *http.Request) {
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	it, err := s.cfg.Inbox.Item(id)
	if err == nil && it.Case > 0 {
		_, _, err = s.cfg.Inbox.CaseItems(it.Case, nil, []int64{id}, actorOf(r).user)
		if errors.Is(err, inbox.ErrNoCase) {
			err = nil
		}
	}
	if err == nil {
		err = s.cfg.Inbox.Delete(id)
	}
	s.audit(r, "inbox.delete", fmt.Sprintf("#%d", id), err, nil)
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// handleInboxEvents runs the rule's search again over the item's time,
// narrowed to its entity, as the reader: the matching events under the
// reader's own index access.
func (s *Server) handleInboxEvents(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	if !p.can(auth.CapSearch) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "searching the events needs the search capability", "kind": "forbidden"})
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	it, err := s.cfg.Inbox.Item(id)
	if err != nil {
		inboxError(w, err)
		return
	}
	query, earliest, latest, err := ItemSearch(it)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit")) // best effort: the default when absent
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.Timeout+time.Minute)
	defer cancel()
	res, err := s.runAs(ctx, r, p, query, earliest, latest, limit)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "kind": "failure", "query": query, "earliest": earliest, "latest": latest})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"query": query, "earliest": earliest, "latest": latest, "columns": res.Columns, "rows": res.Rows,
		"count": len(res.Rows), "elapsed_ms": res.ElapsedMS})
}

// ItemSearch is the search that finds an item's events: the rule's own
// query narrowed to the item's entity, from the rule's range before the
// first firing to a minute after the last.
func ItemSearch(it inbox.Item) (query, earliest, latest string, err error) {
	if it.Query == "" {
		return "", "", "", errors.New("the rule behind this item reads a health check, not events; the Health page has its state")
	}
	query = it.Query
	if len(it.Entity) > 0 {
		keys := make([]string, 0, len(it.Entity))
		for k := range it.Entity {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = k + "=" + strconv.Quote(it.Entity[k])
		}
		query += " | search " + strings.Join(parts, " ")
	}
	from := it.FirstSeen.Add(-24 * time.Hour)
	if it.Earliest != "" {
		if t, perr := spl.ParseTime(it.Earliest, it.FirstSeen); perr == nil && t.Before(it.FirstSeen) {
			from = t
		}
	}
	return query, from.UTC().Format(time.RFC3339), it.LastSeen.Add(time.Minute).UTC().Format(time.RFC3339), nil
}

// ---- bulk -------------------------------------------------------------------------

const maxBulk = 500

type inboxBulkResult struct {
	ID      int64  `json:"id"`
	OK      bool   `json:"ok"`
	Changed bool   `json:"changed"`
	Error   string `json:"error,omitempty"`
}

// handleInboxBulk applies one change to many items, or with dry_run
// says what it would change: the preview before the confirm.
func (s *Server) handleInboxBulk(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	var req struct {
		IDs    []int64      `json:"ids"`
		Change inbox.Change `json:"change"`
		DryRun bool         `json:"dry_run"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > maxBulk {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("1 to %d items at once", maxBulk))
		return
	}
	if req.Change.Empty() {
		writeError(w, http.StatusBadRequest, "the change changes nothing")
		return
	}
	if err := req.Change.Check(); err != nil {
		inboxError(w, err)
		return
	}
	if req.Change.Assignee != nil {
		if err := s.checkAssignee(*req.Change.Assignee); err != nil {
			inboxError(w, err)
			return
		}
	}
	out := make([]inboxBulkResult, 0, len(req.IDs))
	changed, failed := 0, 0
	for _, id := range req.IDs {
		res := inboxBulkResult{ID: id}
		if req.DryRun {
			it, err := s.cfg.Inbox.Item(id)
			if err != nil {
				res.Error = err.Error()
			} else {
				res.OK, res.Changed = true, inbox.WouldChange(it, req.Change, p.User.Name)
			}
		} else {
			_, acts, err := s.cfg.Inbox.Change(id, req.Change, p.User.Name)
			if err != nil {
				res.Error = err.Error()
			} else {
				res.OK, res.Changed = true, len(acts) > 0
			}
		}
		if res.Changed {
			changed++
		}
		if !res.OK {
			failed++
		}
		out = append(out, res)
	}
	if !req.DryRun {
		s.audit(r, "inbox.bulk", fmt.Sprintf("%d items", len(req.IDs)), nil, map[string]any{"changed": changed, "failed": failed, "change": bulkText(req.Change)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out, "changed": changed, "unchanged": len(req.IDs) - changed - failed, "failed": failed, "dry_run": req.DryRun})
}

func bulkText(c inbox.Change) string {
	var parts []string
	if c.Status != nil {
		parts = append(parts, "status="+*c.Status)
	}
	if c.Assignee != nil {
		parts = append(parts, "assignee="+*c.Assignee)
	}
	if c.Severity != nil {
		parts = append(parts, "severity="+*c.Severity)
	}
	if len(c.AddTags) > 0 {
		parts = append(parts, "+tags="+strings.Join(c.AddTags, ","))
	}
	if len(c.RemoveTags) > 0 {
		parts = append(parts, "-tags="+strings.Join(c.RemoveTags, ","))
	}
	if c.SnoozeUntil != nil {
		parts = append(parts, "snooze="+c.SnoozeUntil.UTC().Format(time.RFC3339))
	}
	if c.Comment != "" {
		parts = append(parts, "comment")
	}
	return strings.Join(parts, " ")
}

// ---- metrics, views, settings ---------------------------------------------------------

func (s *Server) handleInboxMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.inboxOn(w) {
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days")) // best effort: 30 when absent
	if days == 0 {
		days = 30
	}
	if days < 1 || days > 365 {
		writeError(w, http.StatusBadRequest, "days: 1 to 365")
		return
	}
	items, err := s.cfg.Inbox.Items()
	if err != nil {
		inboxError(w, err)
		return
	}
	cases, err := s.cfg.Inbox.Cases()
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, inbox.Compute(items, cases, days, time.Now()))
}

func (s *Server) handleInboxViews(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	views, err := s.cfg.Inbox.Views(p.User.Name)
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"views": views})
}

func (s *Server) handleSaveInboxView(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	var v inbox.View
	if !decode(w, r, &v) {
		return
	}
	v.ID = r.PathValue("id")
	if v.Shared && !p.can(auth.CapInboxTriage) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "sharing a view needs inbox.triage", "kind": "forbidden", "capability": []string{string(auth.CapInboxTriage)}})
		return
	}
	out, err := s.cfg.Inbox.SaveView(v, p.User.Name, p.can(auth.CapInboxAdmin))
	event := "inbox.view.create"
	if v.ID != "" {
		event = "inbox.view.update"
	}
	s.audit(r, event, v.Name, err, map[string]any{"shared": v.Shared})
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteInboxView(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	v, err := s.cfg.Inbox.DeleteView(r.PathValue("id"), p.User.Name, p.can(auth.CapInboxAdmin))
	s.audit(r, "inbox.view.delete", v.Name, err, nil)
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": v.ID})
}

func (s *Server) handleInboxSettings(w http.ResponseWriter, r *http.Request) {
	if !s.inboxOn(w) {
		return
	}
	set, err := s.cfg.Inbox.Settings()
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": set, "mail_configured": s.cfg.Mail != nil && s.cfg.Mail.Configured()})
}

func (s *Server) handlePutInboxSettings(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	var set inbox.Settings
	if !decode(w, r, &set) {
		return
	}
	if err := s.checkNoticeDestination(set.Destination); err != nil {
		inboxError(w, err)
		return
	}
	out, err := s.cfg.Inbox.SetSettings(set, p.User.Name)
	s.audit(r, "inbox.settings", "", err, map[string]any{"retention_days": set.RetentionDays, "case_retention_days": set.CaseRetentionDays, "max_open": set.MaxOpen, "email": set.Email,
		"destination": set.Destination, "destination_kinds": set.DestinationKinds})
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": out})
}

// ---- cases --------------------------------------------------------------------------

func (s *Server) handleCases(w http.ResponseWriter, r *http.Request) {
	if !s.inboxOn(w) {
		return
	}
	cases, err := s.cfg.Inbox.Cases()
	if err != nil {
		inboxError(w, err)
		return
	}
	items, err := s.cfg.Inbox.Items()
	if err != nil {
		inboxError(w, err)
		return
	}
	byID := map[int64]inbox.Item{}
	for _, it := range items {
		byID[it.ID] = it
	}
	type caseRow struct {
		inbox.Case
		OpenItems  int            `json:"open_items"`
		Severities map[string]int `json:"severities"`
		LastEntry  *time.Time     `json:"last_entry,omitempty"`
		Entries    int            `json:"entries_count"`
	}
	status := r.URL.Query().Get("status")
	out := []caseRow{}
	for _, c := range cases {
		if status != "" && status != "all" && !(status == "active" && !c.Closed()) && c.Status != status {
			continue
		}
		row := caseRow{Case: c.Summary(), Severities: map[string]int{}, Entries: len(c.Entries)}
		for _, id := range c.Items {
			if it, ok := byID[id]; ok {
				row.Severities[it.Severity]++
				if it.Open() {
					row.OpenItems++
				}
			}
		}
		if n := len(c.Entries); n > 0 {
			t := c.Entries[n-1].At
			row.LastEntry = &t
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"cases": out, "statuses": inbox.CaseStatuses})
}

func (s *Server) handleCreateCase(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	var nc inbox.NewCase
	if !decode(w, r, &nc) {
		return
	}
	if err := s.checkAssignee(strings.TrimSpace(nc.Owner)); err != nil {
		inboxError(w, err)
		return
	}
	c, err := s.cfg.Inbox.CreateCase(nc, p.User.Name)
	target := ""
	if err == nil {
		target = fmt.Sprintf("C-%d", c.ID)
	}
	s.audit(r, "case.create", target, err, map[string]any{"title": nc.Title, "items": len(nc.Items)})
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

func (s *Server) handleCase(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	c, err := s.cfg.Inbox.Case(id)
	if err != nil {
		inboxError(w, err)
		return
	}
	items := []inbox.Item{}
	for _, iid := range c.Items {
		if it, err := s.cfg.Inbox.Item(iid); err == nil {
			items = append(items, it.Summary())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"case": c, "items": items, "can": s.inboxCan(p)})
}

func (s *Server) handleChangeCase(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var ch inbox.CaseChange
	if !decode(w, r, &ch) {
		return
	}
	if ch.Owner != nil {
		if err := s.checkAssignee(strings.TrimSpace(*ch.Owner)); err != nil {
			inboxError(w, err)
			return
		}
	}
	c, err := s.cfg.Inbox.ChangeCase(id, ch, p.User.Name)
	details := map[string]any{}
	if ch.Status != nil {
		details["status"] = *ch.Status
	}
	if ch.Owner != nil {
		details["owner"] = *ch.Owner
	}
	if ch.Severity != nil {
		details["severity"] = *ch.Severity
	}
	s.audit(r, "case.update", fmt.Sprintf("C-%d", id), err, details)
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleCaseEntry(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var e inbox.Entry
	if !decodeUpTo(w, r, &e, 256<<10) {
		return
	}
	// A linked event from an item is the item's row, so it is the item's
	// index access that it needs.
	if e.Kind == "event" && e.Item > 0 {
		if it, err := s.cfg.Inbox.Item(e.Item); err == nil && !rowsVisible(p, it) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "your index access does not cover that item's events", "kind": "forbidden"})
			return
		}
	}
	c, added, err := s.cfg.Inbox.AddEntry(id, inbox.Entry{Kind: e.Kind, Title: e.Title, Text: e.Text, Query: e.Query, Earliest: e.Earliest, Latest: e.Latest, Event: e.Event, Item: e.Item}, p.User.Name)
	s.audit(r, "case.entry", fmt.Sprintf("C-%d", id), err, map[string]any{"kind": e.Kind})
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"case": c, "entry": added})
}

func (s *Server) handleDeleteCaseEntry(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	entry, err := strconv.Atoi(r.PathValue("entry"))
	if err != nil {
		writeError(w, http.StatusNotFound, "no such entry")
		return
	}
	c, err := s.cfg.Inbox.RemoveEntry(id, entry, p.User.Name, p.can(auth.CapInboxAdmin))
	s.audit(r, "case.entry.delete", fmt.Sprintf("C-%d", id), err, map[string]any{"entry": entry})
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"case": c})
}

func (s *Server) handleCaseItems(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Add    []int64 `json:"add"`
		Remove []int64 `json:"remove"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Add)+len(req.Remove) == 0 || len(req.Add)+len(req.Remove) > maxBulk {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("add or remove 1 to %d items", maxBulk))
		return
	}
	c, moved, err := s.cfg.Inbox.CaseItems(id, req.Add, req.Remove, p.User.Name)
	s.audit(r, "case.items", fmt.Sprintf("C-%d", id), err, map[string]any{"added": len(req.Add), "removed": len(req.Remove), "moved": len(moved)})
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"case": c.Summary(), "moved": moved})
}

func (s *Server) handleCaseExport(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "md"
	}
	if format != "md" && format != "pdf" {
		writeError(w, http.StatusBadRequest, "format: md or pdf")
		return
	}
	c, err := s.cfg.Inbox.Case(id)
	if err != nil {
		inboxError(w, err)
		return
	}
	host, _ := os.Hostname() // best effort: "" for a host without a name
	x := inbox.Export{Case: c, Host: host, By: p.User.Name, At: time.Now()}
	for _, iid := range c.Items {
		if it, err := s.cfg.Inbox.Item(iid); err == nil {
			x.Items = append(x.Items, it.Summary())
		}
	}
	// A linked event is data from an index; a reader whose access does
	// not cover it gets the export without its fields.
	for i, e := range x.Case.Entries {
		if e.Kind == "event" && e.Item > 0 {
			if it, err := s.cfg.Inbox.Item(e.Item); err == nil && !rowsVisible(p, it) {
				x.Case.Entries[i].Event = map[string]any{"_hidden": "your index access does not cover this event"}
			}
		}
	}
	s.audit(r, "case.export", fmt.Sprintf("C-%d", id), nil, map[string]any{"format": format})
	name := fmt.Sprintf("case-C-%d", id)
	if format == "pdf" {
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.pdf"`)
		_, _ = w.Write(inbox.PDF(x)) // best effort: a client that went away gets nothing
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.md"`)
	_, _ = w.Write(inbox.Markdown(x)) // best effort: as above
}

func (s *Server) handleDeleteCase(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if !s.inboxOn(w) {
		return
	}
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	err := s.cfg.Inbox.DeleteCase(id, p.User.Name)
	s.audit(r, "case.delete", fmt.Sprintf("C-%d", id), err, nil)
	if err != nil {
		inboxError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}
