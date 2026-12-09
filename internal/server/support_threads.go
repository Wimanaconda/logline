// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/support"
)

// The conversation on a support case (docs/SELF-LOGGING.md, "The
// conversation"): while a case this host sent is not closed, the engine
// asks logline.cloud for its thread every few minutes (the interval the
// service names, never under a minute), right after a case is sent, and
// when someone asks on the About page. The threads are kept in a state
// document; each new reply from staff files an inbox item of source
// "support", one item per case, and a bell notice to the accounts that
// may answer. A host with no open case asks nothing.
//
// On a cluster the timed sync runs on the leader; a sync from a page or
// after a send runs where the request landed. Either way the threads
// document is written with a compare-and-set, and only the writer that
// moved a case's last seen reply past a staff reply files it, so a
// reply is filed once however many engines asked.

// threadsDoc is the state document with the conversations.
const threadsDoc = "support/threads.json"

// keepThreads caps the cases kept; the closed ones the host did not
// send go first. The sent list holds 50 and a sync answers at most 20,
// so every sent case keeps its thread.
const keepThreads = 100

// SourceSupport is the inbox source of a reply from the Logline team.
const SourceSupport = "support"

// SupportReplyRule is the inbox rule a reply files under; the items
// group by case, so further replies on a case are firings of its item.
const SupportReplyRule = "support-reply"

// supportNoticeKind is the bell notice of a reply.
const supportNoticeKind = "support"

// supportSyncTick is how often the timed sync looks whether it is due.
const supportSyncTick = time.Minute

// manualSyncGap is the shortest time between two syncs someone asks for.
const manualSyncGap = time.Minute

// supportSyncTimeout bounds one sync.
const supportSyncTimeout = 30 * time.Second

// replyExcerpt is how much of a reply an inbox item's message and a
// notice carry.
const replyExcerpt = 300

// caseThread is one case's conversation as the engine keeps it.
type caseThread struct {
	ID        string          `json:"id"`
	State     string          `json:"state"`
	Subject   string          `json:"subject,omitempty"`
	URL       string          `json:"url,omitempty"`
	UpdatedAt time.Time       `json:"updated_at,omitzero"`
	Replies   []support.Reply `json:"replies"`
	// Seen is the id of the newest reply a sync has looked at: a staff
	// reply above it is new and files an inbox item.
	Seen int64 `json:"seen"`
}

// threadsState is the threads document.
type threadsState struct {
	Cases []caseThread `json:"cases"`
	// CheckedAt is the last sync tried, SyncedAt the last that worked.
	CheckedAt time.Time `json:"checked_at,omitzero"`
	SyncedAt  time.Time `json:"synced_at,omitzero"`
	// PollSeconds is the interval the service asked for.
	PollSeconds int `json:"poll_seconds,omitempty"`
	// RetryAt is when the service, having said 429, may be asked again.
	RetryAt time.Time `json:"retry_at,omitzero"`
	// Error is the last sync's failure, "" after one that worked.
	Error string `json:"error,omitempty"`
}

func (t *threadsState) find(id string) *caseThread {
	for i := range t.Cases {
		if t.Cases[i].ID == id {
			return &t.Cases[i]
		}
	}
	return nil
}

// poll is the interval between timed syncs.
func (t threadsState) poll() time.Duration {
	return support.SyncAnswer{PollSeconds: t.PollSeconds}.Poll()
}

// supportThreads keeps the document when there is no state store
// (development), and serialises the engine's own syncs.
type supportThreads struct {
	mu    sync.Mutex
	doc   threadsState
	syncs sync.Mutex
}

// readThreads is the threads document; an unreadable one is empty.
func (s *Server) readThreads() threadsState {
	if s.cfg.State == nil {
		s.threads.mu.Lock()
		defer s.threads.mu.Unlock()
		d := s.threads.doc
		d.Cases = slices.Clone(d.Cases)
		return d
	}
	var d threadsState
	if err := state.Get(s.cfg.State, threadsDoc, &d); err != nil && !errors.Is(err, state.ErrNotFound) {
		s.cfg.Logger.Warn("support: cannot read the conversations", "err", err.Error())
	}
	return d
}

// updateThreads changes the threads document with a compare-and-set:
// fn may run more than once, on the newest document each time, and
// what it computes must be reset at its start.
func (s *Server) updateThreads(fn func(d *threadsState) error) error {
	if s.cfg.State == nil {
		s.threads.mu.Lock()
		defer s.threads.mu.Unlock()
		d := s.threads.doc
		d.Cases = slices.Clone(d.Cases)
		if err := fn(&d); err != nil {
			if errors.Is(err, state.ErrUnchanged) {
				return nil
			}
			return err
		}
		s.threads.doc = d
		return nil
	}
	return state.Update(s.cfg.State, threadsDoc, func(data []byte) ([]byte, error) {
		var d threadsState // a retry starts from the newest bytes alone
		if len(data) > 0 {
			if err := json.Unmarshal(data, &d); err != nil {
				d = threadsState{} // a garbled document starts over; the service has the threads
			}
		}
		if err := fn(&d); err != nil {
			if errors.Is(err, state.ErrUnchanged) {
				return data, nil
			}
			return nil, err
		}
		return state.Marshal(d)
	})
}

// supportAsk is what a sync would ask with: the claim codes of the
// cases this host sent.
type supportAsk struct {
	claims []support.Claim
	// open says a case is not known to be closed, so a timed sync is
	// worth its request.
	open bool
}

// supportAsking works out what to ask about: a sent case the threads
// do not know yet or a thread that is not closed make the cases open.
func (s *Server) supportAsking(d threadsState) supportAsk {
	var a supportAsk
	seen := map[string]bool{}
	for _, c := range s.sentCases() {
		if c.Claim != "" && !seen[c.ID] {
			seen[c.ID] = true
			a.claims = append(a.claims, support.Claim{ID: c.ID, Claim: c.Claim})
		}
		if d.find(c.ID) == nil {
			a.open = true
		}
	}
	for _, t := range d.Cases {
		if t.State != support.StateClosed {
			a.open = true
		}
	}
	if len(a.claims) > support.MaxClaims {
		a.claims = a.claims[:support.MaxClaims]
	}
	return a
}

// errNothingToAsk is a sync with no claim code.
var errNothingToAsk = errors.New("there is no case to ask about: no case with a claim code was sent from this host")

// errThrottled is a sync refused here because one ran a moment ago or
// the service asked to wait.
type errThrottled struct{ wait time.Duration }

func (e *errThrottled) Error() string {
	secs := int(e.wait.Round(time.Second) / time.Second)
	return fmt.Sprintf("checked for replies a moment ago; try again in %d s", max(secs, 1))
}

// freshReply is a staff reply a sync saw first.
type freshReply struct {
	thread  caseThread
	replies []support.Reply
}

// syncSupport asks the service for the threads and keeps them; each new
// staff reply files an inbox item. manual says someone asked, which is
// refused within a minute of the last sync. A failure is kept in the
// document for the page and returned.
func (s *Server) syncSupport(ctx context.Context, manual bool) error {
	return s.syncSupportAt(ctx, manual, time.Now().UTC())
}

func (s *Server) syncSupportAt(ctx context.Context, manual bool, now time.Time) error {
	s.threads.syncs.Lock()
	defer s.threads.syncs.Unlock()
	d := s.readThreads()
	if now.Before(d.RetryAt) {
		return &errThrottled{wait: d.RetryAt.Sub(now)}
	}
	if manual && now.Sub(d.CheckedAt) < manualSyncGap {
		return &errThrottled{wait: manualSyncGap - now.Sub(d.CheckedAt)}
	}
	ask := s.supportAsking(d)
	if len(ask.claims) == 0 {
		return errNothingToAsk
	}
	cctx, cancel := context.WithTimeout(ctx, supportSyncTimeout)
	ans, err := s.sender().Sync(cctx, ask.claims)
	cancel()
	if err != nil {
		var se *support.ServerError
		retry := time.Time{}
		if errors.As(err, &se) && se.Status == 429 {
			wait := se.RetryAfter
			if wait <= 0 {
				wait = d.poll()
			}
			retry = now.Add(wait)
		}
		if uerr := s.updateThreads(func(d *threadsState) error {
			d.CheckedAt, d.Error = now, err.Error()
			if !retry.IsZero() {
				d.RetryAt = retry
			}
			return nil
		}); uerr != nil {
			s.cfg.Logger.Warn("support: cannot record the failed sync", "err", uerr.Error())
		}
		return err
	}
	var fresh []freshReply
	err = s.updateThreads(func(d *threadsState) error {
		fresh = nil
		answered := map[string]bool{}
		for _, t := range ans.Cases {
			answered[t.ID] = true
			old := d.find(t.ID)
			seen := int64(0)
			if old != nil {
				seen = old.Seen
			}
			var news []support.Reply
			top := seen
			for _, r := range t.Replies {
				if r.ID > seen && r.Author == support.AuthorStaff {
					news = append(news, r)
				}
				top = max(top, r.ID)
			}
			replies := t.Replies
			if replies == nil {
				replies = []support.Reply{}
			}
			nt := caseThread{ID: t.ID, State: t.State, Subject: t.Subject, URL: t.URL, UpdatedAt: t.UpdatedAt, Replies: replies, Seen: top}
			// A case first seen closed (answered before this engine
			// kept conversations) files nothing.
			if len(news) > 0 && (old != nil || t.State != support.StateClosed) {
				fresh = append(fresh, freshReply{thread: nt, replies: news})
			}
			if old != nil {
				*old = nt
			} else {
				d.Cases = append(d.Cases, nt)
			}
		}
		// What the service did not list is closed (or no longer this
		// host's to see), and a sent case or a check-in's case it never
		// listed is too, so neither keeps the timed sync asking.
		for i := range d.Cases {
			if !answered[d.Cases[i].ID] {
				d.Cases[i].State = support.StateClosed
			}
		}
		sent := map[string]bool{}
		for _, c := range s.sentCases() {
			sent[c.ID] = true
			if !answered[c.ID] && d.find(c.ID) == nil {
				d.Cases = append(d.Cases, caseThread{ID: c.ID, State: support.StateClosed, Subject: c.Subject, URL: c.URL, UpdatedAt: c.At, Replies: []support.Reply{}})
			}
		}
		trimThreads(d, sent)
		d.CheckedAt, d.SyncedAt, d.PollSeconds, d.RetryAt, d.Error = now, now, ans.PollSeconds, time.Time{}, ""
		return nil
	})
	if err != nil {
		return fmt.Errorf("the conversations were not kept: %w", err)
	}
	for _, f := range fresh {
		s.supportReplyToInbox(f.thread, f.replies, manual)
	}
	return nil
}

// trimThreads keeps keepThreads cases, newest first: the open ones and
// the ones this host sent before the rest, so a sent case is never
// dropped and then asked about again as unknown.
func trimThreads(d *threadsState, sent map[string]bool) {
	rank := func(t caseThread) int {
		switch {
		case t.State != support.StateClosed:
			return 0
		case sent[t.ID]:
			return 1
		}
		return 2
	}
	sort.SliceStable(d.Cases, func(i, j int) bool {
		if ri, rj := rank(d.Cases[i]), rank(d.Cases[j]); ri != rj {
			return ri < rj
		}
		return d.Cases[i].UpdatedAt.After(d.Cases[j].UpdatedAt)
	})
	if len(d.Cases) > keepThreads {
		d.Cases = d.Cases[:keepThreads]
	}
	sort.SliceStable(d.Cases, func(i, j int) bool { return d.Cases[i].UpdatedAt.After(d.Cases[j].UpdatedAt) })
}

// supportCaseLink is the conversation in the UI.
func (s *Server) supportCaseLink(id string) string {
	base := strings.TrimRight(s.alertBaseURL(), "/")
	if base == "" {
		return ""
	}
	return base + "/#settings/about/case/" + url.PathEscape(id)
}

// excerpt cuts a text to n characters on one line, with "…" when cut.
func excerpt(text string, n int) string {
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) <= n {
		return text
	}
	return string([]rune(text)[:n]) + "…"
}

// supportReplyToInbox files new staff replies on one case: a firing of
// the case's item each, and one bell notice for the newest.
func (s *Server) supportReplyToInbox(t caseThread, replies []support.Reply, manual bool) {
	if s.cfg.Inbox == nil || len(replies) == 0 {
		return
	}
	set, _ := s.cfg.Inbox.Settings() // best effort: the defaults when unreadable
	host, _ := os.Hostname()         // best effort: "" for a host without a name
	via := "schedule"
	if manual {
		via = "manual"
	}
	var item int64
	for _, r := range replies {
		who := r.Name
		if who == "" {
			who = "Logline team"
		}
		rec, err := s.cfg.Inbox.Record(inbox.Firing{Source: SourceSupport, Rule: SupportReplyRule, RuleTitle: "Reply from the Logline team", Severity: "info",
			Message: t.ID + ": " + excerpt(r.Text, replyExcerpt), At: r.At, Via: via, Host: host, Link: s.supportCaseLink(t.ID),
			Columns: []string{"case", "subject", "from", "reply", "at"},
			Rows:    []map[string]any{{"case": t.ID, "subject": t.Subject, "from": who, "reply": r.Text, "at": r.At.UTC().Format(time.RFC3339)}},
			Count:   1, GroupBy: []string{"case"}, MaxOpen: set.MaxOpen})
		if err != nil {
			s.cfg.Logger.Warn("support: the reply was not filed in the inbox", "case", t.ID, "reply", r.ID, "err", err.Error())
			continue
		}
		if len(rec.Items) > 0 {
			item = rec.Items[0].ID
		}
	}
	last := replies[len(replies)-1]
	who := last.Name
	if who == "" {
		who = "The Logline team"
	}
	title := "Reply from the Logline team on " + t.ID
	if len(replies) > 1 {
		title = fmt.Sprintf("%d replies from the Logline team on %s", len(replies), t.ID)
	}
	s.supportNotify(inbox.Notice{At: time.Now().UTC(), Kind: supportNoticeKind, Item: item, Title: title, Text: who + ": " + excerpt(last.Text, replyExcerpt), Severity: "info"})
}

// supportNotify gives a notice to every account that may answer a case
// (services.control) and reads the inbox.
func (s *Server) supportNotify(n inbox.Notice) {
	if s.cfg.Inbox == nil || s.cfg.Auth == nil {
		return
	}
	var to []auth.User
	for _, u := range s.cfg.Auth.Users() {
		if u.Disabled {
			continue
		}
		if a, err := s.cfg.Auth.Access(u.Name); err == nil && a.Can(auth.CapServicesControl) {
			to = append(to, u)
		}
	}
	s.deliverNotice(n, to)
}

// RunSupportSync asks for the conversations while a case is open, at
// the interval the service names, on the leader, until ctx ends. A
// failure is logged once per change and tried again at the next
// interval.
func (s *Server) RunSupportSync(ctx context.Context) {
	t := time.NewTicker(supportSyncTick)
	defer t.Stop()
	lastErr := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := s.supportTick(ctx, time.Now().UTC())
		switch {
		case err == nil:
			lastErr = ""
		case err.Error() != lastErr:
			lastErr = err.Error()
			s.cfg.Logger.Warn("support: the check for replies failed", "server", s.sender().Server(), "err", lastErr)
		}
	}
}

// supportTick syncs when this engine leads, a case is open and the
// interval is up; it says nothing when it had nothing to do.
func (s *Server) supportTick(ctx context.Context, now time.Time) error {
	if s.cfg.Leader != nil && !s.cfg.Leader() {
		return nil
	}
	d := s.readThreads()
	if now.Before(d.RetryAt) || now.Sub(d.CheckedAt) < d.poll() {
		return nil
	}
	ask := s.supportAsking(d)
	if !ask.open || len(ask.claims) == 0 {
		return nil
	}
	return s.syncSupportAt(ctx, false, now)
}

// kickSupportSync asks for the threads in the background, right after
// a case is sent, so its conversation is there before the next timed
// sync. A failure is the timed sync's to retry.
func (s *Server) kickSupportSync() {
	s.goBackground(func(ctx context.Context) {
		var th *errThrottled
		if err := s.syncSupport(ctx, false); err != nil && !errors.As(err, &th) {
			s.cfg.Logger.Info("support: the check for replies after a send failed; the next one tries again", "err", err.Error())
		}
	})
}

// noClaimAnswer is the refusal of a reply to a case this engine holds
// no claim code for.
const noClaimAnswer = "this case is answered on logline.cloud: it was sent from another host, before a restore, or with a license before 1.9.0, so this host holds no claim code for it"

// supportOpener is how this host proves it opened a case: the claim
// code it was given when it sent the case. A case it knows without one
// (sent with a license before 1.9.0, or only in the threads) is known
// with an empty opener.
func (s *Server) supportOpener(id string) (support.Opener, bool) {
	known := false
	for _, c := range s.sentCases() {
		if c.ID == id {
			known = true
			if c.Claim != "" {
				return support.Opener{Claim: c.Claim}, true
			}
		}
	}
	if !known {
		d := s.readThreads()
		known = d.find(id) != nil
	}
	if !known {
		return support.Opener{}, false
	}
	return support.Opener{}, true
}

// supportFailure answers a failed request to the service: its refusal
// with its status (a 429 with the wait it asked for), anything else as
// a 502.
func supportFailure(w http.ResponseWriter, err error) {
	var se *support.ServerError
	var th *errThrottled
	switch {
	case errors.As(err, &th):
		w.Header().Set("Retry-After", strconv.Itoa(max(int(th.wait.Round(time.Second)/time.Second), 1)))
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.As(err, &se) && se.Status < 500:
		if se.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(se.RetryAfter/time.Second)))
		}
		writeError(w, se.Status, err.Error())
	default:
		writeError(w, http.StatusBadGateway, err.Error())
	}
}

// handleSupportReply is POST /api/support/cases/{id}/reply {text}: the
// reply goes to the case on logline.cloud under the account's name and
// is kept in the case's thread. The audit line has the case and the
// reply's length, never its text.
func (s *Server) handleSupportReply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	details := map[string]any{"chars": utf8.RuneCountInString(strings.TrimSpace(req.Text))}
	text, err := support.CheckReply(req.Text)
	if err != nil {
		s.audit(r, "support.reply", id, err, details)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	opener, ok := s.supportOpener(id)
	if !ok {
		writeError(w, http.StatusNotFound, "no case "+id+" was sent from this host")
		return
	}
	if opener.Claim == "" {
		err := errors.New(noClaimAnswer)
		s.audit(r, "support.reply", id, err, details)
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), supportSyncTimeout)
	defer cancel()
	ans, err := s.sender().Reply(ctx, id, text, actorOf(r).user, opener)
	if err != nil {
		s.audit(r, "support.reply", id, err, details)
		supportFailure(w, err)
		return
	}
	if err := s.updateThreads(func(d *threadsState) error {
		t := d.find(id)
		if t == nil {
			d.Cases = append(d.Cases, caseThread{ID: id, Replies: []support.Reply{}})
			t = &d.Cases[len(d.Cases)-1]
			for _, c := range s.sentCases() {
				if c.ID == id {
					t.Subject, t.URL = c.Subject, c.URL
				}
			}
		}
		if !slices.ContainsFunc(t.Replies, func(x support.Reply) bool { return x.ID == ans.Reply.ID }) {
			t.Replies = append(t.Replies, ans.Reply)
		}
		if ans.State != "" {
			t.State = ans.State
		}
		if ans.Reply.At.After(t.UpdatedAt) {
			t.UpdatedAt = ans.Reply.At
		}
		return nil
	}); err != nil {
		s.cfg.Logger.Warn("support: the reply was sent but not kept; the next check for replies brings it", "case", id, "err", err.Error())
	}
	s.audit(r, "support.reply", id, nil, details)
	writeJSON(w, http.StatusCreated, map[string]any{"reply": ans.Reply, "state": ans.State})
}

// handleSupportSync is POST /api/support/sync: the About page's "Check
// for replies", at most once a minute; the answer is the cases as GET
// /api/support/cases has them.
func (s *Server) handleSupportSync(w http.ResponseWriter, r *http.Request) {
	if err := s.syncSupport(r.Context(), true); err != nil {
		if !errors.Is(err, errNothingToAsk) {
			var th *errThrottled
			if !errors.As(err, &th) {
				s.audit(r, "support.sync", "", err, nil)
			}
			supportFailure(w, err)
			return
		}
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	s.audit(r, "support.sync", "", nil, map[string]any{"cases": len(s.readThreads().Cases)})
	s.handleSupportCases(w, r)
}
