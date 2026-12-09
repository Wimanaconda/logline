// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/state"
)

// Result is what a search returned, as the actions see it.
type Result struct {
	Count   int
	Columns []string
	Rows    []map[string]any
	Elapsed time.Duration
	// Indexes is the index list the search ran with.
	Indexes []string
}

// Sink hears every run whose alert condition held, whether its actions
// ran or the throttle held them: the alert inbox (docs/INBOX.md). It
// hears it before the actions run and answers the items the firing
// went to, so the messages link to them (D333-2).
type Sink interface {
	Firing(ctx context.Context, sv Search, run Run, res Result) []ItemRef
}

// ItemRef is an inbox item a firing went to.
type ItemRef struct {
	ID int64 `json:"id"`
	// Entity is the item's grouping fields and values; Label the same
	// as field=value text.
	Entity map[string]string `json:"entity,omitempty"`
	Label  string            `json:"label,omitempty"`
	// Case is the case the item is in, when it is in one.
	Case int64 `json:"case,omitempty"`
	// New says the firing opened the item; otherwise it added to it.
	New bool `json:"new,omitempty"`
	// Link and CaseLink are the item's and the case's pages at the
	// engine's public URL, when it is set.
	Link     string `json:"link,omitempty"`
	CaseLink string `json:"case_link,omitempty"`
}

// Firing is what a chat or paging action is sent about: the payload a
// webhook gets, every row of the firing (or of its combination of
// throttle fields), and the inbox items it went to.
type Firing struct {
	Payload Payload
	Rows    []map[string]any
	Items   []ItemRef
}

// Notifier sends the chat and paging actions (internal/destinations);
// nil leaves them failing with the reason.
type Notifier interface {
	// Send delivers one action for a firing and says where it went.
	// A *SkipError is an action that had nothing to send (a severity
	// it does not route), not a failure.
	Send(ctx context.Context, sv Search, a Action, f Firing) (target string, err error)
	// Quiet hears a run of an alert whose condition did not hold, for
	// the PagerDuty actions that resolve when it clears.
	Quiet(ctx context.Context, sv Search)
}

// SkipError is an action that did not send, and why.
type SkipError struct{ Reason string }

func (e *SkipError) Error() string { return e.Reason }

// Actor is who a run is audited as: the owner for a scheduled run, the
// person for "run now".
type Actor struct {
	User, Via, IP, RequestID string
}

// Runner is what the scheduler needs from the engine.
type Runner interface {
	// RunSearch runs the search as its owner (every index for a
	// built-in) and returns its rows.
	RunSearch(ctx context.Context, s Search, a Actor) (Result, error)
	// Health is the doctor's report, for the health alerts.
	Health(ctx context.Context) health.Report
	// Insert writes rows to the events table, for the index action.
	Insert(ctx context.Context, rows []map[string]any) error
	// Audit records an event.
	Audit(a Actor, event, target string, err error, details map[string]any)
}

// Mailer sends the email action; nil means email is not set up.
type Mailer interface {
	Configured() bool
	Send(ctx context.Context, to []string, subject, body string, atts ...notify.Attachment) error
}

// CcMailer sends with copies too; an email action with copies needs it.
type CcMailer interface {
	SendCc(ctx context.Context, to, cc []string, subject, body string, atts ...notify.Attachment) error
}

// Options set up a Scheduler.
type Options struct {
	Store  *Store
	Runner Runner
	Mail   Mailer
	Logger *slog.Logger
	// Hostname is the host field of the events the index action writes.
	Hostname string
	// BaseURL is the engine's public URL for the links in webhooks and
	// emails; "" leaves them out.
	BaseURL func() string
	// Concurrency is how many scheduled searches run at once; 0 is 4.
	Concurrency int
	// RunTimeout bounds one run, queueing included; 0 is 15 minutes.
	RunTimeout time.Duration
	Now        func() time.Time
	// Leader says whether this engine leads its cluster: the schedule
	// ticks on the leader alone, so a search runs once per tenant, not
	// once per engine (docs/CLUSTER.md). nil is a single host.
	Leader func() bool
	// Sink hears every firing, held ones included; nil is none.
	Sink Sink
	// Notifier sends the chat and paging actions; nil fails them.
	Notifier Notifier
	// Paused, when it says so, holds every scheduled search but the
	// health alerts (resource protection shedding load while memory is
	// critical); the minutes held are caught up once, as after a
	// restart, when it stops. nil never pauses.
	Paused func() bool
}

// State is a search's run history, kept in saved-state.json beside the
// searches: not configuration, so not in the history.
type State struct {
	LastRun   time.Time `json:"last_run,omitempty"`
	LastCount int       `json:"last_count"`
	LastError string    `json:"last_error,omitempty"`
	LastFired time.Time `json:"last_fired,omitempty"`
	// LastDue is the minute the last scheduled or catch-up run was for:
	// the timer can fire a moment before the minute, so LastRun alone
	// would make that minute look missed (D130-1).
	LastDue time.Time `json:"last_due,omitempty"`
	// Failures counts the runs that failed in a row.
	Failures int `json:"failures,omitempty"`
	// Groups is when each combination of an alert's throttle fields
	// last acted, keyed by Group.Key (D130-2).
	Groups map[string]time.Time `json:"groups,omitempty"`
	// Held is what the throttle held since each combination (or, under
	// "", the alert as a whole) last acted, which its next firing
	// reports.
	Held map[string]Held `json:"held,omitempty"`
	// Sent counts, minute by minute over the last day, the sends of each
	// action that is counted (one for each row, or with limits), keyed
	// by actionKey, for the hourly and daily limits (D390-6).
	Sent map[string][]SendCount `json:"sent,omitempty"`
	Runs []Run                  `json:"runs"`
}

// Run is one run of a search, newest first in State.Runs.
type Run struct {
	At  time.Time `json:"at"`
	Via string    `json:"via"` // schedule, catchup or manual
	By  string    `json:"by,omitempty"`
	// Due is the minute a scheduled or catch-up run was for; a catch-up
	// run's range was resolved at it.
	Due time.Time `json:"due,omitempty"`
	// Count is the number of results; for a health alert 1 when the
	// check was not ok.
	Count int `json:"count"`
	// Fired says the condition held and the actions ran; Suppressed that
	// it held inside the throttle and nothing ran.
	Fired      bool    `json:"fired,omitempty"`
	Suppressed bool    `json:"suppressed,omitempty"`
	Message    string  `json:"message,omitempty"`
	Error      string  `json:"error,omitempty"`
	ElapsedMS  float64 `json:"elapsed_ms"`
	// Actions are what each action did when the alert fired.
	Actions []ActionResult `json:"actions,omitempty"`
	// Groups, Held and Deferred count, for an alert throttled by field,
	// the combinations that acted, that the throttle held, and that
	// were left for the next run past MaxGroupsPerRun.
	Groups   int `json:"groups,omitempty"`
	Held     int `json:"held,omitempty"`
	Deferred int `json:"deferred,omitempty"`
	// HeldMatches counts the rows the throttle held in this run, which
	// the next firing of their combination reports.
	HeldMatches int `json:"held_matches,omitempty"`
	// Limited counts the sends the actions' limits held back in this
	// run; each action's outcome says how many of its own, and why.
	Limited int `json:"limited,omitempty"`
}

// ActionResult is one action's outcome.
type ActionResult struct {
	Type   string `json:"type"`
	Target string `json:"target,omitempty"` // the webhook's host, the recipients, the index, the destination
	// Group is the combination the action was for (host=web-1), for an
	// alert throttled by field.
	Group string `json:"group,omitempty"`
	Error string `json:"error,omitempty"`
	// Skipped says why an action sent nothing without failing: a
	// severity its routing leaves out, no recipient, its limit.
	Skipped string `json:"skipped,omitempty"`
	// Mode is the action's when it sends for each row.
	Mode string `json:"mode,omitempty"`
	// Sent and Failed count the sends made, and those that failed; To
	// lists the addresses an email went to (up to MaxResultTo).
	Sent   int      `json:"sent,omitempty"`
	Failed int      `json:"failed,omitempty"`
	To     []string `json:"to,omitempty"`
	// Duplicates, Empty, Refused and Limited count the sends not made:
	// the same as one the run made already, no recipient, a recipient
	// refused (not an address, a list, a domain not allowed), and held
	// back by Limit (D390-5, D390-6). Notes say a few of the reasons.
	Duplicates int      `json:"duplicates,omitempty"`
	Empty      int      `json:"empty,omitempty"`
	Refused    int      `json:"refused,omitempty"`
	Limited    int      `json:"limited,omitempty"`
	Limit      string   `json:"limit,omitempty"`
	Notes      []string `json:"notes,omitempty"`
}

// MaxResultTo bounds the addresses an action's outcome lists.
const MaxResultTo = 100

// Scheduler runs the scheduled searches: at every minute the ones whose
// cron names it, each as a search job as its owner, then the alert's
// condition and actions, with the outcome in the state file.
type Scheduler struct {
	o        Options
	mu       sync.Mutex
	running  map[string]bool
	sem      chan struct{}
	states   map[string]*State
	loaded   bool
	lastTick time.Time
	// caughtUp says the missed schedules were looked for since the
	// scheduler started or last took the lead (D130-1).
	caughtUp bool
}

// CatchupWindow is how far back a missed schedule is looked for.
const CatchupWindow = 31 * 24 * time.Hour

// New makes a scheduler.
func New(o Options) *Scheduler {
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.RunTimeout <= 0 {
		o.RunTimeout = 15 * time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.BaseURL == nil {
		o.BaseURL = func() string { return "" }
	}
	return &Scheduler{o: o, running: map[string]bool{}, sem: make(chan struct{}, o.Concurrency)}
}

// ReadStates reads every search's state from st.
func ReadStates(st state.Store) (map[string]State, error) {
	out := map[string]State{}
	if err := state.Get(st, StateFile, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Scheduler) loadLocked() {
	if s.loaded {
		return
	}
	s.states = map[string]*State{}
	all, err := ReadStates(s.o.Store.st)
	if err != nil {
		s.o.Logger.Warn("saved searches: the state file is unreadable; starting over", "err", err.Error())
	}
	for id, st := range all {
		x := st
		s.states[id] = &x
	}
	s.loaded = true
}

func (s *Scheduler) saveLocked(keep map[string]bool) error {
	out := map[string]State{}
	for id, st := range s.states {
		if keep == nil || keep[id] {
			out[id] = *st
		} else {
			delete(s.states, id)
		}
	}
	return state.Put(s.o.Store.st, StateFile, out)
}

// States returns the run history of every search.
func (s *Scheduler) States() map[string]State {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	out := map[string]State{}
	for id, st := range s.states {
		out[id] = *st
	}
	return out
}

// Running says a search is running now.
func (s *Scheduler) Running(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[id]
}

// Run ticks at every minute until ctx ends.
func (s *Scheduler) Run(ctx context.Context) {
	for {
		now := s.o.Now()
		next := now.Truncate(time.Minute).Add(time.Minute)
		t := time.NewTimer(next.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		// The tick is for the minute the timer aimed at: a timer that
		// fires a millisecond early must not count as the minute before.
		s.Tick(ctx, next)
	}
}

// healthCache computes the report once per tick, for the health alerts
// due in it.
type healthCache struct {
	once sync.Once
	rep  health.Report
}

func (h *healthCache) report(ctx context.Context, r Runner) health.Report {
	h.once.Do(func() { h.rep = r.Health(ctx) })
	return h.rep
}

// Tick runs every enabled scheduled search whose cron names the minute
// now falls in, each in its own goroutine under the concurrency cap,
// and prunes the state of searches that are gone.
func (s *Scheduler) Tick(ctx context.Context, now time.Time) {
	if s.o.Leader != nil && !s.o.Leader() {
		// When this engine takes the lead again, it looks for what was
		// missed in between.
		s.mu.Lock()
		s.caughtUp = false
		s.mu.Unlock()
		return
	}
	all, err := s.o.Store.List()
	if err != nil {
		s.o.Logger.Error("saved searches: cannot read the store", "err", err.Error())
		return
	}
	keep := map[string]bool{}
	for _, sv := range all {
		keep[sv.ID] = true
	}
	s.mu.Lock()
	if !s.caughtUp {
		// Another engine may have run the schedules while this one did
		// not lead, or before it started: read the runs from the store,
		// not from memory, before looking for what was missed.
		s.loaded = false
	}
	s.loadLocked()
	s.lastTick = now
	for id := range s.states {
		if !keep[id] && !s.running[id] {
			delete(s.states, id)
		}
	}
	catchup := !s.caughtUp
	s.caughtUp = true
	lastRun := map[string]time.Time{}
	for id, st := range s.states {
		lastRun[id] = st.LastRun
		if st.LastDue.After(st.LastRun) {
			lastRun[id] = st.LastDue
		}
	}
	s.mu.Unlock()
	paused := s.o.Paused != nil && s.o.Paused()
	s.mu.Lock()
	if paused {
		// What waits now is caught up when the pause ends.
		s.caughtUp = false
	}
	s.mu.Unlock()
	if paused {
		catchup = false
	}
	cache := &healthCache{}
	var wg sync.WaitGroup
	for _, sv := range all {
		if !sv.Scheduled() {
			continue
		}
		if paused && sv.Health == "" {
			continue
		}
		c, err := ParseCron(sv.Schedule.Cron)
		if err != nil {
			continue
		}
		via, due := "schedule", now.Truncate(time.Minute)
		if !c.Matches(now.In(sv.Schedule.Location())) {
			if !catchup {
				continue
			}
			if due = Missed(sv, c, now, lastRun[sv.ID]); due.IsZero() {
				continue
			}
			via = "catchup"
			s.o.Logger.Info("saved search missed while the engine was not running it; running it once", "id", sv.ID, "due", due.UTC().Format(time.RFC3339))
		}
		if !s.start(sv.ID) {
			s.o.Logger.Warn("saved search skipped: the previous run is still going", "id", sv.ID)
			continue
		}
		wg.Add(1)
		go func(sv Search, via string, due time.Time) {
			defer wg.Done()
			defer s.finish(sv.ID)
			select {
			case s.sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-s.sem }()
			s.runOne(ctx, sv, Actor{User: sv.Owner, Via: via}, cache, due)
		}(sv, via, due)
	}
	wg.Wait()
}

// Missed is the newest minute the search's schedule named before now
// that it did not run: after its last run and its last change, and
// within CatchupWindow (D130-1). The zero time is none.
func Missed(sv Search, c Cron, now, lastRun time.Time) time.Time {
	floor := now.Add(-CatchupWindow)
	if lastRun.After(floor) {
		floor = lastRun
	}
	if sv.UpdatedAt.After(floor) {
		floor = sv.UpdatedAt
	}
	return c.Prev(now.In(sv.Schedule.Location()), floor)
}

// at is the search with its range resolved at the minute due, as epoch
// seconds, for a catch-up run: the report missed at midnight still
// covers the day before. A range that does not resolve is left as is.
func at(sv Search, due time.Time) Search {
	if sv.Query == "" {
		return sv
	}
	if e, err := spl.ParseTime(sv.Earliest, due); err == nil {
		if l, err := spl.ParseTime(sv.Latest, due); err == nil {
			sv.Earliest, sv.Latest = strconv.FormatInt(e.Unix(), 10), strconv.FormatInt(l.Unix(), 10)
		}
	}
	return sv
}

func (s *Scheduler) start(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[id] {
		return false
	}
	s.running[id] = true
	return true
}

func (s *Scheduler) finish(id string) {
	s.mu.Lock()
	delete(s.running, id)
	s.mu.Unlock()
}

// ErrRunning is a run asked for while the search runs.
var ErrRunning = errors.New("the saved search is running now; wait for it to finish")

// RunNow runs a search at once as a, whatever its schedule, and
// returns the run.
func (s *Scheduler) RunNow(ctx context.Context, sv Search, a Actor) (Run, error) {
	if !s.start(sv.ID) {
		return Run{}, ErrRunning
	}
	defer s.finish(sv.ID)
	if a.Via == "" {
		a.Via = "manual"
	}
	return s.runOne(ctx, sv, a, &healthCache{}, time.Time{}), nil
}

// runOne runs the search, evaluates the alert and fires its actions,
// and records the run.
// due is the minute a scheduled or catch-up run is for; a catch-up run
// runs over the range as it stood at due.
func (s *Scheduler) runOne(ctx context.Context, sv Search, a Actor, cache *healthCache, due time.Time) Run {
	ctx, cancel := context.WithTimeout(ctx, s.o.RunTimeout)
	defer cancel()
	start := s.o.Now()
	run := Run{At: start.UTC().Truncate(time.Millisecond), Via: a.Via}
	if a.Via != "schedule" && a.Via != "catchup" {
		run.By = a.User
	}
	if !due.IsZero() {
		run.Due = due.UTC()
	}
	if a.Via == "catchup" {
		sv = at(sv, due)
	}
	var res Result
	var err error
	if sv.Health != "" {
		res, run.Message, err = s.healthResult(ctx, sv, cache)
	} else {
		res, err = s.o.Runner.RunSearch(ctx, sv, a)
	}
	run.ElapsedMS = float64(s.o.Now().Sub(start).Microseconds()) / 1000
	if err != nil {
		run.Error = err.Error()
		s.o.Logger.Warn("saved search failed", "id", sv.ID, "via", a.Via, "err", err.Error())
		s.record(sv.ID, run)
		return run
	}
	run.Count = res.Count
	if sv.Correlation != nil {
		res = s.correlationRows(sv, res)
	}
	if sv.Alert != nil && s.holds(sv, res) {
		if run.Message == "" {
			run.Message = s.message(sv, res)
		}
		// The throttle quiets the actions, not the inbox: a held run
		// still counts on its item (D332-3). The inbox hears it first,
		// so the messages can link to the items (D333-2).
		var refs []ItemRef
		if s.o.Sink != nil {
			refs = s.itemLinks(s.o.Sink.Firing(ctx, sv, run, res))
		}
		book := s.startBook(sv, start)
		if len(sv.Alert.ThrottleFields) > 0 {
			s.fireGroups(ctx, sv, &run, res, start, refs, book)
		} else if s.throttled(sv, start) {
			run.Suppressed = true
			run.HeldMatches = heldRows(res)
			s.addHeld(sv.ID, wholeKey, run.HeldMatches, start)
		} else {
			run.Fired = true
			held := s.takeHeld(sv.ID, wholeKey)
			if t := heldText(held); t != "" {
				run.Message += "; " + t
			}
			run.Actions = s.fire(ctx, sv, run, res, nil, refs, held, book)
		}
		var hits []LimitHit
		if run.Fired {
			s.commitSends(sv, book, start)
			hits = book.limitHits()
			if len(hits) > 0 {
				var parts []string
				for _, h := range hits {
					run.Limited += h.Skipped
					parts = append(parts, fmt.Sprintf("action %d (%s) at %s", h.Action, h.Type, h.Limit))
				}
				run.Message += fmt.Sprintf("; %d %s held back by the action limits: %s", run.Limited, plural(run.Limited, "send", "sends"), strings.Join(parts, ", "))
			}
		}
		if run.Fired {
			details := map[string]any{"severity": sv.Alert.Severity, "count": res.Count, "condition": sv.Alert.Condition, "message": run.Message, "actions": len(run.Actions)}
			if run.Groups > 0 {
				details["groups"] = run.Groups
			}
			// What was sent to whom: each action's sends and addresses
			// (webhook URLs stay redacted to their host, as in the runs).
			details["sent"] = sentDetails(run.Actions)
			if len(hits) > 0 {
				details["limited"] = hits
			}
			var failed []string
			for _, ar := range run.Actions {
				if ar.Error != "" {
					failed = append(failed, ar.Type+": "+ar.Error)
				}
			}
			var aerr error
			if len(failed) > 0 {
				details["failed"] = failed
				aerr = errors.New(strings.Join(failed, "; "))
			}
			s.o.Runner.Audit(a, "alert.fired", sv.ID, aerr, details)
			s.o.Logger.Info("alert fired", "id", sv.ID, "severity", sv.Alert.Severity, "count", res.Count, "actions", len(run.Actions), "failed", len(failed))
		}
		if len(hits) > 0 {
			s.o.Logger.Warn("alert actions held back by their limits", "id", sv.ID, "held", run.Limited)
			if ls, ok := s.o.Sink.(LimitSink); ok {
				ls.ActionLimit(ctx, sv, run, hits)
			}
		}
	} else if sv.Alert != nil && s.o.Notifier != nil && clears(sv) {
		s.o.Notifier.Quiet(ctx, sv)
	}
	s.record(sv.ID, run)
	return run
}

// clears says the alert has a PagerDuty action that resolves when the
// condition stops holding.
func clears(sv Search) bool {
	for _, a := range sv.Alert.Actions {
		if a.Type == ActionPagerDuty && a.Resolve == ResolveClear {
			return true
		}
	}
	return false
}

// itemLinks fills in the items' links at the public URL.
func (s *Scheduler) itemLinks(refs []ItemRef) []ItemRef {
	base := strings.TrimRight(s.o.BaseURL(), "/")
	for i := range refs {
		if base == "" {
			break
		}
		refs[i].Link = fmt.Sprintf("%s/#inbox/%d", base, refs[i].ID)
		if refs[i].Case > 0 {
			refs[i].CaseLink = fmt.Sprintf("%s/#inbox/cases/%d", base, refs[i].Case)
		}
	}
	return refs
}

// refsFor are the items of a combination of throttle fields: those
// whose entity agrees with its values on every field both name. An
// item grouped by other fields agrees with every combination.
func refsFor(refs []ItemRef, g *Group) []ItemRef {
	if g == nil {
		return refs
	}
	var out []ItemRef
	for _, r := range refs {
		ok := true
		for f, v := range r.Entity {
			if gv, has := g.Values[f]; has && fmt.Sprint(gv) != v {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, r)
		}
	}
	return out
}

// Group is one combination of an alert's throttle fields and its rows.
type Group struct {
	Values map[string]any
	Key    string
	Label  string
	Rows   []map[string]any
}

// GroupRows splits rows by the values of fields, in the order the
// combinations first appear. A row without a field groups under "".
func GroupRows(rows []map[string]any, fields []string) []Group {
	var out []Group
	at := map[string]int{}
	for _, row := range rows {
		vals := make([]string, len(fields))
		for i, f := range fields {
			if v, ok := row[f]; ok && v != nil {
				vals[i] = fmt.Sprint(v)
			}
		}
		b, _ := json.Marshal(vals) // cannot fail: strings
		key := string(b)
		i, ok := at[key]
		if !ok {
			g := Group{Values: map[string]any{}, Key: key}
			parts := make([]string, len(fields))
			for j, f := range fields {
				g.Values[f] = vals[j]
				parts[j] = f + "=" + vals[j]
			}
			g.Label = strings.Join(parts, " ")
			i = len(out)
			at[key] = i
			out = append(out, g)
		}
		out[i].Rows = append(out[i].Rows, row)
	}
	return out
}

// fireGroups acts once per combination of the throttle fields that the
// throttle does not hold, up to MaxGroupsPerRun, and records when each
// acted (D130-2).
func (s *Scheduler) fireGroups(ctx context.Context, sv Search, run *Run, res Result, now time.Time, refs []ItemRef, book *sendBook) {
	throttle := time.Duration(sv.Alert.ThrottleS) * time.Second
	s.mu.Lock()
	s.loadLocked()
	last := map[string]time.Time{}
	if st := s.states[sv.ID]; st != nil {
		maps.Copy(last, st.Groups)
	}
	s.mu.Unlock()
	acted := map[string]time.Time{}
	for _, g := range GroupRows(res.Rows, sv.Alert.ThrottleFields) {
		if t, ok := last[g.Key]; ok && throttle > 0 && now.Sub(t) < throttle {
			// Held, and counted: the group's next firing reports it.
			run.Held++
			run.HeldMatches += len(g.Rows)
			s.addHeld(sv.ID, g.Key, len(g.Rows), now)
			continue
		}
		if run.Groups >= MaxGroupsPerRun {
			run.Deferred++
			continue
		}
		run.Groups++
		sub := Result{Count: len(g.Rows), Columns: res.Columns, Rows: g.Rows, Elapsed: res.Elapsed}
		gr := *run
		gr.Message = g.Label + ": " + s.message(sv, sub)
		if sv.Correlation != nil {
			// The rows say their group themselves.
			gr.Message = s.message(sv, sub)
		}
		held := s.takeHeld(sv.ID, g.Key)
		if t := heldText(held); t != "" {
			gr.Message += "; " + t
		}
		for _, ar := range s.fire(ctx, sv, gr, sub, &g, refsFor(refs, &g), held, book) {
			ar.Group = g.Label
			run.Actions = append(run.Actions, ar)
		}
		acted[g.Key] = now
	}
	run.Fired = run.Groups > 0
	run.Suppressed = !run.Fired && run.Held > 0
	if run.Groups > 0 || run.Held > 0 || run.Deferred > 0 {
		run.Message += fmt.Sprintf("; %d acted", run.Groups)
		if run.Held > 0 {
			run.Message += fmt.Sprintf(", %d held by the throttle (%s counted for the next alert)", run.Held, matchesText(run.HeldMatches))
		}
		if run.Deferred > 0 {
			run.Message += fmt.Sprintf(", %d left for the next run", run.Deferred)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.states[sv.ID]
	if st == nil {
		st = &State{}
		s.states[sv.ID] = st
	}
	if st.Groups == nil {
		st.Groups = map[string]time.Time{}
	}
	maps.Copy(st.Groups, acted)
	pruneGroups(st.Groups, now, throttle)
	if len(st.Groups) == 0 {
		st.Groups = nil
	}
}

// pruneGroups drops the combinations the throttle no longer holds and,
// past MaxGroupsKept, the oldest.
func pruneGroups(g map[string]time.Time, now time.Time, throttle time.Duration) {
	for k, t := range g {
		if throttle <= 0 || now.Sub(t) >= throttle {
			delete(g, k)
		}
	}
	if len(g) <= MaxGroupsKept {
		return
	}
	keys := slices.Collect(maps.Keys(g))
	sort.Slice(keys, func(i, j int) bool { return g[keys[i]].Before(g[keys[j]]) })
	for _, k := range keys[:len(keys)-MaxGroupsKept] {
		delete(g, k)
	}
}

// healthResult reads the named check: one row when it is not ok.
func (s *Scheduler) healthResult(ctx context.Context, sv Search, cache *healthCache) (Result, string, error) {
	rep := cache.report(ctx, s.o.Runner)
	for _, c := range rep {
		if c.Name != sv.Health {
			continue
		}
		fire := c.Status == health.Fail || (c.Status == health.Warn && (sv.Alert == nil || sv.Alert.Status != "fail"))
		res := Result{Columns: []string{"check", "status", "message", "fix"}}
		msg := ""
		if fire {
			res.Count = 1
			res.Rows = []map[string]any{{"check": c.Name, "status": string(c.Status), "message": c.Message, "fix": c.Fix}}
			msg = strings.ToUpper(string(c.Status)) + " " + c.Name + ": " + c.Message
			if c.Fix != "" {
				msg += " (" + c.Fix + ")"
			}
		}
		return res, msg, nil
	}
	// A built-in alert watches a check that only some hosts report (the
	// backup target's access is checked only while a target is set):
	// where the check is absent there is nothing to tell, not a failed
	// run every hour (#456). A search someone wrote still names a check
	// that does not exist as an error, so a typo is seen.
	if sv.Builtin {
		return Result{Columns: []string{"check", "status", "message", "fix"}}, "", nil
	}
	var names []string
	for _, c := range rep {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	return Result{}, "", fmt.Errorf("no health check named %q (the checks are %s)", sv.Health, strings.Join(names, ", "))
}

// Holds says the alert's condition holds over res, for the preview.
func (s *Scheduler) Holds(sv Search, res Result) bool { return sv.Alert != nil && s.holds(sv, res) }

// CheckResult reads a health alert's check now, as a run would: one
// row when it is not ok.
func (s *Scheduler) CheckResult(ctx context.Context, sv Search) (Result, error) {
	res, _, err := s.healthResult(ctx, sv, &healthCache{})
	return res, err
}

// holds evaluates the condition.
func (s *Scheduler) holds(sv Search, res Result) bool {
	a := sv.Alert
	n := float64(res.Count)
	switch a.Condition {
	case CondAlways:
		return true
	case CondResults, CondHealth:
		return res.Count > 0
	case CondNoResults:
		return res.Count == 0
	case CondCount:
		switch a.Op {
		case ">":
			return n > a.Value
		case ">=":
			return n >= a.Value
		case "<":
			return n < a.Value
		case "<=":
			return n <= a.Value
		case "=":
			return n == a.Value
		case "!=":
			return n != a.Value
		}
	}
	return false
}

// throttled says the alert fired within its throttle.
func (s *Scheduler) throttled(sv Search, now time.Time) bool {
	if sv.Alert.ThrottleS <= 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	st, ok := s.states[sv.ID]
	return ok && !st.LastFired.IsZero() && now.Sub(st.LastFired) < time.Duration(sv.Alert.ThrottleS)*time.Second
}

// heldRows is how many matches a held run had.
func heldRows(res Result) int {
	if len(res.Rows) > 0 {
		return len(res.Rows)
	}
	return res.Count
}

// message is one line about why the alert fired.
func (s *Scheduler) message(sv Search, res Result) string {
	a := sv.Alert
	if sv.Correlation != nil && a.Condition == CondResults {
		return correlationMessage(sv, res)
	}
	switch a.Condition {
	case CondNoResults:
		return "the search returned nothing"
	case CondAlways:
		switch res.Count {
		case 0:
			return "no results"
		case 1:
			return "1 result"
		}
		return fmt.Sprintf("%d results", res.Count)
	case CondCount:
		return fmt.Sprintf("%d results, %s %g", res.Count, a.Op, a.Value)
	default:
		if res.Count == 1 {
			return "1 result"
		}
		return fmt.Sprintf("%d results", res.Count)
	}
}

// record keeps the run in the state file.
func (s *Scheduler) record(id string, run Run) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	st := s.states[id]
	if st == nil {
		st = &State{}
		s.states[id] = st
	}
	st.LastRun, st.LastCount, st.LastError = run.At, run.Count, run.Error
	if run.Error != "" {
		st.Failures++
	} else {
		st.Failures = 0
	}
	if run.Fired {
		st.LastFired = run.At
	}
	if !run.Due.IsZero() {
		st.LastDue = run.Due
	}
	st.Runs = append([]Run{run}, st.Runs...)
	if len(st.Runs) > MaxRunsKept {
		st.Runs = st.Runs[:MaxRunsKept]
	}
	if err := s.saveLocked(nil); err != nil {
		s.o.Logger.Error("saved searches: cannot write the state file", "err", err.Error())
	}
}

// ---- actions ------------------------------------------------------------------

// Page is the saved search's own page at the engine's public URL, or ""
// without one.
func (s *Scheduler) Page(sv Search) string {
	base := strings.TrimRight(s.o.BaseURL(), "/")
	if base == "" {
		return ""
	}
	return base + "/#saved/" + url.PathEscape(sv.ID)
}

// Link is the search on the search page at the engine's public URL, or
// "" without one.
func (s *Scheduler) Link(sv Search) string {
	base := strings.TrimRight(s.o.BaseURL(), "/")
	if base == "" || sv.Query == "" {
		return ""
	}
	q := url.Values{}
	q.Set("q", sv.Query)
	q.Set("earliest", sv.Earliest)
	q.Set("latest", sv.Latest)
	return base + "/#" + q.Encode()
}

// Payload is what a webhook receives and an email describes.
type Payload struct {
	Alert       string    `json:"alert"`
	Title       string    `json:"title"`
	Description string    `json:"description,omitempty"`
	Severity    string    `json:"severity"`
	Condition   string    `json:"condition"`
	Message     string    `json:"message"`
	Count       int       `json:"count"`
	FiredAt     time.Time `json:"fired_at"`
	Owner       string    `json:"owner"`
	Query       string    `json:"query,omitempty"`
	Earliest    string    `json:"earliest,omitempty"`
	Latest      string    `json:"latest,omitempty"`
	Health      string    `json:"health,omitempty"`
	Host        string    `json:"host"`
	Link        string    `json:"link,omitempty"`
	// Page is the alert's page; Items the inbox items the firing went
	// to, with their links.
	Page  string    `json:"page,omitempty"`
	Items []ItemRef `json:"items,omitempty"`
	// Detection and Attack are, for a search the Detections page runs,
	// the rule and its ATT&CK tags.
	Detection string   `json:"detection,omitempty"`
	Attack    []string `json:"attack,omitempty"`
	// Group is the combination of throttle fields this firing is for.
	Group map[string]any `json:"group,omitempty"`
	// Suppressed is what the throttle held for the alert (or for this
	// combination) since it last acted, which this firing reports.
	Suppressed *Held `json:"suppressed,omitempty"`
	// Correlation is, for a correlation rule's search, what its rows
	// mean.
	Correlation *Correlation `json:"correlation,omitempty"`
	// Row is, for an action that sends for each result row, the row this
	// send is about (from 1); Results then holds that row alone.
	Row     int              `json:"row,omitempty"`
	Columns []string         `json:"columns"`
	Results []map[string]any `json:"results"`
}

// MaxPayloadRows caps the rows a webhook or an email carries.
const MaxPayloadRows = 50

func (s *Scheduler) payload(sv Search, run Run, res Result, g *Group, refs []ItemRef) Payload {
	rows := res.Rows
	if len(rows) > MaxPayloadRows {
		rows = rows[:MaxPayloadRows]
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	cols := res.Columns
	if cols == nil {
		cols = []string{}
	}
	return Payload{Alert: sv.ID, Title: sv.Title, Description: sv.Description, Severity: sv.Alert.Severity, Condition: sv.Alert.Condition, Message: run.Message,
		Count: res.Count, FiredAt: run.At, Owner: sv.Owner, Query: sv.Query, Earliest: sv.Earliest, Latest: sv.Latest, Health: sv.Health,
		Host: s.o.Hostname, Link: s.Link(sv), Page: s.Page(sv), Items: refs, Columns: cols, Results: rows, Group: groupValues(g), Detection: sv.Detection, Attack: sv.Attack, Correlation: sv.Correlation}
}

// Sample is the payload a preview or a test message is built from: the
// search's last rows when it has run, made-up ones otherwise.
func (s *Scheduler) Sample(sv Search, res Result, refs []ItemRef) Firing {
	run := Run{At: s.o.Now().UTC().Truncate(time.Millisecond), Message: s.message(sv, res)}
	refs = s.itemLinks(refs)
	return Firing{Payload: s.payload(sv, run, res, nil, refs), Rows: res.Rows, Items: refs}
}

func groupValues(g *Group) map[string]any {
	if g == nil {
		return nil
	}
	return g.Values
}

// fire runs every action and returns what each did; g is the
// combination of throttle fields the firing is for, or nil; held what
// the throttle held before it, which the firing reports; book the run's
// sends across its combinations, for the duplicates and the limits
// (D390-5, D390-6).
func (s *Scheduler) fire(ctx context.Context, sv Search, run Run, res Result, g *Group, refs []ItemRef, held *Held, book *sendBook) []ActionResult {
	p := s.payload(sv, run, res, g, refs)
	p.Suppressed = held
	groupKey := ""
	if g != nil {
		groupKey = g.Key
	}
	csv := &csvCache{}
	out := make([]ActionResult, len(sv.Alert.Actions))
	for i, a := range sv.Alert.Actions {
		ar := ActionResult{Type: a.Type}
		if a.EachRow() {
			ar.Mode = a.Mode
		}
		switch a.Type {
		case ActionIndex:
			ar.Target = Index
		case ActionWebhook:
			ar.Target = notify.Redact(a.URL)
		case ActionEmail:
			ar.Target = strings.Join(a.To, ", ")
			if s.o.Mail == nil || !s.o.Mail.Configured() {
				ar.Error = "email is not set up: Settings, Email"
			}
		case ActionSlack, ActionTeams, ActionPagerDuty, ActionChat:
			ar.Target = a.Destination
			if s.o.Notifier == nil {
				ar.Error = "chat and paging actions are not set up on this engine"
			}
		}
		if ar.Error != "" {
			s.o.Logger.Warn("alert action failed", "id", sv.ID, "action", a.Type, "target", ar.Target, "err", ar.Error)
			out[i] = ar
			continue
		}
		sends := planSends(a, p, res.Rows, groupKey)
		var errs, routed, to []string
		addrs := 0
		book.walk(i, a, sends, &ar, func(sd send) bool {
			target, err := s.deliver(ctx, sv, a, run, res, sd, refs, csv)
			if target != "" && DestinationAction(a.Type) {
				ar.Target = target
			}
			var skip *SkipError
			if errors.As(err, &skip) {
				routed = append(routed, skip.Reason)
				return false
			}
			if err != nil {
				ar.Failed++
				if len(errs) == 0 {
					s.o.Logger.Warn("alert action failed", "id", sv.ID, "action", a.Type, "target", ar.Target, "err", err.Error())
				}
				errs = append(errs, err.Error())
				return true
			}
			ar.Sent++
			for _, ad := range append(slices.Clone(sd.to), sd.cc...) {
				if slices.Contains(to, ad) {
					continue
				}
				addrs++
				if len(to) < MaxResultTo {
					to = append(to, ad)
				}
			}
			return true
		})
		if len(to) > 0 {
			ar.To = to
			ar.Target = strings.Join(to[:min(len(to), 20)], ", ")
			if addrs > 20 {
				ar.Target += fmt.Sprintf(" and %d more", addrs-20)
			}
		}
		switch {
		case ar.Failed == 1 && ar.Sent == 0:
			ar.Error = errs[0]
		case ar.Failed > 0:
			ar.Error = fmt.Sprintf("%d of %d sends failed; the first: %s", ar.Failed, ar.Failed+ar.Sent, errs[0])
		case ar.Sent > 0:
		case len(routed) > 0:
			ar.Skipped = routed[0]
		case ar.Limited > 0:
			ar.Skipped = "held back by its limit of " + ar.Limit
		case ar.Empty+ar.Refused > 0 && len(ar.Notes) > 0:
			ar.Skipped = ar.Notes[0]
		case ar.Duplicates > 0:
			ar.Skipped = "the same as a send this run made already"
		case len(sends) == 0:
			ar.Skipped = "no rows to send for"
		}
		out[i] = ar
	}
	return out
}

// csvCache is a firing's CSV attachment, made once for its actions.
type csvCache struct {
	file *notify.Attachment
	note string
}

// deliver makes one send of an action and says where it went, for a
// chat or paging action whose destination names it.
func (s *Scheduler) deliver(ctx context.Context, sv Search, a Action, run Run, res Result, sd send, refs []ItemRef, csv *csvCache) (string, error) {
	p := sd.env.p
	switch a.Type {
	case ActionIndex:
		return "", s.o.Runner.Insert(ctx, []map[string]any{s.event(p)})
	case ActionWebhook:
		return "", notify.Webhook(ctx, sd.url, webhookBody(p, sd.fields))
	case ActionEmail:
		body := Text(p)
		if sd.message != "" {
			body = sd.message + "\n\n-- Logline on " + p.Host + "\n"
		}
		var atts []notify.Attachment
		if a.AttachCSV {
			if a.EachRow() {
				// A send for one row carries that row alone: whoever it
				// goes to sees their own row, never the others'.
				f, _ := CSV(res.Columns, sd.rows)
				atts = append(atts, notify.Attachment{Name: fmt.Sprintf("%s-row%d.csv", strings.TrimSuffix(csvName(sv, run), ".csv"), sd.row), ContentType: "text/csv; charset=utf-8", Data: f})
			} else {
				if csv.file == nil {
					f, kept := CSV(res.Columns, res.Rows)
					csv.file = &notify.Attachment{Name: csvName(sv, run), ContentType: "text/csv; charset=utf-8", Data: f}
					if kept < len(res.Rows) {
						csv.note = fmt.Sprintf("\nThe attachment has the first %d of the %d rows (at most %d rows and %d MiB).\n", kept, len(res.Rows), MaxCSVRows, MaxCSVBytes>>20)
					}
				}
				atts = append(atts, *csv.file)
				body += csv.note
			}
		}
		subj := sd.subject
		if subj == "" {
			subj = subject(Action{}, p)
		}
		if len(sd.cc) > 0 {
			cm, ok := s.o.Mail.(CcMailer)
			if !ok {
				return "", errors.New("this engine's mail cannot send copies")
			}
			return "", cm.SendCc(ctx, sd.to, sd.cc, subj, body, atts...)
		}
		return "", s.o.Mail.Send(ctx, sd.to, subj, body, atts...)
	default:
		f := Firing{Payload: p, Rows: sd.rows, Items: refs}
		if sd.message != "" {
			f.Payload.Message = sd.message
		}
		return s.o.Notifier.Send(ctx, sv, a, f)
	}
}

// webhookBody is the payload, with an action's added fields when it has
// some; a field never replaces one of the body's own.
func webhookBody(p Payload, fields map[string]any) any {
	if len(fields) == 0 {
		return p
	}
	b, err := json.Marshal(p)
	if err != nil {
		return p
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return p
	}
	for k, v := range fields {
		if _, taken := m[k]; taken {
			continue
		}
		raw, err := json.Marshal(v)
		if err != nil {
			continue
		}
		m[k] = raw
	}
	return m
}

// WithMessage is a firing as a chat or paging action with a message of
// its own sends it, the message's tokens reading the first row: for
// the destinations' preview and test.
func WithMessage(a Action, f Firing) Firing {
	if a.Message == "" {
		return f
	}
	var row map[string]any
	if len(f.Rows) > 0 {
		row = f.Rows[0]
	} else if len(f.Payload.Results) > 0 {
		row = f.Payload.Results[0]
	}
	msg, _ := parseTemplate(a.Message).render(tokenEnv{p: f.Payload, row: row}, encText, ", ")
	if msg = clipText(strings.TrimSpace(msg), 3000); msg != "" {
		f.Payload.Message = msg
	}
	return f
}

// sentDetails is what the audit log says each action sent, and to whom.
func sentDetails(acts []ActionResult) []map[string]any {
	out := make([]map[string]any, 0, len(acts))
	for _, ar := range acts {
		d := map[string]any{"type": ar.Type, "target": ar.Target, "sent": ar.Sent}
		if ar.Group != "" {
			d["group"] = ar.Group
		}
		if ar.Mode != "" {
			d["mode"] = ar.Mode
		}
		if len(ar.To) > 0 {
			d["to"] = ar.To
		}
		for k, n := range map[string]int{"failed": ar.Failed, "duplicates": ar.Duplicates, "empty": ar.Empty, "refused": ar.Refused, "limited": ar.Limited} {
			if n > 0 {
				d[k] = n
			}
		}
		if ar.Skipped != "" {
			d["skipped"] = ar.Skipped
		}
		out = append(out, d)
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// ---- the preview ------------------------------------------------------------------

// MaxPreviewSends bounds the sends a preview shows of each action; it
// counts them all.
const MaxPreviewSends = 20

// ActionPreview is what an action would send for a set of rows, and
// what it would not: nothing is sent.
type ActionPreview struct {
	Action int    `json:"action"`
	Type   string `json:"type"`
	Mode   string `json:"mode"`
	// RunLimit is the most it sends in a run; SentHour and SentDay what
	// it sent in the last hour and day, which its hourly and daily
	// limits count.
	RunLimit   int           `json:"run_limit"`
	SentHour   int           `json:"sent_last_hour"`
	SentDay    int           `json:"sent_last_day"`
	WouldSend  int           `json:"would_send"`
	Duplicates int           `json:"duplicates"`
	Empty      int           `json:"empty"`
	Refused    int           `json:"refused"`
	Limited    int           `json:"limited"`
	Limit      string        `json:"limit,omitempty"`
	Notes      []string      `json:"notes"`
	Sends      []SendPreview `json:"sends"`
}

// SendPreview is one send as it would go out.
type SendPreview struct {
	Row     int            `json:"row,omitempty"`
	Group   string         `json:"group,omitempty"`
	To      []string       `json:"to,omitempty"`
	Cc      []string       `json:"cc,omitempty"`
	Subject string         `json:"subject,omitempty"`
	Body    string         `json:"body,omitempty"`
	URL     string         `json:"url,omitempty"`
	Fields  map[string]any `json:"fields,omitempty"`
	Text    string         `json:"text,omitempty"`
}

// Preview renders what each action of the search would send for res as
// a firing would: per combination of its throttle fields (none held by
// the throttle), once or for each row, the same sends dropped, the
// limits applied with the counts of the last hour and day. Nothing is
// sent and nothing is counted.
func (s *Scheduler) Preview(sv Search, res Result, refs []ItemRef) []ActionPreview {
	if sv.Alert == nil {
		return []ActionPreview{}
	}
	now := s.o.Now()
	run := Run{At: now.UTC().Truncate(time.Millisecond), Via: "preview", Count: res.Count}
	if sv.Correlation != nil {
		res = s.correlationRows(sv, res)
	}
	refs = s.itemLinks(refs)
	book := s.startBook(sv, now)
	out := make([]ActionPreview, len(sv.Alert.Actions))
	for i, a := range sv.Alert.Actions {
		mode := a.Mode
		if mode == "" {
			mode = ModeOnce
		}
		out[i] = ActionPreview{Action: i + 1, Type: a.Type, Mode: mode, RunLimit: a.RunLimit(), SentHour: book.prior[i][0], SentDay: book.prior[i][1], Notes: []string{}, Sends: []SendPreview{}}
	}
	type part struct {
		g   *Group
		res Result
	}
	var parts []part
	if len(sv.Alert.ThrottleFields) > 0 {
		for _, g := range GroupRows(res.Rows, sv.Alert.ThrottleFields) {
			if len(parts) >= MaxGroupsPerRun {
				break
			}
			g := g
			parts = append(parts, part{g: &g, res: Result{Count: len(g.Rows), Columns: res.Columns, Rows: g.Rows}})
		}
	} else {
		parts = []part{{res: res}}
	}
	for _, pt := range parts {
		r := run
		r.Message = s.message(sv, pt.res)
		if pt.g != nil && sv.Correlation == nil {
			r.Message = pt.g.Label + ": " + r.Message
		}
		p := s.payload(sv, r, pt.res, pt.g, refsFor(refs, pt.g))
		key, label := "", ""
		if pt.g != nil {
			key, label = pt.g.Key, pt.g.Label
		}
		for i, a := range sv.Alert.Actions {
			ap := &out[i]
			ar := ActionResult{}
			book.walk(i, a, planSends(a, p, pt.res.Rows, key), &ar, func(sd send) bool {
				ap.WouldSend++
				if len(ap.Sends) < MaxPreviewSends {
					sp := s.previewSend(sv, a, sd)
					sp.Group = label
					ap.Sends = append(ap.Sends, sp)
				}
				return true
			})
			ap.Duplicates += ar.Duplicates
			ap.Empty += ar.Empty
			ap.Refused += ar.Refused
			ap.Limited += ar.Limited
			if ar.Limit != "" {
				ap.Limit = ar.Limit
			}
			for _, n := range ar.Notes {
				if !slices.Contains(ap.Notes, n) && len(ap.Notes) < 5 {
					ap.Notes = append(ap.Notes, n)
				}
			}
		}
	}
	return out
}

// previewSend is a send as the preview shows it.
func (s *Scheduler) previewSend(sv Search, a Action, sd send) SendPreview {
	p := sd.env.p
	sp := SendPreview{Row: sd.row}
	switch a.Type {
	case ActionIndex:
		sp.Text = fmt.Sprintf("An event in index=%s: alert=%s severity=%s count=%d message=%s", Index, p.Alert, p.Severity, p.Count, p.Message)
	case ActionWebhook:
		sp.URL = shownURL(a.URL, sd.env)
		sp.Fields = sd.fields
	case ActionEmail:
		sp.To, sp.Cc = sd.to, sd.cc
		sp.Subject = sd.subject
		if sp.Subject == "" {
			sp.Subject = subject(Action{}, p)
		}
		sp.Body = Text(p)
		if sd.message != "" {
			sp.Body = sd.message + "\n\n-- Logline on " + p.Host + "\n"
		}
		sp.Body = clipText(sp.Body, 4000)
	default:
		sp.Text = p.Message
		if sd.message != "" {
			sp.Text = sd.message
		}
	}
	return sp
}

// CSV is rows as a CSV file with a header of columns, cut at MaxCSVRows
// rows and MaxCSVBytes bytes; kept is how many rows it has.
func CSV(columns []string, rows []map[string]any) (data []byte, kept int) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write(columns) // cannot fail: writes to a buffer
	w.Flush()
	rec := make([]string, len(columns))
	for _, row := range rows {
		if kept >= MaxCSVRows {
			break
		}
		for i, c := range columns {
			rec[i] = ""
			if v, ok := row[c]; ok && v != nil {
				rec[i] = fmt.Sprint(v)
			}
		}
		mark := b.Len()
		w.Write(rec) // cannot fail: writes to a buffer
		w.Flush()
		if b.Len() > MaxCSVBytes {
			b.Truncate(mark)
			break
		}
		kept++
	}
	return b.Bytes(), kept
}

// csvName is the attachment's file name: the search and the run's time.
func csvName(sv Search, run Run) string {
	return sv.ID + "-" + run.At.UTC().Format("20060102-1504") + ".csv"
}

func subject(a Action, p Payload) string {
	if a.Subject != "" {
		return a.Subject
	}
	subj := fmt.Sprintf("[Logline] %s: %s", p.Severity, p.Title)
	if len(p.Group) > 0 {
		subj += " (" + groupText(p.Group) + ")"
	}
	return subj
}

// groupText is a combination as field=value pairs in name order.
func groupText(g map[string]any) string {
	keys := slices.Sorted(maps.Keys(g))
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%v", k, g[k])
	}
	return strings.Join(parts, " ")
}

// event is the index action's row in the events table: the alert as
// key=value text in _raw and as fields.
func (s *Scheduler) event(p Payload) map[string]any {
	ts := p.FiredAt.UTC().Format("2006-01-02 15:04:05.000")
	fields := map[string]any{"alert": p.Alert, "title": p.Title, "severity": p.Severity, "condition": p.Condition, "count": p.Count, "message": p.Message, "owner": p.Owner}
	if p.Query != "" {
		fields["query"], fields["earliest"], fields["latest"] = p.Query, p.Earliest, p.Latest
	}
	if p.Health != "" {
		fields["health"] = p.Health
	}
	if p.Link != "" {
		fields["link"] = p.Link
	}
	if p.Detection != "" {
		fields["detection"] = p.Detection
	}
	if len(p.Attack) > 0 {
		// One text, "attack.discovery attack.t1033": a table shows it as
		// written and attack="*t1033*" finds a technique.
		fields["attack"] = strings.Join(p.Attack, " ")
	}
	for k, v := range p.Group {
		if _, taken := fields[k]; !taken {
			fields[k] = v
		}
	}
	if len(p.Group) > 0 {
		fields["group"] = groupText(p.Group)
	}
	if c := p.Correlation; c != nil && len(p.Results) == 1 {
		// One group's firing: its count, its window and the link to its
		// events, as fields of their own.
		for _, f := range append([]string{c.Metric}, CorrWindowStart, CorrWindowEnd, CorrWindow, CorrSummary, CorrEventsLink) {
			if v, ok := p.Results[0][f]; ok && v != nil {
				if _, taken := fields[f]; !taken {
					fields[f] = v
				}
			}
		}
	}
	if h := p.Suppressed; h != nil {
		fields["suppressed"], fields["suppressed_runs"], fields["suppressed_since"] = h.Matches, h.Runs, h.Since.UTC().Format(time.RFC3339)
	}
	if len(p.Results) > 0 {
		if b, err := json.Marshal(p.Results); err == nil && len(b) <= 64*1024 {
			fields["results"] = string(b)
		}
	}
	raw := fmt.Sprintf("alert=%s severity=%s count=%d title=%s message=%s", p.Alert, p.Severity, p.Count, quoteRaw(p.Title), quoteRaw(p.Message))
	return map[string]any{"_time": ts, "_indextime": ts, "index": Index, "host": p.Host, "source": "alert:" + p.Alert, "sourcetype": Sourcetype, "_raw": raw, "fields": fields}
}

func quoteRaw(s string) string {
	if s == "" || strings.ContainsAny(s, " \"=") {
		b, _ := json.Marshal(s) // cannot fail: a string
		return string(b)
	}
	return s
}

// Text is the email body: the message, the search and the first rows.
func Text(p Payload) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\nSeverity: %s\nFired: %s\n%s\n", p.Title, p.Severity, p.FiredAt.UTC().Format(time.RFC3339), p.Message)
	if len(p.Group) > 0 {
		fmt.Fprintf(&b, "For: %s\n", groupText(p.Group))
	}
	if t := heldText(p.Suppressed); t != "" {
		fmt.Fprintf(&b, "Before this alert: %s.\n", t)
	}
	if c := p.Correlation; c != nil && len(p.Results) == 1 {
		if l, ok := p.Results[0][CorrEventsLink].(string); ok && l != "" {
			fmt.Fprintf(&b, "The events: %s\n", l)
		}
	}
	if p.Detection != "" {
		fmt.Fprintf(&b, "Detection: %s\n", p.Detection)
	}
	if len(p.Attack) > 0 {
		fmt.Fprintf(&b, "ATT&CK: %s\n", strings.Join(p.Attack, ", "))
	}
	if p.Description != "" {
		fmt.Fprintf(&b, "\n%s\n", p.Description)
	}
	if p.Query != "" {
		fmt.Fprintf(&b, "\nSearch: %s\nRange: %s to %s\n", p.Query, p.Earliest, p.Latest)
	}
	if p.Health != "" {
		fmt.Fprintf(&b, "\nHealth check: %s on %s\n", p.Health, p.Host)
	}
	if p.Link != "" {
		fmt.Fprintf(&b, "Open: %s\n", p.Link)
	}
	if len(p.Results) > 0 && p.Row > 0 {
		fmt.Fprintf(&b, "\nRow %d of %d:\n", p.Row, p.Count)
	} else if len(p.Results) > 0 {
		fmt.Fprintf(&b, "\nResults (%d", p.Count)
		if p.Count > len(p.Results) {
			fmt.Fprintf(&b, ", the first %d", len(p.Results))
		}
		b.WriteString("):\n")
	}
	if len(p.Results) > 0 {
		for _, row := range p.Results {
			parts := make([]string, 0, len(p.Columns))
			for _, c := range p.Columns {
				parts = append(parts, c+"="+fmt.Sprint(row[c]))
			}
			b.WriteString("  " + strings.Join(parts, "  ") + "\n")
		}
	}
	b.WriteString("\n-- Logline on " + p.Host + "\n")
	return b.String()
}

// Summary is the scheduler's state for the scheduled searches check.
type Summary struct {
	Scheduled      int       `json:"scheduled"`
	Failing        []string  `json:"failing,omitempty"`
	ActionsFailing []string  `json:"actions_failing,omitempty"`
	LastRun        time.Time `json:"last_run,omitempty"`
}

// Summarize reads the searches and the state in dir and says how the
// scheduled ones are doing: which failed their last run, and which
// fired last with an action that failed.
func Summarize(searches []Search, states map[string]State) Summary {
	var sum Summary
	for _, sv := range searches {
		if !sv.Scheduled() {
			continue
		}
		sum.Scheduled++
		st, ok := states[sv.ID]
		if !ok {
			continue
		}
		if st.LastRun.After(sum.LastRun) {
			sum.LastRun = st.LastRun
		}
		if st.LastError != "" {
			sum.Failing = append(sum.Failing, sv.ID)
		}
		for _, r := range st.Runs {
			if !r.Fired {
				continue
			}
			for _, a := range r.Actions {
				if a.Error != "" {
					sum.ActionsFailing = append(sum.ActionsFailing, sv.ID)
					break
				}
			}
			break
		}
	}
	sort.Strings(sum.Failing)
	sort.Strings(sum.ActionsFailing)
	return sum
}
