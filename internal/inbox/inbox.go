// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package inbox is where what fires is worked (docs/INBOX.md): every run
// of a saved alert or a Sigma detection whose condition held becomes an
// item, repeats of the same rule and entity grouping into one; items are
// triaged (assigned, given a status, commented, tagged, snoozed), grouped
// into cases with a timeline and an export, and measured (open by
// severity, time to acknowledge and resolve, top and noisy rules).
//
// Items and cases are documents in the state store, one each
// (inbox/items/<n>.json, inbox/cases/<n>.json), so they are in every
// backup, shared by the engines of a cluster, and changed with the
// store's versioned writes: two people changing one item at once do not
// lose either change (D332-1). A resolved item is kept for the
// retention the settings give, then removed. The events behind an item
// stay where they are: in the events table and, for an alert with the
// index action, in index=_alerts; an item keeps a bounded sample.
package inbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// The documents.
const (
	ItemsPrefix   = "inbox/items/"
	CasesPrefix   = "inbox/cases/"
	NoticesPrefix = "inbox/notices/"
	SeqDoc        = "inbox/seq.json"
	SettingsDoc   = "inbox/settings.json"
	ViewsDoc      = "inbox/views.json"
)

// Statuses an item moves through. Closed ones end its time to resolve.
const (
	StatusNew           = "new"
	StatusInProgress    = "in_progress"
	StatusResolved      = "resolved"
	StatusFalsePositive = "false_positive"
	StatusBenign        = "benign"
)

// Statuses lists them in the order the page shows them.
var Statuses = []string{StatusNew, StatusInProgress, StatusResolved, StatusFalsePositive, StatusBenign}

// Closed says a status ends the item.
func Closed(status string) bool {
	return status == StatusResolved || status == StatusFalsePositive || status == StatusBenign
}

// Severities, lowest first, as the saved alerts have them.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// SeverityRank is a severity's place, -1 for none.
func SeverityRank(s string) int { return slices.Index(Severities, s) }

// Sources of items; the inbox takes any short name.
const (
	SourceAlert     = "alert"
	SourceDetection = "detection"
	SourceHealth    = "health"
	// SourceIntel is the threat intelligence match (docs/INTEL.md).
	SourceIntel = "intel"
	// SourceBaseline is an Unusual activity alert (docs/BASELINES.md).
	SourceBaseline = "baseline"
)

// Limits.
const (
	MaxRows         = 50       // sample rows an item keeps, newest first
	MaxRowsBytes    = 64 << 10 // and their JSON at most
	MaxValueBytes   = 1024     // one value in a kept row
	MaxHits         = 60       // firings an item remembers for its strip
	MaxActivity     = 300      // timeline entries an item keeps
	MaxComment      = 8000     // one comment
	MaxResolution   = 4000     // a resolution note
	MaxTags         = 20       // tags on an item or a case
	MaxGroupsPerRun = 25       // items one firing creates or updates
	MaxCaseItems    = 500      // items in one case
	MaxCaseEntries  = 1000     // a case's timeline
	MaxNotices      = 100      // notifications one account keeps
	MaxViews        = 200      // saved views, everyone's
	MaxEntityFields = 5        // fields an item groups by
	MaxNoteBody     = 32 << 10 // a case note
	MaxCaseText     = 8000     // a case's description
	MaxTitle        = 200      // a case or view title
	noticeAge       = 30 * 24 * time.Hour
	maxTries        = 20 // versioned-write retries before giving up
)

// retryPause waits before a change that lost to another writer starts
// over: a random part of a span that grows with each try, so changes
// from several engines to one item in the same instant land one after
// the other rather than colliding again (#338).
func retryPause(try int) {
	span := time.Duration(min(try+1, 10)) * 10 * time.Millisecond
	time.Sleep(time.Duration(rand.Int64N(int64(span))))
}

// Item is one thing to triage: a rule and an entity, with every firing
// since it opened.
type Item struct {
	ID int64 `json:"id"`
	// Key is the rule and the entity, how repeats find their item.
	Key    string `json:"key"`
	Source string `json:"source"`
	// Rule is the saved search that fired (sigma-<id> for a detection);
	// RuleTitle its title when it fired.
	Rule      string   `json:"rule"`
	RuleTitle string   `json:"rule_title"`
	Detection string   `json:"detection,omitempty"`
	Attack    []string `json:"attack,omitempty"`
	Severity  string   `json:"severity"`
	// Entity is the grouping fields and their values; EntityLabel the
	// same as field=value text. Empty for a rule as a whole.
	Entity      map[string]string `json:"entity,omitempty"`
	EntityLabel string            `json:"entity_label,omitempty"`
	GroupBy     []string          `json:"group_by,omitempty"`
	// Overflow marks the item that takes a rule's entities past the
	// limits (MaxGroupsPerRun, the open items' ceiling).
	Overflow bool `json:"overflow,omitempty"`

	Status     string    `json:"status"`
	Assignee   string    `json:"assignee,omitempty"`
	Tags       []string  `json:"tags,omitempty"`
	Snoozed    time.Time `json:"snoozed_until,omitzero"`
	Resolution string    `json:"resolution,omitempty"`
	Case       int64     `json:"case,omitempty"`
	// Previous is the closed item of the same rule and entity this one
	// follows.
	Previous int64 `json:"previous,omitempty"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	// Count is the firings; Events the rows they carried.
	Count   int    `json:"count"`
	Events  int    `json:"events"`
	Message string `json:"message,omitempty"`
	LastVia string `json:"last_via,omitempty"`
	Hits    []Hit  `json:"hits,omitempty"`

	// The rule's search as it last fired, and the index list it ran
	// with: the sample rows are shown to a reader whose indexes cover it.
	Query    string   `json:"query,omitempty"`
	Earliest string   `json:"earliest,omitempty"`
	Latest   string   `json:"latest,omitempty"`
	Health   string   `json:"health,omitempty"`
	Host     string   `json:"host,omitempty"`
	Link     string   `json:"link,omitempty"`
	Indexes  []string `json:"indexes,omitempty"`
	Columns  []string `json:"columns,omitempty"`
	Rows     []Row    `json:"rows,omitempty"`

	CreatedAt  time.Time `json:"created_at"`
	AckAt      time.Time `json:"ack_at,omitzero"`
	AckBy      string    `json:"ack_by,omitempty"`
	ResolvedAt time.Time `json:"resolved_at,omitzero"`
	ResolvedBy string    `json:"resolved_by,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
	UpdatedBy  string    `json:"updated_by,omitempty"`

	Activity []Activity `json:"activity,omitempty"`
}

// Row is a sample row with the time its firing came.
type Row struct {
	At     time.Time      `json:"at"`
	Fields map[string]any `json:"fields"`
}

// Hit is one firing: when, how many rows, by what.
type Hit struct {
	At    time.Time `json:"at"`
	Count int       `json:"count"`
	Via   string    `json:"via,omitempty"`
}

// Activity is one entry of an item's timeline.
type Activity struct {
	At   time.Time `json:"at"`
	By   string    `json:"by,omitempty"`
	Kind string    `json:"kind"` // created, fired, assign, status, comment, tags, snooze, severity, case, recurred
	From string    `json:"from,omitempty"`
	To   string    `json:"to,omitempty"`
	Text string    `json:"text,omitempty"`
	// Mentions are the accounts a comment names with @.
	Mentions []string `json:"mentions,omitempty"`
}

// Open says the item is still to be worked.
func (it *Item) Open() bool { return !Closed(it.Status) }

// SnoozedAt says the item is snoozed at now.
func (it *Item) SnoozedAt(now time.Time) bool { return !it.Snoozed.IsZero() && now.Before(it.Snoozed) }

// Summary is the item without what only its page shows: the rows and
// the timeline.
func (it Item) Summary() Item {
	it.Rows, it.Activity, it.Columns = nil, nil, nil
	return it
}

// Errors.
var (
	ErrNotFound = errors.New("no such item")
	ErrNoCase   = errors.New("no such case")
	ErrBusy     = errors.New("the item kept changing while this change was made; try again")
)

// ValidationError is a change the inbox refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// Notice is something an account should hear of: an item or a case
// given to it, a mention, a comment or a change on its own.
type Notice struct {
	// To is an account, or role:<name> for everyone holding the role.
	To    string    `json:"to"`
	At    time.Time `json:"at"`
	By    string    `json:"by,omitempty"`
	Kind  string    `json:"kind"` // assigned, mention, comment, status, case, support
	Item  int64     `json:"item,omitempty"`
	Case  int64     `json:"case,omitempty"`
	Title string    `json:"title"`
	Text  string    `json:"text,omitempty"`
	// Severity is the item's or the case's.
	Severity string `json:"severity,omitempty"`
	// Skip are the accounts the same change told already, so a team's
	// notice does not reach someone a second time.
	Skip []string `json:"-"`
}

// Store reads and writes the inbox in a state store. It keeps what it
// read in memory, checked against each document's version, so a list
// reads only what changed.
type Store struct {
	st  state.Store
	Now func() time.Time
	// Notify hears every notice a change makes, after the change is
	// stored; nil drops them.
	Notify func(Notice)
	// Changed hears every change a person made to an item, after it is
	// stored, with what changed: the chat and paging destinations
	// follow an item's acknowledgement and resolution (D333-3). nil
	// is none.
	Changed func(it Item, acts []Activity)

	mu    sync.Mutex
	items map[string]cachedItem
	cases map[string]cachedCase
	// recordMu runs one firing's grouping at a time, so two firings of a
	// rule never open two items for one entity.
	recordMu sync.Mutex
	// writeMu runs this engine's read-change-writes of an item or a case
	// one at a time; another engine's are caught by the versioned write.
	writeMu sync.Mutex
}

type cachedItem struct {
	version string
	item    Item
}

type cachedCase struct {
	version string
	c       Case
}

// Open returns the inbox on st.
func Open(st state.Store) *Store {
	return &Store{st: st, Now: time.Now, items: map[string]cachedItem{}, cases: map[string]cachedCase{}}
}

// State is the store the inbox is on.
func (s *Store) State() state.Store { return s.st }

func (s *Store) now() time.Time { return s.Now().UTC().Truncate(time.Millisecond) }

func itemDoc(id int64) string { return ItemsPrefix + strconv.FormatInt(id, 10) + ".json" }
func caseDoc(id int64) string { return CasesPrefix + strconv.FormatInt(id, 10) + ".json" }

// ---- reading -----------------------------------------------------------------

// Items returns every item, newest first. The slice is the caller's;
// rows and timelines are shared and must not be changed.
func (s *Store) Items() ([]Item, error) {
	names, err := s.st.List(ItemsPrefix)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := make(map[string]bool, len(names))
	out := make([]Item, 0, len(names))
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		seen[n] = true
		v, err := s.st.Stat(n)
		if err != nil {
			return nil, err
		}
		if c, ok := s.items[n]; ok && c.version == v && v != "" {
			out = append(out, c.item)
			continue
		}
		data, ver, err := s.st.Read(n)
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var it Item
		if err := json.Unmarshal(data, &it); err != nil {
			continue // a document that does not read is skipped, not fatal for the list
		}
		s.items[n] = cachedItem{version: ver, item: it}
		out = append(out, it)
	}
	for n := range s.items {
		if !seen[n] {
			delete(s.items, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// Item reads one item.
func (s *Store) Item(id int64) (Item, error) {
	it, _, err := s.readItem(id)
	return it, err
}

func (s *Store) readItem(id int64) (Item, string, error) {
	name := itemDoc(id)
	data, ver, err := s.st.Read(name)
	if errors.Is(err, state.ErrNotFound) {
		return Item{}, "", ErrNotFound
	}
	if err != nil {
		return Item{}, "", err
	}
	var it Item
	if err := json.Unmarshal(data, &it); err != nil {
		return Item{}, "", fmt.Errorf("%s: %w", name, err)
	}
	s.mu.Lock()
	s.items[name] = cachedItem{version: ver, item: it}
	s.mu.Unlock()
	return it, ver, nil
}

// writeItem stores it at the version expect.
func (s *Store) writeItem(it Item, expect string) error {
	trimItem(&it)
	data, err := json.Marshal(it)
	if err != nil {
		return err
	}
	name := itemDoc(it.ID)
	ver, err := s.st.Write(name, data, expect)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.items[name] = cachedItem{version: ver, item: it}
	s.mu.Unlock()
	return nil
}

// trimItem keeps an item's lists within their limits.
func trimItem(it *Item) {
	if len(it.Hits) > MaxHits {
		it.Hits = it.Hits[len(it.Hits)-MaxHits:]
	}
	if len(it.Activity) > MaxActivity {
		// The first entry (created) stays; the oldest after it go.
		it.Activity = append(it.Activity[:1:1], it.Activity[len(it.Activity)-MaxActivity+1:]...)
	}
	if len(it.Rows) > MaxRows {
		it.Rows = it.Rows[:MaxRows]
	}
	for len(it.Rows) > 1 {
		b, _ := json.Marshal(it.Rows) // cannot fail: rows of JSON values
		if len(b) <= MaxRowsBytes {
			break
		}
		it.Rows = it.Rows[:len(it.Rows)-1]
	}
}

// update reads an item, applies fn and writes it at the version read,
// again from the top when another engine or request wrote it meanwhile.
func (s *Store) update(id int64, fn func(it *Item) error) (Item, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	for try := range maxTries {
		it, ver, err := s.readItem(id)
		if err != nil {
			return Item{}, err
		}
		if err := fn(&it); err != nil {
			return Item{}, err
		}
		err = s.writeItem(it, ver)
		if errors.Is(err, state.ErrConflict) {
			retryPause(try)
			continue
		}
		return it, err
	}
	return Item{}, ErrBusy
}

// Delete removes an item.
func (s *Store) Delete(id int64) error {
	if _, err := s.Item(id); err != nil {
		return err
	}
	name := itemDoc(id)
	if err := s.st.Remove(name); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.items, name)
	s.mu.Unlock()
	return nil
}

// next takes the next number for kind ("item" or "case").
func (s *Store) next(kind string) (int64, error) {
	for try := range maxTries {
		seq := map[string]int64{}
		ver, err := state.ReadJSON(s.st, SeqDoc, &seq)
		if err != nil && !errors.Is(err, state.ErrNotFound) {
			return 0, err
		}
		if errors.Is(err, state.ErrNotFound) {
			ver = state.Absent
		}
		seq[kind]++
		n := seq[kind]
		if _, err := state.WriteJSON(s.st, SeqDoc, seq, ver); errors.Is(err, state.ErrConflict) {
			retryPause(try)
			continue
		} else if err != nil {
			return 0, err
		}
		return n, nil
	}
	return 0, ErrBusy
}

// ---- changing an item --------------------------------------------------------

// Change is what a person changes on an item; a nil field is left as it
// is. It is the body of the item's PATCH and of a bulk change.
type Change struct {
	Status     *string `json:"status,omitempty"`
	Resolution *string `json:"resolution,omitempty"`
	// Assignee is an account, role:<name> for a team, "" to unassign.
	Assignee *string `json:"assignee,omitempty"`
	Severity *string `json:"severity,omitempty"`
	// Tags replaces the tags; AddTags and RemoveTags edit them.
	Tags       *[]string `json:"tags,omitempty"`
	AddTags    []string  `json:"add_tags,omitempty"`
	RemoveTags []string  `json:"remove_tags,omitempty"`
	// SnoozeUntil snoozes the item until then; a zero time wakes it.
	SnoozeUntil *time.Time `json:"snooze_until,omitempty"`
	// Comment goes on the timeline with the change.
	Comment string `json:"comment,omitempty"`
}

// Empty says the change changes nothing.
func (c Change) Empty() bool {
	return c.Status == nil && c.Resolution == nil && c.Assignee == nil && c.Severity == nil && c.Tags == nil &&
		len(c.AddTags) == 0 && len(c.RemoveTags) == 0 && c.SnoozeUntil == nil && strings.TrimSpace(c.Comment) == ""
}

var (
	tagRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,39}$`)
	mentionRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9._-])@([a-z0-9][a-z0-9._-]{0,63})`)
)

// Mentions are the @names in text, in order, each once.
func Mentions(text string) []string {
	var out []string
	for _, m := range mentionRe.FindAllStringSubmatch(text, -1) {
		n := strings.TrimRight(m[1], ".")
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// Check validates a change before it is applied to any item.
func (c *Change) Check() error {
	if c.Status != nil && !slices.Contains(Statuses, *c.Status) {
		return invalid("status %q: one of %s", *c.Status, strings.Join(Statuses, ", "))
	}
	if c.Severity != nil && !slices.Contains(Severities, *c.Severity) {
		return invalid("severity %q: one of %s", *c.Severity, strings.Join(Severities, ", "))
	}
	if c.Resolution != nil {
		r := strings.TrimSpace(*c.Resolution)
		if len(r) > MaxResolution {
			return invalid("the resolution note is longer than %d characters", MaxResolution)
		}
		c.Resolution = &r
	}
	if len(c.Comment) > MaxComment {
		return invalid("the comment is longer than %d characters", MaxComment)
	}
	c.Comment = strings.TrimSpace(c.Comment)
	norm := func(list []string) ([]string, error) {
		var out []string
		for _, t := range list {
			t = strings.ToLower(strings.TrimSpace(t))
			if t == "" {
				continue
			}
			if !tagRe.MatchString(t) {
				return nil, invalid("tag %q: lower-case letters, digits and _ . : -, up to 40", t)
			}
			if !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
		return out, nil
	}
	var err error
	if c.Tags != nil {
		t, err := norm(*c.Tags)
		if err != nil {
			return err
		}
		c.Tags = &t
	}
	if c.AddTags, err = norm(c.AddTags); err != nil {
		return err
	}
	if c.RemoveTags, err = norm(c.RemoveTags); err != nil {
		return err
	}
	if c.Assignee != nil {
		a := strings.TrimSpace(*c.Assignee)
		c.Assignee = &a
	}
	return nil
}

// apply changes it as by at now and says what changed, as timeline
// entries; nothing changed is no entries.
func apply(it *Item, c Change, by string, now time.Time) []Activity {
	var acts []Activity
	add := func(a Activity) {
		a.At, a.By = now, by
		acts = append(acts, a)
	}
	if c.Assignee != nil && *c.Assignee != it.Assignee {
		add(Activity{Kind: "assign", From: it.Assignee, To: *c.Assignee})
		it.Assignee = *c.Assignee
	}
	if c.Severity != nil && *c.Severity != it.Severity {
		add(Activity{Kind: "severity", From: it.Severity, To: *c.Severity})
		it.Severity = *c.Severity
	}
	if c.Status != nil && *c.Status != it.Status {
		a := Activity{Kind: "status", From: it.Status, To: *c.Status}
		if Closed(*c.Status) && c.Resolution != nil {
			a.Text = *c.Resolution
		}
		add(a)
		it.Status = *c.Status
		if Closed(it.Status) {
			it.ResolvedAt, it.ResolvedBy = now, by
			it.Snoozed = time.Time{}
		} else {
			it.ResolvedAt, it.ResolvedBy = time.Time{}, ""
		}
	}
	if c.Resolution != nil && *c.Resolution != it.Resolution {
		if len(acts) == 0 || acts[len(acts)-1].Kind != "status" {
			add(Activity{Kind: "resolution", Text: *c.Resolution})
		}
		it.Resolution = *c.Resolution
	}
	tags := slices.Clone(it.Tags)
	if c.Tags != nil {
		tags = slices.Clone(*c.Tags)
	}
	for _, t := range c.AddTags {
		if !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	tags = slices.DeleteFunc(tags, func(t string) bool { return slices.Contains(c.RemoveTags, t) })
	if len(tags) > MaxTags {
		tags = tags[:MaxTags]
	}
	sort.Strings(tags)
	if !slices.Equal(tags, it.Tags) && !(len(tags) == 0 && len(it.Tags) == 0) {
		add(Activity{Kind: "tags", From: strings.Join(it.Tags, " "), To: strings.Join(tags, " ")})
		it.Tags = tags
		if len(it.Tags) == 0 {
			it.Tags = nil
		}
	}
	if c.SnoozeUntil != nil {
		until := c.SnoozeUntil.UTC().Truncate(time.Second)
		if until.Before(now) {
			until = time.Time{}
		}
		if !until.Equal(it.Snoozed) {
			a := Activity{Kind: "snooze"}
			if !until.IsZero() {
				a.To = until.Format(time.RFC3339)
			}
			add(a)
			it.Snoozed = until
		}
	}
	if c.Comment != "" {
		add(Activity{Kind: "comment", Text: c.Comment, Mentions: Mentions(c.Comment)})
	}
	// The first thing a person does to an item acknowledges it.
	if len(acts) > 0 && it.AckAt.IsZero() && by != "" {
		it.AckAt, it.AckBy = now, by
	}
	if len(acts) > 0 {
		it.UpdatedAt, it.UpdatedBy = now, by
		it.Activity = append(it.Activity, acts...)
	}
	return acts
}

// Change applies c to an item as by and returns the item and what
// changed. The change is checked first (Check).
func (s *Store) Change(id int64, c Change, by string) (Item, []Activity, error) {
	if err := c.Check(); err != nil {
		return Item{}, nil, err
	}
	var acts []Activity
	var before Item
	it, err := s.update(id, func(it *Item) error {
		before = *it
		before.Activity = nil
		acts = apply(it, c, by, s.now())
		if len(acts) == 0 {
			return errUnchanged
		}
		return nil
	})
	if errors.Is(err, errUnchanged) {
		it, err = s.Item(id)
		return it, nil, err
	}
	if err != nil {
		return Item{}, nil, err
	}
	s.noticesFor(before, it, acts, by)
	if s.Changed != nil {
		s.Changed(it, acts)
	}
	return it, acts, nil
}

var errUnchanged = errors.New("unchanged")

// WouldChange says whether a checked change would change it: the
// preview of a bulk change.
func WouldChange(it Item, c Change, by string) bool {
	cp := it
	cp.Tags, cp.Activity = slices.Clone(it.Tags), nil
	return len(apply(&cp, c, by, time.Now().UTC())) > 0
}

// noticesFor tells the people concerned of what changed: the new
// assignee, the assignee of a change someone else made, and everyone
// a comment names.
func (s *Store) noticesFor(before, it Item, acts []Activity, by string) {
	if s.Notify == nil {
		return
	}
	title := itemTitle(it)
	told := map[string]bool{by: true}
	send := func(to, kind, text string) {
		if to == "" || told[to] {
			return
		}
		var skip []string
		for k := range told {
			skip = append(skip, k)
		}
		told[to] = true
		s.Notify(Notice{To: to, At: s.now(), By: by, Kind: kind, Item: it.ID, Title: title, Text: text, Severity: it.Severity, Skip: skip})
	}
	for _, a := range acts {
		if a.Kind == "assign" && a.To != "" {
			send(a.To, "assigned", by+" assigned it to "+assigneeText(a.To))
		}
	}
	for _, a := range acts {
		for _, m := range a.Mentions {
			send(m, "mention", by+" mentioned you: "+clip(a.Text, 200))
		}
	}
	owner := before.Assignee
	if owner == "" {
		owner = it.Assignee
	}
	for _, a := range acts {
		switch a.Kind {
		case "comment":
			send(owner, "comment", by+": "+clip(a.Text, 200))
		case "status":
			send(owner, "status", by+" set it to "+StatusText(a.To))
		}
	}
}

func assigneeText(a string) string {
	if r, ok := strings.CutPrefix(a, "role:"); ok {
		return "the " + r + " team"
	}
	return a
}

// StatusText is a status in words.
func StatusText(s string) string {
	switch s {
	case StatusNew:
		return "new"
	case StatusInProgress:
		return "in progress"
	case StatusResolved:
		return "resolved"
	case StatusFalsePositive:
		return "false positive"
	case StatusBenign:
		return "benign"
	}
	return s
}

func itemTitle(it Item) string {
	t := fmt.Sprintf("#%d %s", it.ID, it.RuleTitle)
	if it.EntityLabel != "" {
		t += " (" + it.EntityLabel + ")"
	}
	return t
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
