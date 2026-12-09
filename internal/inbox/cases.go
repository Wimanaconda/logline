// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package inbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// Case statuses.
const (
	CaseOpen       = "open"
	CaseInProgress = "in_progress"
	CaseClosed     = "closed"
)

// CaseStatuses lists them in order.
var CaseStatuses = []string{CaseOpen, CaseInProgress, CaseClosed}

// Case groups items under one investigation: a title, a severity, an
// owner and a status, with a timeline of comments, notes, linked
// searches and events, and the changes made to it.
type Case struct {
	ID          int64     `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description,omitempty"`
	Severity    string    `json:"severity"`
	Status      string    `json:"status"`
	Owner       string    `json:"owner,omitempty"`
	Tags        []string  `json:"tags,omitempty"`
	Items       []int64   `json:"items"`
	Resolution  string    `json:"resolution,omitempty"`
	Entries     []Entry   `json:"entries,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by"`
	ClosedAt    time.Time `json:"closed_at,omitzero"`
	ClosedBy    string    `json:"closed_by,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
}

// Entry is one entry of a case's timeline. Kind is comment, note (an
// attachment as text, with a title), search (a linked search), event (a
// linked event), item (added or removed), or a change: status,
// severity, owner, title.
type Entry struct {
	ID   int       `json:"id"`
	At   time.Time `json:"at"`
	By   string    `json:"by,omitempty"`
	Kind string    `json:"kind"`
	// Title is a note's or a linked search's name.
	Title string `json:"title,omitempty"`
	Text  string `json:"text,omitempty"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	// Query, Earliest and Latest are a linked search.
	Query    string `json:"query,omitempty"`
	Earliest string `json:"earliest,omitempty"`
	Latest   string `json:"latest,omitempty"`
	// Event is a linked event's fields; Item the item it came from or
	// the one added or removed.
	Event    map[string]any `json:"event,omitempty"`
	Item     int64          `json:"item,omitempty"`
	Mentions []string       `json:"mentions,omitempty"`
}

// CaseSummary is a case without its timeline.
func (c Case) Summary() Case {
	c.Entries = nil
	return c
}

// Closed says the case is closed.
func (c *Case) Closed() bool { return c.Status == CaseClosed }

// Cases returns every case, newest first.
func (s *Store) Cases() ([]Case, error) {
	names, err := s.st.List(CasesPrefix)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	out := make([]Case, 0, len(names))
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		seen[n] = true
		v, err := s.st.Stat(n)
		if err != nil {
			return nil, err
		}
		if c, ok := s.cases[n]; ok && c.version == v && v != "" {
			out = append(out, c.c)
			continue
		}
		data, ver, err := s.st.Read(n)
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var c Case
		if err := json.Unmarshal(data, &c); err != nil {
			continue // skipped, as an item that does not read is
		}
		s.cases[n] = cachedCase{version: ver, c: c}
		out = append(out, c)
	}
	for n := range s.cases {
		if !seen[n] {
			delete(s.cases, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// Case reads one case.
func (s *Store) Case(id int64) (Case, error) {
	c, _, err := s.readCase(id)
	return c, err
}

func (s *Store) readCase(id int64) (Case, string, error) {
	name := caseDoc(id)
	data, ver, err := s.st.Read(name)
	if errors.Is(err, state.ErrNotFound) {
		return Case{}, "", ErrNoCase
	}
	if err != nil {
		return Case{}, "", err
	}
	var c Case
	if err := json.Unmarshal(data, &c); err != nil {
		return Case{}, "", fmt.Errorf("%s: %w", name, err)
	}
	return c, ver, nil
}

func (s *Store) writeCase(c Case, expect string) error {
	if len(c.Entries) > MaxCaseEntries {
		c.Entries = c.Entries[len(c.Entries)-MaxCaseEntries:]
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	name := caseDoc(c.ID)
	ver, err := s.st.Write(name, data, expect)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cases[name] = cachedCase{version: ver, c: c}
	s.mu.Unlock()
	return nil
}

func (s *Store) updateCase(id int64, fn func(c *Case) error) (Case, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	for try := range maxTries {
		c, ver, err := s.readCase(id)
		if err != nil {
			return Case{}, err
		}
		if err := fn(&c); err != nil {
			return Case{}, err
		}
		err = s.writeCase(c, ver)
		if errors.Is(err, state.ErrConflict) {
			retryPause(try)
			continue
		}
		return c, err
	}
	return Case{}, ErrBusy
}

// NewCase is what opens a case.
type NewCase struct {
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	Owner       string   `json:"owner,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Items       []int64  `json:"items,omitempty"`
}

// CreateCase opens a case as by, with the items given added to it. An
// empty severity is the highest of the items', or medium.
func (s *Store) CreateCase(nc NewCase, by string) (Case, error) {
	nc.Title = strings.TrimSpace(nc.Title)
	nc.Description = strings.TrimSpace(nc.Description)
	if nc.Title == "" {
		return Case{}, invalid("a case needs a title")
	}
	if len(nc.Title) > MaxTitle {
		return Case{}, invalid("the title is longer than %d characters", MaxTitle)
	}
	if len(nc.Description) > MaxCaseText {
		return Case{}, invalid("the description is longer than %d characters", MaxCaseText)
	}
	if nc.Severity != "" && SeverityRank(nc.Severity) < 0 {
		return Case{}, invalid("severity %q: one of %s", nc.Severity, strings.Join(Severities, ", "))
	}
	tags, err := normTags(nc.Tags)
	if err != nil {
		return Case{}, err
	}
	if len(nc.Items) > MaxCaseItems {
		return Case{}, invalid("at most %d items in a case", MaxCaseItems)
	}
	sev := nc.Severity
	for _, id := range nc.Items {
		it, err := s.Item(id)
		if err != nil {
			return Case{}, fmt.Errorf("item %d: %w", id, err)
		}
		if nc.Severity == "" && SeverityRank(it.Severity) > SeverityRank(sev) {
			sev = it.Severity
		}
	}
	if sev == "" {
		sev = "medium"
	}
	id, err := s.next("case")
	if err != nil {
		return Case{}, err
	}
	now := s.now()
	c := Case{ID: id, Title: nc.Title, Description: nc.Description, Severity: sev, Status: CaseOpen, Owner: strings.TrimSpace(nc.Owner), Tags: tags,
		Items: []int64{}, CreatedAt: now, CreatedBy: by, UpdatedAt: now, UpdatedBy: by}
	c.Entries = []Entry{{ID: 1, At: now, By: by, Kind: "created", Text: nc.Description}}
	if err := s.writeCase(c, state.Absent); err != nil {
		return Case{}, err
	}
	if len(nc.Items) > 0 {
		if c, _, err = s.CaseItems(id, nc.Items, nil, by); err != nil {
			return c, err
		}
	}
	if c.Owner != "" && c.Owner != by && s.Notify != nil {
		s.Notify(Notice{To: c.Owner, At: now, By: by, Kind: "case", Case: c.ID, Title: caseTitle(c), Text: by + " opened the case and gave it to " + assigneeText(c.Owner), Severity: c.Severity})
	}
	return c, nil
}

func normTags(list []string) ([]string, error) {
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
	if len(out) > MaxTags {
		return nil, invalid("at most %d tags", MaxTags)
	}
	sort.Strings(out)
	return out, nil
}

func caseTitle(c Case) string { return fmt.Sprintf("C-%d %s", c.ID, c.Title) }

// CaseChange is what changes on a case; nil is left as it is.
type CaseChange struct {
	Title       *string   `json:"title,omitempty"`
	Description *string   `json:"description,omitempty"`
	Severity    *string   `json:"severity,omitempty"`
	Status      *string   `json:"status,omitempty"`
	Owner       *string   `json:"owner,omitempty"`
	Tags        *[]string `json:"tags,omitempty"`
	Resolution  *string   `json:"resolution,omitempty"`
	// CloseItems, with a status of closed, resolves the case's open items
	// with the case's resolution.
	CloseItems bool `json:"close_items,omitempty"`
}

// ChangeCase applies a change to a case as by.
func (s *Store) ChangeCase(id int64, ch CaseChange, by string) (Case, error) {
	if ch.Title != nil {
		t := strings.TrimSpace(*ch.Title)
		if t == "" || len(t) > MaxTitle {
			return Case{}, invalid("a case's title is 1 to %d characters", MaxTitle)
		}
		ch.Title = &t
	}
	if ch.Description != nil && len(*ch.Description) > MaxCaseText {
		return Case{}, invalid("the description is longer than %d characters", MaxCaseText)
	}
	if ch.Severity != nil && SeverityRank(*ch.Severity) < 0 {
		return Case{}, invalid("severity %q: one of %s", *ch.Severity, strings.Join(Severities, ", "))
	}
	if ch.Status != nil && !slices.Contains(CaseStatuses, *ch.Status) {
		return Case{}, invalid("status %q: one of %s", *ch.Status, strings.Join(CaseStatuses, ", "))
	}
	if ch.Resolution != nil && len(*ch.Resolution) > MaxResolution {
		return Case{}, invalid("the resolution is longer than %d characters", MaxResolution)
	}
	var tags []string
	if ch.Tags != nil {
		var err error
		if tags, err = normTags(*ch.Tags); err != nil {
			return Case{}, err
		}
	}
	var before Case
	now := s.now()
	c, err := s.updateCase(id, func(c *Case) error {
		before = *c
		add := func(e Entry) {
			e.At, e.By = now, by
			e.ID = nextEntry(c)
			c.Entries = append(c.Entries, e)
		}
		n := len(c.Entries)
		if ch.Title != nil && *ch.Title != c.Title {
			add(Entry{Kind: "title", From: c.Title, To: *ch.Title})
			c.Title = *ch.Title
		}
		if ch.Description != nil && strings.TrimSpace(*ch.Description) != c.Description {
			c.Description = strings.TrimSpace(*ch.Description)
			add(Entry{Kind: "description", Text: c.Description})
		}
		if ch.Severity != nil && *ch.Severity != c.Severity {
			add(Entry{Kind: "severity", From: c.Severity, To: *ch.Severity})
			c.Severity = *ch.Severity
		}
		if ch.Owner != nil && strings.TrimSpace(*ch.Owner) != c.Owner {
			o := strings.TrimSpace(*ch.Owner)
			add(Entry{Kind: "owner", From: c.Owner, To: o})
			c.Owner = o
		}
		if ch.Tags != nil && !slices.Equal(tags, c.Tags) {
			add(Entry{Kind: "tags", From: strings.Join(c.Tags, " "), To: strings.Join(tags, " ")})
			c.Tags = tags
		}
		if ch.Resolution != nil {
			c.Resolution = strings.TrimSpace(*ch.Resolution)
		}
		if ch.Status != nil && *ch.Status != c.Status {
			e := Entry{Kind: "status", From: c.Status, To: *ch.Status}
			if *ch.Status == CaseClosed {
				e.Text = c.Resolution
				c.ClosedAt, c.ClosedBy = now, by
			} else {
				c.ClosedAt, c.ClosedBy = time.Time{}, ""
			}
			add(e)
			c.Status = *ch.Status
		}
		if len(c.Entries) == n && !(ch.Resolution != nil && c.Resolution != before.Resolution) {
			return errUnchanged
		}
		c.UpdatedAt, c.UpdatedBy = now, by
		return nil
	})
	if errors.Is(err, errUnchanged) {
		return s.Case(id)
	}
	if err != nil {
		return Case{}, err
	}
	if ch.CloseItems && c.Closed() {
		st, res := StatusResolved, c.Resolution
		if res == "" {
			res = fmt.Sprintf("Closed with case C-%d.", c.ID)
		}
		for _, iid := range c.Items {
			it, err := s.Item(iid)
			if err != nil || !it.Open() {
				continue
			}
			if _, _, err := s.Change(iid, Change{Status: &st, Resolution: &res}, by); err != nil {
				return c, fmt.Errorf("item %d: %w", iid, err)
			}
		}
	}
	if s.Notify != nil {
		if c.Owner != before.Owner && c.Owner != "" && c.Owner != by {
			s.Notify(Notice{To: c.Owner, At: now, By: by, Kind: "case", Case: c.ID, Title: caseTitle(c), Text: by + " gave the case to " + assigneeText(c.Owner), Severity: c.Severity})
		} else if c.Status != before.Status && c.Owner != "" && c.Owner != by {
			s.Notify(Notice{To: c.Owner, At: now, By: by, Kind: "status", Case: c.ID, Title: caseTitle(c), Text: by + " set the case to " + strings.ReplaceAll(c.Status, "_", " "), Severity: c.Severity})
		}
	}
	return c, nil
}

func nextEntry(c *Case) int {
	n := 0
	for _, e := range c.Entries {
		n = max(n, e.ID)
	}
	return n + 1
}

// AddEntry adds a comment, a note, a linked search or a linked event to
// a case's timeline.
func (s *Store) AddEntry(id int64, e Entry, by string) (Case, Entry, error) {
	e.Title = strings.TrimSpace(e.Title)
	e.Text = strings.TrimSpace(e.Text)
	switch e.Kind {
	case "comment":
		if e.Text == "" {
			return Case{}, Entry{}, invalid("a comment needs text")
		}
		if len(e.Text) > MaxComment {
			return Case{}, Entry{}, invalid("the comment is longer than %d characters", MaxComment)
		}
		e.Mentions = Mentions(e.Text)
	case "note":
		if e.Text == "" && e.Title == "" {
			return Case{}, Entry{}, invalid("a note needs a title or text")
		}
		if len(e.Text) > MaxNoteBody {
			return Case{}, Entry{}, invalid("the note is longer than %d bytes", MaxNoteBody)
		}
		e.Mentions = Mentions(e.Text)
	case "search":
		e.Query = strings.TrimSpace(e.Query)
		if e.Query == "" || len(e.Query) > 20000 {
			return Case{}, Entry{}, invalid("a linked search needs its query (up to 20,000 characters)")
		}
	case "event":
		if len(e.Event) == 0 {
			return Case{}, Entry{}, invalid("a linked event needs its fields")
		}
		b, err := json.Marshal(e.Event)
		if err != nil || len(b) > MaxNoteBody {
			return Case{}, Entry{}, invalid("the event is larger than %d bytes", MaxNoteBody)
		}
		ev := map[string]any{}
		for k, v := range e.Event {
			ev[k] = v
		}
		e.Event = keepRow(ev)
	default:
		return Case{}, Entry{}, invalid("an entry is a comment, a note, a search or an event")
	}
	if len(e.Title) > MaxTitle {
		return Case{}, Entry{}, invalid("the title is longer than %d characters", MaxTitle)
	}
	now := s.now()
	var added Entry
	var owner string
	c, err := s.updateCase(id, func(c *Case) error {
		e.ID, e.At, e.By = nextEntry(c), now, by
		c.Entries = append(c.Entries, e)
		c.UpdatedAt, c.UpdatedBy = now, by
		added, owner = e, c.Owner
		return nil
	})
	if err != nil {
		return Case{}, Entry{}, err
	}
	if s.Notify != nil {
		told := map[string]bool{by: true}
		for _, m := range added.Mentions {
			if !told[m] {
				told[m] = true
				s.Notify(Notice{To: m, At: now, By: by, Kind: "mention", Case: c.ID, Title: caseTitle(c), Text: by + " mentioned you: " + clip(added.Text, 200), Severity: c.Severity})
			}
		}
		if owner != "" && !told[owner] && (added.Kind == "comment" || added.Kind == "note") {
			s.Notify(Notice{To: owner, At: now, By: by, Kind: "comment", Case: c.ID, Title: caseTitle(c), Text: by + ": " + clip(firstNonEmpty(added.Text, added.Title), 200), Severity: c.Severity})
		}
	}
	return c, added, nil
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// RemoveEntry removes a comment, note, search or event from a case; the
// changes the case recorded stay.
func (s *Store) RemoveEntry(id int64, entry int, by string, admin bool) (Case, error) {
	return s.updateCase(id, func(c *Case) error {
		i := slices.IndexFunc(c.Entries, func(e Entry) bool { return e.ID == entry })
		if i < 0 {
			return invalid("the case has no entry %d", entry)
		}
		e := c.Entries[i]
		if !slices.Contains([]string{"comment", "note", "search", "event"}, e.Kind) {
			return invalid("entry %d records a change and stays", entry)
		}
		if e.By != by && !admin {
			return invalid("only its author or an inbox administrator removes an entry")
		}
		c.Entries = slices.Delete(c.Entries, i, i+1)
		c.UpdatedAt, c.UpdatedBy = s.now(), by
		return nil
	})
}

// CaseItems adds and removes items, keeping each item's case in step:
// an item is in one case at most, and adding it to this one takes it
// from the other.
func (s *Store) CaseItems(id int64, add, remove []int64, by string) (Case, []int64, error) {
	now := s.now()
	var moved []int64
	c, err := s.updateCase(id, func(c *Case) error {
		for _, iid := range add {
			if slices.Contains(c.Items, iid) {
				continue
			}
			if len(c.Items) >= MaxCaseItems {
				return invalid("at most %d items in a case", MaxCaseItems)
			}
			if _, err := s.Item(iid); err != nil {
				return fmt.Errorf("item %d: %w", iid, err)
			}
			c.Items = append(c.Items, iid)
			c.Entries = append(c.Entries, Entry{ID: nextEntry(c), At: now, By: by, Kind: "item", To: "added", Item: iid})
		}
		for _, iid := range remove {
			if i := slices.Index(c.Items, iid); i >= 0 {
				c.Items = slices.Delete(c.Items, i, i+1)
				c.Entries = append(c.Entries, Entry{ID: nextEntry(c), At: now, By: by, Kind: "item", To: "removed", Item: iid})
			}
		}
		c.UpdatedAt, c.UpdatedBy = now, by
		return nil
	})
	if err != nil {
		return Case{}, nil, err
	}
	for _, iid := range add {
		prev := int64(0)
		if _, err := s.update(iid, func(it *Item) error {
			prev = it.Case
			if it.Case == id {
				return errUnchanged
			}
			it.Case = id
			it.Activity = append(it.Activity, Activity{At: now, By: by, Kind: "case", To: fmt.Sprintf("C-%d", id)})
			it.UpdatedAt, it.UpdatedBy = now, by
			if it.AckAt.IsZero() && by != "" {
				it.AckAt, it.AckBy = now, by
			}
			return nil
		}); err != nil && !errors.Is(err, errUnchanged) {
			return c, moved, err
		}
		if prev != 0 && prev != id {
			moved = append(moved, iid)
			if _, err := s.updateCase(prev, func(o *Case) error {
				if i := slices.Index(o.Items, iid); i >= 0 {
					o.Items = slices.Delete(o.Items, i, i+1)
					o.Entries = append(o.Entries, Entry{ID: nextEntry(o), At: now, By: by, Kind: "item", To: fmt.Sprintf("moved to C-%d", id), Item: iid})
					return nil
				}
				return errUnchanged
			}); err != nil && !errors.Is(err, errUnchanged) && !errors.Is(err, ErrNoCase) {
				return c, moved, err
			}
		}
	}
	for _, iid := range remove {
		if _, err := s.update(iid, func(it *Item) error {
			if it.Case != id {
				return errUnchanged
			}
			it.Case = 0
			it.Activity = append(it.Activity, Activity{At: now, By: by, Kind: "case", From: fmt.Sprintf("C-%d", id)})
			it.UpdatedAt, it.UpdatedBy = now, by
			return nil
		}); err != nil && !errors.Is(err, errUnchanged) && !errors.Is(err, ErrNotFound) {
			return c, moved, err
		}
	}
	return c, moved, nil
}

// DeleteCase removes a case; its items stay and leave it.
func (s *Store) DeleteCase(id int64, by string) error {
	c, err := s.Case(id)
	if err != nil {
		return err
	}
	if err := s.st.Remove(caseDoc(id)); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.cases, caseDoc(id))
	s.mu.Unlock()
	now := s.now()
	for _, iid := range c.Items {
		if _, err := s.update(iid, func(it *Item) error {
			if it.Case != id {
				return errUnchanged
			}
			it.Case = 0
			it.Activity = append(it.Activity, Activity{At: now, By: by, Kind: "case", From: fmt.Sprintf("C-%d", id), Text: "the case was deleted"})
			return nil
		}); err != nil && !errors.Is(err, errUnchanged) && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}
