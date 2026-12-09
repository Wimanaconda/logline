// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package inbox

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// Settings are the inbox's own: how long closed items and cases are
// kept, the ceiling on open items, and whether assignees are mailed.
type Settings struct {
	// RetentionDays keeps a closed item this long after it closed; one
	// in a case that is still open stays with the case.
	RetentionDays int `json:"retention_days"`
	// CaseRetentionDays keeps a closed case this long after it closed.
	CaseRetentionDays int `json:"case_retention_days"`
	// MaxOpen is the ceiling on open items; past it a rule's new
	// entities go to its overflow item.
	MaxOpen int `json:"max_open"`
	// Email mails a notice to its account's address too, when Settings,
	// Email has a server.
	Email bool `json:"email"`
	// Destination is a chat destination (Settings, Chat and paging) the
	// notices of the kinds in DestinationKinds are posted to as well,
	// once per change; "" is none (D333-6).
	Destination      string    `json:"destination,omitempty"`
	DestinationKinds []string  `json:"destination_kinds,omitempty"`
	UpdatedAt        time.Time `json:"updated_at,omitzero"`
	UpdatedBy        string    `json:"updated_by,omitempty"`
}

// NoticeKinds are the kinds of notice, as Notice.Kind names them.
var NoticeKinds = []string{"assigned", "mention", "comment", "status", "case", "support"}

// DefaultSettings are the settings until someone changes them.
func DefaultSettings() Settings {
	return Settings{RetentionDays: 90, CaseRetentionDays: 365, MaxOpen: 5000, Email: true}
}

// Settings reads the settings, the defaults for the missing ones.
func (s *Store) Settings() (Settings, error) {
	set := DefaultSettings()
	if err := state.Get(s.st, SettingsDoc, &set); err != nil {
		return DefaultSettings(), err
	}
	d := DefaultSettings()
	if set.RetentionDays <= 0 {
		set.RetentionDays = d.RetentionDays
	}
	if set.CaseRetentionDays <= 0 {
		set.CaseRetentionDays = d.CaseRetentionDays
	}
	if set.MaxOpen <= 0 {
		set.MaxOpen = d.MaxOpen
	}
	return set, nil
}

// SetSettings checks and stores the settings.
func (s *Store) SetSettings(set Settings, by string) (Settings, error) {
	if set.RetentionDays < 1 || set.RetentionDays > 3650 {
		return Settings{}, invalid("closed items are kept 1 to 3650 days")
	}
	if set.CaseRetentionDays < 1 || set.CaseRetentionDays > 3650 {
		return Settings{}, invalid("closed cases are kept 1 to 3650 days")
	}
	if set.MaxOpen < 100 || set.MaxOpen > 100000 {
		return Settings{}, invalid("the ceiling on open items is 100 to 100,000")
	}
	set.Destination = strings.TrimSpace(set.Destination)
	var kinds []string
	for _, k := range set.DestinationKinds {
		k = strings.TrimSpace(k)
		if k == "" || slices.Contains(kinds, k) {
			continue
		}
		if !slices.Contains(NoticeKinds, k) {
			return Settings{}, invalid("notice kind %q: one of %s", k, strings.Join(NoticeKinds, ", "))
		}
		kinds = append(kinds, k)
	}
	if set.Destination == "" {
		kinds = nil
	} else if len(kinds) == 0 {
		kinds = []string{"assigned"}
	}
	set.DestinationKinds = kinds
	set.UpdatedAt, set.UpdatedBy = s.now(), by
	return set, state.Put(s.st, SettingsDoc, set)
}

// ---- saved views -------------------------------------------------------------

// View is a saved filter of the inbox: one's own, or shared with
// everyone who reads the inbox.
type View struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Owner  string `json:"owner"`
	Shared bool   `json:"shared"`
	// Filter is the inbox's query string as the page writes it
	// (status=open&severity=high,critical&assignee=me).
	Filter    string    `json:"filter"`
	Sort      string    `json:"sort,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Views returns the views account may use: its own and the shared ones.
func (s *Store) Views(account string) ([]View, error) {
	var all []View
	if err := state.Get(s.st, ViewsDoc, &all); err != nil {
		return nil, err
	}
	out := []View{}
	for _, v := range all {
		if v.Owner == account || v.Shared {
			out = append(out, v)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// SaveView creates a view (no id) or replaces one of account's (or any,
// for admin).
func (s *Store) SaveView(v View, account string, admin bool) (View, error) {
	v.Name = strings.TrimSpace(v.Name)
	if v.Name == "" || len(v.Name) > 80 {
		return View{}, invalid("a view's name is 1 to 80 characters")
	}
	if len(v.Filter) > 2000 || len(v.Sort) > 40 {
		return View{}, invalid("the view's filter is too long")
	}
	now := s.now()
	var out View
	var all []View
	err := state.UpdateJSON(s.st, ViewsDoc, &all, func() error {
		if v.ID == "" {
			if len(all) >= MaxViews {
				return invalid("at most %d saved views", MaxViews)
			}
			b := make([]byte, 6)
			_, _ = rand.Read(b) // cannot fail: crypto/rand
			v.ID, v.Owner, v.CreatedAt, v.UpdatedAt = hex.EncodeToString(b), account, now, now
			all = append(all, v)
			out = v
			return nil
		}
		i := slices.IndexFunc(all, func(x View) bool { return x.ID == v.ID })
		if i < 0 || (all[i].Owner != account && !admin) {
			return ErrNoView
		}
		v.Owner, v.CreatedAt, v.UpdatedAt = all[i].Owner, all[i].CreatedAt, now
		all[i] = v
		out = v
		return nil
	})
	return out, err
}

// DeleteView removes one of account's views (any, for admin).
func (s *Store) DeleteView(id, account string, admin bool) (View, error) {
	var all []View
	var gone View
	err := state.UpdateJSON(s.st, ViewsDoc, &all, func() error {
		i := slices.IndexFunc(all, func(x View) bool { return x.ID == id })
		if i < 0 || (all[i].Owner != account && !admin) {
			return ErrNoView
		}
		gone = all[i]
		all = slices.Delete(all, i, i+1)
		return nil
	})
	return gone, err
}

// ErrNoView is a view that is not there, or not the caller's.
var ErrNoView = errors.New("no such view of yours")

// ---- notifications -----------------------------------------------------------

// Notification is a notice as its account keeps it.
type Notification struct {
	ID int64 `json:"id"`
	Notice
	Read bool `json:"read,omitempty"`
}

type noticeDoc struct {
	Next  int64          `json:"next"`
	Items []Notification `json:"items"`
}

func noticesDoc(account string) string { return NoticesPrefix + account + ".json" }

// AddNotification keeps a notice for an account, newest first, at most
// MaxNotices and none older than 30 days.
func (s *Store) AddNotification(account string, n Notice) error {
	if err := state.ValidName(noticesDoc(account)); err != nil {
		return err
	}
	var d noticeDoc
	now := s.now()
	return state.UpdateJSON(s.st, noticesDoc(account), &d, func() error {
		d.Next++
		d.Items = append([]Notification{{ID: d.Next, Notice: n}}, d.Items...)
		d.Items = slices.DeleteFunc(d.Items, func(x Notification) bool { return now.Sub(x.At) > noticeAge })
		if len(d.Items) > MaxNotices {
			d.Items = d.Items[:MaxNotices]
		}
		return nil
	})
}

// Notifications returns an account's notifications and how many are
// unread.
func (s *Store) Notifications(account string) ([]Notification, int, error) {
	if err := state.ValidName(noticesDoc(account)); err != nil {
		return nil, 0, err
	}
	var d noticeDoc
	if err := state.Get(s.st, noticesDoc(account), &d); err != nil {
		return nil, 0, err
	}
	unread := 0
	for _, n := range d.Items {
		if !n.Read {
			unread++
		}
	}
	if d.Items == nil {
		d.Items = []Notification{}
	}
	return d.Items, unread, nil
}

// MarkRead marks an account's notifications read: the ids given, or
// every one.
func (s *Store) MarkRead(account string, ids []int64, all bool) error {
	if err := state.ValidName(noticesDoc(account)); err != nil {
		return err
	}
	var d noticeDoc
	return state.UpdateJSON(s.st, noticesDoc(account), &d, func() error {
		for i := range d.Items {
			if all || slices.Contains(ids, d.Items[i].ID) {
				d.Items[i].Read = true
			}
		}
		return nil
	})
}

// ---- keeping the inbox within its retention -----------------------------------

// Swept says what a sweep removed.
type Swept struct {
	Items []int64 `json:"items,omitempty"`
	Cases []int64 `json:"cases,omitempty"`
}

// Sweep removes the closed items and cases past their retention. An
// item in a case that is not closed stays with it.
func (s *Store) Sweep(now time.Time) (Swept, error) {
	set, err := s.Settings()
	if err != nil {
		return Swept{}, err
	}
	var out Swept
	cases, err := s.Cases()
	if err != nil {
		return out, err
	}
	keep := map[int64]bool{}
	for _, c := range cases {
		if c.Closed() && !c.ClosedAt.IsZero() && now.Sub(c.ClosedAt) > time.Duration(set.CaseRetentionDays)*24*time.Hour {
			if err := s.st.Remove(caseDoc(c.ID)); err != nil {
				return out, err
			}
			out.Cases = append(out.Cases, c.ID)
			continue
		}
		if !c.Closed() {
			for _, id := range c.Items {
				keep[id] = true
			}
		}
	}
	items, err := s.Items()
	if err != nil {
		return out, err
	}
	for _, it := range items {
		if it.Open() || keep[it.ID] || it.ResolvedAt.IsZero() {
			continue
		}
		if now.Sub(it.ResolvedAt) > time.Duration(set.RetentionDays)*24*time.Hour {
			if err := s.st.Remove(itemDoc(it.ID)); err != nil {
				return out, err
			}
			out.Items = append(out.Items, it.ID)
		}
	}
	return out, nil
}
