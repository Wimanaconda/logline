// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// Follow is a PagerDuty incident or a Slack thread a message opened,
// kept so it follows what happens next (D333-3): the incident is
// acknowledged when someone takes the item and resolved when it
// closes (or, for an alert that resolves when it clears, when a run
// finds the condition no longer holding); the thread gets the item's
// later firings and its resolution as replies.
type Follow struct {
	Dest     string    `json:"dest"`
	Type     string    `json:"type"`
	Alert    string    `json:"alert"`
	Title    string    `json:"title,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Item     int64     `json:"item,omitempty"`
	Label    string    `json:"label,omitempty"`
	Key      string    `json:"key,omitempty"`  // PagerDuty's dedup key
	Mode     string    `json:"mode,omitempty"` // PagerDuty's: inbox or clear
	TS       string    `json:"ts,omitempty"`   // Slack's thread
	At       time.Time `json:"at"`
	Acked    bool      `json:"acked,omitempty"`
	// Failures counts the resolves that did not get through; past
	// maxFollowFailures the follow is given up and logged.
	Failures int `json:"failures,omitempty"`
}

const (
	maxFollows        = 5000
	followAge         = 90 * 24 * time.Hour
	maxFollowFailures = 10
)

func (f Follow) same(g Follow) bool {
	return f.Dest == g.Dest && f.Item == g.Item && f.Key == g.Key && f.TS == g.TS && f.Alert == g.Alert
}

// follows reads the follows.
func (s *Store) Follows() ([]Follow, error) {
	var all []Follow
	if err := state.Get(s.st, FollowDoc, &all); err != nil {
		return nil, err
	}
	return all, nil
}

// editFollows changes the follows in one versioned write and returns
// what fn answered.
func (s *Store) editFollows(fn func(all []Follow) []Follow) error {
	return state.Update(s.st, FollowDoc, func(data []byte) ([]byte, error) {
		var all []Follow
		if len(data) > 0 {
			if err := json.Unmarshal(data, &all); err != nil {
				all = nil
			}
		}
		all = fn(all)
		cut := time.Now().Add(-followAge)
		kept := all[:0]
		for _, f := range all {
			if f.At.After(cut) {
				kept = append(kept, f)
			}
		}
		if len(kept) > maxFollows {
			kept = kept[len(kept)-maxFollows:]
		}
		return state.Marshal(kept)
	})
}

func (s *Store) addFollows(add []Follow) error {
	if len(add) == 0 {
		return nil
	}
	return s.editFollows(func(all []Follow) []Follow {
		for _, f := range add {
			dup := false
			for i, g := range all {
				if g.Dest == f.Dest && g.Item == f.Item && f.Item > 0 && g.Key == f.Key {
					all[i].At, dup = f.At, true // the same incident fired again
					if f.TS != "" && all[i].TS == "" {
						all[i].TS = f.TS
					}
					break
				}
				if f.Item == 0 && g.Dest == f.Dest && g.Key == f.Key && f.Key != "" {
					all[i].At, dup = f.At, true
					break
				}
			}
			if !dup {
				all = append(all, f)
			}
		}
		return all
	})
}

// claim takes the follows match picks out of the store, so one engine
// alone acts on each.
func (s *Store) claim(match func(f Follow) bool) ([]Follow, error) {
	var got []Follow
	err := s.editFollows(func(all []Follow) []Follow {
		got = got[:0]
		kept := all[:0]
		for _, f := range all {
			if match(f) {
				got = append(got, f)
				continue
			}
			kept = append(kept, f)
		}
		return kept
	})
	return got, err
}

// ---- the actions (saved.Notifier) -----------------------------------------------------

// Send delivers a chat or paging action for a firing (saved.Notifier).
func (s *Sender) Send(ctx context.Context, sv saved.Search, a saved.Action, f saved.Firing) (string, error) {
	d, err := s.Store.Get(a.Destination)
	if errors.Is(err, ErrNotFound) {
		return a.Destination, fmt.Errorf("the destination %q is gone: pick another under the alert's actions (Settings, Chat and paging has them)", a.Destination)
	}
	if err != nil {
		return a.Destination, err
	}
	if d.Type != a.Type {
		return d.Target(), fmt.Errorf("%s is a %s destination, not %s", d.Name, TypeNames[d.Type], TypeNames[a.Type])
	}
	if why := routed(d, a, f.Payload.Severity); why != "" {
		return d.Target(), &saved.SkipError{Reason: why}
	}
	m := FromFiring(sv, a, f)
	switch {
	case d.Type == TypePagerDuty:
		return d.Target(), s.page(ctx, d, a, m)
	case d.Threads() && len(m.Items) > 0:
		return d.Target(), s.thread(ctx, d, m)
	}
	out := s.Deliver(ctx, d, m, "", "")
	return d.Target(), sentErr(out)
}

func sentErr(out Sent) error {
	switch out.Status {
	case StatusSent:
		return nil
	case StatusSkipped:
		return &saved.SkipError{Reason: out.Error}
	}
	return errors.New(out.Error)
}

// page triggers PagerDuty: one event per inbox item, each with its
// item's dedup key, so the incident follows the item; a firing without
// items is one event for the alert (and its combination of throttle
// fields), which resolves when the condition clears unless the action
// says never.
func (s *Sender) page(ctx context.Context, d Destination, a saved.Action, m Message) error {
	site, err := s.Store.site()
	if err != nil {
		return err
	}
	mode := a.Resolve
	if mode == "" {
		mode = saved.ResolveInbox
	}
	type one struct {
		m   Message
		key string
		it  saved.ItemRef
	}
	var events []one
	if len(m.Items) > 0 {
		for _, it := range m.Items {
			mi := m
			mi.Items = []saved.ItemRef{it}
			events = append(events, one{m: mi, key: ItemKey(site, it.ID), it: it})
		}
	} else {
		events = append(events, one{m: m, key: AlertKey(site, m.Alert, m.Group)})
		if mode == saved.ResolveInbox {
			mode = saved.ResolveClear // no item to follow: it clears with the condition
		}
	}
	var follows []Follow
	var failed []string
	for _, e := range events {
		out := s.Deliver(ctx, d, e.m, e.key, "")
		if out.Status != StatusSent {
			failed = append(failed, out.Error)
			continue
		}
		if mode != saved.ResolveNever && d.Follows() {
			follows = append(follows, Follow{Dest: d.ID, Type: d.Type, Alert: m.Alert, Title: m.Title, Severity: m.Severity, Item: e.it.ID, Label: e.it.Label,
				Key: e.key, Mode: mode, At: s.Now().UTC()})
		}
	}
	if err := s.Store.addFollows(follows); err != nil {
		s.Logger.Warn("destinations: the incidents were sent but not kept to follow", "destination", d.ID, "err", err.Error())
	}
	switch {
	case len(failed) == 0:
		return nil
	case len(failed) == len(events):
		return errors.New(failed[0])
	}
	return fmt.Errorf("%d of %d events failed: %s", len(failed), len(events), failed[0])
}

// thread sends to a Slack bot: a firing whose items all have their
// thread already (and none is new) is a reply in that thread; otherwise
// a new message, whose thread the items then keep.
func (s *Sender) thread(ctx context.Context, d Destination, m Message) error {
	all, err := s.Store.Follows()
	if err != nil {
		return err
	}
	ts := ""
	for i, it := range m.Items {
		var found string
		for _, f := range all {
			if f.Dest == d.ID && f.Item == it.ID && f.TS != "" {
				found = f.TS
			}
		}
		if it.New || found == "" || (i > 0 && found != ts) {
			ts = ""
			break
		}
		ts = found
	}
	if ts != "" {
		r := m
		r.Kind = KindRepeat
		out := s.Deliver(ctx, d, r, "", ts)
		return sentErr(out)
	}
	out := s.Deliver(ctx, d, m, "", "")
	if out.Status == StatusSent && out.TS != "" {
		var follows []Follow
		for _, it := range m.Items {
			follows = append(follows, Follow{Dest: d.ID, Type: d.Type, Alert: m.Alert, Title: m.Title, Severity: m.Severity, Item: it.ID, Label: it.Label, TS: out.TS, At: s.Now().UTC()})
		}
		if err := s.Store.addFollows(follows); err != nil {
			s.Logger.Warn("destinations: the message was sent but its thread not kept", "destination", d.ID, "err", err.Error())
		}
	}
	return sentErr(out)
}

// Quiet resolves the incidents of an alert that resolves when it clears
// (saved.Notifier): a run found its condition not holding.
func (s *Sender) Quiet(ctx context.Context, sv saved.Search) {
	got, err := s.Store.claim(func(f Follow) bool { return f.Alert == sv.ID && f.Mode == saved.ResolveClear })
	if err != nil {
		s.Logger.Warn("destinations: the incidents to resolve did not read", "alert", sv.ID, "err", err.Error())
		return
	}
	s.resolve(ctx, got, "", "the alert's condition no longer holds")
}

// resolve sends the resolution of each follow; one that fails goes
// back to be tried again by the next reconcile.
func (s *Sender) resolve(ctx context.Context, got []Follow, by, note string) {
	var retry []Follow
	for _, f := range got {
		d, err := s.Store.Get(f.Dest)
		if err != nil {
			continue // the destination is gone, and its incidents with it
		}
		m := Message{Kind: KindResolve, Alert: f.Alert, Title: f.Title, Severity: f.Severity, At: s.Now().UTC(), By: by, Note: note}
		if f.Item > 0 {
			m.Items = []saved.ItemRef{{ID: f.Item, Label: f.Label}}
		}
		var out Sent
		switch {
		case f.Type == TypePagerDuty && f.Key != "":
			out = s.Deliver(ctx, d, m, f.Key, "")
		case f.TS != "":
			out = s.Deliver(ctx, d, m, "", f.TS)
		default:
			continue
		}
		if out.Status == StatusFailed && f.Failures+1 < maxFollowFailures {
			f.Failures++
			retry = append(retry, f)
		}
	}
	if len(retry) > 0 {
		if err := s.Store.addFollows(retry); err != nil {
			s.Logger.Warn("destinations: a resolve to retry was not kept", "err", err.Error())
		}
	}
}

// ItemChanged follows a person's change to an inbox item: the first
// action on it acknowledges its incidents, closing it resolves them and
// replies in its threads.
func (s *Sender) ItemChanged(ctx context.Context, it inbox.Item, acts []inbox.Activity) {
	by, note := "", ""
	for _, a := range acts {
		if a.By != "" {
			by = a.By
		}
		if a.Kind == "status" && inbox.Closed(a.To) {
			note = inbox.StatusText(a.To)
			if a.Text != "" {
				note += ": " + a.Text
			}
		}
	}
	s.follow(ctx, it, false, by, note)
}

// follow acts on an item's follows as the item stands.
func (s *Sender) follow(ctx context.Context, it inbox.Item, gone bool, by, note string) {
	if gone || !it.Open() {
		if note == "" {
			switch {
			case gone:
				note = "the item was removed from the alert inbox"
			default:
				note = inbox.StatusText(it.Status)
				if it.Resolution != "" {
					note += ": " + it.Resolution
				}
			}
		}
		if by == "" {
			by = it.ResolvedBy
		}
		got, err := s.Store.claim(func(f Follow) bool {
			return f.Item == it.ID && f.Item > 0 && (f.Mode == saved.ResolveInbox || f.TS != "")
		})
		if err != nil {
			s.Logger.Warn("destinations: the incidents to resolve did not read", "item", it.ID, "err", err.Error())
			return
		}
		s.resolve(ctx, got, by, note)
		return
	}
	if it.AckAt.IsZero() {
		return
	}
	var acks []Follow
	err := s.Store.editFollows(func(all []Follow) []Follow {
		acks = acks[:0]
		for i, f := range all {
			if f.Item == it.ID && !f.Acked && (f.Type == TypePagerDuty && f.Mode == saved.ResolveInbox || f.TS != "") {
				all[i].Acked = true
				acks = append(acks, all[i])
			}
		}
		return all
	})
	if err != nil {
		s.Logger.Warn("destinations: the incidents to acknowledge did not read", "item", it.ID, "err", err.Error())
		return
	}
	if by == "" {
		by = it.AckBy
	}
	for _, f := range acks {
		d, err := s.Store.Get(f.Dest)
		if err != nil {
			continue
		}
		m := Message{Kind: KindAck, Alert: f.Alert, Title: f.Title, Severity: f.Severity, At: s.Now().UTC(), By: by, Items: []saved.ItemRef{{ID: f.Item, Label: f.Label}}}
		if it.Assignee != "" {
			m.Note = "assigned to " + strings.TrimPrefix(it.Assignee, "role:")
		}
		if f.Type == TypePagerDuty {
			s.Deliver(ctx, d, m, f.Key, "")
		} else {
			s.Deliver(ctx, d, m, "", f.TS)
		}
	}
}

// Reconcile looks at every followed item as it stands: what was closed
// or removed meanwhile (from the command line, by the retention sweep,
// on another engine whose own follow-up failed) is resolved, what was
// taken is acknowledged. The engine runs it every minute on the leader.
func (s *Sender) Reconcile(ctx context.Context, in *inbox.Store) {
	all, err := s.Store.Follows()
	if err != nil || len(all) == 0 {
		return
	}
	seen := map[int64]bool{}
	for _, f := range all {
		if f.Item == 0 || seen[f.Item] {
			continue
		}
		seen[f.Item] = true
		it, err := in.Item(f.Item)
		switch {
		case errors.Is(err, inbox.ErrNotFound):
			s.follow(ctx, inbox.Item{ID: f.Item}, true, "", "")
		case err != nil:
			continue
		case !it.Open(), !it.AckAt.IsZero():
			s.follow(ctx, it, false, "", "")
		}
	}
}

// ---- tests and notices --------------------------------------------------------------

// Test sends a test message built from a sample firing, as by. A
// PagerDuty test opens an incident on a key of its own and resolves it
// at once.
func (s *Sender) Test(ctx context.Context, d Destination, sv saved.Search, a saved.Action, f saved.Firing, by string) Sent {
	m := FromFiring(sv, a, f)
	m.Kind, m.By = KindTest, by
	if m.Title == "" {
		m.Title = "Logline test message"
	}
	if d.Type != TypePagerDuty {
		return s.Deliver(ctx, d, m, "", "")
	}
	site, err := s.Store.site()
	if err != nil {
		return Sent{Status: StatusFailed, Error: err.Error()}
	}
	key := fmt.Sprintf("logline-%s-test-%d", site, s.Now().UnixNano())
	out := s.Deliver(ctx, d, m, key, "")
	if out.Status == StatusSent {
		r := m
		r.Kind = KindResolve
		s.Deliver(ctx, d, r, key, "")
	}
	return out
}

// Notice posts an inbox notice (an item given to someone, a mention)
// to a chat destination.
func (s *Sender) Notice(ctx context.Context, d Destination, n inbox.Notice, link string) Sent {
	m := Message{Kind: KindNotice, Title: n.Title, Severity: n.Severity, At: n.At, By: n.By, Note: n.Text}
	if n.Item > 0 {
		m.Items = []saved.ItemRef{{ID: n.Item, Link: link}}
	}
	if m.Severity == "" {
		m.Severity = "info"
	}
	return s.Deliver(ctx, d, m, "", "")
}

// Preview is the payload an action would send for a firing, and the
// message it was built from; nothing is sent.
func (s *Sender) Preview(d Destination, sv saved.Search, a saved.Action, f saved.Firing, test bool) (any, Message) {
	m := FromFiring(sv, a, f)
	if test {
		m.Kind = KindTest
	}
	key := "logline-preview-item"
	if site, err := s.Store.site(); err == nil {
		if len(m.Items) > 0 {
			m.Items = m.Items[:1]
			key = ItemKey(site, m.Items[0].ID)
		} else {
			key = AlertKey(site, m.Alert, m.Group)
		}
	}
	p := Payload(d, m, key)
	if d.Type == TypePagerDuty {
		p["routing_key"] = "(the integration key)"
	}
	return p, m
}
