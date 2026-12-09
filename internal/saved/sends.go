// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// An action's sends in a firing (docs/ALERTS.md, "Tokens, modes and
// limits"): once, its tokens reading the first row, or once for each
// row, its tokens reading that row (D390-3). Each send is rendered,
// then checked in turn: a send with no recipient or a refused one is
// skipped and counted, one the run already made (the same rendered
// text) is a duplicate, and one past a limit is held back (D390-5,
// D390-6). What is left is sent.

// send is one message an action makes: what it rendered to and the
// rows it carries.
type send struct {
	// row is the 1-based row an each-row send is for; 0 for once.
	row  int
	rows []map[string]any
	env  tokenEnv
	// to and cc are an email's addresses; subject and message what its
	// templates rendered to ("" is the default); message is a chat or
	// paging action's line too.
	to, cc           []string
	subject, message string
	// url and fields are a webhook's.
	url    string
	fields map[string]any
	// key is what makes two sends the same; skip says why the send is
	// not made (sendEmpty, sendRefused) and note in words.
	key  string
	skip string
	note string
}

const (
	sendEmpty   = "empty"
	sendRefused = "refused"
)

// planSends renders an action's sends for a firing (or a combination of
// its throttle fields, groupKey) whose rows are rows.
func planSends(a Action, p Payload, rows []map[string]any, groupKey string) []send {
	if !a.EachRow() {
		var row map[string]any
		if len(rows) > 0 {
			row = rows[0]
		}
		sd := renderSend(a, tokenEnv{p: p, row: row})
		sd.rows = rows
		sd.key = sendKey(a, sd, "group:"+groupKey)
		return []send{sd}
	}
	out := make([]send, 0, len(rows))
	for i, row := range rows {
		pr := p
		pr.Results, pr.Row = []map[string]any{row}, i+1
		sd := renderSend(a, tokenEnv{p: pr, row: row})
		sd.row, sd.rows = i+1, []map[string]any{row}
		b, _ := json.Marshal(row) // best effort: a row that does not marshal is the same as any other such row
		sd.key = sendKey(a, sd, "row:"+string(b))
		out = append(out, sd)
	}
	return out
}

// renderSend fills an action's templates for one send.
func renderSend(a Action, e tokenEnv) send {
	sd := send{env: e}
	var missing []string
	switch a.Type {
	case ActionEmail:
		sd.to, missing = a.addresses(a.To, e, &sd)
		var cmiss []string
		sd.cc, cmiss = a.addresses(a.Cc, e, &sd)
		missing = append(missing, cmiss...)
		if sd.skip == "" && len(sd.to) == 0 {
			sd.skip = sendEmpty
			sd.note = "no recipient"
			if len(missing) > 0 {
				sd.note += ": " + strings.Join(uniq(missing), ", ") + " had no value"
			}
		}
		subj, _ := parseTemplate(a.Subject).render(e, encLine, ", ")
		sd.subject = clipText(strings.TrimSpace(subj), 998-len("Subject: "))
		sd.message, _ = parseTemplate(a.Message).render(e, encText, ", ")
	case ActionWebhook:
		u, _, err := renderURL(a.URL, e)
		if err != nil {
			sd.skip, sd.note = sendRefused, err.Error()
		}
		sd.url = u
		if len(a.BodyFields) > 0 {
			sd.fields = map[string]any{}
			for k, v := range a.BodyFields {
				sd.fields[k] = renderField(v, e)
			}
		}
	case ActionSlack, ActionTeams, ActionPagerDuty, ActionChat:
		sd.message, _ = parseTemplate(a.Message).render(e, encText, ", ")
		sd.message = clipText(strings.TrimSpace(sd.message), 3000)
	}
	return sd
}

// addresses renders a list of address templates, checking each address
// that came from the results against the allowed domains. A refused
// address makes the whole send refused: a message to part of the
// people it was meant for is worse than none, and the run says why.
func (a Action) addresses(list []string, e tokenEnv, sd *send) (out []string, missing []string) {
	for _, raw := range list {
		t := parseTemplate(raw)
		addrs, empty, problem := t.recipients(e)
		switch {
		case problem != "":
			if sd.skip == "" {
				sd.skip, sd.note = sendRefused, "refused: "+problem
			}
			continue
		case empty:
			for _, tok := range t.tokens() {
				if vals, _, ok := e.values(tok); !ok || len(vals) == 0 {
					missing = append(missing, tok.raw)
				}
			}
			continue
		}
		if t.hasTokens() && a.Limits != nil && len(a.Limits.AllowedDomains) > 0 {
			for _, ad := range addrs {
				if !domainAllowed(ad, a.Limits.AllowedDomains) {
					if sd.skip == "" {
						sd.skip, sd.note = sendRefused, fmt.Sprintf("refused: %s is not in the allowed domains (%s)", ad, strings.Join(a.Limits.AllowedDomains, ", "))
					}
					addrs = nil
					break
				}
			}
		}
		for _, ad := range addrs {
			if !slices.Contains(out, ad) {
				out = append(out, ad)
			}
		}
	}
	return out, missing
}

// sendKey is what two sends of an action share when they are the same:
// everything they rendered. An action whose texts read no row adds who
// the send is for (its combination, or its row), so a firing per value
// of the throttle fields, or a webhook for each row, still sends each.
func sendKey(a Action, sd send, identity string) string {
	var b strings.Builder
	to := slices.Clone(sd.to)
	sort.Strings(to)
	cc := slices.Clone(sd.cc)
	sort.Strings(cc)
	fields, _ := json.Marshal(sd.fields) // cannot fail: rendered values from rows that marshalled
	fmt.Fprintf(&b, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", a.Type, strings.Join(to, ","), strings.Join(cc, ","), sd.subject, sd.message, sd.url, fields)
	if !a.usesResult() {
		b.WriteString("\x00" + identity)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:12])
}

func uniq(list []string) []string {
	var out []string
	for _, s := range list {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// ---- the run's book ---------------------------------------------------------------

// sendBook keeps a run's sends per action, across the combinations of
// its throttle fields: what was sent (for the duplicates), how many
// (for the limits), and what the limits held back.
type sendBook struct {
	seen  map[int]map[string]bool
	sent  map[int]int
	prior map[int][2]int // sends in the hour and the day before the run
	hits  map[int]*LimitHit
}

// LimitHit is an action that a limit stopped in a run: which, how many
// it sent and held back, and the limit in words.
type LimitHit struct {
	Action  int    `json:"action"`
	Type    string `json:"type"`
	Mode    string `json:"mode,omitempty"`
	Sent    int    `json:"sent"`
	Skipped int    `json:"skipped"`
	Limit   string `json:"limit"`
}

// LimitSink hears a run in which an action's limits held sends back,
// once per run whatever the number held: the alert inbox raises one
// notice that links to the saved search (D390-7). The Sink may answer
// it too.
type LimitSink interface {
	ActionLimit(ctx context.Context, sv Search, run Run, hits []LimitHit)
}

func newBook() *sendBook {
	return &sendBook{seen: map[int]map[string]bool{}, sent: map[int]int{}, prior: map[int][2]int{}, hits: map[int]*LimitHit{}}
}

// allow says whether action i may send once more, or the limit that
// holds it back.
func (b *sendBook) allow(i int, a Action) (bool, string) {
	n := b.sent[i]
	if lim := a.RunLimit(); n >= lim {
		switch {
		case a.Limits != nil && a.Limits.MaxPerRun > 0:
			return false, fmt.Sprintf("%d per run", lim)
		case lim == DefaultEachRowMax && a.EachRow():
			return false, fmt.Sprintf("%d per run, the default for each row", lim)
		}
		return false, fmt.Sprintf("the ceiling of %d per run", lim)
	}
	if l := a.Limits; l != nil {
		p := b.prior[i]
		if l.MaxPerHour > 0 && p[0]+n >= l.MaxPerHour {
			return false, fmt.Sprintf("%d per hour", l.MaxPerHour)
		}
		if l.MaxPerDay > 0 && p[1]+n >= l.MaxPerDay {
			return false, fmt.Sprintf("%d per day", l.MaxPerDay)
		}
	}
	return true, ""
}

// walk decides each send of action i in turn into ar's counts, and
// calls deliver for each one to make; a send deliver says was not made
// (a severity the destination does not take) is not counted.
func (b *sendBook) walk(i int, a Action, sends []send, ar *ActionResult, deliver func(sd send) bool) {
	if b.seen[i] == nil {
		b.seen[i] = map[string]bool{}
	}
	for _, sd := range sends {
		switch sd.skip {
		case sendEmpty:
			ar.Empty++
			ar.note(sd.note)
			continue
		case sendRefused:
			ar.Refused++
			ar.note(sd.note)
			continue
		}
		if b.seen[i][sd.key] {
			ar.Duplicates++
			continue
		}
		b.seen[i][sd.key] = true
		if ok, why := b.allow(i, a); !ok {
			ar.Limited++
			ar.Limit = why
			h := b.hits[i]
			if h == nil {
				h = &LimitHit{Action: i + 1, Type: a.Type, Mode: a.Mode}
				b.hits[i] = h
			}
			h.Skipped++
			h.Limit = why
			continue
		}
		b.sent[i]++
		if !deliver(sd) {
			b.sent[i]--
		}
	}
}

// limitHits are the actions a limit stopped, in order.
func (b *sendBook) limitHits() []LimitHit {
	var out []LimitHit
	for i, h := range b.hits {
		x := *h
		x.Sent = b.sent[i]
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}

// note keeps a few distinct reasons on an action's outcome.
func (ar *ActionResult) note(s string) {
	if s == "" || slices.Contains(ar.Notes, s) || len(ar.Notes) >= 5 {
		return
	}
	ar.Notes = append(ar.Notes, s)
}

// ---- counting across runs ---------------------------------------------------------

// SendCount is how many sends an action made in one minute.
type SendCount struct {
	At time.Time `json:"at"`
	N  int       `json:"n"`
}

// actionKey names an action's counts in the state: its place and type.
func actionKey(i int, a Action) string { return fmt.Sprintf("%d:%s", i+1, a.Type) }

// sentSince sums the counts at or after since.
func sentSince(list []SendCount, since time.Time) int {
	n := 0
	for _, c := range list {
		if !c.At.Before(since) {
			n += c.N
		}
	}
	return n
}

// startBook makes the run's book with each counted action's sends in
// the hour and the day before now.
func (s *Scheduler) startBook(sv Search, now time.Time) *sendBook {
	b := newBook()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	st := s.states[sv.ID]
	if st == nil || sv.Alert == nil {
		return b
	}
	for i, a := range sv.Alert.Actions {
		if list := st.Sent[actionKey(i, a)]; len(list) > 0 {
			b.prior[i] = [2]int{sentSince(list, now.Add(-time.Hour)), sentSince(list, now.Add(-24*time.Hour))}
		}
	}
	return b
}

// commitSends adds the run's sends to the counts of the actions that
// are counted, and drops counts older than a day and those of actions
// that are gone.
func (s *Scheduler) commitSends(sv Search, b *sendBook, now time.Time) {
	if sv.Alert == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	st := s.states[sv.ID]
	if st == nil {
		st = &State{}
		s.states[sv.ID] = st
	}
	keep := map[string]bool{}
	minute := now.UTC().Truncate(time.Minute)
	for i, a := range sv.Alert.Actions {
		if !a.counted() {
			continue
		}
		k := actionKey(i, a)
		keep[k] = true
		if n := b.sent[i]; n > 0 {
			if st.Sent == nil {
				st.Sent = map[string][]SendCount{}
			}
			list := st.Sent[k]
			if len(list) > 0 && list[len(list)-1].At.Equal(minute) {
				list[len(list)-1].N += n
			} else {
				list = append(list, SendCount{At: minute, N: n})
			}
			st.Sent[k] = list
		}
	}
	for k, list := range st.Sent {
		if !keep[k] {
			delete(st.Sent, k)
			continue
		}
		cut := 0
		for cut < len(list) && list[cut].At.Before(now.Add(-24*time.Hour)) {
			cut++
		}
		if cut == len(list) {
			delete(st.Sent, k)
		} else {
			st.Sent[k] = list[cut:]
		}
	}
	if len(st.Sent) == 0 {
		st.Sent = nil
	}
}

// SentCounts are an action's sends in the last hour and day, for the
// preview and the page.
func (s *Scheduler) SentCounts(sv Search, now time.Time) map[int][2]int {
	b := s.startBook(sv, now)
	return b.prior
}
