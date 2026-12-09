// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/saved"
)

// Kinds of message.
const (
	KindFiring  = "firing"  // an alert fired
	KindRepeat  = "repeat"  // an item's later firing, as a thread reply
	KindTest    = "test"    // Send test
	KindResolve = "resolve" // the item closed (or the condition cleared)
	KindAck     = "ack"     // someone took the item
	KindNotice  = "notice"  // an inbox notice: an assignment, a mention
)

// Message is what every product's payload is built from: one firing of
// an alert, or something that happened to an inbox item.
type Message struct {
	Kind        string    `json:"kind"`
	Alert       string    `json:"alert,omitempty"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Text        string    `json:"text,omitempty"`
	Description string    `json:"description,omitempty"`
	Count       int       `json:"count"`
	At          time.Time `json:"at"`
	Host        string    `json:"host,omitempty"`
	Query       string    `json:"query,omitempty"`
	Health      string    `json:"health,omitempty"`
	Group       string    `json:"group,omitempty"`
	Detection   string    `json:"detection,omitempty"`
	Attack      []string  `json:"attack,omitempty"`
	// Page is the alert's page, Search the search on the search page.
	Page   string          `json:"page,omitempty"`
	Search string          `json:"search,omitempty"`
	Items  []saved.ItemRef `json:"items,omitempty"`
	// Mention is the action's, as written; each product spells it its
	// own way.
	Mention string           `json:"mention,omitempty"`
	Fields  []FieldTop       `json:"fields,omitempty"`
	Columns []string         `json:"columns,omitempty"`
	Rows    []map[string]any `json:"rows,omitempty"`
	// By and Note are an inbox notice's or a resolution's: who did it,
	// and what they wrote.
	By   string `json:"by,omitempty"`
	Note string `json:"note,omitempty"`
}

// FieldTop is a field and its commonest values over a firing's rows.
type FieldTop struct {
	Field    string     `json:"field"`
	Distinct int        `json:"distinct"`
	Top      []ValueTop `json:"top"`
}

// ValueTop is a value and the rows that carry it.
type ValueTop struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// TopValues counts each field's values over rows: the three commonest
// and how many there are.
func TopValues(rows []map[string]any, fields []string) []FieldTop {
	var out []FieldTop
	for _, f := range fields {
		counts := map[string]int{}
		for _, r := range rows {
			v, ok := r[f]
			if !ok || v == nil {
				continue
			}
			s := fmt.Sprint(v)
			if s == "" {
				continue
			}
			counts[s]++
		}
		ft := FieldTop{Field: f, Distinct: len(counts), Top: []ValueTop{}}
		for v, n := range counts {
			ft.Top = append(ft.Top, ValueTop{Value: clip(v, 120), Count: n})
		}
		sort.Slice(ft.Top, func(i, j int) bool {
			if ft.Top[i].Count != ft.Top[j].Count {
				return ft.Top[i].Count > ft.Top[j].Count
			}
			return ft.Top[i].Value < ft.Top[j].Value
		})
		if len(ft.Top) > 3 {
			ft.Top = ft.Top[:3]
		}
		out = append(out, ft)
	}
	return out
}

// FromFiring builds the message an action sends for a firing.
func FromFiring(sv saved.Search, a saved.Action, f saved.Firing) Message {
	p := f.Payload
	m := Message{Kind: KindFiring, Alert: p.Alert, Title: p.Title, Severity: p.Severity, Text: p.Message, Description: p.Description, Count: p.Count,
		At: p.FiredAt, Host: p.Host, Query: p.Query, Health: p.Health, Detection: p.Detection, Attack: p.Attack, Page: p.Page, Search: p.Link,
		Items: f.Items, Mention: a.Mention}
	if len(p.Group) > 0 {
		keys := make([]string, 0, len(p.Group))
		for k := range p.Group {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = fmt.Sprintf("%s=%v", k, p.Group[k])
		}
		m.Group = strings.Join(parts, " ")
	}
	rows := f.Rows
	if rows == nil {
		rows = p.Results
	}
	if len(a.Fields) > 0 {
		m.Fields = TopValues(rows, a.Fields)
	}
	if a.Rows > 0 && len(rows) > 0 {
		n := min(a.Rows, len(rows))
		m.Rows = rows[:n]
		m.Columns = shownColumns(p.Columns, m.Rows)
	}
	return m
}

// shownColumns are the columns a message's rows show: the result's, at
// most six, the internal ones (_raw aside) left out.
func shownColumns(cols []string, rows []map[string]any) []string {
	if len(cols) == 0 && len(rows) > 0 {
		for k := range rows[0] {
			cols = append(cols, k)
		}
		sort.Strings(cols)
	}
	var out []string
	for _, c := range cols {
		if strings.HasPrefix(c, "_") && c != "_time" && c != "_raw" {
			continue
		}
		out = append(out, c)
		if len(out) == 6 {
			break
		}
	}
	return out
}

// Headline is the message's first line in words.
func (m Message) Headline() string {
	switch m.Kind {
	case KindTest:
		return "Test: " + m.Title
	case KindResolve:
		return "Resolved: " + m.Title
	case KindAck:
		return "Acknowledged: " + m.Title
	case KindRepeat:
		return "Fired again: " + m.Title
	case KindNotice:
		return m.Title
	}
	return m.Title
}

// Summary is one line: the severity, the title and what happened, for
// a notification's preview text and a PagerDuty incident's summary.
func (m Message) Summary() string {
	s := fmt.Sprintf("[%s] %s", strings.ToUpper(m.Severity), m.Headline())
	if m.Kind == KindNotice {
		s = m.Title
	}
	if m.Group != "" {
		s += " (" + m.Group + ")"
	} else if len(m.Items) == 1 && m.Items[0].Label != "" {
		s += " (" + m.Items[0].Label + ")"
	}
	if m.Text != "" {
		s += ": " + m.Text
	}
	return clip(s, 1000)
}

// rowText is a row's value as one line of text.
func cell(v any) string {
	if v == nil {
		return ""
	}
	s := fmt.Sprint(v)
	s = strings.ReplaceAll(s, "\n", " ")
	return clip(s, 80)
}

// severityColor is the colour a severity shows in: Slack's attachment
// bar and the chat webhooks'; the same hues as the UI's severities.
func severityColor(sev string) string {
	switch sev {
	case "critical":
		return "#e11d48"
	case "high":
		return "#ea580c"
	case "medium":
		return "#d97706"
	case "low":
		return "#2563eb"
	}
	return "#64748b"
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// ---- mentions ---------------------------------------------------------------------

var (
	slackUserRe  = regexp.MustCompile(`^[UW][A-Z0-9]{6,20}$`)
	slackGroupRe = regexp.MustCompile(`^S[A-Z0-9]{6,20}$`)
	emailRe      = regexp.MustCompile(`^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$`)
)

// SlackMention spells a mention the way Slack's mrkdwn calls someone
// out: @here, @channel and @everyone as special mentions, a member id
// (U0123ABCD) and a user group id (S0123ABCD) as theirs, and what is
// already in Slack's form as it is. Anything else is text.
func SlackMention(m string) string {
	var out []string
	for _, w := range strings.FieldsFunc(m, func(r rune) bool { return r == ',' || r == ' ' }) {
		switch t := strings.TrimPrefix(w, "@"); {
		case t == "here" || t == "channel" || t == "everyone":
			out = append(out, "<!"+t+">")
		case strings.HasPrefix(w, "<") && strings.HasSuffix(w, ">"):
			out = append(out, w)
		case slackUserRe.MatchString(t):
			out = append(out, "<@"+t+">")
		case slackGroupRe.MatchString(t):
			out = append(out, "<!subteam^"+t+">")
		default:
			out = append(out, slackEscape(w))
		}
	}
	return strings.Join(out, " ")
}

// slackEscape escapes the three characters Slack's text treats as
// control characters.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// TeamsMentions are the people a Teams message calls out: addresses
// (a user principal name), each as <at>name</at> in the text and an
// entity Teams resolves; the rest of the mention is plain text.
func TeamsMentions(m string) (text string, people []string) {
	var words []string
	for _, w := range strings.FieldsFunc(m, func(r rune) bool { return r == ',' || r == ' ' }) {
		t := strings.TrimPrefix(w, "@")
		if emailRe.MatchString(t) {
			people = append(people, t)
			words = append(words, "<at>"+t+"</at>")
			continue
		}
		words = append(words, w)
	}
	return strings.Join(words, " "), people
}
