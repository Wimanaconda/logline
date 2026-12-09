// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package inbox

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/render"
)

// Export is what a case's export holds besides the case: its items as
// they are now, and where and when it was made.
type Export struct {
	Case  Case
	Items []Item
	Host  string
	By    string
	At    time.Time
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// EntryText is a timeline entry in words: what happened, and its text.
func EntryText(e Entry) (what, text string, mono bool) {
	by := e.By
	if by == "" {
		by = "Logline"
	}
	switch e.Kind {
	case "created":
		return by + " opened the case", e.Text, false
	case "comment":
		return by + " commented", e.Text, false
	case "note":
		t := e.Title
		if t == "" {
			t = "a note"
		}
		return by + " attached " + t, e.Text, false
	case "search":
		t := "a search"
		if e.Title != "" {
			t = e.Title
		}
		r := strings.TrimSpace(e.Earliest + " to " + e.Latest)
		if r == "to" {
			r = ""
		}
		text := e.Query
		if r != "" {
			text += "\n(" + r + ")"
		}
		return by + " linked " + t, text, true
	case "event":
		b, _ := json.Marshal(e.Event) // cannot fail: JSON values
		what := by + " linked an event"
		if e.Item > 0 {
			what += fmt.Sprintf(" from #%d", e.Item)
		}
		return what, string(b), true
	case "item":
		return fmt.Sprintf("%s %s item #%d", by, strings.TrimSuffix(e.To, " "), e.Item), "", false
	case "status":
		return fmt.Sprintf("%s set the status to %s", by, strings.ReplaceAll(e.To, "_", " ")), e.Text, false
	case "severity":
		return fmt.Sprintf("%s set the severity to %s", by, e.To), "", false
	case "owner":
		if e.To == "" {
			return by + " took the owner off", "", false
		}
		return fmt.Sprintf("%s gave the case to %s", by, assigneeText(e.To)), "", false
	case "title":
		return by + " renamed the case", e.From + " → " + e.To, false
	case "description":
		return by + " changed the description", e.Text, false
	case "tags":
		return by + " set the tags", e.To, false
	}
	return by + " " + e.Kind, e.Text, false
}

func itemLine(it Item) []string {
	ent := it.EntityLabel
	if ent == "" {
		ent = "(the rule as a whole)"
	}
	who := it.Assignee
	if who == "" {
		who = "unassigned"
	}
	return []string{fmt.Sprintf("#%d", it.ID), it.Severity, StatusText(it.Status), it.RuleTitle, ent, fmt.Sprint(it.Count), it.LastSeen.UTC().Format("01-02 15:04"), who}
}

func sortedItems(x Export) []Item {
	items := slices.Clone(x.Items)
	sort.Slice(items, func(i, j int) bool {
		if a, b := SeverityRank(items[i].Severity), SeverityRank(items[j].Severity); a != b {
			return a > b
		}
		return items[i].ID < items[j].ID
	})
	return items
}

// Markdown is the case as a Markdown document: its facts, its items, its
// timeline.
func Markdown(x Export) []byte {
	c := x.Case
	var b strings.Builder
	esc := func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ") }
	fmt.Fprintf(&b, "# C-%d: %s\n\n", c.ID, c.Title)
	fmt.Fprintf(&b, "| | |\n|---|---|\n")
	owner := c.Owner
	if owner == "" {
		owner = "nobody"
	}
	rows := [][2]string{{"Status", strings.ReplaceAll(c.Status, "_", " ")}, {"Severity", c.Severity}, {"Owner", assigneeText(owner)},
		{"Opened", ts(c.CreatedAt) + " by " + c.CreatedBy}, {"Updated", ts(c.UpdatedAt)}}
	if c.Closed() {
		rows = append(rows, [2]string{"Closed", ts(c.ClosedAt) + " by " + c.ClosedBy})
	}
	if len(c.Tags) > 0 {
		rows = append(rows, [2]string{"Tags", strings.Join(c.Tags, ", ")})
	}
	rows = append(rows, [2]string{"Items", fmt.Sprint(len(c.Items))})
	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %s |\n", r[0], esc(r[1]))
	}
	if c.Description != "" {
		fmt.Fprintf(&b, "\n## Description\n\n%s\n", c.Description)
	}
	if c.Resolution != "" {
		fmt.Fprintf(&b, "\n## Resolution\n\n%s\n", c.Resolution)
	}
	fmt.Fprintf(&b, "\n## Items\n\n")
	if len(x.Items) == 0 {
		b.WriteString("No items.\n")
	} else {
		b.WriteString("| Item | Severity | Status | Rule | Entity | Firings | Last seen (UTC) | Assignee |\n|---|---|---|---|---|---|---|---|\n")
		for _, it := range sortedItems(x) {
			l := itemLine(it)
			for i := range l {
				l[i] = esc(l[i])
			}
			fmt.Fprintf(&b, "| %s |\n", strings.Join(l, " | "))
		}
		for _, it := range sortedItems(x) {
			if it.Resolution == "" && len(it.Attack) == 0 && it.Query == "" {
				continue
			}
			fmt.Fprintf(&b, "\n### #%d %s\n\n", it.ID, it.RuleTitle)
			if it.EntityLabel != "" {
				fmt.Fprintf(&b, "Entity: `%s`  \n", it.EntityLabel)
			}
			fmt.Fprintf(&b, "First seen %s, last seen %s, %d firings, %d events.  \n", ts(it.FirstSeen), ts(it.LastSeen), it.Count, it.Events)
			if len(it.Attack) > 0 {
				fmt.Fprintf(&b, "ATT&CK: %s  \n", strings.Join(it.Attack, ", "))
			}
			if it.Resolution != "" {
				fmt.Fprintf(&b, "Resolution: %s  \n", it.Resolution)
			}
			if it.Query != "" {
				fmt.Fprintf(&b, "\n```\n%s\n```\n", it.Query)
			}
		}
	}
	fmt.Fprintf(&b, "\n## Timeline\n\n")
	for _, e := range c.Entries {
		what, text, mono := EntryText(e)
		fmt.Fprintf(&b, "- **%s**, %s", ts(e.At), what)
		if text != "" {
			if mono {
				fmt.Fprintf(&b, "\n\n  ```\n  %s\n  ```\n", strings.ReplaceAll(text, "\n", "\n  "))
			} else {
				fmt.Fprintf(&b, ":\n\n  %s\n", strings.ReplaceAll(text, "\n", "\n  "))
			}
		} else {
			b.WriteString("\n")
		}
	}
	fmt.Fprintf(&b, "\n---\nExported from Logline on %s by %s, %s.\n", x.Host, x.By, ts(x.At))
	return []byte(b.String())
}

// PDF is the case as a PDF document, laid out as the Markdown is.
func PDF(x Export) []byte {
	c := x.Case
	d := render.NewDoc(fmt.Sprintf("C-%d %s  ·  exported from Logline on %s by %s, %s", c.ID, c.Title, x.Host, x.By, ts(x.At)))
	d.Title(fmt.Sprintf("C-%d: %s", c.ID, c.Title), fmt.Sprintf("%s severity, %s, %d items", c.Severity, strings.ReplaceAll(c.Status, "_", " "), len(c.Items)))
	owner := c.Owner
	if owner == "" {
		owner = "nobody"
	}
	rows := [][2]string{{"Owner", assigneeText(owner)}, {"Opened", ts(c.CreatedAt) + " by " + c.CreatedBy}, {"Updated", ts(c.UpdatedAt)}}
	if c.Closed() {
		rows = append(rows, [2]string{"Closed", ts(c.ClosedAt) + " by " + c.ClosedBy})
	}
	if len(c.Tags) > 0 {
		rows = append(rows, [2]string{"Tags", strings.Join(c.Tags, ", ")})
	}
	d.Fields(rows)
	if c.Description != "" {
		d.Heading("Description")
		d.Para(c.Description, 10, "", render.Sans)
	}
	if c.Resolution != "" {
		d.Heading("Resolution")
		d.Para(c.Resolution, 10, "", render.Sans)
	}
	d.Heading("Items")
	if len(x.Items) == 0 {
		d.Para("No items.", 10, "#5f6873", render.Sans)
	} else {
		var tr [][]string
		for _, it := range sortedItems(x) {
			tr = append(tr, itemLine(it))
		}
		d.Table([]string{"Item", "Severity", "Status", "Rule", "Entity", "Fired", "Last (UTC)", "Assignee"}, []float64{0.55, 0.85, 1.2, 2.3, 2.3, 0.6, 1.1, 1.2}, tr)
	}
	d.Heading("Timeline")
	for _, e := range c.Entries {
		what, text, mono := EntryText(e)
		d.Entry(ts(e.At), what, text, mono)
	}
	return d.Bytes()
}
