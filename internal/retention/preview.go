// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package retention

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// The preview (`logline retention preview`, the Retention page under
// Settings) says what a policy removes: for each rule, each index with a
// retention of its own and the default, how many of the events in the
// table it decides, how many of them are past it now (ClickHouse removes
// them at its next merge of their part) and how many pass it within the
// next day. It reads the events table and changes nothing, so a policy
// can be previewed before it is saved.

// PreviewEntry is one rule, index or the default.
type PreviewEntry struct {
	Kind     string `json:"kind"` // rule, index, default
	Describe string `json:"describe"`
	Index    string `json:"index,omitempty"`
	// Rule is the rule's place in the list, from 0, for a rule.
	Rule int `json:"rule"`
	// Days is how long the table keeps these events (an exported
	// index's retention plus the export margin); 0 is forever.
	Days    int    `json:"days"`
	Events  int64  `json:"events"`   // in the table, decided by this entry
	Due     int64  `json:"due"`      // past their days now
	NextDay int64  `json:"next_day"` // reaching them within a day
	Oldest  string `json:"oldest,omitempty"`
}

// Preview is the whole answer.
type Preview struct {
	Entries []PreviewEntry `json:"entries"`
	Events  int64          `json:"events"`
	Due     int64          `json:"due"`
	NextDay int64          `json:"next_day"`
	// WholeDays says the table drops a day only once all of it has
	// expired (ttl_only_drop_parts): the first events of a day may stay
	// up to a day past the numbers.
	WholeDays bool      `json:"whole_days"`
	At        time.Time `json:"at"`
}

// previewEntries are the policy's deciders in the order an event meets
// them, each with its SQL condition ("" for the default).
func (p Policy) previewEntries() ([]PreviewEntry, []string) {
	var out []PreviewEntry
	var conds []string
	for i, r := range p.Rules {
		out = append(out, PreviewEntry{Kind: "rule", Describe: r.Describe(), Index: r.Index, Rule: i, Days: r.Days})
		conds = append(conds, r.cond())
	}
	named := map[string]int{}
	for name, days := range p.Indexes {
		named[name] = p.keptDays(name, days)
	}
	for _, name := range p.Export {
		if _, ok := named[name]; !ok {
			named[name] = p.keptDays(name, p.DefaultDays)
		}
	}
	names := make([]string, 0, len(named))
	for n := range named {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, PreviewEntry{Kind: "index", Describe: n, Index: n, Days: named[n]})
		conds = append(conds, "`index` = "+quote(n))
	}
	out = append(out, PreviewEntry{Kind: "default", Describe: "every other index", Days: p.DefaultDays})
	return out, conds
}

// previewSQL is the one query the preview runs over table in db.
func (p Policy) previewSQL(db, table string) (string, []PreviewEntry) {
	entries, conds := p.previewEntries()
	who, days := "0", fmt.Sprint(entries[len(entries)-1].Days)
	if len(conds) > 0 {
		var w, d []string
		for i, c := range conds {
			w = append(w, c, fmt.Sprint(i))
			d = append(d, c, fmt.Sprint(entries[i].Days))
		}
		who = fmt.Sprintf("multiIf(%s, %d)", strings.Join(w, ", "), len(entries)-1)
		days = fmt.Sprintf("multiIf(%s, %s)", strings.Join(d, ", "), days)
	}
	sql := fmt.Sprintf(`SELECT who, count(), countIf(d > 0 AND addDays(t, d) <= now()), countIf(d > 0 AND addDays(t, d) > now() AND addDays(t, d) <= now() + INTERVAL 1 DAY), toString(min(t))
FROM (SELECT toUInt32(%s) AS who, toUInt32(%s) AS d, toDateTime(_time) AS t FROM %s.%s)
GROUP BY who ORDER BY who`, who, days, quoteIdent(db), quoteIdent(table))
	return sql, entries
}

func quoteIdent(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }

// RunPreview reads table (events, or the cluster's distributed table)
// in db for the policy p.
func RunPreview(ctx context.Context, client *ch.Client, db, table string, p Policy) (Preview, error) {
	p = p.Normalized()
	if err := p.Validate(); err != nil {
		return Preview{}, err
	}
	if table == "" {
		table = "events"
	}
	sql, entries := p.previewSQL(db, table)
	res, err := client.Query(ctx, sql)
	if err != nil {
		return Preview{}, err
	}
	out := Preview{Entries: entries, WholeDays: p.DropsWholeParts(), At: time.Now().UTC()}
	for _, row := range res.Rows {
		if len(row) < 5 {
			continue
		}
		i := int(toInt(row[0]))
		if i < 0 || i >= len(entries) {
			continue
		}
		e := &out.Entries[i]
		e.Events, e.Due, e.NextDay = toInt(row[1]), toInt(row[2]), toInt(row[3])
		if s, ok := row[4].(string); ok && e.Events > 0 {
			e.Oldest = s
		}
		out.Events += e.Events
		out.Due += e.Due
		out.NextDay += e.NextDay
	}
	return out, nil
}

// Print writes the preview as `logline retention preview` shows it.
func (pv Preview) Print(w io.Writer) {
	fmt.Fprintf(w, "%-44s %-10s %12s %12s %12s  %s\n", "", "keeps", "events", "past it", "within a day", "oldest")
	for _, e := range pv.Entries {
		if e.Kind == "default" && e.Events == 0 && pv.Events > 0 {
			continue
		}
		name := e.Describe
		switch e.Kind {
		case "rule":
			name = fmt.Sprintf("rule %d: %s", e.Rule+1, e.Describe)
		case "index":
			name = "index " + e.Describe
		}
		fmt.Fprintf(w, "%-44s %-10s %12d %12d %12d  %s\n", name, keepsText(e.Days), e.Events, e.Due, e.NextDay, dashIfEmpty(e.Oldest))
	}
	fmt.Fprintln(w)
	switch {
	case pv.Due == 0 && pv.NextDay == 0:
		fmt.Fprintln(w, "Nothing in the table is past its retention, and nothing reaches it within a day.")
	default:
		fmt.Fprintf(w, "%d events are past their retention and leave at ClickHouse's next merge of their part; %d more reach it within a day.\n", pv.Due, pv.NextDay)
	}
	if pv.WholeDays {
		fmt.Fprintln(w, "The table drops a day once all of it has expired, so the first events of a day may stay up to a day longer.")
	}
}

func keepsText(days int) string {
	if days == 0 {
		return "forever"
	}
	return fmt.Sprintf("%d days", days)
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
