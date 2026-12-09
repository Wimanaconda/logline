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

// Firing is one run of a rule whose condition held: what the inbox is
// fed. A saved alert or a Sigma detection sends one from the scheduler
// whether its actions ran or the throttle held them (D332-3); later
// sources (threat intelligence, baselines) send theirs the same way.
type Firing struct {
	Source    string
	Rule      string
	RuleTitle string
	Detection string
	Attack    []string
	Severity  string
	Message   string
	At        time.Time
	// Via is how the run started: schedule, catchup or manual.
	Via      string
	Query    string
	Earliest string
	Latest   string
	Health   string
	Host     string
	Link     string
	// Indexes is the index list the search ran with; the sample rows
	// are shown to readers whose indexes cover it. Nil for a health
	// check, which reads no index.
	Indexes []string
	Columns []string
	Rows    []map[string]any
	// Count is the run's result count, for a firing without rows.
	Count int
	// GroupBy names the fields repeats group by; nil is the defaults
	// (DefaultGroupBy), an empty list the rule as a whole.
	GroupBy []string
	// MaxOpen is the ceiling on open items; past it a new entity goes to
	// the rule's overflow item. 0 is no ceiling.
	MaxOpen int
	// MessageField names a row field that says the row in words (a
	// correlation rule's group, count and window); an item's message is
	// then its entity and its first row's words rather than the run's.
	MessageField string
}

// The CIM fields an item groups by when its rule names none: who the
// rows are about, then where (D332-2). The first of each list that the
// rows carry is taken.
var (
	WhoFields   = []string{"user", "src_user", "dest_user", "user_name", "account"}
	WhereFields = []string{"src_ip", "src", "dest_ip", "dest", "dest_host", "host", "dvc"}
)

// DefaultGroupBy picks the grouping fields for rows that carry columns:
// the first "who" field present and the first "where" field present.
func DefaultGroupBy(columns []string, rows []map[string]any) []string {
	has := map[string]bool{}
	for _, c := range columns {
		has[c] = true
	}
	for i, r := range rows {
		if i >= 200 {
			break
		}
		for k, v := range r {
			if v != nil && fmt.Sprint(v) != "" {
				has[k] = true
			}
		}
	}
	var out []string
	for _, list := range [][]string{WhoFields, WhereFields} {
		for _, f := range list {
			if has[f] {
				out = append(out, f)
				break
			}
		}
	}
	return out
}

// group is one entity's share of a firing.
type group struct {
	entity map[string]string
	label  string
	key    string
	rows   []map[string]any
}

// groupRows splits rows by fields' values, in the order the entities
// first appear. A row without one of the fields groups under its empty
// value; with no fields, or no rows, the firing is one group.
func groupRows(rule string, rows []map[string]any, fields []string) []group {
	if len(fields) == 0 || len(rows) == 0 {
		return []group{{key: rule, rows: rows}}
	}
	var out []group
	at := map[string]int{}
	for _, row := range rows {
		ent := map[string]string{}
		var parts []string
		for _, f := range fields {
			v := ""
			if x, ok := row[f]; ok && x != nil {
				v = fmt.Sprint(x)
			}
			if v == "" {
				continue
			}
			ent[f] = v
			parts = append(parts, f+"="+quoteLabel(v))
		}
		b, _ := json.Marshal(ent) // cannot fail: strings; map keys sort
		key := rule + " " + string(b)
		if len(ent) == 0 {
			key = rule
		}
		i, ok := at[key]
		if !ok {
			i = len(out)
			at[key] = i
			g := group{entity: ent, label: strings.Join(parts, " "), key: key}
			if len(ent) == 0 {
				g.entity = nil
			}
			out = append(out, g)
		}
		out[i].rows = append(out[i].rows, row)
	}
	return out
}

func quoteLabel(v string) string {
	if strings.ContainsAny(v, " \"=") {
		b, _ := json.Marshal(v) // cannot fail: a string
		return string(b)
	}
	return v
}

// keepRow is a row as an item keeps it: each value cut to
// MaxValueBytes.
func keepRow(r map[string]any) map[string]any {
	out := make(map[string]any, len(r))
	for k, v := range r {
		if s, ok := v.(string); ok && len(s) > MaxValueBytes {
			v = s[:MaxValueBytes] + "…"
		}
		out[k] = v
	}
	return out
}

// Recorded says what a firing did: the items it opened and the ones it
// added to, and each of them as the actions link to it.
type Recorded struct {
	Created []int64        `json:"created,omitempty"`
	Updated []int64        `json:"updated,omitempty"`
	Items   []RecordedItem `json:"items,omitempty"`
}

// RecordedItem is one item a firing went to.
type RecordedItem struct {
	ID          int64             `json:"id"`
	Entity      map[string]string `json:"entity,omitempty"`
	EntityLabel string            `json:"entity_label,omitempty"`
	Case        int64             `json:"case,omitempty"`
	New         bool              `json:"new,omitempty"`
}

// Record files a firing: each entity's rows go to the open item of the
// rule and that entity, or to a new one. A closed item of the same
// entity is not reopened; the new item names it as the one it follows.
func (s *Store) Record(f Firing) (Recorded, error) {
	s.recordMu.Lock()
	defer s.recordMu.Unlock()
	if f.At.IsZero() {
		f.At = s.now()
	}
	f.At = f.At.UTC().Truncate(time.Millisecond)
	if f.Source == "" {
		f.Source = SourceAlert
	}
	if SeverityRank(f.Severity) < 0 {
		f.Severity = "medium"
	}
	fields := f.GroupBy
	if fields == nil {
		fields = DefaultGroupBy(f.Columns, f.Rows)
	}
	if len(fields) > MaxEntityFields {
		fields = fields[:MaxEntityFields]
	}
	groups := groupRows(f.Rule, f.Rows, fields)
	all, err := s.Items()
	if err != nil {
		return Recorded{}, err
	}
	open := map[string]Item{}
	lastClosed := map[string]int64{}
	openCount := 0
	for _, it := range all {
		if it.Open() {
			openCount++
			if _, ok := open[it.Key]; !ok {
				open[it.Key] = it
			}
		} else if it.ID > lastClosed[it.Key] {
			lastClosed[it.Key] = it.ID
		}
	}
	// Past the limits, the rest of the entities go to the rule's
	// overflow item, so a firing over thousands of hosts is one more
	// item, not thousands.
	var overflow *group
	var keep []group
	for _, g := range groups {
		_, exists := open[g.key]
		full := len(keep) >= MaxGroupsPerRun || (!exists && f.MaxOpen > 0 && openCount >= f.MaxOpen)
		if g.entity != nil && full {
			if overflow == nil {
				overflow = &group{key: f.Rule + " *", label: "other entities"}
			}
			overflow.rows = append(overflow.rows, g.rows...)
			continue
		}
		if !exists {
			openCount++
		}
		keep = append(keep, g)
	}
	if overflow != nil {
		keep = append(keep, *overflow)
	}
	var rec Recorded
	for _, g := range keep {
		count := len(g.rows)
		if len(f.Rows) == 0 {
			count = f.Count
		}
		if prev, ok := open[g.key]; ok {
			if it, err := s.update(prev.ID, func(it *Item) error {
				if !it.Open() {
					return errReopen // closed meanwhile: a new item, below
				}
				addFiring(it, f, g, count)
				return nil
			}); err == nil {
				rec.Updated = append(rec.Updated, prev.ID)
				rec.Items = append(rec.Items, RecordedItem{ID: it.ID, Entity: it.Entity, EntityLabel: it.EntityLabel, Case: it.Case})
				continue
			} else if !errors.Is(err, errReopen) {
				return rec, err
			}
			lastClosed[g.key] = prev.ID
		}
		id, err := s.next("item")
		if err != nil {
			return rec, err
		}
		it := Item{ID: id, Key: g.key, Source: f.Source, Rule: f.Rule, Status: StatusNew, Entity: g.entity, EntityLabel: g.label,
			GroupBy: fields, Overflow: g.key == f.Rule+" *", FirstSeen: f.At, CreatedAt: f.At, Previous: lastClosed[g.key]}
		addFiring(&it, f, g, count)
		it.UpdatedAt = f.At
		act := Activity{At: f.At, Kind: "created", Text: fmt.Sprintf("%d %s", count, map[bool]string{true: "row", false: "rows"}[count == 1])}
		if len(f.Rows) == 0 && f.Message != "" {
			act.Text = f.Message
		}
		it.Activity = []Activity{act}
		if it.Previous > 0 {
			it.Activity = append(it.Activity, Activity{At: f.At, Kind: "recurred", Text: fmt.Sprintf("#%d", it.Previous)})
		}
		if err := s.writeItem(it, state.Absent); err != nil {
			return rec, err
		}
		rec.Created = append(rec.Created, id)
		rec.Items = append(rec.Items, RecordedItem{ID: id, Entity: it.Entity, EntityLabel: it.EntityLabel, New: true})
	}
	return rec, nil
}

var errReopen = errors.New("closed meanwhile")

// addFiring adds one firing's share to an item.
func addFiring(it *Item, f Firing, g group, count int) {
	it.RuleTitle, it.Detection, it.Attack = f.RuleTitle, f.Detection, slices.Clone(f.Attack)
	// A rule's severity raised since the item opened raises the item; a
	// person's choice is not lowered by a firing.
	if SeverityRank(f.Severity) > SeverityRank(it.Severity) {
		it.Severity = f.Severity
	}
	it.LastSeen, it.Message, it.LastVia = f.At, f.Message, f.Via
	if f.MessageField != "" && len(g.rows) > 0 {
		if s, ok := g.rows[0][f.MessageField].(string); ok && s != "" {
			it.Message = s
			if g.label != "" {
				it.Message = g.label + ": " + s
			}
		}
	}
	it.Count++
	it.Events += count
	it.Hits = append(it.Hits, Hit{At: f.At, Count: count, Via: f.Via})
	it.Query, it.Earliest, it.Latest, it.Health, it.Host, it.Link = f.Query, f.Earliest, f.Latest, f.Health, f.Host, f.Link
	it.Indexes = slices.Clone(f.Indexes)
	if ix := rowIndexes(g.rows); ix != nil && f.Indexes != nil {
		it.Indexes = ix
	}
	if len(g.rows) > 0 {
		cols := slices.Clone(it.Columns)
		for _, c := range f.Columns {
			if !slices.Contains(cols, c) {
				cols = append(cols, c)
			}
		}
		if len(cols) > 100 {
			cols = cols[:100]
		}
		it.Columns = cols
		fresh := make([]Row, 0, min(len(g.rows), MaxRows))
		for _, r := range g.rows {
			if len(fresh) >= MaxRows {
				break
			}
			fresh = append(fresh, Row{At: f.At, Fields: keepRow(r)})
		}
		it.Rows = append(fresh, it.Rows...)
	}
	trimItem(it)
}

// rowIndexes are the indexes raw events came from, when every row says
// (D332-4): a reader who may search those reads the item's rows, rather
// than only one whose access covers all the rule's owner had. Nil when
// a row does not say, as an aggregation's rows do not.
func rowIndexes(rows []map[string]any) []string {
	if len(rows) == 0 {
		return nil
	}
	var out []string
	for _, r := range rows {
		v, ok := r["index"]
		if !ok || v == nil {
			return nil
		}
		s := fmt.Sprint(v)
		if s == "" || strings.ContainsAny(s, "*?") {
			return nil
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// ---- the entity summary ------------------------------------------------------

// SummaryFields are the fields an item's entity summary counts, in the
// order it shows them.
var SummaryFields = []string{"user", "src_user", "dest_user", "src_ip", "src", "dest_ip", "dest", "dest_port", "host", "dvc", "process", "process_name",
	"Image", "parent_process", "ParentImage", "CommandLine", "command", "url", "action", "status", "signature", "file_name", "sourcetype", "index"}

// ValueCount is a value and how many sample rows carry it.
type ValueCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// FieldSummary is one field of the entity summary.
type FieldSummary struct {
	Field    string       `json:"field"`
	Distinct int          `json:"distinct"`
	Top      []ValueCount `json:"top"`
}

// EntitySummary counts the values of the summary fields over an item's
// sample rows: the five commonest of each, and how many there are.
func EntitySummary(rows []Row) []FieldSummary {
	counts := map[string]map[string]int{}
	for _, r := range rows {
		for _, f := range SummaryFields {
			v, ok := r.Fields[f]
			if !ok || v == nil {
				continue
			}
			s := fmt.Sprint(v)
			if s == "" {
				continue
			}
			if counts[f] == nil {
				counts[f] = map[string]int{}
			}
			counts[f][s]++
		}
	}
	var out []FieldSummary
	for _, f := range SummaryFields {
		m := counts[f]
		if len(m) == 0 {
			continue
		}
		fs := FieldSummary{Field: f, Distinct: len(m)}
		for v, n := range m {
			fs.Top = append(fs.Top, ValueCount{Value: clip(v, 300), Count: n})
		}
		sort.Slice(fs.Top, func(i, j int) bool {
			if fs.Top[i].Count != fs.Top[j].Count {
				return fs.Top[i].Count > fs.Top[j].Count
			}
			return fs.Top[i].Value < fs.Top[j].Value
		})
		if len(fs.Top) > 5 {
			fs.Top = fs.Top[:5]
		}
		out = append(out, fs)
	}
	return out
}
