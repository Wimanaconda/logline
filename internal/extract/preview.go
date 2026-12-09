// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/spl"
)

// The preview runs an extraction over sample events the way a search
// applies it (D335-5): its regexes in order, each giving its groups where
// it matches (an optional group that took no part gives the empty value,
// as ClickHouse's extractGroups does) and leaving a field alone where it
// does not; then its calculated fields through the eval engine, the
// in-process mirror of the SQL. Where a value sits in the event is kept,
// so the page can mark it.

// Value is a field's value in one event, with where it sits (byte
// offsets; Start -1 when the value is not a span of the event).
type Value struct {
	Value string `json:"value"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

// Compiled is an extraction ready to run over events.
type Compiled struct {
	X       Extraction
	regexes []*regexp.Regexp
	calc    []spl.Assign
	env     *exec.Env
}

// Prepare checks and compiles an extraction for the preview; it needs no
// name or id.
func Prepare(x Extraction) (*Compiled, error) {
	if x.Sourcetype == "" {
		x.Sourcetype = "preview"
	}
	x.ID, x.Name = "", ""
	if err := x.Validate(); err != nil {
		return nil, err
	}
	c := &Compiled{X: x, env: &exec.Env{Now: time.Now(), Loc: time.UTC}}
	st := x.SearchTime()
	for _, re := range st.Extract {
		r, err := Compile(re)
		if err != nil {
			return nil, err
		}
		c.regexes = append(c.regexes, r)
	}
	own := map[string]bool{}
	for _, f := range x.Fields {
		own[f.Name] = true
	}
	names := make([]string, 0, len(st.Calculated))
	for n := range st.Calculated {
		if own[n] {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		a, err := ingest.ParseCalculated(n, st.Calculated[n])
		if err != nil {
			return nil, err
		}
		c.calc = append(c.calc, a)
	}
	return c, nil
}

// Apply runs the compiled extraction over one event: its fields (the CIM
// names left out) with their values and places.
func (c *Compiled) Apply(raw string) map[string]Value {
	out := map[string]Value{}
	for _, re := range c.regexes {
		m := re.FindStringSubmatchIndex(raw)
		if m == nil {
			continue
		}
		for i, n := range re.SubexpNames() {
			if i == 0 || n == "" {
				continue
			}
			s, e := m[2*i], m[2*i+1]
			if s < 0 {
				out[n] = Value{Start: -1, End: -1}
				continue
			}
			out[n] = Value{Value: raw[s:e], Start: s, End: e}
		}
	}
	if len(c.calc) == 0 {
		return out
	}
	row := exec.Row{"_raw": raw}
	for n, v := range out {
		row[n] = v.Value
	}
	for _, a := range c.calc {
		v, err := c.env.Eval(a.Expr, row)
		if err != nil || v == nil {
			delete(row, a.Field)
			delete(out, a.Field)
			continue
		}
		s, _ := exec.ToString(v) // cannot fail: v is not nil here
		row[a.Field] = s
		old, had := out[a.Field]
		switch {
		case had && old.Start >= 0 && s != "" && strings.Contains(old.Value, s):
			k := strings.Index(old.Value, s)
			out[a.Field] = Value{Value: s, Start: old.Start + k, End: old.Start + k + len(s)}
		case had && old.Value == s:
		default:
			st, en := locate(raw, c.pathOf(a.Field), s)
			out[a.Field] = Value{Value: s, Start: st, End: en}
		}
	}
	return out
}

func (c *Compiled) pathOf(field string) string {
	for _, f := range c.X.Fields {
		if f.Name == field {
			return f.Path
		}
	}
	return ""
}

// locate finds a JSON value in the event: after its last key's name
// when there is one.
func locate(raw, path, value string) (int, int) {
	if value == "" {
		return -1, -1
	}
	from := 0
	if path != "" {
		key := path
		if i := strings.LastIndexByte(key, '.'); i >= 0 {
			key = key[i+1:]
		}
		if i := strings.IndexByte(key, '['); i >= 0 {
			key = key[:i]
		}
		if k := strings.Index(raw, `"`+key+`"`); k >= 0 {
			from = k + len(key) + 2
		}
	}
	if k := strings.Index(raw[from:], value); k >= 0 {
		return from + k, from + k + len(value)
	}
	return -1, -1
}

// ---- the preview -------------------------------------------------------------------

// Labels are what the person said about the samples while building the
// extraction: examples, values that are wrong, events that must not
// match.
type Labels struct {
	Fields    []FieldExamples `json:"fields,omitempty"`
	Negatives []int           `json:"negatives,omitempty"`
}

// Hit is a field's value in an event of the preview. Status is ok, wrong
// (a value marked wrong, or not the example's), or expected (an example
// the extraction misses: Value is the example's).
type Hit struct {
	Field  string `json:"field"`
	Value  string `json:"value"`
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Status string `json:"status"`
}

// EventResult is one sample's outcome: match (every field), partial,
// miss, wrong (a label disagrees), excluded (a "should not match" event
// left alone) or unwanted (one it matches).
type EventResult struct {
	Status string `json:"status"`
	Hits   []Hit  `json:"hits"`
}

// ValueCount is a value and how many samples have it.
type ValueCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// FieldStat is one field across the samples.
type FieldStat struct {
	Name     string       `json:"name"`
	CIM      string       `json:"cim,omitempty"`
	Matched  int          `json:"matched"`
	Empty    int          `json:"empty"`
	Rate     float64      `json:"rate"`
	Distinct int          `json:"distinct"`
	Top      []ValueCount `json:"top"`
	Numeric  bool         `json:"numeric,omitempty"`
	Suggest  []Suggestion `json:"suggest,omitempty"`
}

// PreviewResult is the whole preview.
type PreviewResult struct {
	Events  []EventResult `json:"events"`
	Fields  []FieldStat   `json:"fields"`
	Matched int           `json:"matched"`
	Total   int           `json:"total"`
	// Counts by event status.
	Counts map[string]int `json:"counts"`
	// SearchTime is what the extraction adds to its sourcetype's
	// search-time half, as a sourcetype file would hold it.
	SearchTime *ingest.SearchTime `json:"search_time"`
	Explain    []Explanation      `json:"explain"`
	Cost       Cost               `json:"cost"`
}

// Preview runs x over the samples, marks what the labels say, counts
// per field and estimates the cost over eventsPerDay.
func Preview(x Extraction, samples []string, labels *Labels, eventsPerDay float64) (*PreviewResult, error) {
	if len(samples) > MaxSamples {
		return nil, fmt.Errorf("at most %d sample events", MaxSamples)
	}
	c, err := Prepare(x)
	if err != nil {
		return nil, err
	}
	res := &PreviewResult{Total: len(samples), Counts: map[string]int{}, SearchTime: c.X.SearchTime()}
	for _, re := range res.SearchTime.Extract {
		res.Explain = append(res.Explain, Explain(re))
	}
	neg := map[int]bool{}
	examples := map[int]map[string]Example{}
	wrongs := map[int]map[string][]string{}
	if labels != nil {
		for _, n := range labels.Negatives {
			neg[n] = true
		}
		for _, f := range labels.Fields {
			for _, e := range f.Examples {
				if e.Event < 0 || e.Event >= len(samples) || e.Start < 0 || e.End > len(samples[e.Event]) || e.Start > e.End {
					continue
				}
				if examples[e.Event] == nil {
					examples[e.Event] = map[string]Example{}
				}
				examples[e.Event][f.Name] = e
			}
			for _, e := range f.Wrong {
				if e.Event < 0 || e.Event >= len(samples) || e.Start < 0 || e.End > len(samples[e.Event]) || e.Start > e.End {
					continue
				}
				if wrongs[e.Event] == nil {
					wrongs[e.Event] = map[string][]string{}
				}
				wrongs[e.Event][f.Name] = append(wrongs[e.Event][f.Name], samples[e.Event][e.Start:e.End])
			}
		}
	}
	values := make([]map[string]string, len(c.X.Fields))
	for i := range values {
		values[i] = map[string]string{}
	}
	stats := make([]FieldStat, len(c.X.Fields))
	counts := make([]map[string]int, len(c.X.Fields))
	for i, f := range c.X.Fields {
		stats[i] = FieldStat{Name: f.Name, CIM: f.CIM, Numeric: true}
		counts[i] = map[string]int{}
	}
	for ev, raw := range samples {
		got := c.Apply(raw)
		er := EventResult{}
		have, wrong := 0, false
		for i, f := range c.X.Fields {
			v, ok := got[f.Name]
			ex, labeled := examples[ev][f.Name]
			switch {
			case ok:
				have++
				h := Hit{Field: f.Name, Value: v.Value, Start: v.Start, End: v.End, Status: "ok"}
				if labeled && (v.Start != ex.Start || v.End != ex.End) && v.Value != raw[ex.Start:ex.End] {
					h.Status = "wrong"
					wrong = true
				}
				for _, w := range wrongs[ev][f.Name] {
					if w == v.Value {
						h.Status = "wrong"
						wrong = true
					}
				}
				er.Hits = append(er.Hits, h)
				if h.Status == "wrong" && labeled {
					er.Hits = append(er.Hits, Hit{Field: f.Name, Value: raw[ex.Start:ex.End], Start: ex.Start, End: ex.End, Status: "expected"})
				}
				stats[i].Matched++
				if v.Value == "" {
					stats[i].Empty++
				} else {
					counts[i][v.Value]++
					if _, err := strconv.ParseFloat(v.Value, 64); err != nil {
						stats[i].Numeric = false
					}
				}
			case labeled:
				wrong = true
				er.Hits = append(er.Hits, Hit{Field: f.Name, Value: raw[ex.Start:ex.End], Start: ex.Start, End: ex.End, Status: "expected"})
			}
		}
		sort.SliceStable(er.Hits, func(a, b int) bool { return er.Hits[a].Start < er.Hits[b].Start })
		switch {
		case neg[ev] && have > 0:
			er.Status = "unwanted"
		case neg[ev]:
			er.Status = "excluded"
		case wrong:
			er.Status = "wrong"
		case have == len(c.X.Fields):
			er.Status = "match"
		case have > 0:
			er.Status = "partial"
		default:
			er.Status = "miss"
		}
		if have > 0 {
			res.Matched++
		}
		res.Counts[er.Status]++
		if er.Hits == nil {
			er.Hits = []Hit{}
		}
		res.Events = append(res.Events, er)
	}
	for i := range stats {
		st := &stats[i]
		if len(samples) > 0 {
			st.Rate = float64(st.Matched) / float64(len(samples))
		}
		st.Distinct = len(counts[i])
		if st.Matched-st.Empty == 0 {
			st.Numeric = false
		}
		vs := make([]ValueCount, 0, len(counts[i]))
		var sample []string
		for v, n := range counts[i] {
			vs = append(vs, ValueCount{v, n})
		}
		sort.Slice(vs, func(a, b int) bool {
			if vs[a].Count != vs[b].Count {
				return vs[a].Count > vs[b].Count
			}
			return vs[a].Value < vs[b].Value
		})
		for _, v := range vs {
			if len(sample) < 50 {
				sample = append(sample, v.Value)
			}
		}
		if len(vs) > 10 {
			vs = vs[:10]
		}
		st.Top = vs
		if st.CIM == "" {
			st.Suggest = SuggestCIM(st.Name, sample)
		}
	}
	res.Fields = stats
	res.Cost = EstimateCost(c, samples, eventsPerDay)
	return res, nil
}
