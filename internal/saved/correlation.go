// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package saved

import (
	"fmt"
	"maps"
	"math"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- correlation rules ----------------------------------------------------------

// The fields a correlation rule's rows carry besides its group and its
// count (docs/DETECTIONS.md, "Correlation rules"): the window's start
// and end, its length, the row in words and, with the public URL set,
// a link to the events that made it.
const (
	CorrWindowStart = "window_start"
	CorrWindowEnd   = "window_end"
	CorrWindow      = "window"
	CorrSummary     = "correlation"
	CorrEventsLink  = "events_link"
)

// correlationRows makes a correlation rule's rows say what they are:
// the window's ends as times, the window, the row in words ("14 events
// within 5m, 10:02:11 to 10:06:40 UTC") and the link to its events.
func (s *Scheduler) correlationRows(sv Search, res Result) Result {
	c := sv.Correlation
	if c == nil || len(res.Rows) == 0 {
		return res
	}
	base := strings.TrimRight(s.o.BaseURL(), "/")
	rows := make([]map[string]any, len(res.Rows))
	for i, row := range res.Rows {
		out := maps.Clone(row)
		start, okStart := epoch(row[CorrWindowStart])
		end, okEnd := epoch(row[CorrWindowEnd])
		if okStart {
			out[CorrWindowStart] = start.Format(time.RFC3339)
		}
		if okEnd {
			out[CorrWindowEnd] = end.Format(time.RFC3339)
		}
		out[CorrWindow] = c.Timespan
		out[CorrSummary] = correlationSummary(c, row[c.Metric], start, end, okStart && okEnd)
		if base != "" && okStart && okEnd {
			q := url.Values{}
			q.Set("q", CorrelationEvents(c, row))
			q.Set("earliest", start.Format(time.RFC3339))
			// The window's last event is in: a second past it.
			q.Set("latest", end.Add(time.Second).Truncate(time.Second).Format(time.RFC3339))
			out[CorrEventsLink] = base + "/#" + q.Encode()
		}
		rows[i] = out
	}
	cols := slices.Clone(res.Columns)
	for _, f := range []string{CorrWindow, CorrSummary, CorrEventsLink} {
		if !slices.Contains(cols, f) && (f != CorrEventsLink || base != "") {
			cols = append(cols, f)
		}
	}
	res.Rows, res.Columns = rows, cols
	return res
}

// CorrelationEvents is the search for a row's events: the events
// search narrowed to the row's group.
func CorrelationEvents(c *Correlation, row map[string]any) string {
	q := c.Events
	var parts []string
	for _, f := range c.GroupBy {
		v, ok := row[f]
		if !ok || v == nil {
			continue
		}
		parts = append(parts, f+"="+spl.QuoteValue(fmt.Sprint(v)))
	}
	if len(parts) > 0 {
		q += " | search " + strings.Join(parts, " ")
	}
	return q
}

// correlationSummary is a row in words.
func correlationSummary(c *Correlation, metric any, start, end time.Time, times bool) string {
	n := fmt.Sprint(metric)
	what := n + " matching events"
	switch c.Type {
	case "value_count":
		what = n + " distinct values"
	case "temporal":
		what = n + " of the rules"
	}
	if n == "1" && c.Type == "event_count" {
		what = "1 matching event"
	}
	text := what + " within " + c.Timespan
	if times {
		text += ", " + start.Format("2006-01-02 15:04:05") + " to " + end.Format("15:04:05") + " UTC"
	}
	return text
}

// epoch reads a time in epoch seconds, as a search returns it.
func epoch(v any) (time.Time, bool) {
	var f float64
	switch x := v.(type) {
	case float64:
		f = x
	case int64:
		f = float64(x)
	case int:
		f = float64(x)
	case string:
		var err error
		if f, err = strconv.ParseFloat(x, 64); err != nil {
			return time.Time{}, false
		}
	default:
		return time.Time{}, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return time.Time{}, false
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(math.Round(frac*1000))*int64(time.Millisecond)).UTC(), true
}

// correlationMessage is a correlation run in words: the group and its
// count for one row, the number of groups for more.
func correlationMessage(sv Search, res Result) string {
	c := sv.Correlation
	if len(res.Rows) == 0 {
		return "no group crossed the threshold"
	}
	first := res.Rows[0]
	text := groupLabel(c.GroupBy, first)
	if s, ok := first[CorrSummary].(string); ok {
		if text != "" {
			text += ": "
		}
		text += s
	}
	if len(res.Rows) == 1 {
		return text
	}
	return fmt.Sprintf("%d groups crossed the threshold; %s, ...", len(res.Rows), text)
}

// groupLabel is a row's group as field=value text.
func groupLabel(fields []string, row map[string]any) string {
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		if v, ok := row[f]; ok && v != nil {
			parts = append(parts, f+"="+fmt.Sprint(v))
		}
	}
	return strings.Join(parts, " ")
}

// ---- suppression: what the throttle held -----------------------------------------

// Held is what the throttle held for an alert, or for one combination
// of its throttle fields, since it last acted: the matching rows, the
// runs they came in and when the first of them came. The next firing
// carries it, so a suppressed match is counted rather than lost.
type Held struct {
	Matches int       `json:"matches"`
	Runs    int       `json:"runs"`
	Since   time.Time `json:"since"`
}

// MaxHeldAge is how long a count of held matches waits for the next
// firing of its group; one older is dropped.
const MaxHeldAge = 7 * 24 * time.Hour

// wholeKey is the key of an alert's held matches when it is not
// throttled per field value.
const wholeKey = ""

// addHeld counts rows the throttle held for key.
func (s *Scheduler) addHeld(id, key string, rows int, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	st := s.states[id]
	if st == nil {
		st = &State{}
		s.states[id] = st
	}
	if st.Held == nil {
		st.Held = map[string]Held{}
	}
	h := st.Held[key]
	if h.Since.IsZero() {
		h.Since = now.UTC().Truncate(time.Millisecond)
	}
	h.Matches += rows
	h.Runs++
	st.Held[key] = h
	pruneHeld(st.Held, now)
}

// takeHeld is what was held for key, which a firing now reports and
// the count starts over; nil when nothing was.
func (s *Scheduler) takeHeld(id, key string) *Held {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	st := s.states[id]
	if st == nil || st.Held == nil {
		return nil
	}
	h, ok := st.Held[key]
	if !ok {
		return nil
	}
	delete(st.Held, key)
	if len(st.Held) == 0 {
		st.Held = nil
	}
	return &h
}

// pruneHeld drops counts older than MaxHeldAge and, past MaxGroupsKept,
// the oldest.
func pruneHeld(h map[string]Held, now time.Time) {
	for k, v := range h {
		if now.Sub(v.Since) > MaxHeldAge {
			delete(h, k)
		}
	}
	if len(h) <= MaxGroupsKept {
		return
	}
	keys := slices.Collect(maps.Keys(h))
	sort.Slice(keys, func(i, j int) bool { return h[keys[i]].Since.Before(h[keys[j]].Since) })
	for _, k := range keys[:len(keys)-MaxGroupsKept] {
		delete(h, k)
	}
}

// heldText is what a firing says of the matches held before it.
func heldText(h *Held) string {
	if h == nil || h.Matches == 0 {
		return ""
	}
	runs := fmt.Sprintf("%d runs", h.Runs)
	if h.Runs == 1 {
		runs = "1 run"
	}
	return fmt.Sprintf("%s in %s held by the suppression window since %s", matchesText(h.Matches), runs, h.Since.UTC().Format("2006-01-02 15:04:05 UTC"))
}

func matchesText(n int) string {
	if n == 1 {
		return "1 match"
	}
	return fmt.Sprintf("%d matches", n)
}
