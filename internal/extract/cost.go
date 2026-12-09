// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"encoding/json"
	"fmt"
	"regexp/syntax"
	"strings"
	"time"
)

// What an extraction costs at search time (D335-6). Every search that
// shows this sourcetype's events, or names one of the fields, runs the
// extraction's regexes over each of the sourcetype's events it reads, in
// ClickHouse, on every node that holds them. The estimate times the
// regexes with the engine's own RE2 over the samples and scales that by
// how many events the sourcetype receives a day; the warnings come from
// the regex's shape, which costs the same in any RE2.

// Warning is a reason a regex may be slow, in words.
type Warning struct {
	Code  string `json:"code"`
	Text  string `json:"text"`
	Regex int    `json:"regex"` // which of the extraction's regexes, from 0
}

// Cost is the estimate.
type Cost struct {
	// Level is low, medium or high.
	Level string `json:"level"`
	// NsPerEvent is the time per event of every regex and calculated
	// field together, measured here.
	NsPerEvent float64 `json:"ns_per_event"`
	Regexes    int     `json:"regexes"`
	Calculated int     `json:"calculated"`
	// EventsPerDay is the sourcetype's events a day, as the caller
	// counted them (0 when unknown); CPUPerDay the seconds a search over
	// a whole day of them spends on the extraction.
	EventsPerDay float64   `json:"events_per_day"`
	CPUPerDay    float64   `json:"cpu_seconds_per_day"`
	Words        string    `json:"words"`
	Warnings     []Warning `json:"warnings,omitempty"`
}

// Thresholds of the levels, in nanoseconds per event measured here.
const (
	costMedium = 4000
	costHigh   = 20000
)

// EstimateCost measures c over the samples.
func EstimateCost(c *Compiled, samples []string, eventsPerDay float64) Cost {
	cost := Cost{Regexes: len(c.regexes), Calculated: len(c.calc), EventsPerDay: eventsPerDay}
	for i, re := range c.X.SearchTime().Extract {
		cost.Warnings = append(cost.Warnings, regexWarnings(re, i)...)
	}
	if len(c.regexes) > 8 {
		cost.Warnings = append(cost.Warnings, Warning{Code: "many-regexes", Regex: -1,
			Text: fmt.Sprintf("%d regexes: each one is another pass over every event. Fewer keys, or one regex for all the fields, costs less.", len(c.regexes))})
	}
	cost.NsPerEvent = measureNs(c, samples)
	return costAt(cost)
}

// measureNs is the time per event of c's regexes over the samples: the
// fastest of the rounds run in about 20ms, so a busy host's pauses (a
// goroutine descheduled mid-round) do not count as the regex's cost.
// It is 0 without samples.
func measureNs(c *Compiled, samples []string) float64 {
	if len(samples) == 0 {
		return 0
	}
	// The regexes, and for JSON the parse of the object, which is what
	// ClickHouse spends; the in-process eval that takes the quotes off
	// is not timed (ClickHouse compiles that once).
	isJSON := c.X.Method == MethodJSON
	start := time.Now()
	var fastest time.Duration
	for rounds := 0; rounds == 0 || (time.Since(start) < 20*time.Millisecond && rounds < 2000); rounds++ {
		r := time.Now()
		for _, s := range samples {
			for _, re := range c.regexes {
				re.FindStringSubmatchIndex(s)
			}
			if isJSON {
				parseJSONText(s)
			}
		}
		if d := time.Since(r); rounds == 0 || d < fastest {
			fastest = d
		}
	}
	// A round too quick for the clock to see still cost something.
	return max(float64(fastest.Nanoseconds()), 1) / float64(len(samples))
}

// costAt fills in the level, the CPU a day and the words from the
// warnings and the time per event already in cost.
func costAt(cost Cost) Cost {
	cost.CPUPerDay = cost.NsPerEvent * cost.EventsPerDay / 1e9
	switch {
	case cost.NsPerEvent >= costHigh:
		cost.Level = "high"
	case cost.NsPerEvent >= costMedium || len(cost.Warnings) > 0:
		cost.Level = "medium"
	default:
		cost.Level = "low"
	}
	for _, w := range cost.Warnings {
		if w.Code == "leading-wildcard" || w.Code == "no-literal" {
			if cost.Level == "low" {
				cost.Level = "medium"
			}
		}
	}
	if cost.NsPerEvent >= costHigh {
		cost.Warnings = append(cost.Warnings, Warning{Code: "slow-measured", Regex: -1,
			Text: fmt.Sprintf("It takes %s per event on these samples, which is slow: anchor each regex on fixed text near the value and avoid .* where a class like [^ ]+ will do.", fmtNs(cost.NsPerEvent))})
	}
	cost.Words = costWords(cost)
	return cost
}

// parseJSONText parses an event's JSON once, as the cost of a JSON
// extraction's reads.
func parseJSONText(s string) {
	var v any
	_ = json.Unmarshal([]byte(JSONText(s)), &v) // best effort: only the time counts
}

func fmtNs(ns float64) string {
	switch {
	case ns >= 1e6:
		return fmt.Sprintf("%.1f ms", ns/1e6)
	case ns >= 1e3:
		return fmt.Sprintf("%.1f microseconds", ns/1e3)
	}
	return fmt.Sprintf("%.0f ns", ns)
}

func fmtCount(n float64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f billion", n/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f million", n/1e6)
	case n >= 1e4:
		return fmt.Sprintf("%.0f thousand", n/1e3)
	case n >= 1e3:
		v := int(n + 0.5)
		return fmt.Sprintf("%d,%03d", v/1000, v%1000)
	}
	return fmt.Sprintf("%.0f", n)
}

func fmtSecs(s float64) string {
	switch {
	case s >= 3600:
		return fmt.Sprintf("%.1f hours", s/3600)
	case s >= 60:
		return fmt.Sprintf("%.1f minutes", s/60)
	case s >= 1:
		return fmt.Sprintf("%.1f seconds", s)
	}
	return "under a second"
}

func costWords(c Cost) string {
	what := "the extraction"
	if c.Regexes == 1 && c.Calculated == 0 {
		what = "its regex"
	}
	w := fmt.Sprintf("About %s per event for %s, measured here on the samples.", fmtNs(c.NsPerEvent), what)
	if c.EventsPerDay > 0 {
		w += fmt.Sprintf(" The sourcetype receives about %s events a day, so a search over a whole day of them spends about %s of CPU on it, shared among the nodes that hold them.", fmtCount(c.EventsPerDay), fmtSecs(c.CPUPerDay))
	}
	switch c.Level {
	case "low":
		w += " That is cheap."
	case "medium":
		w += " That is acceptable; the notes below say what would make it cheaper."
	case "high":
		w += " That is expensive: every search over these events pays it."
	}
	return w
}

// regexWarnings reads a regex's shape for what makes RE2 slow.
func regexWarnings(re string, idx int) []Warning {
	parsed, err := syntax.Parse(namedGroupSyntax.ReplaceAllString(re, "(?P<$1>"), syntax.Perl)
	if err != nil {
		return nil
	}
	var out []Warning
	add := func(code, text string) { out = append(out, Warning{Code: code, Text: text, Regex: idx}) }
	first := firstOp(parsed)
	if first != nil && (first.Op == syntax.OpStar || first.Op == syntax.OpPlus) && len(first.Sub) == 1 && (first.Sub[0].Op == syntax.OpAnyChar || first.Sub[0].Op == syntax.OpAnyCharNotNL) {
		add("leading-wildcard", "It starts with .* or .+, so every position of every event is tried and each try reads to the end. Drop the leading .*: a regex already searches the whole event.")
	}
	longest, wild, bigRepeat, alts, nested := 0, 0, 0, 0, false
	dotAll := strings.Contains(re, "(?s")
	// A repeat without an upper bound inside another: (\w+\s?)+. Bounded
	// ones such as \d{1,3}(?:\.\d{1,3}){3} are small and fine.
	unbounded := func(r *syntax.Regexp) bool {
		return r.Op == syntax.OpStar || r.Op == syntax.OpPlus || r.Op == syntax.OpRepeat && r.Max < 0
	}
	var walk func(r *syntax.Regexp, inRepeat bool)
	walk = func(r *syntax.Regexp, inRepeat bool) {
		switch r.Op {
		case syntax.OpLiteral:
			longest = max(longest, len(r.Rune))
		case syntax.OpStar, syntax.OpPlus:
			if len(r.Sub) == 1 && (r.Sub[0].Op == syntax.OpAnyChar || r.Sub[0].Op == syntax.OpAnyCharNotNL) {
				wild++
			}
		case syntax.OpRepeat:
			bigRepeat = max(bigRepeat, r.Max, r.Min)
		case syntax.OpAlternate:
			alts = max(alts, len(r.Sub))
		}
		if inRepeat && unbounded(r) {
			nested = true
		}
		rep := inRepeat || unbounded(r)
		for _, s := range r.Sub {
			walk(s, rep)
		}
	}
	walk(parsed, false)
	anchored := first != nil && (first.Op == syntax.OpBeginText || first.Op == syntax.OpBeginLine)
	if longest < 2 && !anchored {
		add("no-literal", "It has no fixed text of two characters or more to look for, so a match may start anywhere. Anchor it on a word that is always next to the value, such as user= or from.")
	}
	if wild >= 3 {
		add("many-wildcards", fmt.Sprintf("It has %d .* or .+: the matcher weighs many ways of splitting the text between them. Classes such as [^ ]+ or [^\"]+ between fixed text are cheaper and more exact.", wild))
	}
	if bigRepeat > 100 {
		add("big-repeat", fmt.Sprintf("A repeat count of %d makes the compiled matcher large; RE2 may refuse it or fall back to its slower engine.", bigRepeat))
	}
	if alts > 20 {
		add("long-alternation", fmt.Sprintf("An alternation of %d choices is tried at every position; a lookup on the extracted value is cheaper.", alts))
	}
	if nested {
		add("nested-repeat", "A repeat inside a repeat, such as (\\w+\\s?)+, is linear in RE2 but slow on long events; a single class repeated once does the same.")
	}
	if dotAll && wild > 0 {
		add("dotall-wildcard", "With (?s) a .* runs across every line of a multi-line event; keep it within the line where the value is.")
	}
	return out
}

// firstOp is the first thing a regex matches, past captures and empty
// flags.
func firstOp(r *syntax.Regexp) *syntax.Regexp {
	for {
		switch r.Op {
		case syntax.OpConcat:
			if len(r.Sub) == 0 {
				return nil
			}
			r = r.Sub[0]
		case syntax.OpCapture:
			r = r.Sub[0]
		default:
			return r
		}
	}
}
