// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package sigma reads Sigma detection rules (the public Sigma
// specification, "Sigma Detection Rule Format") and converts each rule's
// detection to a Logline search: the logsource through a mapping table
// to the sourcetypes that hold such events, the rule's field names
// through the same table to the fields those sourcetypes produce, and
// the detection's selections, modifiers and condition to search terms,
// with a where clause for what search terms cannot say (regular
// expressions, CIDR ranges, single-character wildcards, case-sensitive
// matches). A rule that uses something this converter does not do is
// refused with the reason, never converted in part (docs/DETECTIONS.md).
package sigma

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Rule is one Sigma rule as read.
type Rule struct {
	Title string `json:"title"`
	ID    string `json:"id,omitempty"`
	// Name is the rule's name, by which a correlation rule may name it
	// (or by its id).
	Name           string    `json:"name,omitempty"`
	Status         string    `json:"status,omitempty"`
	Description    string    `json:"description,omitempty"`
	Author         string    `json:"author,omitempty"`
	Date           string    `json:"date,omitempty"`
	Modified       string    `json:"modified,omitempty"`
	License        string    `json:"license,omitempty"`
	Level          string    `json:"level,omitempty"`
	References     []string  `json:"references,omitempty"`
	Tags           []string  `json:"tags,omitempty"`
	FalsePositives []string  `json:"falsepositives,omitempty"`
	Fields         []string  `json:"fields,omitempty"`
	Logsource      Logsource `json:"logsource"`

	// Detection is the detection section as read; Conditions its
	// condition, one or more (a list of conditions is any of them).
	Detection  *Map     `json:"-"`
	Conditions []string `json:"conditions,omitempty"`

	// Correlation is a correlation rule's correlation section, which it
	// has in place of a logsource and a detection (correlation.go).
	Correlation *Correlation `json:"correlation,omitempty"`
}

// Logsource names the kind of log a rule is written for.
type Logsource struct {
	Product    string `json:"product,omitempty"`
	Category   string `json:"category,omitempty"`
	Service    string `json:"service,omitempty"`
	Definition string `json:"definition,omitempty"`
}

// String is the logsource as "product/category/service" words.
func (l Logsource) String() string {
	var parts []string
	if l.Product != "" {
		parts = append(parts, "product "+l.Product)
	}
	if l.Category != "" {
		parts = append(parts, "category "+l.Category)
	}
	if l.Service != "" {
		parts = append(parts, "service "+l.Service)
	}
	if len(parts) == 0 {
		return "no logsource"
	}
	return strings.Join(parts, ", ")
}

// Levels are Sigma's, lowest first.
var Levels = []string{"informational", "low", "medium", "high", "critical"}

// Document is one document of a file: a rule, or why it is not one.
type Document struct {
	// Line is where the document starts in its file.
	Line int `json:"line"`
	// Text is the document's own YAML, what is stored for the rule.
	Text string `json:"-"`
	Rule *Rule  `json:"rule,omitempty"`
	// Err says why the document is not a rule this engine can read:
	// bad YAML, a missing title, a correlation rule.
	Err string `json:"error,omitempty"`
}

// MaxFileBytes is the largest rule file read; MaxRulesPerFile the most
// documents in one.
const (
	MaxFileBytes    = 1 << 20
	MaxRulesPerFile = 200
)

// ReadFile reads every document of a rule file.
func ReadFile(src string) []Document {
	if len(src) > MaxFileBytes {
		return []Document{{Line: 1, Err: fmt.Sprintf("the file is larger than %d KiB", MaxFileBytes>>10)}}
	}
	texts, starts := SplitDocuments(src)
	if len(texts) == 0 {
		return []Document{{Line: 1, Err: "the file holds no rule"}}
	}
	if len(texts) > MaxRulesPerFile {
		return []Document{{Line: 1, Err: fmt.Sprintf("the file holds %d documents; at most %d are read from one file", len(texts), MaxRulesPerFile)}}
	}
	out := make([]Document, 0, len(texts))
	for i, t := range texts {
		d := Document{Line: starts[i], Text: strings.TrimSpace(t) + "\n"}
		r, err := ParseRule(t, starts[i])
		if err != nil {
			d.Err = err.Error()
		} else {
			d.Rule = r
		}
		out = append(out, d)
	}
	return out
}

var levelWords = map[string]string{"info": "informational"}

// ParseRule reads one document as a rule: a detection rule, or a
// correlation rule over other rules (correlation.go). A document that is
// neither (a filter, an old rule collection's global part) is an error
// that says so.
func ParseRule(text string, firstLine int) (*Rule, error) {
	v, err := ParseYAML(text, firstLine)
	if err != nil {
		return nil, fmt.Errorf("the YAML does not read: %w", err)
	}
	m, ok := v.(*Map)
	if !ok {
		return nil, fmt.Errorf("a rule is a mapping of keys (title, logsource, detection, ...)")
	}
	if a, ok := m.Get("action"); ok {
		return nil, fmt.Errorf("part of a rule collection (action: %v); write each rule out in full as its own document", a)
	}
	if f, ok := m.Get("filter"); ok {
		if _, isMap := f.(*Map); isMap {
			if _, hasDet := m.Get("detection"); !hasDet {
				return nil, fmt.Errorf("a filter rule (it changes other rules); filter rules are not supported")
			}
		}
	}
	r := &Rule{}
	str := func(key string) (string, error) {
		x, ok := m.Get(key)
		if !ok || x == nil {
			return "", nil
		}
		switch s := x.(type) {
		case string:
			return strings.TrimSpace(s), nil
		case Num:
			return string(s), nil
		case bool:
			return fmt.Sprint(s), nil
		}
		return "", fmt.Errorf("%s: a text value was expected", key)
	}
	strs := func(key string) ([]string, error) {
		x, ok := m.Get(key)
		if !ok || x == nil {
			return nil, nil
		}
		switch l := x.(type) {
		case string:
			return []string{strings.TrimSpace(l)}, nil
		case []any:
			out := make([]string, 0, len(l))
			for _, e := range l {
				switch s := e.(type) {
				case string:
					out = append(out, strings.TrimSpace(s))
				case Num:
					out = append(out, string(s))
				case nil:
				default:
					return nil, fmt.Errorf("%s: a list of text values was expected", key)
				}
			}
			return out, nil
		}
		return nil, fmt.Errorf("%s: a list was expected", key)
	}
	for _, f := range []struct {
		key string
		to  *string
	}{{"title", &r.Title}, {"id", &r.ID}, {"name", &r.Name}, {"status", &r.Status}, {"description", &r.Description}, {"author", &r.Author},
		{"date", &r.Date}, {"modified", &r.Modified}, {"license", &r.License}, {"level", &r.Level}} {
		if *f.to, err = str(f.key); err != nil {
			return nil, err
		}
	}
	for _, f := range []struct {
		key string
		to  *[]string
	}{{"references", &r.References}, {"tags", &r.Tags}, {"falsepositives", &r.FalsePositives}, {"fields", &r.Fields}} {
		if *f.to, err = strs(f.key); err != nil {
			return nil, err
		}
	}
	if r.Title == "" {
		return nil, fmt.Errorf("the rule has no title")
	}
	if len(r.Title) > 256 {
		return nil, fmt.Errorf("the title is longer than 256 characters")
	}
	r.Level = strings.ToLower(r.Level)
	if w, ok := levelWords[r.Level]; ok {
		r.Level = w
	}
	if r.Level != "" && !slices.Contains(Levels, r.Level) {
		return nil, fmt.Errorf("level %q: one of %s", r.Level, strings.Join(Levels, ", "))
	}
	for i, t := range r.Tags {
		r.Tags[i] = strings.ToLower(t)
	}
	if len(r.Name) > 128 {
		return nil, fmt.Errorf("the name is longer than 128 characters")
	}
	if c, ok := m.Get("correlation"); ok {
		if r.Correlation, err = parseCorrelation(c); err != nil {
			return nil, fmt.Errorf("correlation: %w", err)
		}
		if _, has := m.Get("detection"); has {
			return nil, fmt.Errorf("a rule has a detection or a correlation, not both")
		}
		return r, nil
	}
	if ls, ok := m.Get("logsource"); ok && ls != nil {
		lm, ok := ls.(*Map)
		if !ok {
			return nil, fmt.Errorf("logsource: a mapping (product, category, service) was expected")
		}
		get := func(k string) string {
			x, _ := lm.Get(k)
			if s, ok := x.(string); ok {
				return strings.ToLower(strings.TrimSpace(s))
			}
			if x != nil {
				return strings.ToLower(fmt.Sprint(x))
			}
			return ""
		}
		r.Logsource = Logsource{Product: get("product"), Category: get("category"), Service: get("service")}
		if d, ok := lm.Get("definition"); ok && d != nil {
			r.Logsource.Definition = strings.TrimSpace(fmt.Sprint(d))
		}
	}
	det, ok := m.Get("detection")
	if !ok || det == nil {
		return nil, fmt.Errorf("the rule has no detection")
	}
	dm, ok := det.(*Map)
	if !ok {
		return nil, fmt.Errorf("detection: a mapping of search identifiers and a condition was expected")
	}
	r.Detection = dm
	cond, ok := dm.Get("condition")
	if !ok || cond == nil {
		return nil, fmt.Errorf("the detection has no condition")
	}
	switch c := cond.(type) {
	case string:
		r.Conditions = []string{strings.TrimSpace(c)}
	case []any:
		for _, x := range c {
			s, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("condition: a list of text conditions was expected")
			}
			r.Conditions = append(r.Conditions, strings.TrimSpace(s))
		}
	default:
		return nil, fmt.Errorf("condition: a text condition was expected")
	}
	if len(r.Conditions) == 0 {
		return nil, fmt.Errorf("the detection has an empty condition")
	}
	return r, nil
}

var attackRe = regexp.MustCompile(`^attack\.[a-z0-9_.-]+$`)

// Attack is the rule's MITRE ATT&CK tags (attack.t1059.001,
// attack.execution), which an alert keeps.
func (r *Rule) Attack() []string {
	var out []string
	for _, t := range r.Tags {
		if attackRe.MatchString(t) && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// Severity is the alert severity a rule's level maps to.
func Severity(level string) string {
	switch level {
	case "informational":
		return "info"
	case "low", "medium", "high", "critical":
		return level
	}
	return "medium"
}
