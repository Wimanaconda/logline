// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Generating a regex from highlighted values (D335-2). Each field has one
// or more examples: a value pointed at in a sample event. The generator
// writes one regex with a named group per field, in the order the fields
// appear, and tries several ways of writing it:
//
//   - what comes before each value: the nearest word (or two, or three),
//     with the punctuation between, as literal text, numbers and ids
//     generalized to classes; or the event's whole layout from its start;
//   - the value itself: a type the examples share (an IPv4 address, a
//     number, a UUID), a class learned from the characters they use, or
//     everything up to the character that follows them;
//   - optionally the text right after the last value.
//
// Every candidate is run over all the samples and scored: an example
// extracted exactly counts for it, an event marked "should not match"
// that it matches or a value marked wrong that it gives counts against
// it, and among the other events, those it matches with values shaped
// like the examples count as correct. The alternatives come back ranked.

// Example is a value pointed at in a sample event, as byte offsets into
// it (the API converts from the page's character offsets).
type Example struct {
	Event int `json:"event"`
	Start int `json:"start"`
	End   int `json:"end"`
}

// FieldExamples are one field's examples, and the values it must not
// take (a value marked wrong in the preview).
type FieldExamples struct {
	Name     string    `json:"name"`
	Examples []Example `json:"examples"`
	Wrong    []Example `json:"wrong,omitempty"`
}

// GenerateRequest is what the generator works from.
type GenerateRequest struct {
	Samples []string        `json:"samples"`
	Fields  []FieldExamples `json:"fields"`
	// Negatives are events the regex must not match at all.
	Negatives []int `json:"negatives,omitempty"`
}

// Score is how an alternative did over the samples.
type Score struct {
	// Examples is how many highlighted examples it extracts exactly, of
	// ExamplesTotal.
	Examples      int `json:"examples"`
	ExamplesTotal int `json:"examples_total"`
	// Violations are examples it gets wrong or misses, events marked
	// "should not match" that it matches, and values marked wrong that it
	// gives.
	Violations int `json:"violations"`
	// Matched is how many samples it matches at all.
	Matched int `json:"matched"`
	// Plausible is how many unlabeled samples it matches with every value
	// shaped like the examples; Odd how many it matches with a value that
	// is not.
	Plausible int `json:"plausible"`
	Odd       int `json:"odd"`
	// Correct is examples right, negatives left alone and plausible
	// matches: the events it gets right, out of Samples.
	Correct int `json:"correct"`
	Samples int `json:"samples"`
}

// Alternative is one way of writing the regex.
type Alternative struct {
	Regex string `json:"regex"`
	// How says in words how it was written.
	How   string `json:"how"`
	Score Score  `json:"score"`
	// Best marks the first, the one the page picks.
	Best bool `json:"best,omitempty"`
	// rank is the order it was written in: the more specific ways first,
	// which wins a tie.
	rank int
}

// GenerateResult is the ranked alternatives.
type GenerateResult struct {
	Alternatives []Alternative `json:"alternatives"`
	// Order is the fields in the order the regex captures them.
	Order []string `json:"order"`
	// Note says when no alternative gets every example right.
	Note string `json:"note,omitempty"`
}

// MaxAlternatives is how many come back.
const MaxAlternatives = 8

// Generate writes and ranks regexes for the request.
func Generate(req GenerateRequest) (*GenerateResult, error) {
	if len(req.Samples) == 0 {
		return nil, errors.New("no sample events")
	}
	if len(req.Fields) == 0 {
		return nil, errors.New("highlight a value and name it")
	}
	seen := map[string]bool{}
	for _, f := range req.Fields {
		if !fieldRe.MatchString(f.Name) || strings.HasPrefix(f.Name, "_") || reserved[f.Name] {
			return nil, fmt.Errorf("%q cannot be a field's name: a letter, then letters, digits and underscores, not one every event has", f.Name)
		}
		if seen[f.Name] {
			return nil, fmt.Errorf("the field %s is named twice", f.Name)
		}
		seen[f.Name] = true
		if len(f.Examples) == 0 {
			return nil, fmt.Errorf("the field %s has no example: highlight its value in an event", f.Name)
		}
		for _, list := range [][]Example{f.Examples, f.Wrong} {
			for _, e := range list {
				if e.Event < 0 || e.Event >= len(req.Samples) || e.Start < 0 || e.End > len(req.Samples[e.Event]) || e.Start >= e.End {
					return nil, fmt.Errorf("an example of %s is outside its event", f.Name)
				}
			}
		}
	}
	for _, n := range req.Negatives {
		if n < 0 || n >= len(req.Samples) {
			return nil, errors.New("an event marked \"should not match\" is not among the samples")
		}
	}
	// Two fields' examples may not overlap in one event.
	type span struct {
		s, e  int
		field string
	}
	byEvent := map[int][]span{}
	for _, f := range req.Fields {
		for _, e := range f.Examples {
			for _, o := range byEvent[e.Event] {
				if e.Start < o.e && o.s < e.End {
					return nil, fmt.Errorf("the examples of %s and %s overlap", o.field, f.Name)
				}
			}
			byEvent[e.Event] = append(byEvent[e.Event], span{e.Start, e.End, f.Name})
		}
	}
	g := &generator{req: req}
	g.order()
	cands := g.candidates()
	if len(cands) == 0 {
		return nil, errors.New("no regex could be written from these examples")
	}
	alts := make([]Alternative, 0, len(cands))
	seenRe := map[string]bool{}
	for _, c := range cands {
		if seenRe[c.re] {
			continue
		}
		seenRe[c.re] = true
		re, err := Compile(c.re)
		if err != nil {
			continue
		}
		alts = append(alts, Alternative{Regex: c.re, How: c.how, Score: g.score(re), rank: len(alts)})
	}
	sort.SliceStable(alts, func(i, j int) bool { return better(alts[i], alts[j]) })
	if len(alts) > MaxAlternatives {
		alts = alts[:MaxAlternatives]
	}
	res := &GenerateResult{Alternatives: alts}
	for _, f := range g.fields {
		res.Order = append(res.Order, f.Name)
	}
	if len(alts) > 0 {
		alts[0].Best = true
		if alts[0].Score.Violations > 0 {
			res.Note = "No regex gets every example right: check the examples, mark another value of the field, or write the regex by hand."
		}
	}
	return res, nil
}

// better ranks two alternatives: fewer violations, more examples right,
// more events right, fewer odd values, then the one written first (the
// shorter context, the more specific value).
func better(a, b Alternative) bool {
	if a.Score.Violations != b.Score.Violations {
		return a.Score.Violations < b.Score.Violations
	}
	if a.Score.Examples != b.Score.Examples {
		return a.Score.Examples > b.Score.Examples
	}
	if a.Score.Correct != b.Score.Correct {
		return a.Score.Correct > b.Score.Correct
	}
	if a.Score.Odd != b.Score.Odd {
		return a.Score.Odd < b.Score.Odd
	}
	return a.rank < b.rank
}

type generator struct {
	req    GenerateRequest
	fields []FieldExamples // in capture order
	// shapes are each field's learned class, anchored, for telling a
	// plausible value from an odd one.
	shapes map[string]*regexp.Regexp
}

// order puts the fields in the order they appear: by their place in the
// event that has the most of them, then by where their first example
// falls in its event.
func (g *generator) order() {
	count := map[int]int{}
	for _, f := range g.req.Fields {
		for _, e := range f.Examples {
			count[e.Event]++
		}
	}
	primary, best := -1, 0
	for ev, n := range count {
		if n > best || n == best && ev < primary {
			primary, best = ev, n
		}
	}
	type keyed struct {
		f   FieldExamples
		key float64
	}
	ks := make([]keyed, 0, len(g.req.Fields))
	for _, f := range g.req.Fields {
		k := -1.0
		for _, e := range f.Examples {
			if e.Event == primary {
				k = float64(e.Start) / float64(max(1, len(g.req.Samples[primary])))
				break
			}
		}
		if k < 0 {
			e := f.Examples[0]
			k = float64(e.Start) / float64(max(1, len(g.req.Samples[e.Event])))
		}
		ks = append(ks, keyed{f, k})
	}
	sort.SliceStable(ks, func(i, j int) bool { return ks[i].key < ks[j].key })
	g.fields = g.fields[:0]
	for _, k := range ks {
		g.fields = append(g.fields, k.f)
	}
	g.shapes = map[string]*regexp.Regexp{}
	for _, f := range g.fields {
		g.shapes[f.Name] = regexp.MustCompile(`^(?:` + shapeClass(g.values(f)) + `)$`)
	}
}

func (g *generator) values(f FieldExamples) []string {
	out := make([]string, 0, len(f.Examples))
	for _, e := range f.Examples {
		out = append(out, g.req.Samples[e.Event][e.Start:e.End])
	}
	return out
}

// bound is where the text before field i's example in an event starts:
// the end of the field before it in the order, when that field has an
// example in the same event, else the start of the event.
func (g *generator) bound(i int, ev int) int {
	for j := i - 1; j >= 0; j-- {
		for _, e := range g.fields[j].Examples {
			if e.Event == ev {
				return e.End
			}
		}
	}
	return 0
}

type candidate struct {
	re, how string
}

// The ways of writing what comes before a value.
const (
	ctxNear1 = iota
	ctxNear2
	ctxNear3
	ctxPunct
	ctxLayout
)

var ctxWords = map[int]string{
	ctxNear1:  "the word before each value",
	ctxNear2:  "the two words before each value",
	ctxNear3:  "the three words before each value",
	ctxPunct:  "the punctuation around each value",
	ctxLayout: "the event's layout from its start",
}

// The ways of writing a value.
const (
	valTyped = iota
	valLearned
	valDelimited
	valLazy
)

var valWords = map[int]string{
	valTyped:     "values by their type",
	valLearned:   "values by the characters the examples use",
	valDelimited: "values up to the character that follows them",
	valLazy:      "values up to the text that follows them",
}

func (g *generator) candidates() []candidate {
	var out []candidate
	for _, ctx := range []int{ctxNear1, ctxNear2, ctxNear3, ctxPunct, ctxLayout} {
		for _, val := range []int{valTyped, valLearned, valDelimited, valLazy} {
			for _, right := range []bool{false, true} {
				re, ok := g.build(ctx, val, right)
				if !ok {
					continue
				}
				how := "Anchored on " + ctxWords[ctx] + ", " + valWords[val]
				if right && ctx != ctxPunct {
					how += ", and the text after the last one"
				}
				out = append(out, candidate{re, how + "."})
			}
		}
	}
	return out
}

// context writes what comes before field i one way.
func (g *generator) context(i, ctx int) (pre string, exact, atStart bool) {
	switch ctx {
	case ctxLayout:
		if i == 0 {
			return g.layoutPrefix(g.fields[0]), true, false
		}
		return g.leftContext(i, 1)
	case ctxPunct:
		return g.punctContext(i)
	}
	return g.leftContext(i, 1+ctx)
}

// build writes one candidate; false when the combination does not apply
// to these examples.
func (g *generator) build(ctx, val int, right bool) (string, bool) {
	if ctx == ctxPunct && !right {
		// Punctuation alone anchors nothing without the text after.
		return "", false
	}
	var b strings.Builder
	usedVal := false
	for i, f := range g.fields {
		pre, exact, atStart := g.context(i, ctx)
		if i == 0 && ctx != ctxLayout && pre == "" && !atStart {
			// Nothing before the first value to anchor on.
			return "", false
		}
		switch {
		case i == 0 && ctx == ctxLayout:
			b.WriteString(pre)
		case atStart:
			b.WriteString("^" + pre)
		case i == 0, exact:
			b.WriteString(pre)
		default:
			b.WriteString(".*?" + pre)
		}
		last := i == len(g.fields)-1
		// What follows this value: the next field's context when it is
		// written exactly, else nothing fixed.
		follows := ""
		if !last {
			if npre, nexact, _ := g.context(i+1, ctx); nexact && npre != "" {
				follows = npre
			}
		}
		rlit := ""
		if right && (last || ctx == ctxPunct && follows == "") {
			rlit = g.rightLiteral(f)
			if rlit == "" {
				return "", false
			}
		}
		cls, ok := g.valueClass(f, val, follows != "" || rlit != "")
		if !ok {
			// This way does not apply to this field; the most specific
			// one that does stands in.
			for v := valTyped; v <= valDelimited && !ok; v++ {
				cls, ok = g.valueClass(f, v, false)
			}
			if !ok {
				return "", false
			}
		} else {
			usedVal = true
		}
		b.WriteString("(?<" + f.Name + ">" + cls + ")" + rlit)
	}
	if !usedVal {
		return "", false
	}
	return b.String(), true
}

// punctContext is the spaces and punctuation right before field i's
// value, the same in every example ("[", "=\"", ": "); empty when a word
// touches the value.
func (g *generator) punctContext(i int) (re string, exact, atStart bool) {
	f := g.fields[i]
	var revs [][]tok
	var bounds []int
	for _, e := range f.Examples {
		b := g.bound(i, e.Event)
		ts := tokenize(g.req.Samples[e.Event][b:e.Start])
		rev := make([]tok, len(ts))
		for k := range ts {
			rev[k] = ts[len(ts)-1-k]
		}
		revs = append(revs, rev)
		bounds = append(bounds, b)
	}
	var parts []string
	for j := 0; ; j++ {
		col := make([]tok, 0, len(revs))
		ended := 0
		for _, r := range revs {
			if j >= len(r) {
				ended++
				continue
			}
			col = append(col, r[j])
		}
		if ended == len(revs) {
			exact = i > 0 && allNonZero(bounds)
			atStart = i == 0
			break
		}
		if ended > 0 || col[0].kind != 's' && col[0].kind != 'p' {
			break
		}
		re, _, ok := general(col)
		if !ok {
			break
		}
		parts = append(parts, re)
	}
	for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
		parts[l], parts[r] = parts[r], parts[l]
	}
	re = strings.Join(parts, "")
	if !exact && !atStart && (re == " " || re == `\s+`) {
		// White space alone anchors on every word of the event.
		return "", false, false
	}
	return re, exact, atStart
}

// ---- tokens ------------------------------------------------------------------------

// tok is a run of one kind of character: 'a' letters, 'd' digits, 'w'
// a word of letters and digits (or underscores), 's' white space, 'p' one
// other character.
type tok struct {
	text string
	kind byte
}

func isWordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

func tokenize(s string) []tok {
	var out []tok
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case isWordRune(r):
			j := i
			letters, digits := false, false
			for j < len(s) {
				r2, n2 := utf8.DecodeRuneInString(s[j:])
				if !isWordRune(r2) {
					break
				}
				if unicode.IsDigit(r2) {
					digits = true
				} else {
					letters = true
				}
				j += n2
			}
			kind := byte('w')
			if letters && !digits && !strings.Contains(s[i:j], "_") {
				kind = 'a'
			} else if digits && !letters {
				kind = 'd'
			}
			out = append(out, tok{s[i:j], kind})
			i = j
		case unicode.IsSpace(r):
			j := i
			for j < len(s) {
				r2, n2 := utf8.DecodeRuneInString(s[j:])
				if !unicode.IsSpace(r2) {
					break
				}
				j += n2
			}
			out = append(out, tok{s[i:j], 's'})
			i = j
		default:
			out = append(out, tok{s[i : i+n], 'p'})
			i += n
		}
	}
	return out
}

var hexish = regexp.MustCompile(`^[0-9A-Fa-f]{8,}$`)

// changingWords are words that change from event to event in a fixed
// layout (months, weekdays, severity levels, HTTP methods, AM and PM), so
// even one example's are generalized rather than anchored on.
var changingWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields("jan feb mar apr may jun jul aug sep oct nov dec january february march april june july august september october november december " +
		"mon tue wed thu fri sat sun monday tuesday wednesday thursday friday saturday sunday am pm utc gmt " +
		"debug info information notice warn warning error err crit critical alert emerg fatal trace severe fine " +
		"get post put delete head options patch connect") {
		changingWords[w] = true
	}
}

// volatile says a word looks like an id, a counter or a hash rather than
// fixed text: generalized even when only one example has it.
func volatile(t tok) bool {
	switch t.kind {
	case 'd':
		return true
	case 'w':
		digits := 0
		for _, r := range t.text {
			if unicode.IsDigit(r) {
				digits++
			}
		}
		return hexish.MatchString(t.text) || digits >= 2 && len(t.text) >= 6 || digits*2 > len(t.text)
	}
	return false
}

// general writes one token position across examples: the text when it is
// the same everywhere and fixed, else its kind's class; false when the
// examples differ in kind there.
func general(ts []tok) (re string, anchor, ok bool) {
	k := ts[0].kind
	same := true
	for _, t := range ts[1:] {
		if t.kind != k {
			// Letters in one, a word with digits in another: both words.
			if (t.kind == 'a' || t.kind == 'w') && (k == 'a' || k == 'w') {
				k = 'w'
				same = false
				continue
			}
			return "", false, false
		}
		if t.text != ts[0].text {
			same = false
		}
	}
	switch k {
	case 'p':
		if !same {
			return "", false, false
		}
		return regexp.QuoteMeta(ts[0].text), false, true
	case 's':
		for _, t := range ts {
			if t.text != " " {
				return `\s+`, false, true
			}
		}
		return " ", false, true
	case 'd':
		return `\d+`, false, true
	case 'a':
		if same && !changingWords[strings.ToLower(ts[0].text)] {
			return regexp.QuoteMeta(ts[0].text), true, true
		}
		if alt := fixedWords(ts); alt != "" {
			return alt, true, true
		}
		return `[^\W\d_]+`, false, true
	default: // 'w'
		if same && !volatile(ts[0]) {
			return regexp.QuoteMeta(ts[0].text), true, true
		}
		if alt := fixedWords(ts); alt != "" {
			return alt, true, true
		}
		return `\w+`, false, true
	}
}

// fixedWords is a choice of the words the examples have in one place,
// (?:for|user), when they are a few fixed words rather than values: the
// examples come from events of different layouts that each say what
// follows in their own words.
func fixedWords(ts []tok) string {
	var words []string
	for _, t := range ts {
		if volatile(t) || changingWords[strings.ToLower(t.text)] {
			return ""
		}
		if !slices.Contains(words, t.text) {
			words = append(words, t.text)
		}
	}
	if len(words) < 2 || len(words) > 4 {
		return ""
	}
	for i := range words {
		words[i] = regexp.QuoteMeta(words[i])
	}
	return "(?:" + strings.Join(words, "|") + ")"
}

// leftContext writes what comes before field i's value: token positions
// aligned from the value leftwards across its examples, until words
// literal words are in, or the text runs out. exact says it reaches back
// to the field before (or to the start of the event, atStart) in every
// example, so nothing needs to stand between.
func (g *generator) leftContext(i, words int) (re string, exact, atStart bool) {
	f := g.fields[i]
	var revs [][]tok
	var bounds []int
	for _, e := range f.Examples {
		b := g.bound(i, e.Event)
		ts := tokenize(g.req.Samples[e.Event][b:e.Start])
		rev := make([]tok, len(ts))
		for k := range ts {
			rev[k] = ts[len(ts)-1-k]
		}
		revs = append(revs, rev)
		bounds = append(bounds, b)
	}
	var parts []string
	anchors := 0
	j := 0
	// A word to anchor on is looked for within a few tokens; past them the
	// context stops, generalized, rather than reach a word far off that
	// belongs to one event (a user name before an HTTP request).
	limit := 2 + 4*words
	for ; anchors < words && j < limit; j++ {
		col := make([]tok, 0, len(revs))
		ended := 0
		for _, r := range revs {
			if j >= len(r) {
				ended++
				continue
			}
			col = append(col, r[j])
		}
		if ended > 0 {
			if ended == len(revs) {
				// Every example's text before the value is used up: the
				// context reaches the field before, or the event's start.
				exact = true
				atStart = i == 0 || allZero(bounds)
				if i > 0 && !allZero(bounds) && !allNonZero(bounds) {
					exact, atStart = false, false
				}
			}
			break
		}
		re, anchor, ok := general(col)
		if !ok {
			break
		}
		parts = append(parts, re)
		if anchor {
			anchors++
		}
		if anchors == words && i > 0 {
			// Only spaces and punctuation left back to the field before:
			// take them too, so nothing has to stand between.
			if rest, ok := restNonWord(revs, j+1); ok {
				parts = append(parts, rest...)
				j += len(rest) + 1
				exact = allNonZero(bounds)
				break
			}
		}
	}
	// A context that stops short of the start in mid-text and begins with
	// a word starts at a word boundary.
	for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
		parts[l], parts[r] = parts[r], parts[l]
	}
	re = strings.Join(parts, "")
	if !exact && len(parts) > 0 && len(revs) > 0 && j-1 < len(revs[0]) {
		if k := revs[0][j-1].kind; k == 'a' || k == 'w' || k == 'd' {
			re = `\b` + re
		}
	}
	if i > 0 && atStart {
		// The field before is missing from these events: not exact
		// between fields.
		atStart, exact = false, false
	}
	return re, exact, atStart
}

// restNonWord writes the tokens from position j to the end of every
// example's reversed context when they are all spaces and punctuation
// and line up; false otherwise (or when there are none).
func restNonWord(revs [][]tok, j int) ([]string, bool) {
	n := len(revs[0]) - j
	if n <= 0 {
		return nil, false
	}
	var out []string
	for k := 0; k < n; k++ {
		col := make([]tok, 0, len(revs))
		for _, r := range revs {
			if len(r)-j != n || r[j+k].kind != 's' && r[j+k].kind != 'p' {
				return nil, false
			}
			col = append(col, r[j+k])
		}
		re, _, ok := general(col)
		if !ok {
			return nil, false
		}
		out = append(out, re)
	}
	return out, true
}

func allZero(b []int) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func allNonZero(b []int) bool {
	for _, x := range b {
		if x == 0 {
			return false
		}
	}
	return true
}

// layoutPrefix writes the whole text before the first field from the
// start of the event, aligned from the left across the examples; where
// they part ways, as little as possible of anything, then the word
// before the value.
func (g *generator) layoutPrefix(f FieldExamples) string {
	var toks [][]tok
	for _, e := range f.Examples {
		toks = append(toks, tokenize(g.req.Samples[e.Event][:e.Start]))
	}
	var parts []string
	n := len(toks[0])
	for _, t := range toks[1:] {
		n = min(n, len(t))
	}
	same := true
	for _, t := range toks {
		if len(t) != len(toks[0]) {
			same = false
		}
	}
	j := 0
	for ; j < n; j++ {
		col := make([]tok, len(toks))
		for k := range toks {
			col[k] = toks[k][j]
		}
		re, _, ok := general(col)
		if !ok {
			break
		}
		parts = append(parts, re)
	}
	out := "^" + strings.Join(parts, "")
	if j == n && same {
		return out
	}
	// The layouts part ways: the aligned start, then the nearest word.
	near, _, _ := g.leftContext(0, 1)
	return out + ".*?" + near
}

// rightLiteral is the text right after the last field's values when it
// is the same in every example: a punctuation character, or white space
// and the word after it.
func (g *generator) rightLiteral(f FieldExamples) string {
	var cols [][]tok
	ends := 0
	for _, e := range f.Examples {
		ts := tokenize(g.req.Samples[e.Event][e.End:])
		if len(ts) == 0 {
			ends++
			continue
		}
		cols = append(cols, ts)
	}
	switch {
	case ends == len(f.Examples):
		return "$"
	case ends > 0:
		return ""
	}
	first := make([]tok, len(cols))
	for k := range cols {
		first[k] = cols[k][0]
	}
	re, _, ok := general(first)
	if !ok {
		return ""
	}
	if first[0].kind == 's' {
		second := make([]tok, 0, len(cols))
		for _, c := range cols {
			if len(c) < 2 {
				return ""
			}
			second = append(second, c[1])
		}
		re2, anchor, ok := general(second)
		if ok && (anchor || second[0].kind == 'p') {
			return re + re2
		}
		return re
	}
	return re
}

// ---- values ------------------------------------------------------------------------

var (
	ipv4Re  = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	uuidRe  = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	intRe   = regexp.MustCompile(`^\d+$`)
	numRe   = regexp.MustCompile(`^-?\d+(?:\.\d+)?$`)
	hexRe   = regexp.MustCompile(`^(?:0x)?[0-9A-Fa-f]+$`)
	ipv6Re  = regexp.MustCompile(`^[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}$`)
	macRe   = regexp.MustCompile(`^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$`)
	isoTSRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$`)
)

func allMatch(re *regexp.Regexp, vs []string) bool {
	for _, v := range vs {
		if !re.MatchString(v) {
			return false
		}
	}
	return true
}

// typedClass is the type every value has, the most specific first.
func typedClass(vs []string) string {
	switch {
	case allMatch(ipv4Re, vs):
		return `\d{1,3}(?:\.\d{1,3}){3}`
	case allMatch(uuidRe, vs):
		return `[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}`
	case allMatch(macRe, vs):
		return `[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}`
	case allMatch(isoTSRe, vs):
		return `\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`
	case allMatch(intRe, vs):
		return `\d+`
	case allMatch(numRe, vs):
		return `-?\d+(?:\.\d+)?`
	case allMatch(ipv6Re, vs):
		return `[0-9A-Fa-f:]+`
	case allMatch(hexRe, vs) && longest(vs) >= 6:
		return `(?:0x)?[0-9A-Fa-f]+`
	}
	return ""
}

func longest(vs []string) int {
	n := 0
	for _, v := range vs {
		n = max(n, len(v))
	}
	return n
}

// learnedClass is a class of the characters the values use: digits
// alone, or word characters with the punctuation (and spaces) seen. A
// value with letters also takes dots and dashes, which names, hosts and
// ids of the same kind often have where one example does not.
func learnedClass(vs []string) string {
	return charClass(vs, ".-")
}

// shapeClass is what a value of the field looks like, for telling a
// plausible value from an odd one in an event nobody labeled: the type
// the examples share, or their characters with the punctuation names,
// hosts, paths and addresses use.
func shapeClass(vs []string) string {
	if t := typedClass(vs); t != "" {
		return t
	}
	return charClass(vs, ".-:/@")
}

func charClass(vs []string, withLetters string) string {
	digitsOnly := true
	letters := false
	extra := map[rune]bool{}
	for _, v := range vs {
		for _, r := range v {
			switch {
			case unicode.IsDigit(r):
			case isWordRune(r):
				digitsOnly = false
				letters = true
			default:
				digitsOnly = false
				extra[r] = true
			}
		}
	}
	if digitsOnly {
		return `\d+`
	}
	if letters {
		for _, r := range withLetters {
			extra[r] = true
		}
	}
	rs := make([]rune, 0, len(extra))
	for r := range extra {
		rs = append(rs, r)
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i] < rs[j] })
	var b strings.Builder
	b.WriteString(`[\w`)
	for _, r := range rs {
		switch {
		case r == ' ':
			b.WriteString(" ")
		case unicode.IsSpace(r):
			b.WriteString(`\s`)
		default:
			b.WriteString(classEscape(string(r)))
		}
	}
	b.WriteString(`]+`)
	return b.String()
}

// valueClass writes field f's value one way; false when that way does not
// fit every example. lazyOK says a fixed text follows, so as little as
// possible up to it is safe.
func (g *generator) valueClass(f FieldExamples, val int, lazyOK bool) (string, bool) {
	vs := g.values(f)
	var cls string
	switch val {
	case valTyped:
		cls = typedClass(vs)
	case valLearned:
		cls = learnedClass(vs)
	case valDelimited:
		cls = g.delimitedClass(f)
	case valLazy:
		if !lazyOK {
			return "", false
		}
		cls = `.+?`
	}
	if cls == "" {
		return "", false
	}
	re, err := regexp.Compile(`^(?:` + cls + `)$`)
	if err != nil || !allMatch(re, vs) {
		return "", false
	}
	return cls, true
}

// delimitedClass is everything up to the characters that follow the
// examples: [^"]+ for a value before a quote, \S+ before white space,
// [^\n]+ for a value that ends its event.
func (g *generator) delimitedClass(f FieldExamples) string {
	stops := map[rune]bool{}
	end := false
	for _, e := range f.Examples {
		s := g.req.Samples[e.Event]
		if e.End >= len(s) {
			end = true
			continue
		}
		r, _ := utf8.DecodeRuneInString(s[e.End:])
		stops[r] = true
	}
	if len(stops) == 0 && end {
		return `[^\n]+`
	}
	space := false
	rs := make([]rune, 0, len(stops))
	for r := range stops {
		if unicode.IsSpace(r) {
			space = true
			continue
		}
		rs = append(rs, r)
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i] < rs[j] })
	if len(rs) == 0 {
		return `\S+`
	}
	var b strings.Builder
	b.WriteString(`[^`)
	for _, r := range rs {
		b.WriteString(classEscape(string(r)))
	}
	if space {
		b.WriteString(`\s`)
	}
	if !space {
		b.WriteString(`\n`)
	}
	b.WriteString(`]+`)
	return b.String()
}

// ---- scoring -----------------------------------------------------------------------

func (g *generator) score(re *regexp.Regexp) Score {
	sc := Score{Samples: len(g.req.Samples)}
	groups := map[string]int{}
	for i, n := range re.SubexpNames() {
		if n != "" {
			groups[n] = i
		}
	}
	labeled := map[int]bool{}
	neg := map[int]bool{}
	for _, n := range g.req.Negatives {
		neg[n] = true
	}
	for _, f := range g.fields {
		sc.ExamplesTotal += len(f.Examples)
		for _, e := range f.Examples {
			labeled[e.Event] = true
		}
		for _, e := range f.Wrong {
			labeled[e.Event] = true
		}
	}
	matches := make([][]int, len(g.req.Samples))
	for i, s := range g.req.Samples {
		matches[i] = re.FindStringSubmatchIndex(s)
		if matches[i] != nil {
			sc.Matched++
		}
	}
	// The examples: exactly their span.
	right := map[int]int{} // event -> examples right
	total := map[int]int{}
	for _, f := range g.fields {
		gi, ok := groups[f.Name]
		for _, e := range f.Examples {
			total[e.Event]++
			m := matches[e.Event]
			if ok && m != nil && m[2*gi] == e.Start && m[2*gi+1] == e.End {
				sc.Examples++
				right[e.Event]++
			} else {
				sc.Violations++
			}
		}
		for _, e := range f.Wrong {
			m := matches[e.Event]
			if ok && m != nil && m[2*gi] >= 0 && g.req.Samples[e.Event][m[2*gi]:m[2*gi+1]] == g.req.Samples[e.Event][e.Start:e.End] {
				sc.Violations++
			}
		}
	}
	for n := range neg {
		if matches[n] != nil {
			sc.Violations++
		} else {
			sc.Correct++
		}
	}
	for ev, n := range total {
		if right[ev] == n && !neg[ev] {
			sc.Correct++
		}
	}
	for i, m := range matches {
		if labeled[i] || neg[i] || m == nil {
			continue
		}
		odd := false
		for _, f := range g.fields {
			gi, ok := groups[f.Name]
			if !ok || m[2*gi] < 0 {
				odd = true
				break
			}
			if !g.shapes[f.Name].MatchString(g.req.Samples[i][m[2*gi]:m[2*gi+1]]) {
				odd = true
				break
			}
		}
		if odd {
			sc.Odd++
		} else {
			sc.Plausible++
			sc.Correct++
		}
	}
	return sc
}
