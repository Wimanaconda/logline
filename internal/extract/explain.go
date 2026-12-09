// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"fmt"
	"strconv"
	"strings"
)

// Explaining a regex in plain words (D335-4): the page colors the regex
// by its parts and lists each part with what it matches, for someone
// who does not read regular expressions. The parser here only splits and
// names the syntax; whether a regex is valid is RE2's to say (Compile),
// and a regex it cannot follow is shown as one part.

// Token is a piece of the regex's text, in order, for coloring:
// literal, class, escape, any, anchor, group, close, quant, alt or flag.
// Field names the group a piece is in, if any.
type Token struct {
	Text  string `json:"text"`
	Kind  string `json:"kind"`
	Field string `json:"field,omitempty"`
}

// Part is one step of the regex at its top level, with what it matches
// in words.
type Part struct {
	Text  string `json:"text"`
	Words string `json:"words"`
	Kind  string `json:"kind"`
	Field string `json:"field,omitempty"`
}

// Explanation is a regex's tokens and parts.
type Explanation struct {
	Regex  string  `json:"regex"`
	Tokens []Token `json:"tokens"`
	Parts  []Part  `json:"parts"`
}

type node struct {
	kind       string // seq, alt, group, class, escape, literal, any, anchor, repeat, flag
	start, end int
	kids       []*node
	name       string // a named group's
	capture    bool
	lit        string // literal text
	min, max   int    // repeat; max -1 is no limit
	lazy       bool
	quant      string // the quantifier's text
	flags      string
	dotAll     bool
}

type rxParser struct {
	s      string
	i      int
	dotAll bool
	// depth is how many groups the parser is inside; past maxGroupDepth
	// the regex is explained as one literal, so a regex of nothing but
	// "(" cannot use up the stack. Go's regexp refuses deeper nesting
	// than this anyway.
	depth int
}

// maxGroupDepth bounds the groups nested in a regex Explain reads.
const maxGroupDepth = 1000

// Explain splits a regex into tokens and parts with words.
func Explain(re string) Explanation {
	out := Explanation{Regex: re}
	p := &rxParser{s: re}
	root, err := p.alt()
	if err != nil || p.i != len(re) {
		out.Tokens = []Token{{Text: re, Kind: "literal"}}
		out.Parts = []Part{{Text: re, Words: "a regular expression this page cannot break into parts", Kind: "literal"}}
		return out
	}
	emitTokens(re, root, "", &out.Tokens)
	items := []*node{root}
	if root.kind == "seq" {
		items = root.kids
	}
	for _, n := range items {
		part := Part{Text: re[n.start:n.end], Words: words(n), Kind: partKind(n)}
		if g := groupOf(n); g != nil && g.name != "" {
			part.Field = g.name
		}
		out.Parts = append(out.Parts, part)
	}
	return out
}

func partKind(n *node) string {
	if n.kind == "repeat" {
		return partKind(n.kids[0])
	}
	return n.kind
}

func groupOf(n *node) *node {
	if n.kind == "repeat" {
		return groupOf(n.kids[0])
	}
	if n.kind == "group" {
		return n
	}
	return nil
}

func (p *rxParser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *rxParser) alt() (*node, error) {
	start := p.i
	first, err := p.seq()
	if err != nil {
		return nil, err
	}
	if p.peek() != '|' {
		return first, nil
	}
	n := &node{kind: "alt", start: start, kids: []*node{first}}
	for p.peek() == '|' {
		p.i++
		s, err := p.seq()
		if err != nil {
			return nil, err
		}
		n.kids = append(n.kids, s)
	}
	n.end = p.i
	return n, nil
}

func (p *rxParser) seq() (*node, error) {
	n := &node{kind: "seq", start: p.i}
	for p.i < len(p.s) && p.peek() != '|' && p.peek() != ')' {
		a, err := p.atom()
		if err != nil {
			return nil, err
		}
		a = p.quantify(a)
		// Literal characters in a row are one part.
		if last := len(n.kids) - 1; a.kind == "literal" && last >= 0 && n.kids[last].kind == "literal" && n.kids[last].end == a.start {
			n.kids[last].lit += a.lit
			n.kids[last].end = a.end
			continue
		}
		n.kids = append(n.kids, a)
	}
	n.end = p.i
	if len(n.kids) == 1 {
		return n.kids[0], nil
	}
	return n, nil
}

func (p *rxParser) quantify(a *node) *node {
	if p.i >= len(p.s) {
		return a
	}
	start := p.i
	mn, mx := -1, -1
	switch p.peek() {
	case '*':
		mn, mx = 0, -1
		p.i++
	case '+':
		mn, mx = 1, -1
		p.i++
	case '?':
		mn, mx = 0, 1
		p.i++
	case '{':
		j := strings.IndexByte(p.s[p.i:], '}')
		if j < 0 {
			return a
		}
		body := p.s[p.i+1 : p.i+j]
		lo, hi, comma := strings.Cut(body, ",")
		n1, err := strconv.Atoi(lo)
		if err != nil {
			return a // a literal {
		}
		mn, mx = n1, n1
		if comma {
			mx = -1
			if hi != "" {
				n2, err := strconv.Atoi(hi)
				if err != nil {
					return a
				}
				mx = n2
			}
		}
		p.i += j + 1
	default:
		return a
	}
	lazy := false
	if p.peek() == '?' {
		lazy = true
		p.i++
	}
	return &node{kind: "repeat", start: a.start, end: p.i, kids: []*node{a}, min: mn, max: mx, lazy: lazy, quant: p.s[start:p.i]}
}

func (p *rxParser) atom() (*node, error) {
	start := p.i
	c := p.s[p.i]
	switch c {
	case '(':
		return p.group()
	case '[':
		j := classEnd(p.s, p.i)
		if j < 0 {
			return nil, fmt.Errorf("an open [")
		}
		p.i = j
		return &node{kind: "class", start: start, end: j, lit: p.s[start:j]}, nil
	case '\\':
		if p.i+1 >= len(p.s) {
			return nil, fmt.Errorf("a trailing backslash")
		}
		e := p.s[p.i+1]
		p.i += 2
		switch e {
		case 'd', 'D', 'w', 'W', 's', 'S':
			return &node{kind: "escape", start: start, end: p.i, lit: string(e)}, nil
		case 'b', 'B', 'A', 'z':
			return &node{kind: "anchor", start: start, end: p.i, lit: `\` + string(e)}, nil
		case 'p', 'P':
			if p.peek() == '{' {
				j := strings.IndexByte(p.s[p.i:], '}')
				if j < 0 {
					return nil, fmt.Errorf("an open \\p{")
				}
				p.i += j + 1
			} else {
				if p.i >= len(p.s) {
					return nil, fmt.Errorf("a \\%c without its class", e)
				}
				p.i++
			}
			return &node{kind: "escape", start: start, end: p.i, lit: p.s[start+1 : p.i]}, nil
		case 'x':
			if p.peek() == '{' {
				j := strings.IndexByte(p.s[p.i:], '}')
				if j < 0 {
					return nil, fmt.Errorf("an open \\x{")
				}
				v, _ := strconv.ParseUint(p.s[p.i+1:p.i+j], 16, 32) // best effort: RE2 checks it
				p.i += j + 1
				return &node{kind: "literal", start: start, end: p.i, lit: string(rune(v))}, nil
			}
			if p.i+2 > len(p.s) {
				return nil, fmt.Errorf("a short \\x")
			}
			v, _ := strconv.ParseUint(p.s[p.i:p.i+2], 16, 8) // best effort: RE2 checks it
			p.i += 2
			return &node{kind: "literal", start: start, end: p.i, lit: string(rune(v))}, nil
		case 't':
			return &node{kind: "literal", start: start, end: p.i, lit: "\t"}, nil
		case 'n':
			return &node{kind: "literal", start: start, end: p.i, lit: "\n"}, nil
		case 'r':
			return &node{kind: "literal", start: start, end: p.i, lit: "\r"}, nil
		}
		return &node{kind: "literal", start: start, end: p.i, lit: string(e)}, nil
	case '.':
		p.i++
		return &node{kind: "any", start: start, end: p.i, dotAll: p.dotAll}, nil
	case '^', '$':
		p.i++
		return &node{kind: "anchor", start: start, end: p.i, lit: string(c)}, nil
	}
	// One character, which may be several bytes.
	r := []rune(p.s[p.i:])[0]
	p.i += len(string(r))
	return &node{kind: "literal", start: start, end: p.i, lit: string(r)}, nil
}

// classEnd is the index after the ] that closes the class opening at i.
func classEnd(s string, i int) int {
	j := i + 1
	if j < len(s) && s[j] == '^' {
		j++
	}
	if j < len(s) && s[j] == ']' {
		j++ // a ] first is a literal
	}
	for j < len(s) {
		switch s[j] {
		case '\\':
			j += 2
			continue
		case '[':
			if strings.HasPrefix(s[j:], "[:") {
				if k := strings.Index(s[j+2:], ":]"); k >= 0 {
					j += k + 4
					continue
				}
			}
		case ']':
			return j + 1
		}
		j++
	}
	return -1
}

func (p *rxParser) group() (*node, error) {
	start := p.i
	p.i++ // (
	n := &node{kind: "group", start: start, capture: true}
	if strings.HasPrefix(p.s[p.i:], "?") {
		rest := p.s[p.i:]
		switch {
		case strings.HasPrefix(rest, "?P<"), strings.HasPrefix(rest, "?<"):
			k := strings.IndexByte(rest, '>')
			if k < 0 {
				return nil, fmt.Errorf("an unclosed group name")
			}
			n.name = rest[strings.IndexByte(rest, '<')+1 : k]
			p.i += k + 1
		case strings.HasPrefix(rest, "?:"):
			n.capture = false
			p.i += 2
		default:
			// Flags: (?i) (?s) (?i:...)
			k := strings.IndexAny(rest, ":)")
			if k < 0 {
				return nil, fmt.Errorf("an unclosed flag group")
			}
			flags := rest[1:k]
			if strings.Contains(flags, "s") && !strings.Contains(flags, "-") {
				p.dotAll = true
			}
			if rest[k] == ')' {
				p.i += k + 1
				return &node{kind: "flag", start: start, end: p.i, flags: flags}, nil
			}
			n.capture = false
			n.flags = flags
			p.i += k + 1
		}
	}
	if p.depth++; p.depth > maxGroupDepth {
		return nil, fmt.Errorf("groups nested more than %d deep", maxGroupDepth)
	}
	inner, err := p.alt()
	p.depth--
	if err != nil {
		return nil, err
	}
	if p.peek() != ')' {
		return nil, fmt.Errorf("an unclosed group")
	}
	p.i++
	n.kids = []*node{inner}
	n.end = p.i
	return n, nil
}

// emitTokens writes the coloring tokens in source order.
func emitTokens(re string, n *node, field string, out *[]Token) {
	switch n.kind {
	case "seq":
		for _, k := range n.kids {
			emitTokens(re, k, field, out)
		}
	case "alt":
		for i, k := range n.kids {
			if i > 0 {
				*out = append(*out, Token{Text: "|", Kind: "alt", Field: field})
			}
			emitTokens(re, k, field, out)
		}
	case "group":
		inner := n.kids[0]
		if n.name != "" {
			field = n.name
		}
		*out = append(*out, Token{Text: re[n.start:inner.start], Kind: "group", Field: field})
		emitTokens(re, inner, field, out)
		*out = append(*out, Token{Text: ")", Kind: "group", Field: field})
	case "repeat":
		emitTokens(re, n.kids[0], field, out)
		*out = append(*out, Token{Text: n.quant, Kind: "quant", Field: field})
	default:
		kind := n.kind
		if kind == "flag" {
			kind = "flag"
		}
		*out = append(*out, Token{Text: re[n.start:n.end], Kind: kind, Field: field})
	}
}

// ---- words -------------------------------------------------------------------------

// words says what a node matches.
func words(n *node) string {
	switch n.kind {
	case "seq":
		var ws []string
		for _, k := range n.kids {
			ws = append(ws, words(k))
		}
		return strings.Join(ws, ", then ")
	case "alt":
		var ws []string
		for _, k := range n.kids {
			if k.kind == "seq" && len(k.kids) == 0 {
				ws = append(ws, "nothing")
				continue
			}
			ws = append(ws, words(k))
		}
		return "either " + strings.Join(ws, ", or ")
	case "group":
		inner := words(n.kids[0])
		if n.kids[0].kind == "seq" && len(n.kids[0].kids) == 0 {
			inner = "nothing"
		}
		switch {
		case n.name != "":
			return "the value of " + n.name + ": " + inner
		case strings.Contains(n.flags, "i"):
			return inner + ", in any case"
		}
		return inner
	case "flag":
		var ws []string
		if strings.Contains(n.flags, "i") {
			ws = append(ws, "letters match in any case from here")
		}
		if strings.Contains(n.flags, "s") {
			ws = append(ws, "a dot also matches a line break from here")
		}
		if strings.Contains(n.flags, "m") {
			ws = append(ws, "^ and $ match at each line from here")
		}
		if len(ws) == 0 {
			return "a setting: (?" + n.flags + ")"
		}
		return strings.Join(ws, "; ")
	case "anchor":
		switch n.lit {
		case "^", `\A`:
			return "the start of the event"
		case "$", `\z`:
			return "the end of the event"
		case `\b`:
			return "a word boundary"
		case `\B`:
			return "a place that is not a word boundary"
		}
	case "literal":
		return literalWords(n.lit)
	case "repeat":
		return repeatWords(n)
	}
	one, _ := charWords(n)
	return one
}

func literalWords(s string) string {
	switch {
	case s == " ":
		return "a space"
	case strings.Trim(s, " ") == "":
		return fmt.Sprintf("%d spaces", len(s))
	case s == "\t":
		return "a tab"
	case s == "\n":
		return "a line break"
	}
	return "the text " + strconv.Quote(s)
}

// charWords is what a one-character node matches, one and several.
func charWords(n *node) (one, many string) {
	switch n.kind {
	case "escape":
		switch n.lit {
		case "d":
			return "a digit", "digits"
		case "D":
			return "a character that is not a digit", "characters that are not digits"
		case "w":
			return "a letter, digit or underscore", "letters, digits or underscores"
		case "W":
			return "a character that is not a letter, digit or underscore", "characters that are not letters, digits or underscores"
		case "s":
			return "a space, tab or line break", "spaces, tabs or line breaks"
		case "S":
			return "a character that is not a space", "characters that are not spaces"
		}
		return "a character of the class " + n.lit, "characters of the class " + n.lit
	case "any":
		if n.dotAll {
			return "any character", "any characters"
		}
		return "any character but a line break", "any characters but line breaks"
	case "class":
		return classWords(n.lit)
	case "literal":
		if n.lit == " " {
			return "a space", "spaces"
		}
		q := strconv.Quote(n.lit)
		return q, q + " characters"
	case "group":
		w := words(n)
		return w, w
	}
	w := words(n)
	return w, w
}

// classWords describes a [...] class.
func classWords(c string) (one, many string) {
	body := c[1 : len(c)-1]
	neg := strings.HasPrefix(body, "^")
	if neg {
		body = body[1:]
	}
	var items []string
	known := map[string]string{
		"A-Za-z": "a letter", "a-zA-Z": "a letter", "a-z": "a lower-case letter", "A-Z": "an upper-case letter", "0-9": "a digit",
		"0-9A-Fa-f": "a hex digit", "0-9a-fA-F": "a hex digit", "A-Fa-f0-9": "a hex digit", "a-fA-F0-9": "a hex digit", "0-9a-f": "a hex digit",
	}
	if w, ok := known[body]; ok && !neg {
		return w, pluralOf(w)
	}
	for i := 0; i < len(body); {
		switch {
		case body[i] == '\\' && i+1 < len(body):
			switch e := body[i+1]; e {
			case 'd':
				items = append(items, "digits")
			case 'w':
				items = append(items, "letters, digits, underscores")
			case 's':
				items = append(items, "spaces")
			case 'W':
				items = append(items, "non-word characters")
			case 'S':
				items = append(items, "non-spaces")
			case 'D':
				items = append(items, "non-digits")
			case 'n':
				items = append(items, "line breaks")
			case 't':
				items = append(items, "tabs")
			default:
				items = append(items, strconv.Quote(string(e)))
			}
			i += 2
		case i+2 < len(body) && body[i+1] == '-':
			items = append(items, fmt.Sprintf("%c to %c", body[i], body[i+2]))
			i += 3
		case body[i] == ' ':
			items = append(items, "spaces")
			i++
		default:
			r := []rune(body[i:])[0]
			items = append(items, strconv.Quote(string(r)))
			i += len(string(r))
		}
	}
	list := joinOr(items)
	if neg {
		return "a character other than " + list, "characters other than " + list
	}
	return "one of " + list, "characters among " + list
}

func pluralOf(w string) string {
	w = strings.TrimPrefix(strings.TrimPrefix(w, "a "), "an ")
	return w + "s"
}

func joinOr(items []string) string {
	switch len(items) {
	case 0:
		return "nothing"
	case 1:
		return items[0]
	}
	return strings.Join(items[:len(items)-1], ", ") + " or " + items[len(items)-1]
}

func repeatWords(n *node) string {
	k := n.kids[0]
	one, many := charWords(k)
	single := k.kind == "escape" || k.kind == "class" || k.kind == "any" || k.kind == "literal" && len([]rune(k.lit)) == 1
	var w string
	switch {
	case n.min == 0 && n.max == 1:
		if single {
			w = "optionally " + one
		} else {
			w = "optionally: " + words(k)
		}
	case !single:
		w = "(" + words(k) + ")"
		switch {
		case n.min == 0 && n.max < 0:
			w += ", any number of times"
		case n.min == 1 && n.max < 0:
			w += ", one or more times"
		case n.max < 0:
			w += fmt.Sprintf(", at least %d times", n.min)
		case n.min == n.max:
			w += fmt.Sprintf(", %d times", n.min)
		default:
			w += fmt.Sprintf(", %d to %d times", n.min, n.max)
		}
	case n.min == 0 && n.max < 0:
		w = "any number of " + many
	case n.min == 1 && n.max < 0:
		w = "one or more " + many
	case n.max < 0:
		w = fmt.Sprintf("at least %d %s", n.min, many)
	case n.min == n.max:
		w = fmt.Sprintf("exactly %d %s", n.min, many)
	default:
		w = fmt.Sprintf("%d to %d %s", n.min, n.max, many)
	}
	if n.lazy && n.max != n.min {
		w += ", as few as possible"
	}
	return w
}
