// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

// A minimal YAML reader for the subset Sigma rules are written in
// (D317-1): block mappings and sequences, flow sequences and mappings on
// a line or a few, plain, single- and double-quoted scalars (a plain or
// quoted scalar may run over several lines), literal and folded block
// scalars with their chomping and indentation indicators, comments, and
// several documents in one file. Anchors, aliases, tags and complex keys
// are refused with the line, since no rule needs them. The repository
// carries no YAML library and the dependency rule keeps it that way.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Map is a YAML mapping that keeps its keys' order, so a rule converts
// to the same search every time.
type Map struct {
	Keys   []string
	Values map[string]any
}

// Get is the value under k.
func (m *Map) Get(k string) (any, bool) {
	if m == nil {
		return nil, false
	}
	v, ok := m.Values[k]
	return v, ok
}

// Num is a plain scalar that reads as a number, kept as written (4688,
// 1.10) so nothing is lost in a round trip.
type Num string

// Limits on what is read.
const (
	MaxDocBytes = 256 << 10
	maxDepth    = 40
)

// YAMLError is a document that does not read, with its line.
type YAMLError struct {
	Line int
	Msg  string
}

func (e *YAMLError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

type yline struct {
	n      int    // 1-based line number
	indent int    // leading spaces
	text   string // the rest, unchanged
}

type yparser struct {
	lines []yline
	pos   int
	depth int
}

// SplitDocuments cuts a file at its `---` lines; a `...` line ends a
// document. Documents holding only comments are dropped. Each part keeps
// the line number it started on.
func SplitDocuments(src string) (docs []string, starts []int) {
	src = strings.TrimPrefix(src, "\ufeff")
	src = strings.ReplaceAll(src, "\r\n", "\n")
	var cur []string
	start := 1
	flush := func() {
		body := strings.Join(cur, "\n")
		if hasContent(body) {
			docs = append(docs, body)
			starts = append(starts, start)
		}
		cur = nil
	}
	for i, l := range strings.Split(src, "\n") {
		t := strings.TrimRight(l, " \t")
		if t == "---" || strings.HasPrefix(t, "--- ") || t == "..." {
			flush()
			start = i + 2
			if strings.HasPrefix(t, "--- ") {
				// "--- value" puts content on the marker line.
				cur = append(cur, strings.TrimPrefix(t, "--- "))
				start = i + 1
			}
			continue
		}
		if len(cur) == 0 && strings.HasPrefix(t, "%") {
			continue // a directive (%YAML 1.2)
		}
		cur = append(cur, l)
	}
	flush()
	return docs, starts
}

func hasContent(s string) bool {
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		if t != "" && !strings.HasPrefix(t, "#") {
			return true
		}
	}
	return false
}

// ParseYAML reads one document. firstLine numbers its first line in the
// file, for the errors.
func ParseYAML(src string, firstLine int) (any, error) {
	if len(src) > MaxDocBytes {
		return nil, &YAMLError{Msg: fmt.Sprintf("the document is larger than %d KiB", MaxDocBytes>>10)}
	}
	p := &yparser{}
	for i, l := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		n := firstLine + i
		ind := 0
		for ind < len(l) && l[ind] == ' ' {
			ind++
		}
		if ind < len(l) && l[ind] == '\t' && strings.TrimSpace(l) != "" && !strings.HasPrefix(strings.TrimSpace(l), "#") {
			return nil, &YAMLError{Line: n, Msg: "a tab in the indentation; YAML indents with spaces"}
		}
		p.lines = append(p.lines, yline{n: n, indent: ind, text: strings.TrimRight(l[ind:], " \t\r")})
	}
	p.skipBlank()
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	v, err := p.node(0)
	if err != nil {
		return nil, err
	}
	p.skipBlank()
	if p.pos < len(p.lines) {
		return nil, p.errf("unexpected content: %q", short(p.lines[p.pos].text))
	}
	return v, nil
}

func short(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func (p *yparser) errf(format string, args ...any) error {
	n := 0
	if p.pos < len(p.lines) {
		n = p.lines[p.pos].n
	} else if len(p.lines) > 0 {
		n = p.lines[len(p.lines)-1].n
	}
	return &YAMLError{Line: n, Msg: fmt.Sprintf(format, args...)}
}

// blank says a line holds nothing but perhaps a comment.
func blank(l yline) bool { return l.text == "" || strings.HasPrefix(l.text, "#") }

func (p *yparser) skipBlank() {
	for p.pos < len(p.lines) && blank(p.lines[p.pos]) {
		p.pos++
	}
}

func isSeqItem(text string) bool { return text == "-" || strings.HasPrefix(text, "- ") }

// node reads the value that starts at the current line, indented at
// least min.
func (p *yparser) node(min int) (any, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		return nil, p.errf("nested deeper than %d levels", maxDepth)
	}
	p.skipBlank()
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	l := p.lines[p.pos]
	if l.indent < min {
		return nil, nil
	}
	if isSeqItem(l.text) {
		return p.seq(l.indent)
	}
	if _, _, ok, err := splitKey(l.text); err != nil {
		return nil, p.errf("%v", err)
	} else if ok {
		return p.mapping(l.indent)
	}
	// A scalar or a flow collection on its own line(s).
	p.pos++
	return p.inline(l.text, l.indent-1)
}

// mapping reads the keys at indentation ind.
func (p *yparser) mapping(ind int) (any, error) {
	m := &Map{Values: map[string]any{}}
	for {
		p.skipBlank()
		if p.pos >= len(p.lines) {
			break
		}
		l := p.lines[p.pos]
		if l.indent < ind {
			break
		}
		if l.indent > ind {
			return nil, p.errf("this line is indented more than the key before it")
		}
		if isSeqItem(l.text) {
			return nil, p.errf("a list item where a key was expected")
		}
		key, rest, ok, err := splitKey(l.text)
		if err != nil {
			return nil, p.errf("%v", err)
		}
		if !ok {
			return nil, p.errf("expected \"key: value\", found %q", short(l.text))
		}
		if _, dup := m.Values[key]; dup {
			return nil, p.errf("the key %q appears twice", key)
		}
		p.pos++
		v, err := p.value(rest, ind)
		if err != nil {
			return nil, err
		}
		m.Keys = append(m.Keys, key)
		m.Values[key] = v
	}
	return m, nil
}

// value reads what follows "key:" (rest) for a key at indentation ind.
func (p *yparser) value(rest string, ind int) (any, error) {
	rest = stripComment(rest)
	if rest == "" {
		p.skipBlank()
		if p.pos >= len(p.lines) {
			return nil, nil
		}
		next := p.lines[p.pos]
		// A list may sit at the key's own indentation.
		if next.indent == ind && isSeqItem(next.text) {
			return p.seq(ind)
		}
		if next.indent > ind {
			return p.node(ind + 1)
		}
		return nil, nil
	}
	return p.inline(rest, ind)
}

// seq reads the items at indentation ind.
func (p *yparser) seq(ind int) (any, error) {
	out := []any{}
	for {
		p.skipBlank()
		if p.pos >= len(p.lines) {
			break
		}
		l := p.lines[p.pos]
		if l.indent < ind {
			break
		}
		if l.indent > ind {
			return nil, p.errf("this line is indented more than the list item before it")
		}
		if !isSeqItem(l.text) {
			break
		}
		lead := 1
		for strings.HasPrefix(l.text[lead:], " ") {
			lead++
		}
		rest := l.text[lead:]
		if stripComment(rest) == "" {
			p.pos++
			p.skipBlank()
			if p.pos < len(p.lines) && p.lines[p.pos].indent > ind {
				v, err := p.node(ind + 1)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			} else {
				out = append(out, nil)
			}
			continue
		}
		_, _, isKey, err := splitKey(rest)
		if err != nil {
			return nil, p.errf("%v", err)
		}
		if isKey || isSeqItem(rest) {
			// "- key: value" or "- - x": the rest is a node of its own at
			// the column it starts in.
			p.lines[p.pos] = yline{n: l.n, indent: ind + lead, text: rest}
			v, err := p.node(ind + lead)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		p.pos++
		v, err := p.inline(rest, ind)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// splitKey splits "key: rest". ok is false for a line that is not a
// mapping entry.
func splitKey(text string) (key, rest string, ok bool, err error) {
	if text == "" {
		return "", "", false, nil
	}
	switch text[0] {
	case '"', '\'':
		s, n, qerr := readQuoted(text)
		if qerr != nil {
			return "", "", false, nil // a quoted scalar running on; not a key
		}
		after := text[n:]
		t := strings.TrimLeft(after, " ")
		if strings.HasPrefix(t, ":") && (len(t) == 1 || t[1] == ' ') {
			return s, t[1:], true, nil
		}
		return "", "", false, nil
	case '?':
		if text == "?" || strings.HasPrefix(text, "? ") {
			return "", "", false, fmt.Errorf("complex keys (?) are not supported")
		}
	case '[', '{':
		return "", "", false, nil
	case '&', '!':
		return "", "", false, fmt.Errorf("anchors and tags are not supported")
	}
	if strings.HasPrefix(text, "- ") || text == "-" {
		return "", "", false, nil
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c == '#' && i > 0 && text[i-1] == ' ' {
			return "", "", false, nil
		}
		if c == ':' && (i+1 == len(text) || text[i+1] == ' ') {
			return strings.TrimRight(text[:i], " "), text[i+1:], true, nil
		}
	}
	return "", "", false, nil
}

// stripComment drops a trailing comment from a plain value and trims it.
func stripComment(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "#") {
		return ""
	}
	if s == "" || s[0] == '"' || s[0] == '\'' || s[0] == '[' || s[0] == '{' {
		return s
	}
	if i := strings.Index(s, " #"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

// inline reads a value that starts on the current line's remainder
// (text), whose continuation lines are indented more than parent.
func (p *yparser) inline(text string, parent int) (any, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, nil
	}
	switch text[0] {
	case '|', '>':
		return p.block(text, parent)
	case '"', '\'':
		return p.quoted(text, parent)
	case '[', '{':
		return p.flow(text, parent)
	case '&', '!':
		return nil, p.errf("anchors and tags are not supported")
	case '@', '`':
		return nil, p.errf("a plain value cannot start with %q; quote it", text[0])
	}
	// A plain scalar, perhaps over several lines.
	parts := []string{stripComment(text)}
	if strings.HasPrefix(text, "#") {
		parts = nil
	}
	if i := strings.Index(text, " #"); i >= 0 {
		// A comment ends the scalar: nothing continues it.
		return resolvePlain(strings.TrimSpace(text[:i])), nil
	}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.text == "" {
			// A blank line inside a plain scalar is a line break, if
			// the scalar goes on after it.
			j := p.pos
			for j < len(p.lines) && p.lines[j].text == "" {
				j++
			}
			if j < len(p.lines) && p.lines[j].indent > parent && !strings.HasPrefix(p.lines[j].text, "#") {
				for k := p.pos; k < j; k++ {
					parts = append(parts, "\n")
				}
				p.pos = j
				continue
			}
			break
		}
		if l.indent <= parent || strings.HasPrefix(l.text, "#") {
			break
		}
		if _, _, isKey, _ := splitKey(l.text); isKey { // best effort: a line that is no key continues the value
			return nil, p.errf("a key inside a multi-line value; check the indentation")
		}
		t := l.text
		if i := strings.Index(t, " #"); i >= 0 {
			parts = append(parts, strings.TrimSpace(t[:i]))
			p.pos++
			break
		}
		parts = append(parts, strings.TrimSpace(t))
		p.pos++
	}
	return resolvePlain(foldParts(parts)), nil
}

// foldParts joins a multi-line scalar's lines: a space between lines,
// a blank line a line break.
func foldParts(parts []string) string {
	var b strings.Builder
	for i, s := range parts {
		if s == "\n" {
			b.WriteString("\n")
			continue
		}
		if i > 0 && parts[i-1] != "\n" {
			b.WriteByte(' ')
		}
		b.WriteString(s)
	}
	return b.String()
}

var (
	intRe   = regexp.MustCompile(`^[-+]?(0|[1-9][0-9]*)$`)
	floatRe = regexp.MustCompile(`^[-+]?([0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)([eE][-+]?[0-9]+)?$`)
)

func resolvePlain(s string) any {
	switch s {
	case "", "~", "null", "Null", "NULL":
		return nil
	case "true", "True", "TRUE":
		return true
	case "false", "False", "FALSE":
		return false
	}
	if intRe.MatchString(s) || floatRe.MatchString(s) {
		return Num(s)
	}
	return s
}

// quoted reads a quoted scalar that may run over lines.
func (p *yparser) quoted(text string, parent int) (any, error) {
	buf := text
	for {
		s, n, err := readQuoted(buf)
		if err == nil {
			if rest := stripComment(buf[n:]); rest != "" {
				return nil, p.errf("unexpected %q after a quoted value", short(rest))
			}
			return s, nil
		}
		if err != errUnterminated || p.pos >= len(p.lines) || (p.lines[p.pos].indent <= parent && p.lines[p.pos].text != "") {
			return nil, p.errf("%v", err)
		}
		// The scalar runs on: lines fold as in a plain scalar.
		next := p.lines[p.pos]
		p.pos++
		if next.text == "" {
			buf += "\n"
			continue
		}
		if strings.HasSuffix(buf, "\n") {
			buf += next.text
		} else {
			buf += " " + next.text
		}
	}
}

var errUnterminated = fmt.Errorf("a quoted value or a bracket is not closed")

// readQuoted reads a single- or double-quoted scalar at the start of s
// and returns it and the bytes it took.
func readQuoted(s string) (string, int, error) {
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		if q == '\'' {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return b.String(), i + 1, nil
			}
			b.WriteByte(c)
			continue
		}
		switch c {
		case '"':
			return b.String(), i + 1, nil
		case '\\':
			if i+1 >= len(s) {
				return "", 0, errUnterminated
			}
			i++
			switch e := s[i]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '0':
				b.WriteByte(0)
			case '\\', '"', '/', ' ':
				b.WriteByte(e)
			case 'x', 'u', 'U':
				size := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
				if i+size >= len(s) {
					return "", 0, fmt.Errorf("a short \\%c escape", e)
				}
				r, err := strconv.ParseUint(s[i+1:i+1+size], 16, 32)
				if err != nil {
					return "", 0, fmt.Errorf("a bad \\%c escape", e)
				}
				b.WriteRune(rune(r))
				i += size
			default:
				return "", 0, fmt.Errorf("an unknown escape \\%c in a double-quoted value", e)
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, errUnterminated
}

// block reads a literal (|) or folded (>) block scalar.
func (p *yparser) block(header string, parent int) (any, error) {
	h := stripComment(header)
	style := h[0]
	chomp := byte(0)
	explicit := 0
	for _, c := range []byte(h[1:]) {
		switch {
		case c == '-' || c == '+':
			if chomp != 0 {
				return nil, p.errf("a block scalar header with two chomping indicators")
			}
			chomp = c
		case c >= '1' && c <= '9':
			if explicit != 0 {
				return nil, p.errf("a block scalar header with two indentation indicators")
			}
			explicit = int(c - '0')
		default:
			return nil, p.errf("a bad block scalar header %q", h)
		}
	}
	// The content: every following line that is blank or indented more
	// than the parent.
	start := p.pos
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.text != "" && l.indent <= parent {
			break
		}
		p.pos++
	}
	raw := p.lines[start:p.pos]
	ind := 0
	if explicit > 0 {
		ind = max(parent, 0) + explicit
	} else {
		for _, l := range raw {
			if l.text != "" {
				ind = l.indent
				break
			}
		}
	}
	var lines []string
	for _, l := range raw {
		if l.text == "" {
			lines = append(lines, "")
			continue
		}
		if l.indent < ind {
			return nil, &YAMLError{Line: l.n, Msg: "a block scalar line indented less than the first"}
		}
		lines = append(lines, strings.Repeat(" ", l.indent-ind)+l.text)
	}
	// Trailing blank lines belong to chomping.
	trail := 0
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
		trail++
	}
	var body string
	if style == '|' {
		body = strings.Join(lines, "\n")
	} else {
		// Folded: lines join with a space, a blank line is a line break,
		// and more-indented lines keep their breaks.
		var b strings.Builder
		more := func(l string) bool { return strings.HasPrefix(l, " ") }
		lastMore := false
		for i, l := range lines {
			switch {
			case l == "":
				b.WriteByte('\n')
				continue
			case i == 0:
			case lines[i-1] == "":
				if lastMore || more(l) {
					b.WriteByte('\n')
				}
			case more(l) || more(lines[i-1]):
				b.WriteByte('\n')
			default:
				b.WriteByte(' ')
			}
			b.WriteString(l)
			lastMore = more(l)
		}
		body = b.String()
	}
	if len(lines) == 0 {
		return "", nil
	}
	switch chomp {
	case '-':
		return body, nil
	case '+':
		return body + "\n" + strings.Repeat("\n", trail), nil
	default:
		return body + "\n", nil
	}
}

// flow reads a flow sequence or mapping, which may run over lines.
func (p *yparser) flow(text string, parent int) (any, error) {
	buf := text
	for {
		f := &flowReader{s: buf}
		v, err := f.value()
		if err == nil {
			f.space()
			if rest := stripComment(f.s[f.i:]); rest != "" {
				return nil, p.errf("unexpected %q after a flow collection", short(rest))
			}
			return v, nil
		}
		if err != errUnterminated || p.pos >= len(p.lines) || (p.lines[p.pos].indent <= parent && p.lines[p.pos].text != "") {
			return nil, p.errf("%v", err)
		}
		buf += " " + stripComment(p.lines[p.pos].text)
		p.pos++
	}
}

type flowReader struct {
	s     string
	i     int
	depth int
}

func (f *flowReader) space() {
	for f.i < len(f.s) && (f.s[f.i] == ' ' || f.s[f.i] == '\t') {
		f.i++
	}
}

func (f *flowReader) value() (any, error) {
	f.space()
	if f.i >= len(f.s) {
		return nil, errUnterminated
	}
	f.depth++
	defer func() { f.depth-- }()
	if f.depth > maxDepth {
		return nil, fmt.Errorf("nested deeper than %d levels", maxDepth)
	}
	switch f.s[f.i] {
	case '[':
		f.i++
		out := []any{}
		for {
			f.space()
			if f.i >= len(f.s) {
				return nil, errUnterminated
			}
			if f.s[f.i] == ']' {
				f.i++
				return out, nil
			}
			v, err := f.value()
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			f.space()
			if f.i >= len(f.s) {
				return nil, errUnterminated
			}
			switch f.s[f.i] {
			case ',':
				f.i++
			case ']':
			default:
				return nil, fmt.Errorf("expected , or ] in a flow sequence, found %q", f.s[f.i])
			}
		}
	case '{':
		f.i++
		m := &Map{Values: map[string]any{}}
		for {
			f.space()
			if f.i >= len(f.s) {
				return nil, errUnterminated
			}
			if f.s[f.i] == '}' {
				f.i++
				return m, nil
			}
			k, err := f.scalar(true)
			if err != nil {
				return nil, err
			}
			key := fmt.Sprint(k)
			if k == nil {
				key = ""
			}
			f.space()
			var v any
			if f.i < len(f.s) && f.s[f.i] == ':' {
				f.i++
				f.space()
				if f.i < len(f.s) && (f.s[f.i] == ',' || f.s[f.i] == '}') {
					v = nil
				} else if v, err = f.value(); err != nil {
					return nil, err
				}
			}
			if _, dup := m.Values[key]; dup {
				return nil, fmt.Errorf("the key %q appears twice", key)
			}
			m.Keys = append(m.Keys, key)
			m.Values[key] = v
			f.space()
			if f.i >= len(f.s) {
				return nil, errUnterminated
			}
			switch f.s[f.i] {
			case ',':
				f.i++
			case '}':
			default:
				return nil, fmt.Errorf("expected , or } in a flow mapping, found %q", f.s[f.i])
			}
		}
	}
	return f.scalar(false)
}

// scalar reads a quoted or plain scalar inside a flow collection; a
// plain one ends at , ] } (and at ": " for a key).
func (f *flowReader) scalar(key bool) (any, error) {
	f.space()
	if f.i >= len(f.s) {
		return nil, errUnterminated
	}
	if c := f.s[f.i]; c == '"' || c == '\'' {
		s, n, err := readQuoted(f.s[f.i:])
		if err != nil {
			return nil, err
		}
		f.i += n
		return s, nil
	}
	start := f.i
	for f.i < len(f.s) {
		c := f.s[f.i]
		if c == ',' || c == ']' || c == '}' || c == '[' || c == '{' {
			break
		}
		if c == ':' && (f.i+1 == len(f.s) || f.s[f.i+1] == ' ' || f.s[f.i+1] == ',' || key) {
			break
		}
		f.i++
	}
	return resolvePlain(strings.TrimSpace(f.s[start:f.i])), nil
}
