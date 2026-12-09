// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package chsql compiles the pushable prefix of an SPL pipeline into a single
// ClickHouse SQL query. Each command wraps the previous query as a subquery,
// which ClickHouse flattens and optimizes itself; the SQL favors correctness
// and readability over cleverness.
package chsql

import (
	"fmt"
	"maps"
	"math"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// Kind is the static type the compiler tracks for every result column.
type Kind int

const (
	KString Kind = iota
	KNumber      // Float64 or integer
	KTime        // DateTime64
	KBool        // UInt8 result of a comparison
	KArray       // multivalue field
	// KDynamic is a search-time field: a path in the `fields` JSON
	// column, or a column holding one's value as it is (eval x=field;
	// table and fields while Schema.Multi is set, multivalue.go).
	KDynamic
)

func (k Kind) String() string {
	switch k {
	case KString:
		return "string"
	case KNumber:
		return "number"
	case KTime:
		return "time"
	case KBool:
		return "bool"
	case KArray:
		return "array"
	case KDynamic:
		return "dynamic"
	}
	return "?"
}

// Field is one materialized column of the current query layer.
type Field struct {
	Name string
	Kind Kind
}

// Schema describes the columns the current query layer produces.
type Schema struct {
	Fields []Field
	// Dynamic is true while the `fields` JSON column is still carried, so an
	// unknown name resolves to a search-time field inside it.
	Dynamic bool
	// Multi is true once search-time fields may hold several values:
	// spath without a path keeps a JSON array and a repeated XML element
	// as a JSON array in the `fields` column. Every reader of a
	// search-time field then reads its values (multivalue.go). It stays
	// set through table and fields, whose columns of search-time fields
	// keep the values as they are.
	Multi bool
	// ops are the removals and wildcard renames applied to search-time
	// fields since the base search, in pipeline order. The JSON column is
	// never rewritten; names are resolved through ops instead.
	ops []FieldOp
	// always names the columns every row has a value in: the events
	// table's own columns while no command has replaced them. Any other
	// column may be null in a row, the field missing there (presence,
	// builder.go).
	always map[string]bool
}

// FieldOp is one change to the search-time fields still inside the `fields`
// JSON column: Remove hides the fields matching a pattern (`fields -`, or
// the old name of an exact rename); From and To rename the fields matching
// From (`rename client* AS src_*`).
type FieldOp struct {
	Remove   string
	From, To string
}

func (o FieldOp) String() string {
	if o.Remove != "" {
		return "-" + o.Remove
	}
	return o.From + " AS " + o.To
}

// Lookup finds a materialized column by name.
func (s *Schema) Lookup(name string) (Field, bool) {
	for _, f := range s.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

// Names lists the materialized columns in order.
func (s *Schema) Names() []string {
	out := make([]string, len(s.Fields))
	for i, f := range s.Fields {
		out[i] = f.Name
	}
	return out
}

func (s *Schema) clone() *Schema {
	return &Schema{Fields: append([]Field(nil), s.Fields...), Dynamic: s.Dynamic, Multi: s.Multi, ops: append([]FieldOp(nil), s.ops...), always: maps.Clone(s.always)}
}

// Ops lists the search-time field changes recorded while the `fields` JSON
// column is carried.
func (s *Schema) Ops() []FieldOp { return s.ops }

// Always says every row has a value in the materialized column name: it
// is one of the events table's own columns, which are never null, and no
// command has replaced it since the base search.
func (s *Schema) Always(name string) bool { return s.always[name] }

func (s *Schema) set(name string, kind Kind) {
	delete(s.always, name)
	for i := range s.Fields {
		if s.Fields[i].Name == name {
			s.Fields[i].Kind = kind
			return
		}
	}
	s.Fields = append(s.Fields, Field{Name: name, Kind: kind})
}

// drop removes a materialized column, leaving search-time fields alone. It
// is for a column that is about to be replaced.
func (s *Schema) drop(name string) {
	delete(s.always, name)
	for i, f := range s.Fields {
		if f.Name == name {
			s.Fields = append(s.Fields[:i], s.Fields[i+1:]...)
			return
		}
	}
}

// remove deletes a field: the materialized column if there is one, and the
// search-time field of that name or pattern, so a later reference does not
// fall through to the JSON column.
func (s *Schema) remove(pattern string) {
	for i := 0; i < len(s.Fields); i++ {
		if globMatch(pattern, s.Fields[i].Name) {
			delete(s.always, s.Fields[i].Name)
			s.Fields = append(s.Fields[:i], s.Fields[i+1:]...)
			i--
		}
	}
	if s.Dynamic {
		s.ops = append(s.ops, FieldOp{Remove: pattern})
	}
}

// renameDynamic records a wildcard rename of search-time fields.
func (s *Schema) renameDynamic(from, to string) {
	if s.Dynamic {
		s.ops = append(s.ops, FieldOp{From: from, To: to})
	}
}

// resolve maps a name to the `fields` JSON paths its value can come from,
// most recent rename first, by undoing the recorded ops. It returns nothing
// when the name was removed or renamed away. Several paths come back when a
// wildcard rename may have moved a field onto a name that already existed:
// the moved value wins where present, as in Splunk.
func (s *Schema) resolve(name string) []string {
	if !s.Dynamic {
		return nil
	}
	return s.resolveAt(name, len(s.ops))
}

func (s *Schema) resolveAt(name string, n int) []string {
	for i := n - 1; i >= 0; i-- {
		op := s.ops[i]
		if op.Remove != "" {
			if spl.WildcardMatch(op.Remove, name) {
				return nil
			}
			continue
		}
		var out []string
		for _, src := range spl.WildcardSources(op.From, op.To, name) {
			out = append(out, s.resolveAt(src, i)...)
		}
		if spl.WildcardMatch(op.From, name) {
			return out // whatever had this name before was renamed away
		}
		return append(out, s.resolveAt(name, i)...)
	}
	return []string{name}
}

// String renders the schema for debugging output and golden files.
func (s *Schema) String() string {
	parts := make([]string, 0, len(s.Fields)+1)
	for _, f := range s.Fields {
		parts = append(parts, fmt.Sprintf("%s:%s", f.Name, f.Kind))
	}
	if s.Dynamic {
		parts = append(parts, "+fields")
	}
	if s.Multi {
		parts = append(parts, "+multi")
	}
	return strings.Join(parts, " ")
}

func baseSchema() *Schema {
	return &Schema{
		Fields: []Field{
			{"_time", KTime},
			{"_raw", KString},
			{"host", KString},
			{"source", KString},
			{"sourcetype", KString},
			{"index", KString},
			{"_indextime", KTime},
		},
		Dynamic: true,
		always: map[string]bool{
			"_time": true, "_raw": true, "host": true, "source": true,
			"sourcetype": true, "index": true, "_indextime": true,
		},
	}
}

// q quotes an identifier with backticks.
func q(name string) string {
	return "`" + strings.NewReplacer("\\", "\\\\", "`", "\\`").Replace(name) + "`"
}

// lit renders a string literal.
func lit(s string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(s) + "'"
}

// num renders a number the compiler computed or read as a SQL literal:
// the shortest decimal text that reads back as f. NaN and the infinities
// have no such text and are refused. Every float that reaches the SQL
// goes through here (or numberSQL, for the text a search wrote); an
// integer goes through strconv.Itoa or %d.
func num(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("%v is not a number a search can use", f)
	}
	return strconv.FormatFloat(f, 'g', -1, 64), nil
}

// finite reports whether text reads as a finite number: what a search
// compares as a number rather than as text.
func finite(text string) bool {
	f, err := strconv.ParseFloat(text, 64)
	return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
}

func isPlainIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// hasWildcard reports whether a search value carries a Splunk wildcard.
func hasWildcard(v string) bool { return strings.Contains(v, "*") }

// likePattern converts a Splunk wildcard value into a LIKE pattern literal.
func likePattern(v string) string { return lit(likeEscape(v, true)) }

// substringPattern is the LIKE pattern literal that finds v anywhere.
func substringPattern(v string) string { return lit("%" + likeEscape(v, false) + "%") }

// likeEscape escapes LIKE's own characters in v; with wildcard, a * in v
// becomes LIKE's %.
func likeEscape(v string, wildcard bool) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		switch c := v[i]; c {
		case '%':
			b.WriteString("\\%")
		case '_':
			b.WriteString("\\_")
		case '\\':
			b.WriteString("\\\\")
		case '*':
			if wildcard {
				b.WriteByte('%')
			} else {
				b.WriteByte(c)
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// isToken reports whether a term is a single token for hasToken: ASCII
// letters and digits only. ClickHouse breaks tokens at every other
// character, an underscore among them, and refuses a needle holding one.
func isToken(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// isASCII reports whether s has no byte above 127, so that ClickHouse's
// lower(), which folds ASCII only, is the whole of lower-casing it.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// globMatch matches a Splunk wildcard against a field name.
func globMatch(pattern, name string) bool { return spl.WildcardMatch(pattern, name) }
