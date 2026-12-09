// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package extract is the field extractor's half of search-time fields
// (docs/EXTRACTIONS.md, #335): extractions made by pointing at values in
// sample events, by naming the columns of a delimited event, by picking
// the keys of key=value pairs, by choosing JSON or XML paths, or by
// writing a regular expression. Each compiles to what a sourcetype's
// `search_time` holds (regexes with named groups, calculated fields,
// aliases for the CIM names), and the planner applies it exactly as it
// applies a hand-written `extract` regex.
//
// The extractions are a layer of their own over the sourcetypes (D335-1):
// kept in field-extractions.json on the engine's state, by sourcetype
// name, so a built-in sourcetype, a library copy or an app's sourcetype
// keeps them through an upgrade that replaces its definition.
package extract

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
)

// File is the store's document.
const File = "field-extractions.json"

// Limits.
const (
	MaxExtractions = 2000
	MaxFields      = 64
	MaxRegex       = 8192
	MaxDescription = 2000
	MaxName        = 120
	MaxSamples     = 1000
	MaxSampleBytes = 32 << 10
)

// Methods: how the extraction was made, which decides how it compiles.
const (
	// MethodRegex is a regular expression written by hand; every named
	// group is a field.
	MethodRegex = "regex"
	// MethodHighlight is a regular expression generated from values
	// highlighted in sample events (generate.go); it is kept and applied
	// as a regex, and the method only says how the page edits it.
	MethodHighlight = "highlight"
	// MethodDelimited reads columns split by a delimiter.
	MethodDelimited = "delimited"
	// MethodKV reads the values of named keys in key=value pairs.
	MethodKV = "kv"
	// MethodJSON reads JSON paths, of an event that is JSON or holds a
	// JSON object in its text.
	MethodJSON = "json"
	// MethodXML reads XML element and attribute paths.
	MethodXML = "xml"
)

// Methods in the order the page offers them.
var Methods = []string{MethodHighlight, MethodDelimited, MethodKV, MethodJSON, MethodXML, MethodRegex}

// Field is one field an extraction gives.
type Field struct {
	Name string `json:"name"`
	// Column is the delimited column, from 1.
	Column int `json:"column,omitempty"`
	// Key is the key=value key.
	Key string `json:"key,omitempty"`
	// Path is the JSON path (a.b[0].c) or XML path (Event/System/EventID,
	// with @attr for an attribute).
	Path string `json:"path,omitempty"`
	// CIM is the Common Information Model name the field is also known
	// by (an alias); "" is none.
	CIM string `json:"cim,omitempty"`
}

// Delimited is how a delimited event splits.
type Delimited struct {
	// Delimiter is the text between columns: "," "\t" "|" ";" " " or
	// any other string.
	Delimiter string `json:"delimiter"`
	// Quoted columns may be in double quotes, with the delimiter inside.
	Quoted bool `json:"quoted,omitempty"`
	// After is literal text the columns start after (a syslog header
	// before a CSV body); "" starts at the beginning of the event.
	After string `json:"after,omitempty"`
}

// KV is how key=value pairs are written.
type KV struct {
	// Separator is between a key and its value: "=" (the default) or ":".
	Separator string `json:"separator,omitempty"`
}

// Extraction is one saved extraction.
type Extraction struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Sourcetype is the events it applies to.
	Sourcetype string `json:"sourcetype"`
	Method     string `json:"method"`
	// Regex is the regex and highlight methods' expression.
	Regex     string     `json:"regex,omitempty"`
	Delimited *Delimited `json:"delimited,omitempty"`
	KV        *KV        `json:"kv,omitempty"`
	Fields    []Field    `json:"fields"`
	// Disabled keeps it without applying it.
	Disabled bool `json:"disabled,omitempty"`
	// Roles limits who sees the fields: the searches of an account
	// holding one of these roles apply it; empty is everyone.
	Roles     []string  `json:"roles,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// ValidationError is an extraction the store refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, a ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, a...)}
}

// Errors.
var (
	ErrNotFound = errors.New("no such field extraction")
	ErrConflict = errors.New("the extraction changed since it was loaded; reload and try again")
	ErrExists   = errors.New("an extraction with that id exists")
)

var (
	idRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	fieldRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	sourcetypeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.-]{0,62}$`)
	roleRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	kvKeyRe      = regexp.MustCompile(`^[A-Za-z0-9_@$][A-Za-z0-9_.@$/-]{0,127}$`)
	jsonPathRe   = regexp.MustCompile(`^[A-Za-z0-9_@$-]+(?:\[\d+\])*(?:\.[A-Za-z0-9_@$-]+(?:\[\d+\])*)*$`)
	xmlSeg       = `[A-Za-z_][A-Za-z0-9_.:-]*(?:\[@[A-Za-z_][A-Za-z0-9_.:-]*=[A-Za-z0-9_.:-]{1,64}\])?`
	xmlPathRe    = regexp.MustCompile(`^` + xmlSeg + `(?:/` + xmlSeg + `)*(?:/@[A-Za-z_][A-Za-z0-9_.:-]*)?$`)
	xmlPredRe    = regexp.MustCompile(`^([^\[]+)(?:\[@([^=]+)=([^\]]+)\])?$`)
	slugRe       = regexp.MustCompile(`[^a-z0-9]+`)
)

// Slug makes an id from a name.
func Slug(name string) string {
	s := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(s) > 48 {
		s = strings.Trim(s[:48], "-")
	}
	if s == "" {
		s = "extraction"
	}
	return s
}

// FieldName makes a field name from a key or a path: letters, digits and
// underscores, not starting with a digit or an underscore.
func FieldName(s string) string {
	var b strings.Builder
	under := false
	for _, r := range s {
		ok := r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		switch {
		case ok:
			b.WriteRune(r)
			under = r == '_'
		case !under && b.Len() > 0:
			b.WriteByte('_')
			under = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "field"
	}
	if out[0] >= '0' && out[0] <= '9' {
		out = "f_" + out
	}
	if reserved[out] {
		out += "_value"
	}
	if len(out) > 64 {
		out = strings.TrimRight(out[:64], "_")
	}
	return out
}

// Validate normalizes and checks an extraction, compiles it and checks
// the compiled half the way a sourcetype's search_time is checked.
func (x *Extraction) Validate() error {
	x.Name = strings.TrimSpace(x.Name)
	x.Description = strings.TrimSpace(x.Description)
	x.Sourcetype = strings.TrimSpace(x.Sourcetype)
	x.Method = strings.TrimSpace(x.Method)
	if x.Method == "" {
		x.Method = MethodRegex
	}
	if !sourcetypeRe.MatchString(x.Sourcetype) {
		return invalid("sourcetype %q: letters, digits, ':', '_', '.' or '-', up to 63", x.Sourcetype)
	}
	if !slices.Contains(Methods, x.Method) {
		return invalid("method %q: one of %s", x.Method, strings.Join(Methods, ", "))
	}
	if len(x.Name) > MaxName {
		return invalid("the name is longer than %d characters", MaxName)
	}
	if len(x.Description) > MaxDescription {
		return invalid("the description is longer than %d characters", MaxDescription)
	}
	if x.ID != "" && !idRe.MatchString(x.ID) {
		return invalid("id %q: lower-case letters, digits, '-' and '_', up to 64", x.ID)
	}
	roles := make([]string, 0, len(x.Roles))
	for _, r := range x.Roles {
		r = strings.TrimSpace(r)
		if !roleRe.MatchString(r) {
			return invalid("role %q is not a role's name", r)
		}
		if !slices.Contains(roles, r) {
			roles = append(roles, r)
		}
	}
	sort.Strings(roles)
	x.Roles = roles
	if len(x.Roles) == 0 {
		x.Roles = nil
	}
	switch x.Method {
	case MethodRegex, MethodHighlight:
		x.Delimited, x.KV = nil, nil
		x.Regex = strings.TrimSpace(x.Regex)
		if x.Regex == "" {
			return invalid("a regular expression is required")
		}
		if len(x.Regex) > MaxRegex {
			return invalid("the regular expression is longer than %d characters", MaxRegex)
		}
		names, err := GroupNames(x.Regex)
		if err != nil {
			return invalid("%v", err)
		}
		if len(names) == 0 {
			return invalid("the regular expression has no named group: put (?<name>...) around each value to keep")
		}
		// The fields are the groups, in order; a CIM name given for a
		// group carries over.
		cim := map[string]string{}
		for _, f := range x.Fields {
			cim[f.Name] = f.CIM
		}
		fields := make([]Field, 0, len(names))
		for _, n := range names {
			fields = append(fields, Field{Name: n, CIM: cim[n]})
		}
		x.Fields = fields
	case MethodDelimited:
		x.Regex, x.KV = "", nil
		if x.Delimited == nil || x.Delimited.Delimiter == "" {
			return invalid("a delimited extraction needs its delimiter")
		}
		if len(x.Delimited.Delimiter) > 16 || len(x.Delimited.After) > 256 {
			return invalid("the delimiter (16) or the text before the columns (256) is too long")
		}
		for i := range x.Fields {
			if x.Fields[i].Column < 1 || x.Fields[i].Column > 512 {
				return invalid("field %s: a column from 1 to 512", x.Fields[i].Name)
			}
			x.Fields[i].Key, x.Fields[i].Path = "", ""
		}
		sort.SliceStable(x.Fields, func(i, j int) bool { return x.Fields[i].Column < x.Fields[j].Column })
		for i := 1; i < len(x.Fields); i++ {
			if x.Fields[i].Column == x.Fields[i-1].Column {
				return invalid("column %d is named twice", x.Fields[i].Column)
			}
		}
	case MethodKV:
		x.Regex, x.Delimited = "", nil
		if x.KV == nil {
			x.KV = &KV{}
		}
		if x.KV.Separator == "" {
			x.KV.Separator = "="
		}
		if x.KV.Separator != "=" && x.KV.Separator != ":" {
			return invalid("the key=value separator is = or :")
		}
		for i := range x.Fields {
			x.Fields[i].Key = strings.TrimSpace(x.Fields[i].Key)
			if !kvKeyRe.MatchString(x.Fields[i].Key) {
				return invalid("field %s: key %q is not one a key=value pair has", x.Fields[i].Name, x.Fields[i].Key)
			}
			x.Fields[i].Column, x.Fields[i].Path = 0, ""
		}
	case MethodJSON, MethodXML:
		x.Regex, x.Delimited, x.KV = "", nil, nil
		re := jsonPathRe
		if x.Method == MethodXML {
			re = xmlPathRe
		}
		for i := range x.Fields {
			x.Fields[i].Path = strings.TrimPrefix(strings.TrimSpace(x.Fields[i].Path), "$.")
			if !re.MatchString(x.Fields[i].Path) {
				return invalid("field %s: %q is not a %s path", x.Fields[i].Name, x.Fields[i].Path, strings.ToUpper(x.Method))
			}
			x.Fields[i].Column, x.Fields[i].Key = 0, ""
		}
	}
	if len(x.Fields) == 0 {
		return invalid("name at least one field")
	}
	if len(x.Fields) > MaxFields {
		return invalid("at most %d fields in one extraction", MaxFields)
	}
	seen := map[string]bool{}
	for i := range x.Fields {
		f := &x.Fields[i]
		f.Name = strings.TrimSpace(f.Name)
		f.CIM = strings.TrimSpace(f.CIM)
		if !fieldRe.MatchString(f.Name) {
			return invalid("field name %q: a letter or underscore, then letters, digits and underscores, up to 64", f.Name)
		}
		if strings.HasPrefix(f.Name, "_") {
			return invalid("field name %q: names starting with _ are the platform's", f.Name)
		}
		if reserved[f.Name] {
			return invalid("field name %q is one every event has; name it otherwise", f.Name)
		}
		if seen[f.Name] {
			return invalid("the field %s is named twice", f.Name)
		}
		seen[f.Name] = true
		if f.CIM == f.Name {
			f.CIM = ""
		}
		if f.CIM != "" && (!fieldRe.MatchString(f.CIM) || strings.HasPrefix(f.CIM, "_") || reserved[f.CIM]) {
			return invalid("field %s: %q is not a name a CIM field can take", f.Name, f.CIM)
		}
	}
	cims := map[string]string{}
	for _, f := range x.Fields {
		if f.CIM == "" {
			continue
		}
		if seen[f.CIM] {
			return invalid("field %s: its CIM name %s is also one of the extraction's fields", f.Name, f.CIM)
		}
		if other, ok := cims[f.CIM]; ok {
			return invalid("the fields %s and %s both take the CIM name %s", other, f.Name, f.CIM)
		}
		cims[f.CIM] = f.Name
	}
	if err := x.SearchTime().Validate(x.Sourcetype); err != nil {
		return invalid("%s", strings.TrimPrefix(err.Error(), "sourcetype "+x.Sourcetype+": "))
	}
	return nil
}

// reserved are the fields every event has, which an extraction may not
// replace.
var reserved = map[string]bool{"host": true, "source": true, "sourcetype": true, "index": true, "linecount": true, "punct": true}

// GroupNames are the named groups of a regex, in order, in either
// spelling: (?<name>...) or (?P<name>...).
func GroupNames(re string) ([]string, error) {
	c, err := Compile(re)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range c.SubexpNames() {
		if n == "" {
			continue
		}
		if slices.Contains(out, n) {
			// Go accepts it; ClickHouse's RE2 does not.
			return nil, fmt.Errorf("the group %s is named twice; each field needs one group", n)
		}
		out = append(out, n)
	}
	return out, nil
}

// namedGroupSyntax is (?<name>...), which Go spells (?P<name>...).
var namedGroupSyntax = regexp.MustCompile(`\(\?<([A-Za-z_][A-Za-z0-9_]*)>`)

// Compile compiles a regex as the planner does.
func Compile(re string) (*regexp.Regexp, error) {
	c, err := regexp.Compile(namedGroupSyntax.ReplaceAllString(re, "(?P<$1>"))
	if err != nil {
		return nil, fmt.Errorf("the regular expression does not compile: %v", strings.TrimPrefix(err.Error(), "error parsing regexp: "))
	}
	return c, nil
}

// SearchTime is what the extraction adds to its sourcetype's search-time
// half: the regexes, the calculated fields and the CIM aliases.
func (x *Extraction) SearchTime() *ingest.SearchTime {
	st := &ingest.SearchTime{}
	switch x.Method {
	case MethodRegex, MethodHighlight:
		st.Extract = []string{x.Regex}
	case MethodDelimited:
		st.Extract = []string{DelimitedRegex(x.Delimited, x.Fields)}
		if x.Delimited != nil && x.Delimited.Quoted {
			st.Calculated = map[string]string{}
			for _, f := range x.Fields {
				st.Calculated[f.Name] = Unquote(f.Name)
			}
		}
	case MethodKV:
		sep := "="
		if x.KV != nil && x.KV.Separator != "" {
			sep = x.KV.Separator
		}
		st.Calculated = map[string]string{}
		for _, f := range x.Fields {
			st.Extract = append(st.Extract, KVRegex(f.Key, sep, f.Name))
			st.Calculated[f.Name] = Unquote(f.Name)
		}
	case MethodXML:
		for _, f := range x.Fields {
			st.Extract = append(st.Extract, XMLRegex(f.Path, f.Name))
		}
	case MethodJSON:
		st.Calculated = map[string]string{}
		for _, f := range x.Fields {
			st.Calculated[f.Name] = JSONExpr(f.Path)
		}
	}
	for _, f := range x.Fields {
		if f.CIM == "" {
			continue
		}
		// The CIM name takes the field's value where the field has one
		// and keeps what it held elsewhere (D335-7): another extraction
		// or the sourcetype may give the same name on other events, and
		// an alias would empty it there. A field that is itself
		// calculated lends its calculation.
		value := f.Name
		if expr, ok := st.Calculated[f.Name]; ok {
			value = expr
		}
		if st.Calculated == nil {
			st.Calculated = map[string]string{}
		}
		st.Calculated[f.CIM] = CIMExpr(value, f.CIM)
	}
	return st
}

// CIMExpr is the calculated field of a CIM name: the value where there is
// one, else what the name held.
func CIMExpr(value, cim string) string { return "coalesce(" + value + ", " + cim + ")" }

// layerCIM puts a CIM calculation over one the sourcetype or an earlier
// extraction already gives the name: the new value where it has one,
// else the earlier calculation's.
func layerCIM(name, expr, old string) string {
	tail := ", " + name + ")"
	if strings.HasPrefix(expr, "coalesce(") && strings.HasSuffix(expr, tail) {
		return strings.TrimSuffix(expr, tail) + ", (" + old + "))"
	}
	return expr
}

// Regexes are the regexes the extraction runs over each event (none for
// JSON, which reads paths).
func (x *Extraction) Regexes() []string { return x.SearchTime().Extract }

// DelimitedRegex is the regex of a delimited extraction: the columns up
// to the last named one, each named column a group.
func DelimitedRegex(d *Delimited, fields []Field) string {
	if d == nil {
		return ""
	}
	byCol := map[int]string{}
	last := 0
	for _, f := range fields {
		byCol[f.Column] = f.Name
		last = max(last, f.Column)
	}
	delim := regexp.QuoteMeta(d.Delimiter)
	if d.Delimiter == "\t" {
		delim = `\t`
	}
	var not string
	switch {
	case len([]rune(d.Delimiter)) == 1:
		not = "[^" + classEscape(d.Delimiter) + "]*"
	default:
		// A longer delimiter: as little as possible up to it.
		not = ".*?"
	}
	var b strings.Builder
	if d.After != "" {
		b.WriteString(regexp.QuoteMeta(d.After))
	} else {
		b.WriteString("^")
	}
	for c := 1; c <= last; c++ {
		if c > 1 {
			b.WriteString(delim)
		}
		name, named := byCol[c]
		switch {
		case named && d.Quoted:
			// The group holds the value with its quotes; a calculated
			// field takes them off (Unquote).
			b.WriteString(`(?<` + name + `>"[^"]*"|` + not + `)`)
		case named:
			b.WriteString("(?<" + name + ">" + not + ")")
		case d.Quoted:
			b.WriteString(`(?:"[^"]*"|` + not + `)`)
		default:
			b.WriteString(not)
		}
	}
	if not == ".*?" {
		// As little as possible, up to the next delimiter or the end.
		b.WriteString("(?:" + delim + "|$)")
	}
	return b.String()
}

// classEscape escapes a character for a [...] class.
func classEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', ']', '[', '^', '-':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// KVRegex is the regex of one key of a key=value extraction: the key as
// a word of its own, the separator with optional spaces, and the value
// in double quotes (spaces kept; Unquote takes the quotes off) or up to
// a space, comma, semicolon or closing bracket.
func KVRegex(key, sep, name string) string {
	return `(?:^|[^A-Za-z0-9_.@$/-])` + regexp.QuoteMeta(key) + `\s*` + regexp.QuoteMeta(sep) + `\s*(?<` + name + `>"[^"]*"|[^"\s,;)\]}]*)`
}

// Unquote is the calculated field that takes the double quotes off a
// value a regex kept them on.
func Unquote(field string) string {
	return `replace(` + field + `, "^\"|\"$", "")`
}

// XMLRegex is the regex of one XML path: an element's text, or an
// attribute's value with @name, found after the path's parent element
// opens. A leaf written Data[@Name=TargetUserName] is the Data element
// whose Name attribute is TargetUserName, as Windows events name their
// values.
func XMLRegex(path, name string) string {
	parts := strings.Split(path, "/")
	attr := ""
	if last := parts[len(parts)-1]; strings.HasPrefix(last, "@") {
		attr = last[1:]
		parts = parts[:len(parts)-1]
	}
	seg := func(s string) (elem, pa, pv string) {
		m := xmlPredRe.FindStringSubmatch(s)
		if m == nil {
			return s, "", ""
		}
		return m[1], m[2], m[3]
	}
	leaf, pa, pv := seg(parts[len(parts)-1])
	var b strings.Builder
	if len(parts) > 1 {
		parent, _, _ := seg(parts[len(parts)-2])
		b.WriteString(`(?s)<` + regexp.QuoteMeta(parent) + `[\s/>].*?`)
	}
	if attr != "" {
		b.WriteString(`<` + regexp.QuoteMeta(leaf) + `\s[^>]*?\b` + regexp.QuoteMeta(attr) + `\s*=\s*["'](?<` + name + `>[^"'<]*)`)
		return b.String()
	}
	if pa != "" {
		b.WriteString(`<` + regexp.QuoteMeta(leaf) + `\s[^>]*?\b` + regexp.QuoteMeta(pa) + `\s*=\s*["']` + regexp.QuoteMeta(pv) + `["'][^>]*>(?<` + name + `>[^<]*)</` + regexp.QuoteMeta(leaf) + `>`)
		return b.String()
	}
	b.WriteString(`<` + regexp.QuoteMeta(leaf) + `(?:\s[^>]*)?>(?<` + name + `>[^<]*)</` + regexp.QuoteMeta(leaf) + `>`)
	return b.String()
}

// JSONExpr is the calculated field of a JSON path: spath over the event,
// with any text before the first { and after the last } left out, so a
// JSON object inside a line of text is read too.
func JSONExpr(path string) string {
	return `spath(replace(_raw, "^[^{]*|[^}]*$", ""), ` + strconv.Quote(path) + `)`
}

// Applies says the extraction is applied to a search of an account
// holding roles (system: the platform's own searches, which apply every
// enabled one).
func (x *Extraction) Applies(roles []string, system bool) bool {
	if x.Disabled {
		return false
	}
	if len(x.Roles) == 0 || system {
		return true
	}
	for _, r := range roles {
		if slices.Contains(x.Roles, r) {
			return true
		}
	}
	return false
}

// FieldNames are the names the extraction gives, the CIM names included.
func (x *Extraction) FieldNames() []string {
	var out []string
	for _, f := range x.Fields {
		out = append(out, f.Name)
		if f.CIM != "" {
			out = append(out, f.CIM)
		}
	}
	return out
}

// Merge adds the extractions keep accepts to the sourcetypes' search-time
// halves: after each sourcetype's own regexes (so where both give a field
// the extraction's value wins on the events it matches), its calculated
// fields and aliases over the sourcetype's of the same name. A sourcetype
// the host has no definition of (a HEC sender's) gets a half of its own.
// The input is not changed.
func Merge(sts []ingest.Sourcetype, xs []Extraction, keep func(*Extraction) bool) []ingest.Sourcetype {
	out := make([]ingest.Sourcetype, len(sts))
	copy(out, sts)
	idx := map[string]int{}
	for i := range out {
		idx[out[i].Name] = i
	}
	for i := range xs {
		x := &xs[i]
		if keep != nil && !keep(x) {
			continue
		}
		add := x.SearchTime()
		j, ok := idx[x.Sourcetype]
		if !ok {
			out = append(out, ingest.Sourcetype{Name: x.Sourcetype})
			j = len(out) - 1
			idx[x.Sourcetype] = j
		}
		st := cloneSearchTime(out[j].SearchTime)
		st.Extract = append(st.Extract, add.Extract...)
		for k, v := range add.Aliases {
			if st.Aliases == nil {
				st.Aliases = map[string]string{}
			}
			st.Aliases[k] = v
		}
		for k, v := range add.Calculated {
			if st.Calculated == nil {
				st.Calculated = map[string]string{}
			}
			if old, ok := st.Calculated[k]; ok {
				v = layerCIM(k, v, old)
			}
			st.Calculated[k] = v
		}
		out[j].SearchTime = st
	}
	return out
}

func cloneSearchTime(s *ingest.SearchTime) *ingest.SearchTime {
	out := &ingest.SearchTime{}
	if s == nil {
		return out
	}
	out.Extract = slices.Clone(s.Extract)
	out.Lookups = slices.Clone(s.Lookups)
	if s.Aliases != nil {
		out.Aliases = make(map[string]string, len(s.Aliases))
		for k, v := range s.Aliases {
			out.Aliases[k] = v
		}
	}
	if s.Calculated != nil {
		out.Calculated = make(map[string]string, len(s.Calculated))
		for k, v := range s.Calculated {
			out.Calculated[k] = v
		}
	}
	return out
}

// ---- the store -----------------------------------------------------------------

// Store keeps the extractions in File on the engine's state; every change
// is a read-modify-write of the document, so two engines of a cluster
// sharing the state do not lose each other's.
type Store struct {
	st  state.Store
	Now func() time.Time
}

// Open opens the store on st.
func Open(st state.Store) *Store { return &Store{st: st, Now: time.Now} }

func sortAll(all []Extraction) {
	sort.Slice(all, func(i, j int) bool {
		if all[i].Sourcetype != all[j].Sourcetype {
			return all[i].Sourcetype < all[j].Sourcetype
		}
		return all[i].ID < all[j].ID
	})
}

// mutate runs fn over the stored set and writes what it leaves.
func (s *Store) mutate(fn func(all *[]Extraction) error) error {
	var all []Extraction
	return state.UpdateJSON(s.st, File, &all, func() error {
		if err := fn(&all); err != nil {
			return err
		}
		sortAll(all)
		if all == nil {
			all = []Extraction{}
		}
		return nil
	})
}

// List returns every extraction, by sourcetype and id.
func (s *Store) List() ([]Extraction, error) {
	var all []Extraction
	if err := state.Get(s.st, File, &all); err != nil {
		return nil, err
	}
	sortAll(all)
	if all == nil {
		all = []Extraction{}
	}
	return all, nil
}

// Get returns one extraction.
func (s *Store) Get(id string) (Extraction, error) {
	all, err := s.List()
	if err != nil {
		return Extraction{}, err
	}
	for _, x := range all {
		if x.ID == id {
			return x, nil
		}
	}
	return Extraction{}, ErrNotFound
}

// DefaultName is the name an extraction without one gets: its
// sourcetype and fields.
func DefaultName(x Extraction) string {
	names := make([]string, 0, len(x.Fields))
	for _, f := range x.Fields {
		names = append(names, f.Name)
	}
	if len(names) == 0 && x.Regex != "" {
		names, _ = GroupNames(x.Regex) // best effort: Validate reports a bad regex
	}
	n := strings.TrimSpace(x.Sourcetype + ": " + strings.Join(names, ", "))
	if len(n) > MaxName {
		n = strings.TrimSpace(n[:MaxName])
	}
	return n
}

// Create stores a new extraction; an empty id is made from the name and
// made unique.
func (s *Store) Create(x Extraction, by string) (Extraction, error) {
	if strings.TrimSpace(x.Name) == "" {
		x.Name = DefaultName(x)
	}
	if err := x.Validate(); err != nil {
		return Extraction{}, err
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	x.CreatedAt, x.CreatedBy, x.UpdatedAt, x.UpdatedBy = now, by, now, by
	want := x.ID
	err := s.mutate(func(all *[]Extraction) error {
		if len(*all) >= MaxExtractions {
			return invalid("at most %d field extractions", MaxExtractions)
		}
		taken := map[string]bool{}
		for _, o := range *all {
			taken[o.ID] = true
		}
		if want != "" {
			if taken[want] {
				return ErrExists
			}
			x.ID = want
		} else {
			base := Slug(x.Name)
			x.ID = base
			for n := 2; taken[x.ID]; n++ {
				x.ID = fmt.Sprintf("%s-%d", base, n)
			}
		}
		*all = append(*all, x)
		return nil
	})
	if err != nil {
		return Extraction{}, err
	}
	return x, nil
}

// Update replaces the extraction with x's id. updatedAt, when not zero,
// must be the stored one's, so two people editing do not overwrite each
// other unseen.
func (s *Store) Update(x Extraction, by string, updatedAt time.Time) (Extraction, error) {
	if x.ID == "" {
		return Extraction{}, invalid("which extraction: the id is empty")
	}
	if strings.TrimSpace(x.Name) == "" {
		x.Name = DefaultName(x)
	}
	if err := x.Validate(); err != nil {
		return Extraction{}, err
	}
	var out Extraction
	err := s.mutate(func(all *[]Extraction) error {
		for i, old := range *all {
			if old.ID != x.ID {
				continue
			}
			if !updatedAt.IsZero() && !updatedAt.Equal(old.UpdatedAt) {
				return ErrConflict
			}
			x.CreatedAt, x.CreatedBy = old.CreatedAt, old.CreatedBy
			x.UpdatedAt, x.UpdatedBy = s.Now().UTC().Truncate(time.Millisecond), by
			(*all)[i] = x
			out = x
			return nil
		}
		return ErrNotFound
	})
	return out, err
}

// SetDisabled turns an extraction off or back on.
func (s *Store) SetDisabled(id string, disabled bool, by string) (Extraction, error) {
	var out Extraction
	err := s.mutate(func(all *[]Extraction) error {
		for i := range *all {
			x := &(*all)[i]
			if x.ID != id {
				continue
			}
			if x.Disabled == disabled {
				out = *x
				return state.ErrUnchanged
			}
			x.Disabled = disabled
			x.UpdatedAt, x.UpdatedBy = s.Now().UTC().Truncate(time.Millisecond), by
			out = *x
			return nil
		}
		return ErrNotFound
	})
	return out, err
}

// Delete removes an extraction and returns it.
func (s *Store) Delete(id string) (Extraction, error) {
	var gone Extraction
	err := s.mutate(func(all *[]Extraction) error {
		for i := range *all {
			if (*all)[i].ID == id {
				gone = (*all)[i]
				*all = slices.Delete(*all, i, i+1)
				return nil
			}
		}
		return ErrNotFound
	})
	return gone, err
}

// Replace writes the whole set, for a configuration restore; each is
// validated and keeps its creation time when it has one.
func (s *Store) Replace(all []Extraction, by string) error {
	now := s.Now().UTC().Truncate(time.Millisecond)
	seen := map[string]bool{}
	for i := range all {
		if err := all[i].Validate(); err != nil {
			return fmt.Errorf("%s: %w", all[i].ID, err)
		}
		if all[i].ID == "" || seen[all[i].ID] {
			return fmt.Errorf("extraction %q: an empty or repeated id", all[i].ID)
		}
		seen[all[i].ID] = true
		if all[i].CreatedAt.IsZero() {
			all[i].CreatedAt = now
		}
		all[i].UpdatedAt, all[i].UpdatedBy = now, by
	}
	return s.mutate(func(cur *[]Extraction) error {
		*cur = slices.Clone(all)
		return nil
	})
}
