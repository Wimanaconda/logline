// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

// Parsed is what a body held: the indicators read, and what was not.
type Parsed struct {
	Format     string      `json:"format"`
	Indicators []Indicator `json:"-"`
	// Read counts the rows, lines or objects looked at; Skipped those
	// that gave no indicator (a comment is neither).
	Read    int `json:"read"`
	Skipped int `json:"skipped"`
	// Columns and Header are a CSV's, or a JSON body's keys; Mapping the
	// one used (given, or guessed).
	Columns []string `json:"columns,omitempty"`
	Header  bool     `json:"header,omitempty"`
	Mapping *Mapping `json:"mapping,omitempty"`
	// Rows are the first rows as the parser saw them, for the column
	// mapper.
	Rows [][]string `json:"rows,omitempty"`
	// Notes say in words what the parser decided or met.
	Notes []string `json:"notes,omitempty"`
	// Cursor is the date a TAXII collection's last object was added.
	Cursor string `json:"-"`
}

// sampleRows is how many rows a preview keeps.
const sampleRows = 12

// Sniff tells a body's format from its contents (D334-6): a STIX
// bundle, JSON (an array, an object, or one object per line), CSV (a
// delimiter in most lines), or text, one indicator per line.
func Sniff(data []byte) string {
	body := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(body) == 0 {
		return FormatText
	}
	if body[0] == '{' || body[0] == '[' {
		head := body
		if len(head) > 4096 {
			head = head[:4096]
		}
		if bytes.Contains(head, []byte(`"type"`)) && (bytes.Contains(head, []byte(`"bundle"`)) || bytes.Contains(head, []byte(`"spec_version"`))) {
			return FormatSTIX
		}
		return FormatJSON
	}
	lines := 0
	withDelim := map[byte]int{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() && lines < 50 {
		l := strings.TrimSpace(sc.Text())
		if l == "" || isComment(l) {
			continue
		}
		lines++
		for _, d := range []byte{',', '\t', ';', '|'} {
			if strings.IndexByte(l, d) >= 0 {
				withDelim[d]++
			}
		}
	}
	for _, d := range []byte{',', '\t', ';', '|'} {
		if lines > 0 && withDelim[d]*10 >= lines*8 {
			return FormatCSV
		}
	}
	return FormatText
}

func isComment(l string) bool {
	return strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, "!")
}

// Parse reads a body in a format (FormatAuto tells it from the body)
// with a mapping for CSV and JSON (nil guesses one).
func Parse(data []byte, format string, m *Mapping) (*Parsed, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if format == FormatAuto {
		format = Sniff(data)
	}
	var p *Parsed
	var err error
	switch format {
	case FormatText:
		p, err = parseText(data)
	case FormatCSV:
		p, err = parseCSV(data, m)
	case FormatJSON:
		p, err = parseJSON(data, m)
	case FormatSTIX:
		p, err = parseSTIX(data)
	default:
		return nil, fmt.Errorf("unknown format %q", format)
	}
	if err != nil {
		return nil, err
	}
	p.Format = format
	return p, nil
}

// ---- text ------------------------------------------------------------------------

func parseText(data []byte) (*Parsed, error) {
	p := &Parsed{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || isComment(l) {
			continue
		}
		p.Read++
		if len(p.Rows) < sampleRows {
			p.Rows = append(p.Rows, []string{l})
		}
		first := strings.FieldsFunc(l, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == ';' })
		in := Indicator{}
		if len(first) > 0 {
			in.Value = first[0]
		}
		if len(first) > 1 && strings.HasPrefix(strings.TrimSpace(l[len(first[0]):]), "#") {
			in.Threat = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l[len(first[0]):]), "#"))
		}
		if !in.Clean() {
			p.Skipped++
			continue
		}
		p.Indicators = append(p.Indicators, in)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return p, nil
}

// ---- CSV -------------------------------------------------------------------------

func delimiterOf(lines []string) rune {
	best, bestN := ',', -1
	for _, d := range []rune{',', '\t', ';', '|'} {
		n := 0
		for _, l := range lines {
			if strings.ContainsRune(l, d) {
				n++
			}
		}
		if n > bestN {
			best, bestN = d, n
		}
	}
	return best
}

func parseCSV(data []byte, m *Mapping) (*Parsed, error) {
	p := &Parsed{}
	// Comments go; the last comment before the first row may name the
	// columns (abuse.ch's exports do), as may the first row.
	var comment string
	var body []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		l := sc.Text()
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "#") {
			if len(body) == 0 {
				comment = strings.TrimSpace(strings.TrimLeft(t, "#"))
			}
			continue
		}
		body = append(body, l)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return p, nil
	}
	head := body
	if len(head) > 50 {
		head = head[:50]
	}
	delim := delimiterOf(head)
	read := func(s string) []string {
		r := csv.NewReader(strings.NewReader(s))
		r.Comma, r.LazyQuotes, r.FieldsPerRecord, r.TrimLeadingSpace = delim, true, -1, true
		rec, err := r.Read()
		if err != nil {
			return nil
		}
		return rec
	}
	first := read(body[0])
	var columns []string
	header := false
	if m != nil && m.Header != nil {
		header = *m.Header
		if header {
			columns = trimAll(first)
			body = body[1:]
		}
	} else if c := read(comment); comment != "" && len(c) == len(first) && looksLikeHeader(c) {
		columns = trimAll(c)
		header = true
		p.Notes = append(p.Notes, "the column names come from the comment above the first row")
	} else if looksLikeHeader(first) {
		columns = trimAll(first)
		header = true
		body = body[1:]
	}
	if columns == nil {
		for i := range first {
			columns = append(columns, strconv.Itoa(i+1))
		}
	}
	p.Columns, p.Header = columns, header
	var rows [][]string
	for _, l := range body {
		rec := read(l)
		if rec == nil {
			continue
		}
		rows = append(rows, rec)
	}
	if m == nil || m.Value == "" {
		m = guessMapping(columns, rows)
		if m == nil {
			return nil, errors.New("no column holds indicators: choose the column of values in the mapping")
		}
		p.Notes = append(p.Notes, "the columns were mapped by their names and contents; check them")
	}
	p.Mapping = m
	idx := map[string]int{}
	for i, c := range columns {
		idx[normName(c)] = i
	}
	col := func(rec []string, name string) string {
		if name == "" {
			return ""
		}
		i, ok := idx[normName(name)]
		if !ok || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	if _, ok := idx[normName(m.Value)]; !ok {
		return nil, fmt.Errorf("the mapping's value column %q is not a column of this file (%s)", m.Value, strings.Join(columns, ", "))
	}
	for _, rec := range rows {
		p.Read++
		if len(p.Rows) < sampleRows {
			p.Rows = append(p.Rows, rec)
		}
		in := Indicator{Value: col(rec, m.Value), Threat: col(rec, m.Threat), Ref: col(rec, m.Ref)}
		in.Type = typeName(col(rec, m.Type))
		if m.FixedType != "" {
			in.Type = m.FixedType
		}
		in.Confidence = confidenceOf(col(rec, m.Confidence))
		if t := col(rec, m.Tags); t != "" {
			in.Tags = []string{t}
		}
		in.FirstSeen = parseTime(col(rec, m.FirstSeen))
		in.LastSeen = parseTime(col(rec, m.LastSeen))
		in.ValidUntil = parseTime(col(rec, m.ValidUntil))
		if !in.Clean() {
			p.Skipped++
			continue
		}
		p.Indicators = append(p.Indicators, in)
	}
	return p, nil
}

func trimAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.Trim(strings.TrimSpace(s), "\"")
	}
	return out
}

// looksLikeHeader says a row names columns: no field is an indicator
// or a number, and at least one is a word.
func looksLikeHeader(rec []string) bool {
	words := 0
	for _, f := range rec {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if _, _, ok := Classify(f); ok && !strings.Contains(f, "_") {
			return false
		}
		if _, err := strconv.ParseFloat(f, 64); err == nil {
			return false
		}
		words++
	}
	return words > 0
}

func normName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// The column names each role is guessed from, best first.
var roleNames = map[string][]string{
	"value":       {"iocvalue", "indicator", "ioc", "value", "observable", "url", "domain", "hostname", "host", "fqdn", "ip", "ipaddress", "ipaddr", "dstip", "address", "cidr", "network", "sha256hash", "sha256", "sha1hash", "sha1", "md5hash", "md5", "hash", "email"},
	"type":        {"ioctype", "indicatortype", "type", "kind", "observabletype"},
	"confidence":  {"confidence", "confidencelevel", "score", "reliability"},
	"threat":      {"threat", "threattype", "malwareprintable", "malware", "signature", "family", "malwarefamily", "category", "description", "comment"},
	"tags":        {"tags", "labels", "tag"},
	"ref":         {"reference", "urlhauslink", "link", "ref", "references", "sblid"},
	"first_seen":  {"firstseen", "firstseenutc", "dateadded", "added", "created", "firstseenat"},
	"last_seen":   {"lastseen", "lastseenutc", "lastonline", "updated", "modified", "lastseenat"},
	"valid_until": {"validuntil", "expires", "expiration", "expiry"},
}

// guessMapping maps columns to roles by their names, and the value by
// the column whose values are most often indicators when no name says.
func guessMapping(columns []string, rows [][]string) *Mapping {
	byName := func(role string, taken map[int]bool) string {
		for _, want := range roleNames[role] {
			for i, c := range columns {
				if !taken[i] && normName(c) == want {
					taken[i] = true
					return c
				}
			}
		}
		return ""
	}
	taken := map[int]bool{}
	m := &Mapping{Value: byName("value", taken)}
	if m.Value == "" {
		best, bestN := -1, 0
		for i := range columns {
			n := 0
			for j, r := range rows {
				if j >= 50 {
					break
				}
				if i < len(r) {
					if _, _, ok := Classify(r[i]); ok {
						n++
					}
				}
			}
			if n > bestN {
				best, bestN = i, n
			}
		}
		if best < 0 {
			return nil
		}
		m.Value = columns[best]
		taken[best] = true
	}
	m.Type = byName("type", taken)
	m.Confidence = byName("confidence", taken)
	m.Threat = byName("threat", taken)
	m.Tags = byName("tags", taken)
	m.Ref = byName("ref", taken)
	m.FirstSeen = byName("first_seen", taken)
	m.LastSeen = byName("last_seen", taken)
	m.ValidUntil = byName("valid_until", taken)
	return m
}

// typeName reads a feed's name for a type ("ip:port", "sha256_hash",
// "domain-name"); "" when it names none, so the value tells.
func typeName(s string) string {
	s = strings.ToLower(s)
	switch {
	case s == "":
		return ""
	case strings.Contains(s, "sha256") || strings.Contains(s, "sha-256"):
		return TypeSHA256
	case strings.Contains(s, "sha1") || strings.Contains(s, "sha-1"):
		return TypeSHA1
	case strings.Contains(s, "md5"):
		return TypeMD5
	case strings.Contains(s, "cidr") || strings.Contains(s, "netblock") || strings.Contains(s, "network"):
		return TypeCIDR
	case strings.Contains(s, "url") || strings.Contains(s, "uri"):
		return TypeURL
	case strings.Contains(s, "email") || strings.Contains(s, "mail"):
		return TypeEmail
	case strings.Contains(s, "domain") || strings.Contains(s, "host") || strings.Contains(s, "fqdn"):
		return TypeDomain
	case strings.Contains(s, "ip"):
		return TypeIP
	}
	return ""
}

// confidenceOf reads a confidence: 0 to 100, or 0 to 1 as a fraction;
// the words high, medium and low too.
func confidenceOf(s string) int {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
	if s == "" {
		return 0
	}
	switch strings.ToLower(s) {
	case "high":
		return 85
	case "medium":
		return 60
	case "low":
		return 30
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 {
		return 0
	}
	if f <= 1 && strings.Contains(s, ".") {
		f *= 100
	}
	if f > 100 {
		return 0
	}
	return int(f + 0.5)
}

var timeLayouts = []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02 15:04:05 MST", "2006-01-02 15:04", "2006-01-02", "2006/01/02 15:04:05", "02/01/2006 15:04"}

// parseTime reads a date in the common forms, or epoch seconds or
// milliseconds; the zero time when it reads none.
func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" || s == "None" || s == "null" {
		return time.Time{}
	}
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC()
		}
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil && n > 1e8 {
		if n > 1e11 {
			n /= 1000
		}
		return time.Unix(int64(n), 0).UTC()
	}
	return time.Time{}
}

// ---- JSON ------------------------------------------------------------------------

func parseJSON(data []byte, m *Mapping) (*Parsed, error) {
	p := &Parsed{}
	var items []any
	body := bytes.TrimSpace(data)
	path := ""
	if m != nil {
		path = m.Path
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("the body is not JSON: %w", err)
	}
	if dec.More() {
		// One object per line (JSON lines).
		items = append(items, v)
		for dec.More() {
			var x any
			if err := dec.Decode(&x); err != nil {
				return nil, fmt.Errorf("the body is not JSON lines: %w", err)
			}
			items = append(items, x)
		}
		p.Notes = append(p.Notes, "read as one JSON object per line")
	} else {
		switch x := v.(type) {
		case []any:
			items = x
		case map[string]any:
			if path == "" {
				path = arrayKey(x)
			}
			if path != "" {
				arr, ok := walkPath(x, path).([]any)
				if !ok {
					return nil, fmt.Errorf("%q in the JSON is not a list", path)
				}
				items = arr
				p.Notes = append(p.Notes, fmt.Sprintf("the indicators are the list at %q", path))
			} else {
				items = []any{x}
			}
		default:
			return nil, errors.New("the JSON is neither a list nor an object")
		}
	}
	// A list of strings is one indicator each.
	var keys []string
	seen := map[string]bool{}
	var objs []map[string]any
	for _, it := range items {
		switch x := it.(type) {
		case string:
			objs = append(objs, map[string]any{"value": x})
		case map[string]any:
			objs = append(objs, x)
		default:
			continue
		}
		for k := range objs[len(objs)-1] {
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	p.Columns = keys
	if m == nil || m.Value == "" {
		var rows [][]string
		for i, o := range objs {
			if i >= 50 {
				break
			}
			r := make([]string, len(keys))
			for j, k := range keys {
				r[j] = scalar(o[k])
			}
			rows = append(rows, r)
		}
		m = guessMapping(keys, rows)
		if m == nil {
			return nil, errors.New("no key holds indicators: choose the key of values in the mapping")
		}
		m.Path = path
		p.Notes = append(p.Notes, "the keys were mapped by their names and contents; check them")
	}
	p.Mapping = m
	get := func(o map[string]any, k string) string {
		if k == "" {
			return ""
		}
		if v, ok := o[k]; ok {
			return scalar(v)
		}
		return scalar(walkPath(o, k))
	}
	for _, o := range objs {
		if t, _ := o["type"].(string); t == "metadata" {
			continue // Spamhaus's last line, and the like
		}
		p.Read++
		if len(p.Rows) < sampleRows {
			r := make([]string, len(keys))
			for j, k := range keys {
				r[j] = scalar(o[k])
			}
			p.Rows = append(p.Rows, r)
		}
		in := Indicator{Value: get(o, m.Value), Threat: get(o, m.Threat), Ref: get(o, m.Ref)}
		in.Type = typeName(get(o, m.Type))
		if m.FixedType != "" {
			in.Type = m.FixedType
		}
		in.Confidence = confidenceOf(get(o, m.Confidence))
		if m.Tags != "" {
			switch t := o[m.Tags].(type) {
			case []any:
				for _, x := range t {
					in.Tags = append(in.Tags, scalar(x))
				}
			default:
				if s := get(o, m.Tags); s != "" {
					in.Tags = []string{s}
				}
			}
		}
		in.FirstSeen = parseTime(get(o, m.FirstSeen))
		in.LastSeen = parseTime(get(o, m.LastSeen))
		in.ValidUntil = parseTime(get(o, m.ValidUntil))
		if !in.Clean() {
			p.Skipped++
			continue
		}
		p.Indicators = append(p.Indicators, in)
	}
	return p, nil
}

// arrayKey finds the key of an object whose value is the list of
// indicators: a common name first, then the first list of objects.
func arrayKey(o map[string]any) string {
	for _, k := range []string{"data", "results", "indicators", "items", "objects", "iocs", "entries", "records"} {
		if _, ok := o[k].([]any); ok {
			return k
		}
	}
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if a, ok := o[k].([]any); ok && len(a) > 0 {
			return k
		}
	}
	return ""
}

// walkPath follows a dotted path through objects.
func walkPath(v any, path string) any {
	for _, part := range strings.Split(path, ".") {
		o, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = o[part]
	}
	return v
}

func scalar(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			if s := scalar(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// readAll reads a body up to max bytes.
func readAll(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, invalid("the body is larger than %d MiB", max>>20)
	}
	return data, nil
}
