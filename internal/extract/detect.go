// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Detection is what the samples look like to each method that reads
// structure, so the page can offer the columns, keys or paths to name
// (D335-3).
type Detection struct {
	Delimited *DelimitedGuess `json:"delimited,omitempty"`
	KV        *KVGuess        `json:"kv,omitempty"`
	JSON      *PathGuess      `json:"json,omitempty"`
	XML       *PathGuess      `json:"xml,omitempty"`
	// Suggested is the method that fits the samples best: delimited, kv,
	// json, xml, or highlight when none does.
	Suggested string `json:"suggested"`
}

// DelimitedGuess is the delimiter that splits the samples evenly.
type DelimitedGuess struct {
	Delimiter string `json:"delimiter"`
	Quoted    bool   `json:"quoted,omitempty"`
	After     string `json:"after,omitempty"`
	// Columns is how many columns most samples have; Consistency the
	// share of samples that have that many.
	Columns     int     `json:"columns"`
	Consistency float64 `json:"consistency"`
	// Rows are the first samples split into columns, for naming them;
	// Names a name for each column taken from a header row, if the first
	// sample looks like one.
	Rows  [][]string `json:"rows"`
	Names []string   `json:"names,omitempty"`
}

// KVGuess is the keys of the key=value pairs in the samples.
type KVGuess struct {
	Separator string     `json:"separator"`
	Keys      []KeyGuess `json:"keys"`
}

// KeyGuess is one key: in how many samples, values seen, a field name.
type KeyGuess struct {
	Key      string   `json:"key"`
	Field    string   `json:"field"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
}

// PathGuess is the JSON or XML paths with values in the samples.
type PathGuess struct {
	// Embedded says the JSON or XML sits inside other text.
	Embedded bool        `json:"embedded,omitempty"`
	Count    int         `json:"count"` // samples that parse
	Paths    []PathFound `json:"paths"`
}

// PathFound is one path.
type PathFound struct {
	Path     string   `json:"path"`
	Field    string   `json:"field"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
}

// Detect looks at the samples with every structured method.
func Detect(samples []string) Detection {
	d := Detection{Suggested: MethodHighlight}
	n := len(samples)
	if n == 0 {
		return d
	}
	d.JSON = detectJSON(samples)
	d.XML = detectXML(samples)
	d.KV = detectKV(samples)
	d.Delimited = detectDelimited(samples)
	switch {
	case d.JSON != nil && float64(d.JSON.Count) >= 0.8*float64(n) && len(d.JSON.Paths) > 0:
		d.Suggested = MethodJSON
	case d.XML != nil && float64(d.XML.Count) >= 0.8*float64(n) && len(d.XML.Paths) > 0:
		d.Suggested = MethodXML
	case d.KV != nil && len(d.KV.Keys) >= 3 && d.KV.Keys[0].Count*10 >= n*8:
		d.Suggested = MethodKV
	case d.Delimited != nil && d.Delimited.Consistency >= 0.8 && d.Delimited.Columns >= 3 && d.Delimited.Delimiter != " ":
		d.Suggested = MethodDelimited
	}
	return d
}

// ---- delimited ---------------------------------------------------------------------

// SplitColumns splits an event the way the delimited regex does, quotes
// taken off a quoted column.
func SplitColumns(raw string, d Delimited) []string {
	if d.After != "" {
		i := strings.Index(raw, d.After)
		if i < 0 {
			return nil
		}
		raw = raw[i+len(d.After):]
	}
	if !d.Quoted {
		return strings.Split(raw, d.Delimiter)
	}
	var out []string
	for {
		if strings.HasPrefix(raw, `"`) {
			if j := strings.Index(raw[1:], `"`); j >= 0 {
				out = append(out, raw[1:1+j])
				raw = raw[2+j:]
				k := strings.Index(raw, d.Delimiter)
				if k < 0 {
					return out
				}
				raw = raw[k+len(d.Delimiter):]
				continue
			}
		}
		k := strings.Index(raw, d.Delimiter)
		if k < 0 {
			return append(out, raw)
		}
		out = append(out, raw[:k])
		raw = raw[k+len(d.Delimiter):]
	}
}

func countOutsideQuotes(s, delim string) (n int, quoted bool) {
	in := false
	for i := 0; i < len(s); i++ {
		if s[i] == '"' {
			in = !in
			quoted = true
			continue
		}
		if !in && strings.HasPrefix(s[i:], delim) {
			n++
			i += len(delim) - 1
		}
	}
	return n, quoted
}

func detectDelimited(samples []string) *DelimitedGuess {
	var best *DelimitedGuess
	bestScore := 0.0
	for _, delim := range []string{"\t", "|", ",", ";", " "} {
		counts := map[int]int{}
		quoted := 0
		for _, s := range samples {
			c, q := countOutsideQuotes(s, delim)
			counts[c]++
			if q {
				quoted++
			}
		}
		mode, modeN := 0, 0
		for c, k := range counts {
			if k > modeN || k == modeN && c > mode {
				mode, modeN = c, k
			}
		}
		if mode < 1 {
			continue
		}
		cons := float64(modeN) / float64(len(samples))
		// A space splits most lines; it has to be very even to win.
		score := cons * float64(min(mode, 12))
		if delim == " " {
			score *= 0.5
		}
		if score > bestScore {
			bestScore = score
			best = &DelimitedGuess{Delimiter: delim, Quoted: quoted > 0, Columns: mode + 1, Consistency: cons}
		}
	}
	if best == nil {
		return nil
	}
	d := Delimited{Delimiter: best.Delimiter, Quoted: best.Quoted}
	for i, s := range samples {
		if i == 5 {
			break
		}
		best.Rows = append(best.Rows, SplitColumns(s, d))
	}
	// A header: the first row all names, and the second row not.
	if len(best.Rows) > 1 && allNames(best.Rows[0]) && !allNames(best.Rows[1]) {
		for _, h := range best.Rows[0] {
			best.Names = append(best.Names, FieldName(h))
		}
	}
	return best
}

var nameish = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_ .-]{0,40}$`)

func allNames(row []string) bool {
	for _, v := range row {
		if !nameish.MatchString(strings.TrimSpace(v)) {
			return false
		}
	}
	return len(row) > 1
}

// ---- key=value ---------------------------------------------------------------------

var (
	kvEq    = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.@$/-])([A-Za-z_@$][A-Za-z0-9_.@$/-]{0,127})\s*=\s*("[^"]*"|[^"\s,;)\]}]*)`)
	kvColon = regexp.MustCompile(`(?:^|[\s,;{(\[])([A-Za-z_@$][A-Za-z0-9_.@$-]{0,63})\s*:\s+("[^"]*"|[^"\s,;)\]}]+)`)
)

func detectKV(samples []string) *KVGuess {
	best := (*KVGuess)(nil)
	for _, sep := range []string{"=", ":"} {
		re := kvEq
		if sep == ":" {
			re = kvColon
		}
		byKey := map[string]*KeyGuess{}
		var order []string
		for _, s := range samples {
			seen := map[string]bool{}
			for _, m := range re.FindAllStringSubmatch(s, 64) {
				k, v := m[1], strings.Trim(m[2], `"`)
				g := byKey[k]
				if g == nil {
					g = &KeyGuess{Key: k, Field: FieldName(k)}
					byKey[k] = g
					order = append(order, k)
				}
				if !seen[k] {
					g.Count++
					seen[k] = true
				}
				if len(g.Examples) < 3 && !contains(g.Examples, v) {
					g.Examples = append(g.Examples, v)
				}
			}
		}
		if len(byKey) == 0 {
			continue
		}
		guess := &KVGuess{Separator: sep}
		for _, k := range order {
			guess.Keys = append(guess.Keys, *byKey[k])
		}
		sort.SliceStable(guess.Keys, func(i, j int) bool { return guess.Keys[i].Count > guess.Keys[j].Count })
		uniqueFields(guess.Keys)
		if len(guess.Keys) > 100 {
			guess.Keys = guess.Keys[:100]
		}
		if best == nil || keyWeight(guess) > keyWeight(best) {
			best = guess
		}
	}
	return best
}

func keyWeight(g *KVGuess) int {
	w := 0
	for _, k := range g.Keys {
		w += k.Count
	}
	if g.Separator == "=" {
		w *= 2
	}
	return w
}

// uniqueFields makes the suggested field names distinct.
func uniqueFields(keys []KeyGuess) {
	seen := map[string]int{}
	for i := range keys {
		n := keys[i].Field
		if seen[n] > 0 {
			keys[i].Field = n + "_" + strconv.Itoa(seen[n]+1)
		}
		seen[n]++
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---- JSON ----------------------------------------------------------------------------

// JSONText is the text spath reads for a JSON extraction: the event from
// its first { to its last } (JSONExpr).
func JSONText(raw string) string {
	i := strings.IndexByte(raw, '{')
	j := strings.LastIndexByte(raw, '}')
	if i < 0 || j < i {
		return ""
	}
	return raw[i : j+1]
}

func detectJSON(samples []string) *PathGuess {
	g := &PathGuess{}
	byPath := map[string]*PathFound{}
	var order []string
	for _, s := range samples {
		text := JSONText(s)
		if text == "" {
			continue
		}
		var v any
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if err := dec.Decode(&v); err != nil {
			continue
		}
		if _, ok := v.(map[string]any); !ok {
			continue
		}
		g.Count++
		if strings.TrimSpace(s) != text {
			g.Embedded = true
		}
		seen := map[string]bool{}
		walkJSON("", v, 0, func(path, val string) {
			p := byPath[path]
			if p == nil {
				if len(byPath) >= 300 {
					return
				}
				p = &PathFound{Path: path, Field: FieldName(strings.ReplaceAll(path, ".", "_"))}
				byPath[path] = p
				order = append(order, path)
			}
			if !seen[path] {
				p.Count++
				seen[path] = true
			}
			if len(p.Examples) < 3 && !contains(p.Examples, val) {
				p.Examples = append(p.Examples, val)
			}
		})
	}
	if g.Count == 0 {
		return nil
	}
	for _, p := range order {
		g.Paths = append(g.Paths, *byPath[p])
	}
	shortFieldNames(g.Paths, ".")
	return g
}

// walkJSON calls fn for every scalar under v with its path: keys joined
// by dots, the first element of an array as [0].
func walkJSON(path string, v any, depth int, fn func(path, val string)) {
	if depth > 8 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !jsonKeyRe.MatchString(k) {
				continue // a key a path cannot name
			}
			p := k
			if path != "" {
				p = path + "." + k
			}
			walkJSON(p, x[k], depth+1, fn)
		}
	case []any:
		if len(x) > 0 && path != "" {
			walkJSON(path+"[0]", x[0], depth+1, fn)
		}
	case nil:
	case string:
		fn(path, x)
	case json.Number:
		fn(path, x.String())
	case bool:
		fn(path, strconv.FormatBool(x))
	}
}

var jsonKeyRe = regexp.MustCompile(`^[A-Za-z0-9_@$-]+$`)

// shortFieldNames names each path's field by its last segment where that
// is unique, else by the whole path.
func shortFieldNames(paths []PathFound, sep string) {
	last := map[string]int{}
	leaf := func(p string) string {
		i := strings.LastIndex(p, sep)
		s := p[i+1:]
		if k := strings.Index(s, "[@"); k > 0 {
			// Data[@Name=TargetUserName] is TargetUserName.
			s = strings.TrimSuffix(s[k+2:], "]")
			if e := strings.IndexByte(s, '='); e >= 0 {
				s = s[e+1:]
			}
		}
		return FieldName(strings.TrimPrefix(s, "@"))
	}
	for _, p := range paths {
		last[leaf(p.Path)]++
	}
	for i := range paths {
		if l := leaf(paths[i].Path); last[l] == 1 {
			paths[i].Field = l
		}
	}
	seen := map[string]int{}
	for i := range paths {
		n := paths[i].Field
		if seen[n] > 0 {
			paths[i].Field = n + "_" + strconv.Itoa(seen[n]+1)
		}
		seen[n]++
	}
}

// ---- XML ---------------------------------------------------------------------------

// predicateAttrs are the attributes that tell sibling elements of one
// name apart, as Windows events' <Data Name="TargetUserName">.
var predicateAttrs = map[string]bool{"Name": true, "name": true, "key": true, "Key": true, "id": true}

func detectXML(samples []string) *PathGuess {
	g := &PathGuess{}
	byPath := map[string]*PathFound{}
	var order []string
	for _, s := range samples {
		i := strings.IndexByte(s, '<')
		if i < 0 || i+1 >= len(s) || !(s[i+1] >= 'A' && s[i+1] <= 'Z' || s[i+1] >= 'a' && s[i+1] <= 'z' || s[i+1] == '?') {
			continue
		}
		found := map[string]string{}
		var fo []string
		if err := walkXML(s[i:], func(path, val string) {
			if _, ok := found[path]; !ok {
				fo = append(fo, path)
				found[path] = val
			}
		}); err != nil || len(found) == 0 {
			continue
		}
		g.Count++
		if i > 0 || !strings.HasSuffix(strings.TrimSpace(s), ">") {
			g.Embedded = true
		}
		for _, path := range fo {
			p := byPath[path]
			if p == nil {
				if len(byPath) >= 300 {
					continue
				}
				p = &PathFound{Path: path, Field: FieldName(strings.ReplaceAll(path, "/", "_"))}
				byPath[path] = p
				order = append(order, path)
			}
			p.Count++
			if v := found[path]; len(p.Examples) < 3 && !contains(p.Examples, v) {
				p.Examples = append(p.Examples, v)
			}
		}
	}
	if g.Count == 0 {
		return nil
	}
	for _, p := range order {
		g.Paths = append(g.Paths, *byPath[p])
	}
	shortFieldNames(g.Paths, "/")
	return g
}

// / walkXML reads the first element of s and calls fn for each element
// with text and each attribute, by path. Names keep their prefix
// (ns:Event), as the regex sees them in the text. Sibling elements of
// one name are told apart by a Name (or key, or id) attribute, as
// Data[@Name=TargetUserName]; a lone element keeps that attribute as
// one of its values.
func walkXML(s string, fn func(path, val string)) error {
	seen := map[string]int{}
	repeated := map[string]bool{}
	err := xmlWalk(s, nil, func(parent, child string) {
		seen[parent+"\x00"+child]++
		if seen[parent+"\x00"+child] > 1 {
			repeated[parent+"\x00"+child] = true
		}
	}, nil)
	if err != nil {
		return err
	}
	return xmlWalk(s, repeated, nil, fn)
}

// xmlWalk walks the first element of s: child is called with each
// element's parent path and name; fn with each value by path, an element
// repeated under its parent named by its predicate attribute.
func xmlWalk(s string, repeated map[string]bool, child func(parent, name string), fn func(path, val string)) error {
	dec := xml.NewDecoder(strings.NewReader(s))
	dec.Strict = false
	var stack []string
	var text strings.Builder
	name := func(n xml.Name) string {
		if n.Space != "" {
			return n.Space + ":" + n.Local
		}
		return n.Local
	}
	started := false
	for {
		t, err := dec.RawToken()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if started && len(stack) == 0 {
				return nil
			}
			return err
		}
		switch x := t.(type) {
		case xml.StartElement:
			started = true
			seg := name(x.Name)
			if !xmlNameRe.MatchString(seg) {
				return errors.New("an element name a path cannot hold")
			}
			parent := strings.Join(stack, "/")
			if child != nil {
				child(parent, seg)
			}
			pred := ""
			if repeated[parent+"\x00"+seg] {
				for _, a := range x.Attr {
					if predicateAttrs[a.Name.Local] && a.Name.Space == "" && xmlPredValueRe.MatchString(a.Value) {
						seg += "[@" + a.Name.Local + "=" + a.Value + "]"
						pred = a.Name.Local
						break
					}
				}
			}
			stack = append(stack, seg)
			path := strings.Join(stack, "/")
			if fn != nil {
				for _, a := range x.Attr {
					an := name(a.Name)
					if a.Name.Space == "xmlns" || an == "xmlns" || !xmlNameRe.MatchString(an) || an == pred {
						continue
					}
					fn(path+"/@"+an, a.Value)
				}
			}
			text.Reset()
		case xml.CharData:
			text.Write(x)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil
			}
			if v := strings.TrimSpace(text.String()); v != "" && fn != nil {
				fn(strings.Join(stack, "/"), v)
			}
			text.Reset()
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return nil
			}
		}
	}
	return nil
}

var (
	xmlNameRe      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]*$`)
	xmlPredValueRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)
