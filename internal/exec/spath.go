// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// Spath extracts JSON or XML (spathxml.go) from the Input field of each
// row: with Steps, the
// value at the path into Output, as the SQL form does; without, every
// field of the JSON object, named the way Splunk names them: nested keys
// joined with dots and arrays marked {} (a{}, a{}.b), a field that occurs
// more than once being multivalue. Values are strings: a JSON string
// unquoted, anything else as its compact JSON text.
type Spath struct {
	Input  string
	Output string
	Path   string
	Steps  []spl.PathStep
}

func (s *Spath) Describe() string {
	if s.Path == "" {
		return "spath input=" + s.Input
	}
	return "spath input=" + s.Input + " output=" + s.Output + " path=" + s.Path
}

func (s *Spath) Apply(t *Table) (*Table, error) {
	have := map[string]bool{}
	for _, c := range t.Columns {
		have[c] = true
	}
	if !have[s.Input] {
		return t, nil // nothing to read from, as in SQL
	}
	added := map[string]bool{}
	if s.Path != "" {
		added[s.Output] = true
	}
	for _, r := range t.Rows {
		src, ok := r[s.Input].(string)
		if s.Path != "" {
			r[s.Output] = nil
			switch {
			case ok && isXML(src):
				r[s.Output] = spathXMLValue(src, s.Steps)
			case ok:
				r[s.Output] = spathValue(json.RawMessage(src), s.Steps)
			}
			continue
		}
		if !ok {
			continue
		}
		fields := map[string][]any{}
		var order []string
		var raw map[string]json.RawMessage
		switch {
		case isXML(src):
			spathXMLFields(src, fields, &order)
		case json.Unmarshal([]byte(strings.TrimSpace(src)), &raw) != nil:
			continue // neither XML nor a JSON object
		default:
			spathFlatten("", json.RawMessage(src), fields, &order)
		}
		for _, name := range order {
			vals := fields[name]
			if len(vals) == 1 {
				r[name] = vals[0]
			} else {
				r[name] = vals
			}
			added[name] = true
		}
	}
	cols := append([]string(nil), t.Columns...)
	for _, name := range sortedKeys(added) {
		if !have[name] {
			cols = append(cols, name)
		}
	}
	return &Table{Columns: cols, Rows: t.Rows}, nil
}

// spathText is the string spath gives a JSON value, or nil for null.
func spathText(raw json.RawMessage) any {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
	}
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return nil
	}
	return buf.String()
}

// spathValue follows steps through a JSON value: a string, or with {}
// steps a multivalue of every element reached; nil when nothing is there.
func spathValue(raw json.RawMessage, steps []spl.PathStep) any {
	cur := []json.RawMessage{raw}
	multi := false
	for _, st := range steps {
		var next []json.RawMessage
		for _, v := range cur {
			if st.Each || st.Indexed {
				var arr []json.RawMessage
				if json.Unmarshal(v, &arr) != nil {
					continue
				}
				if st.Each {
					next = append(next, arr...)
				} else if st.Index < len(arr) {
					next = append(next, arr[st.Index])
				}
				continue
			}
			var obj map[string]json.RawMessage
			if json.Unmarshal(v, &obj) == nil {
				if x, ok := obj[st.Key]; ok {
					next = append(next, x)
				}
			}
		}
		cur = next
		if st.Each {
			multi = true
		}
	}
	if !multi {
		if len(cur) == 0 {
			return nil
		}
		return spathText(cur[0])
	}
	out := []any{}
	for _, v := range cur {
		if x := spathText(v); x != nil {
			out = append(out, x)
		}
	}
	return out
}

// spathFlatten collects every leaf of a JSON value under Splunk's names.
func spathFlatten(name string, raw json.RawMessage, fields map[string][]any, order *[]string) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return
	}
	switch raw[0] {
	case '{':
		dec := json.NewDecoder(bytes.NewReader(raw))
		if _, err := dec.Token(); err != nil {
			return // malformed JSON: spath extracts nothing from it
		}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return // malformed JSON: what was read so far is kept
			}
			var v json.RawMessage
			if dec.Decode(&v) != nil {
				return // as above
			}
			key, _ := kt.(string)
			child := key
			if name != "" {
				child = name + "." + key
			}
			spathFlatten(child, v, fields, order)
		}
	case '[':
		var arr []json.RawMessage
		if json.Unmarshal(raw, &arr) != nil {
			return
		}
		for _, v := range arr {
			spathFlatten(name+"{}", v, fields, order)
		}
	default:
		x := spathText(raw)
		if x == nil || name == "" {
			return
		}
		if _, seen := fields[name]; !seen {
			*order = append(*order, name)
		}
		fields[name] = append(fields[name], x)
	}
}
