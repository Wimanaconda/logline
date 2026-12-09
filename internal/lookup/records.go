// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// ---- JSON, checks and edits (docs/LOOKUPS.md, "Import and export") -----------

// ParseJSON reads a lookup from a JSON array of objects: the fields are
// every key, in the order they first appear; a value is its text (a
// number as written, true or false, an object or array as its JSON), a
// null or a missing key empty.
func ParseJSON(name string, data []byte) (*Table, error) {
	name, err := CleanName(name)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBytes {
		return nil, invalid("the JSON is over %d MiB", MaxBytes>>20)
	}
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return nil, invalid("the JSON must be an array of objects, one per row")
	}
	t := &Table{Name: name}
	col := map[string]int{}
	var rows []map[string]string
	for dec.More() {
		keys, vals, err := decodeObject(dec)
		if err != nil {
			return nil, invalid("row %d is not a JSON object: %v", len(rows)+1, err)
		}
		row := map[string]string{}
		for i, k := range keys {
			k2 := strings.TrimSpace(k)
			if !fieldRe.MatchString(k2) {
				return nil, invalid("row %d: %q is not a field name", len(rows)+1, k)
			}
			if _, ok := col[k2]; !ok {
				if len(t.Fields) == MaxFields {
					return nil, invalid("the JSON has more than %d fields", MaxFields)
				}
				col[k2] = len(t.Fields)
				t.Fields = append(t.Fields, k2)
			}
			row[k2] = jsonText(vals[i])
		}
		rows = append(rows, row)
		if len(rows) > MaxRows {
			return nil, invalid("the JSON has more than %d rows", MaxRows)
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, invalid("the JSON array is not closed: %v", err)
	}
	if len(t.Fields) == 0 {
		return nil, invalid("the JSON has no fields; each row is an object of field names and values")
	}
	t.Rows = make([][]string, len(rows))
	for i, r := range rows {
		vals := make([]string, len(t.Fields))
		for f, v := range r {
			vals[col[f]] = v
		}
		t.Rows[i] = vals
	}
	return t, nil
}

// decodeObject reads one JSON object, keeping its keys in order.
func decodeObject(dec *json.Decoder) ([]string, []json.RawMessage, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, err
	}
	if tok != json.Delim('{') {
		return nil, nil, fmt.Errorf("found %v", tok)
	}
	var keys []string
	var vals []json.RawMessage
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		key, _ := k.(string) // an object's keys are strings
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, nil, err
		}
		keys, vals = append(keys, key), append(vals, v)
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, nil, err
	}
	return keys, vals, nil
}

// ValueText is a JSON value as a lookup holds it (ParseJSON's rule).
func ValueText(raw json.RawMessage) string { return jsonText(raw) }

func jsonText(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	switch {
	case s == "null" || s == "":
		return ""
	case strings.HasPrefix(s, `"`):
		var v string
		if json.Unmarshal(raw, &v) == nil {
			return v
		}
	}
	return s
}

// JSON renders the table as an array of objects, every value a string.
func (t *Table) JSON() []byte {
	var buf bytes.Buffer
	buf.WriteString("[")
	for i, r := range t.Rows {
		if i > 0 {
			buf.WriteString(",")
		}
		buf.WriteString("\n  {")
		for j, f := range t.Fields {
			if j > 0 {
				buf.WriteString(", ")
			}
			buf.WriteString(strconv.Quote(f))
			buf.WriteString(": ")
			b, _ := json.Marshal(r[j]) // cannot fail: a string
			buf.Write(b)
		}
		buf.WriteString("}")
	}
	if len(t.Rows) > 0 {
		buf.WriteString("\n")
	}
	buf.WriteString("]\n")
	return buf.Bytes()
}

// Check is what replacing a lookup with new contents would do, for a
// look before the replace.
type Check struct {
	Rows    int      `json:"rows"`
	Fields  []string `json:"fields"`
	Added   []string `json:"added,omitempty"`   // fields the lookup does not have now
	Removed []string `json:"removed,omitempty"` // fields it has now that would go
	OldRows int      `json:"old_rows"`
	Exists  bool     `json:"exists"`
	// Definition says why the lookup's definition would not fit the new
	// fields ("" when it fits, or there is none); the replace is refused
	// then.
	Definition string     `json:"definition,omitempty"`
	Preview    [][]string `json:"preview"`
}

// CheckReplace compares new contents with the lookup now (old is nil for
// a new lookup).
func CheckReplace(old *Meta, t *Table) Check {
	c := Check{Rows: len(t.Rows), Fields: t.Fields, Preview: t.Rows[:min(len(t.Rows), 10)]}
	if c.Preview == nil {
		c.Preview = [][]string{}
	}
	if old == nil {
		c.Added = t.Fields
		return c
	}
	c.Exists, c.OldRows = true, old.Rows
	have := map[string]bool{}
	for _, f := range old.Fields {
		have[f] = true
	}
	now := map[string]bool{}
	for _, f := range t.Fields {
		now[f] = true
		if !have[f] {
			c.Added = append(c.Added, f)
		}
	}
	for _, f := range old.Fields {
		if !now[f] {
			c.Removed = append(c.Removed, f)
		}
	}
	if old.Definition != nil {
		if _, err := old.Definition.Normalize(t.Fields); err != nil {
			c.Definition = err.Error()
		}
	}
	return c
}

// Edit changes a lookup's cells and rows in place of a whole replace:
// Set cells first, then Delete rows (by their place before the edit),
// then Add rows at the end. Hash is the lookup's hash the edit was made
// against; a lookup changed since is refused.
type Edit struct {
	Hash   string              `json:"hash"`
	Set    []CellEdit          `json:"set,omitempty"`
	Delete []int               `json:"delete,omitempty"`
	Add    []map[string]string `json:"add,omitempty"`
}

// CellEdit is one cell's new value.
type CellEdit struct {
	Row   int    `json:"row"`
	Field string `json:"field"`
	Value string `json:"value"`
}

// ErrChanged is an edit made against contents that have changed since.
var ErrChanged = fmt.Errorf("the lookup changed since it was read; read it again and repeat the edit")

// Apply makes the edit on a copy of the table and returns it.
func (t *Table) Apply(e Edit) (*Table, error) {
	out := &Table{Name: t.Name, Fields: t.Fields, Def: t.Def, Rows: make([][]string, len(t.Rows))}
	for i, r := range t.Rows {
		out.Rows[i] = append([]string(nil), r...)
	}
	for _, c := range e.Set {
		if c.Row < 0 || c.Row >= len(out.Rows) {
			return nil, invalid("row %d is not in the lookup (it has %d)", c.Row, len(out.Rows))
		}
		col := out.Col(c.Field)
		if col < 0 {
			return nil, invalid("the lookup has no field %s", c.Field)
		}
		out.Rows[c.Row][col] = c.Value
	}
	if len(e.Delete) > 0 {
		gone := map[int]bool{}
		for _, i := range e.Delete {
			if i < 0 || i >= len(out.Rows) {
				return nil, invalid("row %d is not in the lookup (it has %d)", i, len(out.Rows))
			}
			gone[i] = true
		}
		kept := out.Rows[:0]
		for i, r := range out.Rows {
			if !gone[i] {
				kept = append(kept, r)
			}
		}
		out.Rows = kept
	}
	for n, a := range e.Add {
		row := make([]string, len(out.Fields))
		for f, v := range a {
			col := out.Col(f)
			if col < 0 {
				return nil, invalid("added row %d: the lookup has no field %s", n+1, f)
			}
			row[col] = v
		}
		out.Rows = append(out.Rows, row)
	}
	if len(out.Rows) > MaxRows {
		return nil, invalid("the lookup would have %d rows; the most is %d", len(out.Rows), MaxRows)
	}
	return out, nil
}
