// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package library

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/vector"
)

// Sample is one event to try a sourcetype on: a line of text, or with
// Event the event as an input delivers it (journald's fields).
type Sample struct {
	Line   string
	Event  map[string]any
	Source string // the event's source, as a file input would set it
}

// Trial is what a sample parsed to: the event row as it would be
// inserted, and the CIM models whose required fields it lacks.
type Trial struct {
	Event   map[string]any      `json:"event"`
	Missing map[string][]string `json:"cim_missing,omitempty"`
	// SearchTime are the fields the sourcetype's search-time half would
	// give the event when it is searched (ingest.SearchTime); the
	// engine's try endpoint fills it.
	SearchTime map[string]any `json:"search_time,omitempty"`
	// ParseError says the sourcetype's decoder could not read the line:
	// the event is stored as it is, with no decoded fields.
	ParseError *ParseError `json:"parse_error,omitempty"`
}

// ParseError is the decoder that refused a line and Vector's reason.
type ParseError struct {
	Decoder string `json:"decoder"`
	Error   string `json:"error"`
}

// parseErrorOf reads the parsing stage's ingest.ParseErrorKey value.
func parseErrorOf(v any) *ParseError {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	pe := &ParseError{}
	pe.Decoder, _ = m["decoder"].(string)
	pe.Error, _ = m["error"].(string)
	if pe.Decoder == "" {
		return nil
	}
	pe.Error = vrlCallPrefix.ReplaceAllString(pe.Error, "")
	return pe
}

// vrlCallPrefix is where in the generated program a VRL function failed,
// which says nothing to someone trying lines.
var vrlCallPrefix = regexp.MustCompile(`^function call error for "[^"]+" at \(\d+:\d+\): `)

// Run replays samples through the three VRL stages Vector runs in
// production (the input's tagging, the sourcetype's parsing, finalize),
// so what comes back is what the events table would get. inputType is
// the input the samples arrive through ("" for tcp). It is the
// command-line test, the library's tests and the API's trial in one.
func Run(ctx context.Context, r *vector.Runner, st *ingest.Sourcetype, inputType ingest.InputType, samples []Sample, host string) ([]Trial, error) {
	if inputType == "" {
		inputType = ingest.InputTCP
	}
	if host == "" {
		host = "test-host"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	events := make([]map[string]any, len(samples))
	for i, s := range samples {
		ev := map[string]any{}
		for k, v := range s.Event {
			ev[k] = v
		}
		if s.Event == nil {
			ev["message"] = s.Line
		}
		if _, ok := ev["timestamp"]; !ok {
			ev["timestamp"] = now
		}
		if _, ok := ev["host"]; !ok {
			ev["host"] = host
		}
		if s.Source != "" {
			ev["source"] = s.Source
			if inputType == ingest.InputFile {
				ev["file"] = s.Source
			}
		}
		events[i] = ev
	}
	in := ingest.Input{ID: "test", Type: inputType, Port: 1, Index: "test", Sourcetype: st.Name}
	out := events
	var parseErrors []*ParseError
	for _, stage := range []struct{ name, program string }{
		{"input", ingest.TagVRL(&in)},
		{"parse", ingest.SourcetypeVRL(st)},
		{"finalize", ingest.FinalizeVRL},
	} {
		var err error
		out, err = r.RunVRL(ctx, stage.program, out)
		if err != nil {
			return nil, fmt.Errorf("%s stage: %w", stage.name, err)
		}
		if stage.name == "parse" {
			// What the decoder said of each line, before finalize
			// drops it with the other keys that are no column.
			parseErrors = make([]*ParseError, len(out))
			for i, ev := range out {
				parseErrors[i] = parseErrorOf(ev[ingest.ParseErrorKey])
			}
		}
	}
	trials := make([]Trial, len(out))
	for i, ev := range out {
		fields := map[string]any{}
		switch f := ev["fields"].(type) {
		case map[string]any:
			fields = f
		case string:
			// finalize encodes the fields for the JSON column.
			_ = json.Unmarshal([]byte(f), &fields) // best effort: a fields column that is not JSON shows as no fields
		}
		ev["fields"] = fields
		t := Trial{Event: ev}
		if i < len(parseErrors) {
			t.ParseError = parseErrors[i]
		}
		if st.CIM != nil {
			for _, model := range st.CIM.Models {
				for _, f := range ingest.CIMModels[model].Required {
					if _, ok := fields[f]; !ok {
						if t.Missing == nil {
							t.Missing = map[string][]string{}
						}
						t.Missing[model] = append(t.Missing[model], f)
					}
				}
			}
		}
		trials[i] = t
	}
	return trials, nil
}

// SampleSource is the path the entry's own samples arrive under, for
// entries whose input is a file and whose fields come partly from its
// path (docker:json's container id, kubernetes:container's pod); "" for
// the others. Lines a user pastes run under it, so those fields appear.
func (e Entry) SampleSource() string {
	for _, x := range e.Expect {
		if x.Source != "" {
			return x.Source
		}
	}
	return ""
}

// SampleList returns the entry's own samples, ready for Run.
func (e Entry) SampleList() ([]Sample, error) {
	out := make([]Sample, len(e.Samples))
	for i, line := range e.Samples {
		s := Sample{Line: line}
		if e.SampleEvents {
			if err := json.Unmarshal([]byte(line), &s.Event); err != nil {
				return nil, fmt.Errorf("%s sample %d: %w", e.Name, i+1, err)
			}
		}
		if i < len(e.Expect) {
			s.Source = e.Expect[i].Source
		}
		out[i] = s
	}
	return out, nil
}
