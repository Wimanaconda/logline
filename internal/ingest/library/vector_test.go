// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package library

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/vector"
)

var update = flag.Bool("update", false, "rewrite each entry's expect.json from a real run through Vector")

// A line the decoder cannot read comes back with the decoder and
// Vector's reason, without the program position, and with no decoded
// fields; a line it reads has no parse error (#456). Every decoder that
// can refuse a line is covered, and the parse error never reaches the
// row finalize builds.
func TestTrialParseErrors(t *testing.T) {
	r, err := vector.Find()
	if err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	builtins := map[string]ingest.Sourcetype{}
	for _, st := range ingest.Builtins() {
		builtins[st.Name] = st
	}
	for _, c := range []struct{ st, good, bad, why string }{
		{"syslog", "<34>Oct 11 22:14:15 mymachine su[12345]: 'su root' failed for lonvick on /dev/pts/8", "the quick brown fox", "valid syslog"},
		{"json", `{"a":1}`, "not json at all", ""},
		{"json", `{"a":1}`, "[1,2]", "not an object"},
		{"cef", "CEF:0|Example|Gateway|1.0|100|Login|5|src=203.0.113.9 suser=bob", "no cef here", ""},
		{"nginx:access", `203.0.113.9 - - [05/Nov/2026:14:22:01 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.5.0"`, "no match", "pattern matches"},
		{"xml", `<Event><System><EventID>4625</EventID></System></Event>`, "not xml", "xml"},
	} {
		st := builtins[c.st]
		trials, err := Run(ctx, r, &st, "", []Sample{{Line: c.good}, {Line: c.bad}}, "")
		if err != nil {
			t.Fatalf("%s: %v", c.st, err)
		}
		if len(trials) != 2 {
			t.Fatalf("%s: %d trials", c.st, len(trials))
		}
		if pe := trials[0].ParseError; pe != nil {
			t.Errorf("%s: the good line has a parse error: %+v", c.st, pe)
		}
		pe := trials[1].ParseError
		if pe == nil || pe.Decoder != st.Decoder || pe.Error == "" || strings.Contains(pe.Error, "function call error") || !strings.Contains(pe.Error, c.why) {
			t.Errorf("%s: bad line: %+v", c.st, pe)
		}
		for i, tr := range trials {
			if _, ok := tr.Event[ingest.ParseErrorKey]; ok {
				t.Errorf("%s: event %d keeps the parse error key", c.st, i+1)
			}
		}
		if f := trials[1].Event["fields"].(map[string]any); len(f) > 2 {
			t.Errorf("%s: bad line has fields %v", c.st, f)
		}
		if c.st == "syslog" {
			f := trials[0].Event["fields"].(map[string]any)
			for k, v := range map[string]any{"app": "su", "pid": float64(12345), "facility": "auth", "severity": "crit", "message": "'su root' failed for lonvick on /dev/pts/8"} {
				if !reflect.DeepEqual(normalize(f[k]), v) {
					t.Errorf("su line: %s = %v, want %v", k, f[k], v)
				}
			}
		}
	}
}

// The csv decoder names the values by the columns given and then by
// their place, quoted commas and all; the xml decoder nests the document
// as parse_xml reads it.
func TestTrialCSVAndXML(t *testing.T) {
	r, err := vector.Find()
	if err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st := ingest.Sourcetype{Name: "app:csv", Decoder: "csv", Columns: []string{"time", "host", "method"}}
	trials, err := Run(ctx, r, &st, "", []Sample{{Line: `2026-11-05T14:22:01Z,web-03,GET,"/a,b",200`}}, "")
	if err != nil {
		t.Fatal(err)
	}
	f := trials[0].Event["fields"].(map[string]any)
	for k, v := range map[string]any{"time": "2026-11-05T14:22:01Z", "host": "web-03", "method": "GET", "column4": "/a,b", "column5": "200"} {
		if f[k] != v {
			t.Errorf("csv: %s = %v, want %v (%v)", k, f[k], v, f)
		}
	}
	if trials[0].ParseError != nil {
		t.Errorf("csv: %+v", trials[0].ParseError)
	}
	x := ingest.Sourcetype{Name: "xml", Decoder: "xml"}
	trials, err = Run(ctx, r, &x, "", []Sample{{Line: `<Event><System><EventID>4625</EventID><Provider Name="Security"/></System></Event>`}}, "")
	if err != nil {
		t.Fatal(err)
	}
	got := normalize(trials[0].Event["fields"]).(map[string]any)
	want := normalize(map[string]any{"Event": map[string]any{"System": map[string]any{"EventID": 4625, "Provider": map[string]any{"@Name": "Security"}}}, "input_id": "test"})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("xml: %v, want %v", got, want)
	}
}

// Every sample of every entry runs through real Vector (a local binary,
// or the pinned image with Docker) and must parse to its expect.json.
// With -update the files are rewritten from the run instead; review the
// diff before committing, as for the SPL corpus.
func TestSamplesThroughVector(t *testing.T) {
	r, err := vector.Find()
	if err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	for _, e := range All() {
		t.Run(e.Name, func(t *testing.T) {
			samples, err := e.SampleList()
			if err != nil {
				t.Fatal(err)
			}
			st := e.Sourcetype
			trials, err := Run(ctx, r, &st, e.Input, samples, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(trials) != len(samples) {
				t.Fatalf("%d samples, %d events back", len(samples), len(trials))
			}
			got := make([]Expect, len(trials))
			for i, tr := range trials {
				ev := tr.Event
				g := Expect{Fields: normalize(ev["fields"]).(map[string]any), Source: e.Expect[i].Source}
				g.Time, _ = ev["_time"].(string)
				g.Time = yearless(samples[i].Line, g.Time)
				g.Host, _ = ev["host"].(string)
				if raw, _ := ev["_raw"].(string); raw != samples[i].Line {
					g.Raw = raw
				}
				got[i] = g
			}
			if *update {
				b, _ := json.MarshalIndent(got, "", "  ")
				if err := os.WriteFile(filepath.Join(e.Dir, "expect.json"), append(b, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			for i := range got {
				want := e.Expect[i]
				want.Fields = normalize(want.Fields).(map[string]any)
				if !reflect.DeepEqual(got[i], want) {
					gb, _ := json.MarshalIndent(got[i], "", "  ")
					wb, _ := json.MarshalIndent(want, "", "  ")
					t.Errorf("sample %d:\ngot  %s\nwant %s", i+1, gb, wb)
				}
			}
		})
	}
}

// bsdStamp is an RFC 3164 timestamp, which has no year.
var bsdStamp = regexp.MustCompile(`^(?:<\d{1,3}>)?([A-Z][a-z]{2} {1,2}\d{1,2} \d{2}:\d{2}:\d{2}) `)

// yearless writes the year of a time that came from a header without
// one as YYYY: parse_syslog reads such a header in the current year, so
// the expectation would change every January. A time that is not the
// header's in the current year, or whose year the line holds (one the
// message may have given), is kept.
func yearless(line, got string) string {
	m := bsdStamp.FindStringSubmatch(line)
	if m == nil || len(got) < 4 || strings.Contains(line, got[:4]) {
		return got
	}
	t, err := time.Parse("Jan _2 15:04:05", strings.Join(strings.Fields(m[1]), " "))
	if err != nil {
		return got
	}
	t = t.AddDate(time.Now().UTC().Year(), 0, 0)
	if got != t.Format(time.RFC3339) {
		return got
	}
	return "YYYY" + got[4:]
}

// normalize round-trips a value through JSON so numbers compare as
// float64 whichever side they came from.
func normalize(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	if out == nil {
		return map[string]any{}
	}
	return out
}
