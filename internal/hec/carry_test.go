// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func decodeAll(t *testing.T, body string) []map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(body))
	var out []map[string]any
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("%v in %q", err, body)
		}
		out = append(out, m)
	}
	return out
}

func TestCarryFree(t *testing.T) {
	now := time.Unix(1794000000, 500e6)
	in := `{"event":"a","sourcetype":"alpha","index":"main","source":"s","host":"h","time":1700000000}` +
		`{"event":"b"}` + "\n" + `{"event":"c","sourcetype":"gamma"}{}`
	out, changed, err := carryFree([]byte(in), now)
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	evs := decodeAll(t, string(out))
	if len(evs) != 4 {
		t.Fatalf("events: %v", evs)
	}
	for _, k := range metaKeys {
		if evs[1][k] != Unset {
			t.Errorf("b's %s: %v", k, evs[1][k])
		}
	}
	if evs[1]["time"] != 1794000000.5 || evs[1]["event"] != "b" {
		t.Errorf("b: %v", evs[1])
	}
	if evs[2]["sourcetype"] != "gamma" || evs[2]["host"] != Unset {
		t.Errorf("c keeps its own: %v", evs[2])
	}
	if evs[3]["sourcetype"] != Unset || evs[3]["time"] == nil {
		t.Errorf("an empty object: %v", evs[3])
	}
	if evs[0]["sourcetype"] != "alpha" || evs[0]["time"] != float64(1700000000) {
		t.Errorf("a unchanged: %v", evs[0])
	}

	// Nothing to do: one event, or events that each say everything they
	// share, or none that sets anything.
	for _, body := range []string{
		`{"event":"x","sourcetype":"a"}`,
		`{"event":"x","sourcetype":"a"}{"event":"y","sourcetype":"b"}`,
		`{"event":"x"}{"event":"y"}`,
	} {
		if _, changed, err := carryFree([]byte(body), now); err != nil || changed {
			t.Errorf("%s: changed %v, %v", body, changed, err)
		}
	}
	// Not events: sent on as they came.
	for _, body := range []string{`[{"event":"x"}]{"event":"y"}`, `{"event":`, `"text"{"event":"x"}`} {
		if _, _, err := carryFree([]byte(body), now); err == nil {
			t.Errorf("%s: no error", body)
		}
	}
}

// TestEventBatchRewritten: the front sends a batch that needs it
// rewritten and uncompressed, and one that does not as it came.
func TestEventBatchRewritten(t *testing.T) {
	v := &fakeVector{}
	up := httptest.NewServer(v)
	defer up.Close()
	_, srv := newFront(t, strings.TrimPrefix(up.URL, "http://"))
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`{"event":"a","sourcetype":"alpha"}{"event":"b"}`))
	zw.Close()
	resp, body := post(t, srv.URL+"/services/collector/event", gz.String(), map[string]string{"Authorization": auth, "Content-Encoding": "gzip", "X-Splunk-Request-Channel": "c"})
	if resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	r, got := v.last()
	evs := decodeAll(t, got)
	if r.Header.Get("Content-Encoding") != "" || len(evs) != 2 || evs[1]["sourcetype"] != Unset {
		t.Errorf("rewritten: %q %v", r.Header.Get("Content-Encoding"), evs)
	}
	// Nothing to rewrite: the compressed body goes on untouched.
	gz.Reset()
	zw = gzip.NewWriter(&gz)
	zw.Write([]byte(`{"event":"a"}{"event":"b"}`))
	zw.Close()
	post(t, srv.URL+"/services/collector/event", gz.String(), map[string]string{"Authorization": auth, "Content-Encoding": "gzip", "X-Splunk-Request-Channel": "c"})
	r, got = v.last()
	if r.Header.Get("Content-Encoding") != "gzip" || got != gz.String() {
		t.Errorf("untouched: %q", r.Header.Get("Content-Encoding"))
	}
}
