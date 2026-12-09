// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"bytes"
	"encoding/json"
	"io"
	"testing"
	"time"
)

// FuzzCarryFree feeds /event bodies, which anyone holding a HEC token
// sends, to the rewrite the front makes before Vector reads them. It
// must not panic, and a body it rewrites must still be a stream of as
// many JSON objects as it was given.
func FuzzCarryFree(f *testing.F) {
	for _, s := range []string{
		`{"event":"a","host":"h","time":1700000000}{"event":"b"}`,
		`{"event":"a","sourcetype":"x"}` + "\n" + `{"event":"b","index":"main"}` + "\n" + `{}`,
		`{"event":"a"} {"event":"b"}`,
		`{"host":"a"} null`,
		`{"host":"a"} [1,2]`,
		`{"host":"a"} "text"`,
		`not json`,
		``,
	} {
		f.Add([]byte(s))
	}
	now := time.Unix(1794000000, 0)
	f.Fuzz(func(t *testing.T, body []byte) {
		out, changed, err := carryFree(body, now)
		if err != nil || !changed {
			return
		}
		in := countValues(body)
		dec := json.NewDecoder(bytes.NewReader(out))
		n := 0
		for {
			var m map[string]json.RawMessage
			err := dec.Decode(&m)
			if err == io.EOF {
				break
			}
			if err != nil || m == nil {
				t.Fatalf("the rewritten body is not a stream of objects (%v):\n%q\nfrom\n%q", err, out, body)
			}
			n++
		}
		if n != in {
			t.Fatalf("%d events in, %d out:\n%q\nfrom\n%q", in, n, out, body)
		}
	})
}

func countValues(body []byte) int {
	dec := json.NewDecoder(bytes.NewReader(body))
	n := 0
	for {
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return n
		}
		n++
	}
}
