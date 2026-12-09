// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// Unset marks an event's host, index, source or sourcetype as not given,
// so the pipeline's defaults apply to it (ingest.TagVRL deletes it).
//
// Vector's splunk_hec source gives an event that leaves out one of those,
// or its time, the value of the event before it in the same request. A
// sender expects what the event would get on its own: the token's and
// the input's defaults, and the time it arrived. The front writes that
// into every event of a request that needs it (carryFree), so a batch
// is read event by event, as Splunk reads it.
const Unset = ingest.HECUnset

var metaKeys = []string{"host", "index", "source", "sourcetype"}

// errNotEvents is a body that is not a stream of JSON objects; it is sent
// on as it is, for Vector to answer.
var errNotEvents = errors.New("not a stream of event objects")

// carryFree rewrites a request's events so that none takes a field from
// the one before it: an event without a host, index, source or
// sourcetype that an earlier event set gets Unset, and one without a time
// after an event with one gets now. changed is false when nothing needed
// it, and the body goes on as it came.
func carryFree(body []byte, now time.Time) (out []byte, changed bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var events []json.RawMessage
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err == io.EOF {
			break
		} else if err != nil {
			return nil, false, errNotEvents
		}
		events = append(events, raw)
	}
	if len(events) < 2 {
		return nil, false, nil
	}
	set := map[string]bool{}
	timed := false
	stamp := []byte(strconv.FormatFloat(float64(now.UnixMilli())/1000, 'f', 3, 64))
	var b bytes.Buffer
	for _, raw := range events {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil || m == nil {
			// A null reads into a nil map without an error; it is no
			// event, and a field written into it would garble the body.
			return nil, false, errNotEvents
		}
		var add [][]byte
		for _, k := range metaKeys {
			v, has := m[k]
			switch {
			case has && isString(v):
				set[k] = true
			case !has && set[k]:
				add = append(add, []byte(strconv.Quote(k)+":"+strconv.Quote(Unset)))
			}
		}
		if _, has := m["time"]; has {
			timed = true
		} else if timed {
			add = append(add, append([]byte(`"time":`), stamp...))
		}
		if len(add) == 0 {
			b.Write(raw)
		} else {
			changed = true
			b.Write(insertFields(raw, add, len(m) > 0))
		}
		b.WriteByte('\n')
	}
	if !changed {
		return nil, false, nil
	}
	return b.Bytes(), true, nil
}

func isString(v json.RawMessage) bool {
	v = bytes.TrimSpace(v)
	return len(v) > 0 && v[0] == '"'
}

// insertFields puts fields at the start of a JSON object's members.
func insertFields(obj json.RawMessage, fields [][]byte, more bool) []byte {
	i := bytes.IndexByte(obj, '{')
	var b bytes.Buffer
	b.Write(obj[:i+1])
	b.Write(bytes.Join(fields, []byte(",")))
	if more {
		b.WriteByte(',')
	}
	b.Write(obj[i+1:])
	return b.Bytes()
}
