// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// SentDoc is the state document with the cases this host sent, from the
// UI or from `logline support-bundle --send`, newest first. The engine
// lists them on the About page and asks the service about them with
// their claim codes.
const SentDoc = "support/sent.json"

// KeepSent caps the sent list.
const KeepSent = 50

// SentCase is one case this host sent, as the About page lists it:
// never the text, which is the service's to keep.
type SentCase struct {
	ID      string    `json:"id"`
	URL     string    `json:"url"`
	Claim   string    `json:"claim,omitempty"`
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	At      time.Time `json:"at"`
	Parts   []string  `json:"parts,omitempty"`
	Bytes   int64     `json:"bytes,omitempty"`
	Actor   string    `json:"actor,omitempty"`
}

// PrependSent puts c at the head of list, capped at KeepSent.
func PrependSent(list []SentCase, c SentCase) []SentCase {
	list = append([]SentCase{c}, list...)
	if len(list) > KeepSent {
		list = list[:KeepSent]
	}
	return list
}

// RecordSent adds a case to the sent list in the state store.
func RecordSent(st state.Store, c SentCase) error {
	return state.Update(st, SentDoc, func(data []byte) ([]byte, error) {
		var list []SentCase
		if len(data) > 0 {
			if err := json.Unmarshal(data, &list); err != nil {
				list = nil // a garbled document starts over; the service has the record
			}
		}
		return state.Marshal(PrependSent(list, c))
	})
}

// ReadSent reads the sent list; none is an empty list.
func ReadSent(st state.Store) ([]SentCase, error) {
	var list []SentCase
	if err := state.Get(st, SentDoc, &list); err != nil && !errors.Is(err, state.ErrNotFound) {
		return nil, err
	}
	return list, nil
}
