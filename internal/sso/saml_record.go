// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// AssertionsDoc is the record of assertions from sign-ins started at a
// SAML identity provider, each kept until it expires (D131-12).
const AssertionsDoc = "saml-assertions.json"

// maxAssertions bounds the record; past it, the soonest to expire go.
const maxAssertions = 100000

// AssertionRecord is SAML.Seen on the state store: one document of
// assertion keys and when each expires, changed with the store's version
// check so two engines of a cluster cannot both take the same assertion.
func AssertionRecord(st state.Store, now func() time.Time) func(key string, until time.Time) (bool, error) {
	return func(key string, until time.Time) (bool, error) {
		for range 8 {
			data, version, err := st.Read(AssertionsDoc)
			seen := map[string]time.Time{}
			switch {
			case errors.Is(err, state.ErrNotFound):
				version = state.Absent
			case err != nil:
				return false, err
			default:
				if err := json.Unmarshal(data, &seen); err != nil {
					return false, err
				}
			}
			t := now()
			for k, exp := range seen {
				if !t.Before(exp) {
					delete(seen, k)
				}
			}
			if _, ok := seen[key]; ok {
				return false, nil
			}
			seen[key] = until.UTC()
			for len(seen) > maxAssertions {
				var first string
				for k, exp := range seen {
					if first == "" || exp.Before(seen[first]) {
						first = k
					}
				}
				delete(seen, first)
			}
			out, err := json.Marshal(seen)
			if err != nil {
				return false, err
			}
			if _, err := st.Write(AssertionsDoc, out, version); errors.Is(err, state.ErrConflict) {
				continue // another engine wrote first: read again
			} else if err != nil {
				return false, err
			}
			return true, nil
		}
		return false, errors.New("the record of assertions kept changing under this engine; try again")
	}
}
