// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/saved"
)

// The run-as rules for saved searches (#412, D-SEC-2); authz.go has
// the general ones.

// errBuiltinSearch refuses a change to what a built-in searches.
var errBuiltinSearch = errors.New("a built-in alert's search, time range and health check are read-only; Duplicate it to change the search in a copy of your own")

// builtinSearchChanged reports whether an update changes what a
// built-in searches: its query, time range, health check or
// correlation. The rest (enabled, schedule, threshold, actions) stays
// editable with searches.admin.
func builtinSearchChanged(old, up saved.Search) bool {
	old, up = normalSaved(old, old), normalSaved(up, old)
	if strings.TrimSpace(up.Query) != strings.TrimSpace(old.Query) || up.Health != old.Health || !sameJSON(up.Correlation, old.Correlation) {
		return true
	}
	if old.Query != "" && (up.Earliest != old.Earliest || up.Latest != old.Latest) {
		return true
	}
	return false
}

// savedActsChanged reports whether an update changes what the search
// runs or where its results go: the search, its time range, the health
// check, the correlation, the schedule or the alert and its actions. A
// change of title, description, tags or sharing does not.
func savedActsChanged(old, up saved.Search) bool {
	saved.KeepURLs(&up, old) // an empty webhook URL keeps the stored one
	old, up = normalSaved(old, old), normalSaved(up, old)
	return strings.TrimSpace(up.Query) != strings.TrimSpace(old.Query) || up.Earliest != old.Earliest || up.Latest != old.Latest ||
		up.Health != old.Health || !sameJSON(up.Correlation, old.Correlation) || !sameJSON(up.Schedule, old.Schedule) || !sameJSON(up.Alert, old.Alert)
}

// savedFeatureCaps are the capabilities a search's features need of
// someone who changes it for its owner: search, and a schedule's and an
// alert's own.
func savedFeatureCaps(sv saved.Search) []auth.Capability {
	caps := []auth.Capability{auth.CapSearch}
	if sv.Schedule != nil {
		caps = append(caps, auth.CapSearchesSchedule)
	}
	if sv.Alert != nil {
		caps = append(caps, auth.CapAlertsWrite)
	}
	return caps
}

// normalSaved is a search as the store would keep it, for comparing
// what an update changes: trimmed and with its defaults filled in.
func normalSaved(sv, stored saved.Search) saved.Search {
	sv.ID, sv.Owner = stored.ID, stored.Owner
	_ = sv.Validate() // best effort: an invalid update is refused by the store after this comparison
	return sv
}

// sameJSON compares two values by their JSON.
func sameJSON(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}
