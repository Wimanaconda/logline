// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package dashboard

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
)

// The built-in dashboards: Logline's own self-monitoring (ingest, search
// activity, engine health, audit), shipped in the binary. They are never
// written to the tenant's dashboards.json, so they change with the engine;
// they cannot be changed or deleted, and Clone makes an editable copy.

//go:embed builtin/*.json
var builtinFiles embed.FS

// BuiltinOwner is the owner the built-ins show.
const BuiltinOwner = "logline"

// BuiltinPrefix starts every built-in's id. The whole namespace is
// reserved (Reserved), not just the ids shipped today: a tenant dashboard
// never gets one, so a built-in added later cannot shadow it, and nothing
// a tenant owns is ever taken for a built-in.
const BuiltinPrefix = "logline-"

// ErrBuiltin refuses a change to a built-in dashboard.
var ErrBuiltin = errors.New("a built-in dashboard cannot be changed or deleted; clone it to edit")

// ErrReserved refuses a tenant dashboard whose id is in the built-ins'
// namespace. It is a ValidationError, so the API answers 400.
var ErrReserved = &ValidationError{Msg: "ids starting with " + BuiltinPrefix + " are reserved for the built-in dashboards; leave the id empty or choose another"}

// Reserved reports whether id is in the built-ins' namespace: it starts
// with BuiltinPrefix, or is the bare "logline", whose numbered copies
// (logline-2) would.
func Reserved(id string) bool {
	return id == BuiltinOwner || strings.HasPrefix(id, BuiltinPrefix)
}

var (
	builtinOnce sync.Once
	builtins    []Dashboard
	builtinErr  error
)

// Builtins returns the built-in dashboards, by title. They are part of
// the binary, so an error is a bug the tests catch; Builtins panics on it.
func Builtins() []Dashboard {
	builtinOnce.Do(func() { builtins, builtinErr = loadBuiltins(builtinFiles) })
	if builtinErr != nil {
		panic("built-in dashboards: " + builtinErr.Error())
	}
	out := make([]Dashboard, len(builtins))
	for i, d := range builtins {
		out[i] = d.clone()
	}
	return out
}

func loadBuiltins(fsys fs.FS) ([]Dashboard, error) {
	paths, err := fs.Glob(fsys, "builtin/*.json")
	if err != nil {
		return nil, err
	}
	var out []Dashboard
	for _, p := range paths {
		raw, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		var d Dashboard
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&d); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if !strings.HasPrefix(d.ID, BuiltinPrefix) {
			return nil, fmt.Errorf("%s: a built-in's id starts with %s", p, BuiltinPrefix)
		}
		if err := d.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		d.Builtin, d.Owner, d.UpdatedBy = true, BuiltinOwner, ""
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Title < out[j].Title })
	return out, nil
}

// builtin finds a built-in by id.
func builtin(id string) (Dashboard, bool) {
	for _, d := range Builtins() {
		if d.ID == id {
			return d, true
		}
	}
	return Dashboard{}, false
}

// clone is a deep copy through JSON, so a caller cannot change the
// shared built-ins.
func (d Dashboard) clone() Dashboard {
	b, _ := json.Marshal(d) // cannot fail: Dashboard is plain data
	var out Dashboard
	_ = json.Unmarshal(b, &out) // cannot fail: the bytes were just produced from the same type
	return out
}
