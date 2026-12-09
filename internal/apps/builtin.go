// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package apps

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
)

// The engine's own apps (D117-9), embedded as the sourcetype library is.
//
//go:embed builtin
var builtinFS embed.FS

var (
	builtinOnce sync.Once
	builtinApps []*App
	builtinErr  error
)

// Builtins are the apps the engine carries, by name. A broken one is an
// error the tests catch; at run time the others are still offered.
func Builtins() ([]*App, error) {
	builtinOnce.Do(func() {
		ents, err := fs.ReadDir(builtinFS, "builtin")
		if err != nil {
			builtinErr = err
			return
		}
		for _, e := range ents {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			data, err := fs.ReadFile(builtinFS, "builtin/"+e.Name())
			if err != nil {
				builtinErr = err
				continue
			}
			a, err := Parse(data, "")
			if err != nil {
				builtinErr = fmt.Errorf("built-in %s: %w", e.Name(), err)
				continue
			}
			builtinApps = append(builtinApps, a)
		}
		sort.Slice(builtinApps, func(i, j int) bool { return builtinApps[i].Name < builtinApps[j].Name })
	})
	return builtinApps, builtinErr
}

// Builtin is one built-in app.
func Builtin(name string) (*App, bool) {
	all, _ := Builtins() // best effort: a broken entry is reported by Builtins
	for _, a := range all {
		if a.Name == name {
			return a, true
		}
	}
	return nil, false
}
