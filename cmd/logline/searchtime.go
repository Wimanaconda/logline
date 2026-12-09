// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"

	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/search"
	"github.com/Wimanaconda/logline/internal/spl"
)

// cliSearchTime is the search-time half of the data directory's
// sourcetypes (./data, or $LOGLINE_DATA), for the terminal's searches
// and plans. A terminal with no data directory searches without them,
// and says so once on stderr when the directory is there but unreadable.
func cliSearchTime() []plan.SearchTimeDef {
	dir := defaultDataDir()
	if _, err := os.Stat(dir); err != nil {
		return nil // no data directory: nothing to apply, and none made
	}
	st, err := openState(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "logline: searching without search-time fields: %v\n", err)
		return nil
	}
	store := ingest.NewStoreOn(st)
	store.Dir, store.Key = dir, masterKey
	sts, err := store.Sourcetypes()
	if err != nil {
		fmt.Fprintf(os.Stderr, "logline: searching without search-time fields: %v\n", err)
		return nil
	}
	// The field extractions too, every enabled one: the terminal
	// searches with every index, as the platform's own searches do
	// (docs/EXTRACTIONS.md).
	if xs, err := extract.Open(st).List(); err == nil {
		sts = extract.Merge(sts, xs, func(x *extract.Extraction) bool { return x.Applies(nil, true) })
	} else {
		fmt.Fprintf(os.Stderr, "logline: searching without the field extractions: %v\n", err)
	}
	return search.SearchTimeDefs(sts)
}

// cliMacros makes the terminal's parse, plan and run expand the data
// directory's macros, as the engine does (D131-6). Without a data
// directory a query with a macro fails at the backtick it cannot expand.
func cliMacros() {
	dir := defaultDataDir()
	if _, err := os.Stat(dir); err != nil {
		return
	}
	st, err := openState(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "logline: searching without macros: %v\n", err)
		return
	}
	spl.SetMacroExpander(macro.OpenStore(st).Expand)
}
