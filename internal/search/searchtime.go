// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package search

import (
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/plan"
)

// SearchTimeDefs turns the sourcetypes' search-time halves into the
// planner's definitions; sourcetypes without one are left out.
func SearchTimeDefs(sts []ingest.Sourcetype) []plan.SearchTimeDef {
	var out []plan.SearchTimeDef
	for _, st := range sts {
		if st.SearchTime.Empty() {
			continue
		}
		out = append(out, plan.SearchTimeDefOf(st.Name, st.SearchTime))
	}
	return out
}
