// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// scheduled says how the scheduled searches and alerts are doing
// (docs/ALERTS.md): which failed their last run, and which fired last
// with an action that failed. It reads the files, so doctor sees what
// the engine recorded.
func (c *checker) scheduled(dataDir string, now time.Time) {
	// Read only, inside an os.Root of the directory: root runs doctor
	// (F-417-8).
	store := state.OpenFilesReadOnly(dataDir)
	searches, err := saved.ReadSearches(store)
	if err != nil {
		c.r.Add("scheduled searches", health.Warn, "cannot read "+saved.FileName+": "+err.Error(), "restore the file from a backup or the configuration history")
		return
	}
	states, err := saved.ReadStates(store)
	if err != nil {
		c.r.Add("scheduled searches", health.Warn, "cannot read "+saved.StateFile+": "+err.Error(), "remove the file; the engine writes it again at the next run")
		return
	}
	sum := saved.Summarize(searches, states)
	if sum.Scheduled == 0 {
		c.r.Add("scheduled searches", health.OK, "none scheduled", "")
		return
	}
	what := fmt.Sprintf("%d scheduled", sum.Scheduled)
	if !sum.LastRun.IsZero() {
		what += fmt.Sprintf(", the last run %s ago", age(now.Sub(sum.LastRun)))
	}
	switch {
	case len(sum.Failing) > 0:
		c.r.Add("scheduled searches", health.Warn, fmt.Sprintf("%s; the last run failed: %s", what, strings.Join(sum.Failing, ", ")), "open each on the Saved searches page; its runs say why")
	case len(sum.ActionsFailing) > 0:
		c.r.Add("scheduled searches", health.Warn, fmt.Sprintf("%s; an action failed when it last fired: %s", what, strings.Join(sum.ActionsFailing, ", ")), "open each on the Saved searches page; the run names the action and the error (an email needs Settings, Email)")
	default:
		c.r.Add("scheduled searches", health.OK, what, "")
	}
}
