// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
)

// storageView is GET /api/storage: what `logline storage list` prints,
// for the Storage and backups page. Read only; the disks and the tiers
// are added and retired as root with `logline storage`.
type storageView struct {
	// Status is ClickHouse's view: the events table's policy, every disk
	// of it with its space and parts, and the forecast; nil with Error
	// when ClickHouse cannot be read.
	Status *install.StorageStatus `json:"status,omitempty"`
	Error  string                 `json:"error,omitempty"`
	// OnPolicy says the events table is on the logline policy, so the
	// disks and tiers added take parts.
	OnPolicy bool `json:"on_policy"`
	// Added are the disks `logline storage add-disk` added, in order;
	// Tiers the cold tiers with what each holds, and Cold the active
	// one's name ("" without one). StateError is an unreadable
	// storage.json.
	Added      []install.StorageDisk `json:"added"`
	Tiers      []install.TierStatus  `json:"tiers"`
	Cold       string                `json:"cold,omitempty"`
	StateError string                `json:"state_error,omitempty"`
	// HotDays is the hot window the host's disks are sized by (the
	// retention policy's longest); HotNeed and HotLocal what it takes of
	// what the host's disks have for events, when a tier is set and a
	// day's rate is known.
	HotDays  int   `json:"hot_days"`
	HotNeed  int64 `json:"hot_need,omitempty"`
	HotLocal int64 `json:"hot_local,omitempty"`
}

func (s *Server) handleStorage(w http.ResponseWriter, r *http.Request) {
	out := storageView{Added: []install.StorageDisk{}, Tiers: []install.TierStatus{}}
	st, err := install.LoadStorage(s.paths())
	if err != nil {
		out.StateError = err.Error()
	}
	if st.Disks != nil {
		out.Added = st.Disks
	}
	if t := st.ColdTier(); t != nil {
		out.Cold = t.Name
	}
	if s.cfg.Client != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		if ss, err := install.ReadStorage(ctx, s.cfg.Client, s.cfg.Database); err != nil {
			out.Error = err.Error()
		} else {
			out.Status, out.OnPolicy = ss, ss.Policy == install.StoragePolicy
		}
	} else {
		out.Error = "ClickHouse is not configured in this engine"
	}
	if ts := install.TierStatuses(st, out.Status); ts != nil {
		out.Tiers = ts
	}
	if s.cfg.Retention != nil && s.cfg.Retention.Store != nil {
		if pol, err := s.cfg.Retention.Store.Policy(); err == nil {
			out.HotDays = pol.EffectiveHot()
		}
	}
	if out.Cold != "" && out.HotDays > 0 && out.Status != nil && out.Status.Daily > 0 {
		fit := install.HotWindowFitOf(out.Status, out.HotDays)
		out.HotNeed, out.HotLocal = fit.Need, fit.Local
	}
	writeJSON(w, http.StatusOK, out)
}
