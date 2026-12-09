// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
)

// RunReservedIndexes writes, on the leader once an hour, one line to
// the engine's log (index=_internal) for each sender and platform index
// it named without being allowed to in the hour before, with how many
// events went to its default index instead (#416, D-SEC-4). The Health
// page counts the last day the same way (install.ReservedRefusals).
func (s *Server) RunReservedIndexes(ctx context.Context) {
	if s.cfg.Client == nil {
		return
	}
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if s.cfg.Leader != nil && !s.cfg.Leader() {
			continue
		}
		s.logReservedIndexes(ctx, time.Hour)
	}
}

func (s *Server) logReservedIndexes(ctx context.Context, within time.Duration) {
	rows, err := install.ReservedRefusals(ctx, s.cfg.Client, s.cfg.Database, within)
	if err != nil {
		s.cfg.Logger.Warn("ingest: the senders' refusals of the platform's indexes could not be counted", "err", err.Error())
		return
	}
	for _, r := range rows {
		s.cfg.Logger.Warn("ingest: a sender named a platform index it may not write; the events went to its default index",
			"input", r.Input, "token", r.Token, "agent", r.Agent, "asked", r.Asked, "index", r.Index, "count", r.Count)
	}
}
