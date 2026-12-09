// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
)

// JobProgress is how far a running job's query has come, read from
// ClickHouse's system.processes for the job's query and its subsearches
// (query ids `<id>` and `<id>-subN`).
type JobProgress struct {
	ReadRows  int64   `json:"read_rows"`
	ReadBytes int64   `json:"read_bytes"`
	TotalRows int64   `json:"total_rows,omitempty"` // ClickHouse's estimate of the rows to read, when it has one
	Memory    int64   `json:"memory_bytes"`
	ElapsedMS float64 `json:"elapsed_ms"`
}

// jobProgress reads the progress of the running jobs named, in one
// query, through the engine's own account. It is best effort: when
// ClickHouse cannot be asked, or a job's query has not started or is
// already gone, that job has no progress.
func (s *Server) jobProgress(ctx context.Context, ids []string) map[string]*JobProgress {
	out := map[string]*JobProgress{}
	if len(ids) == 0 || s.cfg.Client == nil {
		return out
	}
	// On a cluster node each job runs on the replica it was bound to;
	// its progress is read there, one query per replica.
	groups := map[*ch.Client][]string{}
	for _, id := range ids {
		client := s.cfg.Client
		if v, ok := s.bound.Load(id); ok && s.cfg.Replicas != nil {
			if r, ok := s.cfg.Replicas.Find(v.(string)); ok && r.Client != nil {
				client = r.Client
			}
		}
		groups[client] = append(groups[client], id)
	}
	for client, ids := range groups {
		lits := make([]string, len(ids))
		for i, id := range ids {
			lits[i] = "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(id) + "'"
		}
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		sql := fmt.Sprintf("SELECT splitByChar('-', query_id)[1] AS id, sum(read_rows), sum(read_bytes), max(total_rows_approx), sum(memory_usage), max(elapsed) FROM system.processes WHERE id IN (%s) GROUP BY id", strings.Join(lits, ", "))
		res, err := client.Query(qctx, sql)
		cancel()
		if err != nil {
			s.cfg.Logger.Debug("job progress not read", "err", err.Error())
			continue
		}
		for _, r := range res.Rows {
			if len(r) < 6 {
				continue
			}
			id, _ := r[0].(string)
			if id == "" {
				continue
			}
			out[id] = &JobProgress{ReadRows: int64(num(r[1])), ReadBytes: int64(num(r[2])), TotalRows: int64(num(r[3])), Memory: int64(num(r[4])), ElapsedMS: num(r[5]) * 1000}
		}
	}
	return out
}

// num reads a number however the ClickHouse client decoded it.
func num(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int64:
		return float64(x)
	case int:
		return float64(x)
	case uint64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64() // best effort: a number that does not fit reads as 0
		return f
	case string:
		f, _ := strconv.ParseFloat(x, 64) // best effort: text that is not a number reads as 0
		return f
	}
	return 0
}
