// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/install"
)

// Quotas over an hour (D135-5, docs/SEARCH-LIMITS.md, "Quotas"). Every
// query a search sends carries its account in log_comment, so
// system.query_log knows whose it was; before a search or a job starts,
// the engine sums the account's last hour there and refuses one over a
// quota. A search counts once (its subsearches and timeline carry its
// query id with a suffix); rows count every query's.

// quotaWindow is the span a quota counts over; quotaCacheFor is how long
// one account's sums are reused before ClickHouse is asked again.
const (
	quotaWindow   = time.Hour
	quotaCacheFor = 10 * time.Second
)

// quotaUse is an account's use over the last hour.
type quotaUse struct {
	Searches int64     `json:"searches"`
	Rows     int64     `json:"rows"`
	Oldest   time.Time `json:"-"` // the oldest search counted, for Retry-After
	at       time.Time
}

// quotas caches each account's use.
type quotas struct {
	mu  sync.Mutex
	use map[string]*quotaUse
}

// QuotaError is a search refused because its account is over a quota.
type QuotaError struct {
	User       string
	Quota      string // "searches_per_hour" or "rows_per_hour"
	Used       int64
	Limit      int64
	RetryAfter time.Duration
}

func (e *QuotaError) Error() string {
	what := "searches"
	if e.Quota == "rows_per_hour" {
		what = "rows read"
	}
	return fmt.Sprintf("%s is over its quota of %d %s an hour (%d in the last hour); room frees in %s",
		e.User, e.Limit, what, e.Used, e.RetryAfter.Round(time.Second))
}

// quotaUseOf returns the account's use over the last hour, from the cache
// when it is fresh. ClickHouse writes its query log every few seconds, so
// the newest searches show a little late.
func (s *Server) quotaUseOf(ctx context.Context, user string) (quotaUse, error) {
	s.quota.mu.Lock()
	if u, ok := s.quota.use[user]; ok && time.Since(u.at) < quotaCacheFor {
		c := *u
		s.quota.mu.Unlock()
		return c, nil
	}
	s.quota.mu.Unlock()
	from := "system.query_log"
	if s.cfg.Replicas != nil {
		// A search runs on whichever replica its engine picked.
		from = "clusterAllReplicas(" + install.ClusterName + ", system.query_log)"
	}
	sql := fmt.Sprintf(`SELECT countIf(NOT match(query_id, '-(sub[0-9]+|timeline)$')), sum(read_rows),
	minIf(event_time, NOT match(query_id, '-(sub[0-9]+|timeline)$'))
FROM %s
WHERE event_date >= toDate(now() - INTERVAL 1 HOUR) AND event_time > now() - INTERVAL 1 HOUR
  AND type != 'QueryStart' AND is_initial_query AND log_comment = %s`, from, sqlLit(user))
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := s.cfg.Client.Query(qctx, sql)
	if err != nil {
		return quotaUse{}, err
	}
	u := quotaUse{at: time.Now()}
	if len(res.Rows) == 1 && len(res.Rows[0]) == 3 {
		u.Searches = toInt64(res.Rows[0][0])
		u.Rows = toInt64(res.Rows[0][1])
		if t, ok := res.Rows[0][2].(time.Time); ok && u.Searches > 0 {
			u.Oldest = t
		}
	}
	s.quota.mu.Lock()
	if s.quota.use == nil {
		s.quota.use = map[string]*quotaUse{}
	}
	s.quota.use[user] = &u
	s.quota.mu.Unlock()
	return u, nil
}

// quotaCounted adds a search just admitted to the account's cached use,
// so a burst inside the cache's ten seconds is counted too.
func (s *Server) quotaCounted(user string) {
	s.quota.mu.Lock()
	if u, ok := s.quota.use[user]; ok {
		u.Searches++
		if u.Oldest.IsZero() {
			u.Oldest = time.Now()
		}
	}
	s.quota.mu.Unlock()
}

// checkQuota refuses a search when the account is over one of its
// quotas. Without quotas it asks nothing. When ClickHouse cannot say,
// the search goes ahead and the engine logs why: a quota is a fairness
// rule, not a safety one, and the search profile still bounds the search.
func (s *Server) checkQuota(ctx context.Context, user string, l auth.SearchLimits) error {
	if l.SearchesPerHour <= 0 && l.RowsPerHour <= 0 {
		return nil
	}
	u, err := s.quotaUseOf(ctx, user)
	if err != nil {
		s.cfg.Logger.Warn("quota not checked", "user", user, "error", err.Error())
		return nil
	}
	retry := quotaWindow
	if !u.Oldest.IsZero() {
		retry = max(time.Until(u.Oldest.Add(quotaWindow)), 5*time.Second)
	}
	if l.SearchesPerHour > 0 && u.Searches >= int64(l.SearchesPerHour) {
		return &QuotaError{User: user, Quota: "searches_per_hour", Used: u.Searches, Limit: int64(l.SearchesPerHour), RetryAfter: retry}
	}
	if l.RowsPerHour > 0 && u.Rows >= l.RowsPerHour {
		return &QuotaError{User: user, Quota: "rows_per_hour", Used: u.Rows, Limit: l.RowsPerHour, RetryAfter: retry}
	}
	s.quotaCounted(user)
	return nil
}

// quotaRefused answers a search or a job over a quota: 429, kind quota,
// with Retry-After, audited and logged.
func (s *Server) quotaRefused(w http.ResponseWriter, r *http.Request, qe *QuotaError, event, query string) {
	retry := int((qe.RetryAfter + time.Second - 1) / time.Second)
	s.audit(r, event, "", qe, map[string]any{"query": query, "reason": "quota", "quota": qe.Quota, "used": qe.Used, "limit": qe.Limit})
	s.cfg.Logger.Warn("search over quota", "request_id", RequestID(r.Context()), "user", qe.User, "quota", qe.Quota, "used", qe.Used, "limit", qe.Limit)
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": qe.Error(), "kind": "quota", "quota": qe.Quota,
		"used": qe.Used, "limit": qe.Limit, "retry_after_s": retry})
}

// toInt64 reads a whole number from a decoded ClickHouse value.
func toInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case uint64:
		return int64(n)
	case float64:
		return int64(n)
	case int:
		return int64(n)
	case string:
		i, _ := strconv.ParseInt(n, 10, 64) // best effort: a value ClickHouse did not send as a number reads as 0
		return i
	}
	return 0
}
