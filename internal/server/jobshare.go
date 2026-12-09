// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/jobs"
)

// ---- sharing a done job by link (docs/JOBS.md, "Sharing a result"; D358) -------------
// A done job's owner, or an admin, shares it: a link opens the search
// page with the job's query, range and rows, without running the search
// again, for any signed-in account that may search, whatever its index
// access (D358-3, as the owner changed it on 2026-11-18): the rows are
// what the sharer chose to show, and searching them again runs as the
// reader, with the reader's access. Sharing keeps the job a week from
// the share: its rows are copied to job_rows_shared with the share's
// end as their expiry (the kept rows' own expiry is fixed in their
// parts, and rewriting it would be a mutation over every part that
// holds them), and the record's expiry, which the record table's TTL
// follows, becomes the share's end. Unsharing writes the record back
// with the job's own expiry, forgets the older versions of the record
// so the shared one cannot outlive it, and drops the copy.

const (
	// shareFor is how long a share keeps a job, from the share.
	shareFor = 7 * 24 * time.Hour
	// maxSharedJobs is how many jobs one account may hold shared at once.
	maxSharedJobs = 20
	// maxSharedBytes bounds the rows of an account's shared jobs, as the
	// JSON they are kept as.
	maxSharedBytes = 512 << 20
	// shareKeptWait is how long a share waits for a job that just
	// finished to be written to ClickHouse.
	shareKeptWait = 10 * time.Second
)

// jobShare is a job's share, kept in its record.
type jobShare struct {
	By    string    `json:"by"`
	At    time.Time `json:"at"`
	Until time.Time `json:"until"`
	// Expires is the job's own expiry, which an unshare puts back.
	Expires time.Time `json:"expires"`
	// Rows and Bytes are the copy's size, counted against the sharer.
	Rows  int64 `json:"rows"`
	Bytes int64 `json:"bytes"`
}

// activeOrNil is the share while it lasts, else nil (a record outlives
// its TTL until ClickHouse merges it away).
func (sh *jobShare) activeOrNil(now time.Time) *jobShare {
	if sh == nil || !now.Before(sh.Until) {
		return nil
	}
	return sh
}

// applyShare marks a view shared; nil leaves it as it is.
func applyShare(v *JobView, sh *jobShare) {
	if sh == nil {
		return
	}
	at, until := sh.At, sh.Until
	v.Shared, v.SharedBy, v.SharedAt, v.SharedUntil = true, sh.By, &at, &until
	v.Expires = &until
}

// shareOf reads a job's share from its kept record: nil when it is not
// shared, not kept (yet), or the record cannot be read.
func (s *Server) shareOf(r *http.Request, id string) *jobShare {
	if s.kept == nil {
		return nil
	}
	k, err := s.kept.get(r.Context(), id)
	if err != nil {
		if !errors.Is(err, errNoKeptJob) {
			s.cfg.Logger.Warn("kept jobs unreadable", "request_id", RequestID(r.Context()), "err", err.Error())
		}
		return nil
	}
	return k.Share.activeOrNil(time.Now())
}

// ShareCapError is a share refused because the account holds as many
// shared jobs, or as many bytes of them, as it may.
type ShareCapError struct {
	User     string
	Held     int   // jobs shared now
	Cap      int   // maxSharedJobs
	Bytes    int64 // their size
	Adding   int64 // this job's
	MaxBytes int64
}

func (e *ShareCapError) Error() string {
	if e.Held >= e.Cap {
		return fmt.Sprintf("%s shares %d of %d jobs; unshare one on the Jobs page first", e.User, e.Held, e.Cap)
	}
	return fmt.Sprintf("sharing this job (%s) would put %s's shared results at %s, over the %s an account may share; unshare a job on the Jobs page first",
		fmtSize(e.Adding), e.User, fmtSize(e.Bytes+e.Adding), fmtSize(e.MaxBytes))
}

func fmtSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}

// checkShareCap is the bounds on what one account shares: the jobs it
// shares besides this one, with their sizes, against the caps.
func checkShareCap(user string, others []keptJob, adding int64) error {
	var bytes int64
	for _, o := range others {
		bytes += o.Share.Bytes
	}
	if len(others) >= maxSharedJobs || bytes+adding > maxSharedBytes {
		return &ShareCapError{User: user, Held: len(others), Cap: maxSharedJobs, Bytes: bytes, Adding: adding, MaxBytes: maxSharedBytes}
	}
	return nil
}

// shareLink is the address that opens a shared job on the search page.
func (s *Server) shareLink(r *http.Request, j jobs.Snapshot) string {
	req := j.Request.(SearchRequest)
	q := url.Values{"q": {req.Query}, "earliest": {req.Earliest}, "latest": {req.Latest}, "job": {j.ID}}
	return s.publicURL(r) + "/#" + q.Encode()
}

// keptRecord reads a job's record, waiting up to shareKeptWait while
// the engine still holds the job and is writing it.
func (s *Server) keptRecord(r *http.Request, id string) (keptJob, error) {
	deadline := time.Now().Add(shareKeptWait)
	for {
		k, err := s.kept.get(r.Context(), id)
		if !errors.Is(err, errNoKeptJob) || time.Now().After(deadline) {
			return k, err
		}
		if _, held := s.jobs.Get(id); !held {
			return k, err
		}
		select {
		case <-r.Context().Done():
			return k, r.Context().Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (s *Server) handleShareJob(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	j, ok := s.visibleJob(r, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such job", "kind": "not_found"})
		return
	}
	if s.kept == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "sharing needs the jobs kept in ClickHouse, and this engine does not keep them", "kind": "unavailable"})
		return
	}
	if j.State != jobs.Done {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "only a done job can be shared; this one is " + string(j.State), "kind": string(j.State)})
		return
	}
	res, _ := j.Result.(*SearchResponse)
	if res == nil {
		writeJSON(w, http.StatusGone, map[string]any{"error": "the job's result expired; run the search again and share that", "kind": "expired"})
		return
	}
	if !s.mayRead(w, r, nil, res) {
		return
	}
	k, err := s.keptRecord(r, j.ID)
	if errors.Is(err, errNoKeptJob) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "the job's result is not in ClickHouse yet, or could not be written there; try again in a moment", "kind": "unavailable"})
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "reading the kept job: "+err.Error())
		return
	}
	now := time.Now()
	current := k.Share.activeOrNil(now)
	if current == nil && (k.View.Expires == nil || !now.Before(*k.View.Expires) || !k.Rows) {
		writeJSON(w, http.StatusGone, map[string]any{"error": "the job's result expired; run the search again and share that", "kind": "expired"})
		return
	}
	details := map[string]any{"owner": j.Owner.User, "query": j.Query, "renewed": current != nil}
	others, err := s.kept.sharedBy(r.Context(), p.User.Name, j.ID, now)
	if err != nil {
		writeError(w, http.StatusBadGateway, "reading the shared jobs: "+err.Error())
		return
	}
	rows, bytes, err := s.kept.measure(r.Context(), j.ID, current != nil)
	if err != nil {
		writeError(w, http.StatusBadGateway, "reading the kept result: "+err.Error())
		return
	}
	if k.Result != nil && rows < int64(k.Result.Count) {
		writeJSON(w, http.StatusGone, map[string]any{"error": "the job's result expired; run the search again and share that", "kind": "expired"})
		return
	}
	if err := checkShareCap(p.User.Name, others, bytes); err != nil {
		var ce *ShareCapError
		errors.As(err, &ce) // cannot fail: checkShareCap returns nothing else
		details["shared"], details["cap"], details["bytes"], details["max_bytes"] = ce.Held, ce.Cap, ce.Bytes+ce.Adding, ce.MaxBytes
		s.audit(r, "job.share", j.ID, err, details)
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "share_cap", "shared": ce.Held, "cap": ce.Cap,
			"bytes": ce.Bytes, "adding": ce.Adding, "max_bytes": ce.MaxBytes})
		return
	}
	until := now.Add(shareFor).UTC().Truncate(time.Millisecond)
	if err := s.kept.copyShared(r.Context(), j.ID, until, current != nil, rows); err != nil {
		if errors.Is(err, errShareExpired) {
			writeJSON(w, http.StatusGone, map[string]any{"error": "the job's result expired while it was shared; run the search again and share that", "kind": "expired"})
			return
		}
		s.audit(r, "job.share", j.ID, err, details)
		writeError(w, http.StatusBadGateway, "copying the result: "+err.Error())
		return
	}
	normal := *k.View.Expires
	if current != nil {
		normal = current.Expires
	}
	k.Share = &jobShare{By: p.User.Name, At: now.UTC(), Until: until, Expires: normal, Rows: rows, Bytes: bytes}
	k.View.Expires = &until
	if _, err := s.kept.writeRecord(r.Context(), k); err != nil {
		writeError(w, http.StatusBadGateway, "writing the job's record: "+err.Error())
		return
	}
	details["until"], details["rows"], details["bytes"] = until, rows, bytes
	s.audit(r, "job.share", j.ID, nil, details)
	v := s.jobViewFor(p, j)
	applyShare(&v, k.Share)
	out := map[string]any{"job": v, "link": s.shareLink(r, j)}
	// Shared results are read by every searcher (D358-3); the sharer is
	// told when that reaches people outside the job's indexes (#412).
	if n := s.searchersOutside(res.Indexes); n > 0 {
		who := "accounts that can search cannot"
		if n == 1 {
			who = "account that can search cannot"
		}
		out["warning"] = fmt.Sprintf("readers outside these indexes will see the rows: %d %s read %s", n, who, strings.Join(res.Indexes, ", "))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUnshareJob(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	j, ok := s.visibleJob(r, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such job", "kind": "not_found"})
		return
	}
	if s.kept == nil {
		writeJSON(w, http.StatusOK, map[string]any{"job": s.jobViewFor(p, j), "was_shared": false})
		return
	}
	k, err := s.kept.get(r.Context(), j.ID)
	if errors.Is(err, errNoKeptJob) || (err == nil && k.Share == nil) {
		writeJSON(w, http.StatusOK, map[string]any{"job": s.jobViewFor(p, j), "was_shared": false})
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "reading the kept job: "+err.Error())
		return
	}
	sh := k.Share
	k.Share = nil
	normal := sh.Expires
	k.View.Expires = &normal
	version, err := s.kept.writeRecord(r.Context(), k)
	if err == nil {
		err = s.kept.dropShare(r.Context(), j.ID, version)
	}
	details := map[string]any{"owner": j.Owner.User, "query": j.Query, "shared_by": sh.By, "until": sh.Until}
	s.audit(r, "job.unshare", j.ID, err, details)
	if err != nil {
		writeError(w, http.StatusBadGateway, "unsharing the job: "+err.Error())
		return
	}
	// The job as it is now: held here, or kept with its own expiry back
	// (its result expired already when that is past).
	v := s.jobViewFor(p, j)
	if _, held := s.jobs.Get(j.ID); !held {
		v = keptView(p, s, keptSnapshot(k, time.Now()), nil)
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": v, "was_shared": true})
}

// ---- the store's side ------------------------------------------------------------

// errShareExpired is a share whose copy came out short: the rows went
// with the job's TTL while they were copied.
var errShareExpired = errors.New("the job's result expired")

// measure counts a job's rows and their size as kept: in job_rows, or
// in its shared copy.
func (js *jobStore) measure(ctx context.Context, id string, shared bool) (rows, bytes int64, err error) {
	if err := js.ready(ctx); err != nil {
		return 0, 0, err
	}
	res, err := js.client.Query(ctx, "SELECT count(), sum(length(`row`)) FROM ("+js.rowsQuery(id, 0, 0, shared)+")")
	if err != nil {
		return 0, 0, err
	}
	if len(res.Rows) == 0 {
		return 0, 0, nil
	}
	return toInt(res.Rows[0][0]), toInt(res.Rows[0][1]), nil
}

// copyShared copies a job's rows into job_rows_shared with until as
// their expiry, from job_rows or, for a job shared already, from its
// shared copy, and checks that want of them arrived. The copy is an
// INSERT ... SELECT inside ClickHouse that reads the job's rows by the
// primary key and writes one new part: no part is rewritten, whatever
// else the tables hold.
func (js *jobStore) copyShared(ctx context.Context, id string, until time.Time, fromShared bool, want int64) error {
	if err := js.ready(ctx); err != nil {
		return err
	}
	exp := "toDateTime64(" + sqlQuote(dt(until)) + ", 3, 'UTC')"
	src, tail := "job_rows", ""
	if fromShared {
		src, tail = "job_rows_shared", " ORDER BY `seq` LIMIT 1 BY `seq`"
	}
	stmt := fmt.Sprintf("INSERT INTO `%s`.`job_rows_shared` (`id`, `seq`, `row`, `expires`) SELECT `id`, `seq`, `row`, %s FROM `%s`.`%s` WHERE id = %s%s",
		js.db, exp, js.db, src, sqlQuote(id), tail)
	if err := js.client.Exec(ctx, stmt); err != nil {
		return err
	}
	res, err := js.client.Query(ctx, fmt.Sprintf("SELECT count() FROM `%s`.`job_rows_shared` WHERE id = %s AND `expires` = %s", js.db, sqlQuote(id), exp))
	if err != nil {
		return err
	}
	if len(res.Rows) == 0 || toInt(res.Rows[0][0]) < want {
		del := fmt.Sprintf("DELETE FROM `%s`.`job_rows_shared` WHERE id = %s AND `expires` = %s", js.db, sqlQuote(id), exp)
		_ = js.client.Exec(ctx, del) // best effort: a short copy expires with its TTL anyway
		return errShareExpired
	}
	return nil
}

// dropShare ends a share after the record was written back unshared at
// version: the older versions of the record go, so the shared one (whose
// TTL is the share's end) cannot outlive the new one and come back, and
// the shared copy of the rows goes.
func (js *jobStore) dropShare(ctx context.Context, id string, version uint64) error {
	if err := js.client.Exec(ctx, fmt.Sprintf("DELETE FROM `%s`.`jobs` WHERE id = %s AND `version` < %d", js.db, sqlQuote(id), version)); err != nil {
		return err
	}
	return js.client.Exec(ctx, "DELETE FROM `"+js.db+"`.`job_rows_shared` WHERE id = "+sqlQuote(id))
}

// sharedBy reads the jobs user shares now, but the job except. Only
// records whose expiry is still ahead are looked at: a shared job's is
// its share's end, and every other one's is within the hour after it
// ended, so the scan stays small however long the history.
func (js *jobStore) sharedBy(ctx context.Context, user, except string, now time.Time) ([]keptJob, error) {
	if err := js.ready(ctx); err != nil {
		return nil, err
	}
	res, err := js.client.Query(ctx, fmt.Sprintf("SELECT doc FROM (SELECT argMax(doc, version) AS doc, argMax(deleted, version) AS deleted FROM `%[1]s`.`jobs` "+
		"WHERE id IN (SELECT id FROM `%[1]s`.`jobs` WHERE `expires` > now64(3)) GROUP BY id) WHERE deleted = 0", js.db))
	if err != nil {
		return nil, err
	}
	var out []keptJob
	for _, r := range res.Rows {
		var k keptJob
		doc, _ := r[0].(string)
		if json.Unmarshal([]byte(doc), &k) != nil || k.View.ID == except {
			continue
		}
		if sh := k.Share.activeOrNil(now); sh != nil && sh.By == user {
			out = append(out, k)
		}
	}
	return out, nil
}
