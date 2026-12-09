// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/jobs"
)

// The search jobs API, /api/v1: the versioned surface for scripts and
// other programs, described by openapi.json. A job is a search that runs
// outside the request: submit it, poll or wait, read the result, cancel.
// It runs as the account that submitted it, under the same caps as a
// request's search, with the job id as its query id.

//go:embed openapi.json
var openAPIDoc []byte

// JobRequest is the body of POST /api/v1/jobs: a search request, how
// long to keep the result, and whether to wait for it.
type JobRequest struct {
	SearchRequest
	// TTLS is how many seconds the result is kept once the job finishes;
	// 0 is the default, more than the maximum is the maximum.
	TTLS int `json:"ttl_s"`
	// WaitS makes the submit wait up to this many seconds for the job to
	// finish before answering, so a short search needs one call.
	WaitS int `json:"wait_s"`
	// ReuseS answers a finished job of the caller's with the same query,
	// range, zone and limit, submitted at most this many seconds ago and
	// over the same indexes, instead of starting a search (D132-8); the
	// answer then says reused. At most MaxReuseS; a new job is kept at
	// least this long.
	ReuseS int `json:"reuse_s"`
}

// MaxReuseS bounds how old a reused result may be.
const MaxReuseS = 3600

// maxWait bounds how long a request may wait on a job.
const maxWait = 30 * time.Second

// JobView is a job as the API shows it.
type JobView struct {
	ID       string     `json:"id"`
	State    string     `json:"state"`
	User     string     `json:"user"`
	Via      string     `json:"via"`
	Query    string     `json:"query"`
	Earliest string     `json:"earliest"`
	Latest   string     `json:"latest"`
	Limit    int        `json:"limit"`
	TZ       string     `json:"tz,omitempty"`
	Fields   bool       `json:"fields"`
	Timeline bool       `json:"timeline"`
	TTLS     int        `json:"ttl_s"`
	Created  time.Time  `json:"created"`
	Started  *time.Time `json:"started,omitempty"`
	Finished *time.Time `json:"finished,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
	// QueueAhead is how many jobs wait ahead of a queued one.
	QueueAhead int `json:"queue_ahead"`
	// Progress is how far a running job's query has come, when
	// ClickHouse could be asked (jobprogress.go).
	Progress *JobProgress `json:"progress,omitempty"`
	// Error is a failed job's error body, as the synchronous search
	// would have answered it, with the status it would have had.
	Error *JobError `json:"error,omitempty"`
	// Result summarizes a done job's result; the rows are at results.
	Result  *JobResultSummary `json:"result,omitempty"`
	Results string            `json:"results,omitempty"` // the results URL, when done
	// Kept says the job is kept in ClickHouse and read back from there
	// (D134-1); ResultExpired that a done job's rows are gone, its record
	// staying for the history.
	Kept          bool `json:"kept,omitempty"`
	ResultExpired bool `json:"result_expired,omitempty"`
	// Shared says the job is shared (jobshare.go, D358-1): any account
	// that may search and holds its indexes opens it by link. SharedBy
	// shared it at SharedAt; its rows and record are kept until
	// SharedUntil, which is then its expires too.
	Shared      bool       `json:"shared,omitempty"`
	SharedBy    string     `json:"shared_by,omitempty"`
	SharedAt    *time.Time `json:"shared_at,omitempty"`
	SharedUntil *time.Time `json:"shared_until,omitempty"`
}

// JobError is why a job failed.
type JobError struct {
	Status int            `json:"status"`
	Kind   string         `json:"kind"`
	Error  string         `json:"error"`
	Detail map[string]any `json:"detail,omitempty"` // the rest of the error body (pos, limit, sql)
}

// JobResultSummary is a done job's result without its rows.
type JobResultSummary struct {
	Events    bool     `json:"events"`
	Columns   []string `json:"columns"`
	Count     int      `json:"count"`
	Limited   bool     `json:"limited"`
	LimitedBy string   `json:"limited_by,omitempty"`
	ElapsedMS float64  `json:"elapsed_ms"`
}

// JobResults is GET /api/v1/jobs/{id}/results: the search response with
// a page of its rows.
type JobResults struct {
	SearchResponse
	Offset int `json:"offset"`
	Total  int `json:"total"` // rows in the whole result; count is this page's
}

// runJob is what the manager calls to run a job: the same search path as a
// request's, audited as the submitting account with the job id noted.
func (s *Server) runJob(ctx context.Context, j *jobs.Job) (any, error) {
	req := j.Request.(SearchRequest)
	loc, err := timeZone(req.TZ) // validated on submit
	if err != nil {
		return nil, err
	}
	a := actor{user: j.Owner.User, via: j.Owner.Via, ip: j.Owner.IP, reqID: j.Owner.RequestID, system: j.Owner.System, indexes: j.Owner.Indexes}
	resp, err := s.runSearch(ctx, req, loc, j.ID, a, map[string]any{"job": j.ID})
	if err != nil {
		return nil, err
	}
	// The search page runs its searches as jobs, so a job remembers the
	// search in its owner's history as the synchronous search does.
	s.recordHistoryFor(j.Owner.User, j.Owner.RequestID, req, resp)
	return resp, nil
}

func jobView(j jobs.Snapshot) JobView {
	req := j.Request.(SearchRequest)
	v := JobView{ID: j.ID, State: string(j.State), User: j.Owner.User, Via: j.Owner.Via, Query: req.Query, Earliest: req.Earliest, Latest: req.Latest,
		Limit: req.Limit, TZ: req.TZ, Fields: req.Fields, Timeline: req.Timeline, TTLS: int(j.TTL / time.Second), Created: j.Created, QueueAhead: j.QueueAhead}
	if !j.Started.IsZero() {
		v.Started = &j.Started
	}
	if !j.Finished.IsZero() {
		v.Finished, v.Expires = &j.Finished, &j.Expires
	}
	if j.Err != nil {
		v.Error = jobError(j.Err)
	}
	if res, ok := j.Result.(*SearchResponse); ok && j.State == jobs.Done {
		v.Result = &JobResultSummary{Events: res.Events, Columns: res.Columns, Count: res.Count, Limited: res.Limited, LimitedBy: res.LimitedBy, ElapsedMS: res.ElapsedMS}
		v.Results = "/api/v1/jobs/" + j.ID + "/results"
		v.Kept = res.kept
	}
	return v
}

// keptError is a kept failed job's error, as it was answered.
type keptError struct{ e *JobError }

func (k keptError) Error() string { return k.e.Error }

// jobFinished keeps a job that ended in ClickHouse, unless it was
// deleted meanwhile, and lets go of a large result's rows once they are
// kept (D134-3).
func (s *Server) jobFinished(ctx context.Context, snap jobs.Snapshot) {
	if _, ok := s.jobs.Get(snap.ID); !ok {
		return // deleted: nothing to keep
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := s.kept.save(ctx, snap); err != nil {
		s.cfg.Logger.Warn("job not kept in ClickHouse", "job", snap.ID, "err", err.Error())
		return
	}
	if res, ok := snap.Result.(*SearchResponse); ok && snap.State == jobs.Done && len(res.Rows) > jobsInMemory {
		light := *res
		light.Rows, light.Table, light.kept = nil, nil, true
		s.jobs.Replace(snap.ID, &light)
	}
	// Deleted while it was written: forget it there too.
	if _, ok := s.jobs.Get(snap.ID); !ok {
		if err := s.kept.remove(ctx, snap.ID, snap.Owner.User); err != nil {
			s.cfg.Logger.Warn("a deleted job stays kept", "job", snap.ID, "err", err.Error())
		}
	}
}

// keptSnapshot is a kept job as a snapshot the handlers read like one
// held in memory: its result without rows, marked kept, or none when
// the rows have expired.
func keptSnapshot(k keptJob, now time.Time) jobs.Snapshot {
	snap := jobs.Snapshot{ID: k.View.ID, Owner: k.Owner, Query: k.View.Query, Request: k.Request, TTL: time.Duration(k.View.TTLS) * time.Second,
		State: jobs.State(k.View.State), Created: k.View.Created}
	if k.View.Started != nil {
		snap.Started = *k.View.Started
	}
	if k.View.Finished != nil {
		snap.Finished = *k.View.Finished
	}
	if k.View.Expires != nil {
		snap.Expires = *k.View.Expires
	}
	if k.View.Error != nil {
		snap.Err = keptError{k.View.Error}
	}
	if k.Result != nil && k.Rows && now.Before(snap.Expires) {
		res := *k.Result
		res.Indexes, res.kept = k.Indexes, true
		res.keptShared = k.Share.activeOrNil(now) != nil
		snap.Result = &res
	}
	return snap
}

// keptView is a kept job's view, saying when its result expired and
// whether it is shared.
func keptView(p principal, s *Server, snap jobs.Snapshot, share *jobShare) JobView {
	v := s.jobViewFor(p, snap)
	v.Kept = true
	if snap.State == jobs.Done && snap.Result == nil {
		v.ResultExpired = true
	}
	applyShare(&v, share)
	return v
}

func jobError(err error) *JobError {
	status, body := searchErrorBody(err)
	e := &JobError{Status: status, Kind: fmt.Sprint(body["kind"]), Error: fmt.Sprint(body["error"])}
	for k, v := range body {
		if k != "kind" && k != "error" {
			if e.Detail == nil {
				e.Detail = map[string]any{}
			}
			e.Detail[k] = v
		}
	}
	return e
}

// mayRead reports whether the caller may still read a job's result: the
// indexes it ran with must be within the caller's indexes now, so
// narrowing an account's access also closes the results it already has
// (the job itself stays, and can be submitted again). A job shared by
// link is the exception: its rows are open to every account that may
// search, whatever its index access (D358-3, as the owner changed it on
// 2026-11-18), its owner's included, unless the caller is an API token
// whose shared_results is off (D364-2). jr is the job as readableJob
// found it, its share looked up here when it was not yet; nil asks for
// the index check alone, as sharing does (the sharer must read the
// result by their own access). It answers the request when not.
func (s *Server) mayRead(w http.ResponseWriter, r *http.Request, jr *jobRead, res *SearchResponse) bool {
	p, _ := principalFrom(r.Context())
	if (jr != nil && jr.viaShare) || auth.IndexesCover(p.Access.Indexes, res.Indexes) {
		return true
	}
	if jr != nil && p.readsShared() {
		if !jr.looked {
			jr.share, jr.looked = s.shareOf(r, jr.ID), true
		}
		if jr.share != nil {
			return true
		}
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "your index access changed since this job ran; submit the search again", "kind": "forbidden"})
	return false
}

// jobViewFor is jobView as one caller may see it: a done job's result
// summary (the count, the columns, whether it is events) and results URL
// are left out when the caller's indexes no longer cover the ones the job
// ran with, as reading the job or its results then refuses (mayRead).
func (s *Server) jobViewFor(p principal, j jobs.Snapshot) JobView {
	v := jobView(j)
	if res, ok := j.Result.(*SearchResponse); ok && v.Result != nil && !auth.IndexesCover(p.Access.Indexes, res.Indexes) {
		v.Result, v.Results = nil, ""
	}
	return v
}

// findJob finds a job by id: this engine's, else a kept one (it ran on
// another engine, or before a restart), whose record it also returns.
func (s *Server) findJob(r *http.Request, id string) (jobs.Snapshot, *keptJob, bool) {
	j, ok := s.jobs.Get(id)
	if ok || s.kept == nil {
		return j, nil, ok
	}
	k, err := s.kept.get(r.Context(), id)
	if err != nil {
		if !errors.Is(err, errNoKeptJob) {
			s.cfg.Logger.Warn("kept jobs unreadable", "request_id", RequestID(r.Context()), "err", err.Error())
		}
		return jobs.Snapshot{}, nil, false
	}
	return keptSnapshot(k, time.Now()), &k, true
}

// ownsJob says the caller may see and manage a job: their own, or any
// for an admin.
func ownsJob(p principal, j jobs.Snapshot) bool {
	return p.can(auth.CapSearchesAdmin) || j.Owner.User == p.User.Name
}

// readsShared reports whether the caller reads search jobs shared by
// link that it would not read otherwise: every session does; an API
// token only when its shared_results allows it (D364-2), so a token
// kept to some indexes is not handed other accounts' rows by a share.
func (p principal) readsShared() bool { return p.Via != "token" || p.Token.ReadsShared() }

// visibleJob finds a job the caller may see and manage: their own, or
// any for an admin. Someone else's reads as not found, so ids do not
// leak. Deleting, sharing and unsharing go through it.
func (s *Server) visibleJob(r *http.Request, id string) (jobs.Snapshot, bool) {
	p, _ := principalFrom(r.Context())
	j, _, ok := s.findJob(r, id)
	if !ok || !ownsJob(p, j) {
		return jobs.Snapshot{}, false
	}
	return j, true
}

// jobRead is a job as a caller reads it: the snapshot, its share when
// one was looked up (looked; nil then means not shared), and whether
// the caller reads it only because it is shared.
type jobRead struct {
	jobs.Snapshot
	share    *jobShare
	looked   bool
	viaShare bool
}

// readableJob finds a job the caller may read: one visibleJob finds,
// or a done job shared by link, whatever the caller's index access: a
// shared result is open to every signed-in account that may search
// (the routes ask for the search capability), and only to read; a
// search run from it again runs as the reader, with the reader's own
// access (D358-3, changed by the owner on 2026-11-18). An API token
// reads a shared job only when its shared_results allows it (D364-2).
// Anyone else's job reads as not found, as before.
func (s *Server) readableJob(r *http.Request, id string) (jobRead, bool) {
	p, _ := principalFrom(r.Context())
	j, k, ok := s.findJob(r, id)
	if !ok {
		return jobRead{}, false
	}
	jr := jobRead{Snapshot: j}
	if k != nil {
		jr.share, jr.looked = k.Share.activeOrNil(time.Now()), true
	}
	if ownsJob(p, j) {
		return jr, true
	}
	res, _ := j.Result.(*SearchResponse)
	if j.State != jobs.Done || res == nil || !p.readsShared() {
		return jobRead{}, false
	}
	if !jr.looked {
		jr.share, jr.looked = s.shareOf(r, id), true
	}
	if jr.share == nil {
		return jobRead{}, false
	}
	jr.viaShare = true
	return jr, true
}

func (s *Server) handleAPIIndex(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"api": "logline", "version": 1, "engine": s.cfg.Version,
		"openapi": "/api/v1/openapi.json", "jobs": "/api/v1/jobs"})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(openAPIDoc)
}

func (s *Server) handleCreateJob(w http.ResponseWriter, r *http.Request) {
	var req JobRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error(), "kind": "invalid"})
		return
	}
	loc, err := s.normalizeSearch(&req.SearchRequest, roleLimits(r).MaxEvents)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	if req.TTLS < 0 || req.WaitS < 0 || req.ReuseS < 0 || req.ReuseS > MaxReuseS {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("ttl_s and wait_s must not be negative, and reuse_s is 0 to %d", MaxReuseS), "kind": "invalid"})
		return
	}
	if loc != nil {
		req.TZ = loc.String()
	}
	p, _ := principalFrom(r.Context())
	owner := jobs.Owner{User: p.User.Name, Admin: p.can(auth.CapSearchesAdmin), Via: p.Via, IP: clientIP(r), RequestID: RequestID(r.Context()),
		SearchCap: p.Access.SearchLimits.Concurrent, JobsCap: p.Access.SearchLimits.Jobs, Indexes: p.Token.Indexes}
	if req.ReuseS > 0 {
		if snap, ok := s.reusable(p, owner, req); ok {
			s.audit(r, "job.reuse", snap.ID, nil, map[string]any{"query": req.Query, "earliest": req.Earliest, "latest": req.Latest, "reuse_s": req.ReuseS, "age_s": int(time.Since(snap.Created) / time.Second)})
			w.Header().Set("Location", "/api/v1/jobs/"+snap.ID)
			writeJSON(w, http.StatusOK, map[string]any{"job": s.jobViewFor(p, snap), "reused": true})
			return
		}
		// Kept at least as long as it may be reused.
		if ttl := s.jobs.TTL(time.Duration(req.TTLS) * time.Second); ttl < time.Duration(req.ReuseS)*time.Second {
			req.TTLS = req.ReuseS
		}
	}
	// A quota is checked when the job is submitted; one that then waits
	// in the queue runs whatever the hour has become (D135-5).
	if err := s.checkQuota(r.Context(), p.User.Name, p.Access.SearchLimits); err != nil {
		var qe *QuotaError
		if errors.As(err, &qe) {
			s.quotaRefused(w, r, qe, "job.rejected", req.Query)
			return
		}
	}
	j, err := s.jobs.Submit(owner, req.Query, req.SearchRequest, time.Duration(req.TTLS)*time.Second)
	if err != nil {
		var full *jobs.FullError
		details := map[string]any{"query": req.Query, "reason": "queue_full"}
		if errors.As(err, &full) {
			details["scope"], details["held"], details["cap"] = full.Scope, full.Held, full.Cap
			s.audit(r, "job.rejected", "", err, details)
			s.cfg.Logger.Warn("job rejected", "request_id", RequestID(r.Context()), "scope", full.Scope, "held", full.Held, "cap", full.Cap)
			retry := int(s.searches.RetryAfter / time.Second)
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": err.Error(), "kind": "busy", "scope": "queue",
				"queue_scope": full.Scope, "held": full.Held, "cap": full.Cap, "retry_after_s": retry})
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "job.create", j.ID, nil, map[string]any{"query": req.Query, "earliest": req.Earliest, "latest": req.Latest, "limit": req.Limit, "ttl_s": int(j.TTL / time.Second)})
	w.Header().Set("Location", "/api/v1/jobs/"+j.ID)
	snap, _ := s.jobs.Get(j.ID)
	if req.WaitS > 0 {
		snap = s.waitJob(r, j.ID, req.WaitS)
	}
	status := http.StatusAccepted
	if snap.State.Finished() {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"job": s.jobViewFor(p, snap)})
}

// reusable finds a finished job req may take instead of a search: the
// caller's own, with the same query, range, zone, limit and summary bypass, young enough,
// and run over the indexes the caller would search now (an account whose
// access changed since gets a fresh search).
func (s *Server) reusable(p principal, owner jobs.Owner, req JobRequest) (jobs.Snapshot, bool) {
	snap, ok := s.jobs.Reuse(owner, time.Duration(req.ReuseS)*time.Second, func(x any) bool {
		sr, ok := x.(SearchRequest)
		return ok && sr.Query == req.Query && sr.Earliest == req.Earliest && sr.Latest == req.Latest && sr.TZ == req.TZ && sr.Limit == req.Limit && sr.NoSummary == req.NoSummary
	})
	if !ok {
		return snap, false
	}
	res, ok := snap.Result.(*SearchResponse)
	if !ok {
		return snap, false
	}
	access, err := s.cfg.Auth.Access(p.User.Name)
	if err != nil {
		return snap, false
	}
	access = auth.NarrowIndexes(access, p.Token.Indexes)
	now, then := slices.Clone(access.Indexes), slices.Clone(res.Indexes)
	slices.Sort(now)
	slices.Sort(then)
	return snap, slices.Equal(now, then)
}

// waitJob waits up to secs seconds (at most maxWait) for the job to
// finish, or until the client goes away.
func (s *Server) waitJob(r *http.Request, id string, secs int) jobs.Snapshot {
	wait := min(time.Duration(secs)*time.Second, maxWait)
	ctx, cancel := context.WithTimeout(r.Context(), wait)
	defer cancel()
	snap, _ := s.jobs.Wait(ctx, id)
	return snap
}

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	user := p.User.Name
	if p.can(auth.CapSearchesAdmin) {
		user = ""
	}
	list := s.jobs.List(user)
	views := make([]JobView, len(list))
	var running []string
	for i, j := range list {
		views[i] = s.jobViewFor(p, j)
		if j.State == jobs.Running {
			running = append(running, j.ID)
		}
	}
	// The kept jobs this engine does not hold: other engines', and the
	// history across restarts (D134-2).
	if s.kept != nil {
		kept, err := s.kept.list(r.Context(), user)
		if err != nil {
			s.cfg.Logger.Warn("kept jobs unreadable", "request_id", RequestID(r.Context()), "err", err.Error())
		}
		now := time.Now()
		index := map[string]int{}
		for i, v := range views {
			index[v.ID] = i
		}
		for _, k := range kept {
			share := k.Share.activeOrNil(now)
			if i, ok := index[k.View.ID]; ok {
				// Held here, and perhaps shared on another engine.
				applyShare(&views[i], share)
				continue
			}
			views = append(views, keptView(p, s, keptSnapshot(k, now), share))
		}
		slices.SortStableFunc(views, func(a, b JobView) int { return b.Created.Compare(a.Created) })
	}
	progress := s.jobProgress(r.Context(), running)
	for i := range views {
		views[i].Progress = progress[views[i].ID]
	}
	st := s.jobs.Status()
	writeJSON(w, http.StatusOK, map[string]any{"jobs": views, "queued": st.Queued, "running": st.Running, "kept": st.Kept})
}

func (s *Server) handleJob(w http.ResponseWriter, r *http.Request) {
	jr, ok := s.readableJob(r, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such job", "kind": "not_found"})
		return
	}
	j := jr.Snapshot
	if secs, _ := strconv.Atoi(r.URL.Query().Get("wait")); secs > 0 && !j.State.Finished() { // best effort: a bad wait= is no wait
		j = s.waitJob(r, j.ID, secs)
		if j.ID == "" { // deleted while we waited
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such job", "kind": "not_found"})
			return
		}
	}
	// A done job's status carries the result's count, columns and events
	// flag, so it is read under the same check as the rows.
	if res, ok := j.Result.(*SearchResponse); ok && j.State == jobs.Done && !s.mayRead(w, r, &jr, res) {
		return
	}
	v := jobView(j)
	switch j.State {
	case jobs.Running:
		v.Progress = s.jobProgress(r.Context(), []string{j.ID})[j.ID]
	case jobs.Done:
		// A done job may be shared, from any engine: its record says.
		if !jr.looked {
			jr.share = s.shareOf(r, j.ID)
		}
		applyShare(&v, jr.share)
	}
	if jr.viaShare {
		// Who opened a shared result, for its owner and the admins.
		s.audit(r, "job.open_shared", j.ID, nil, map[string]any{"owner": j.Owner.User, "shared_by": jr.share.By, "query": j.Query})
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": v})
}

func (s *Server) handleJobResults(w http.ResponseWriter, r *http.Request) {
	jr, ok := s.readableJob(r, r.PathValue("id"))
	j := jr.Snapshot
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such job", "kind": "not_found"})
		return
	}
	switch j.State {
	case jobs.Queued, jobs.Running:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "the job is " + string(j.State) + "; its results are not ready", "kind": string(j.State), "job": jobView(j)})
		return
	case jobs.Cancelled:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "the job was cancelled", "kind": "cancelled", "job": jobView(j)})
		return
	case jobs.Failed:
		status, body := searchErrorBody(j.Err)
		body["job"] = jobView(j)
		writeJSON(w, status, body)
		return
	}
	res, _ := j.Result.(*SearchResponse)
	if res == nil {
		writeJSON(w, http.StatusGone, map[string]any{"error": "the job's result expired; its record stays in the history", "kind": "expired"})
		return
	}
	if !s.mayRead(w, r, &jr, res) {
		return
	}
	q := r.URL.Query()
	format := q.Get("format")
	asFile := format == "csv" || format == "ndjson"
	// offset or count asks for a page, in any format: that is what
	// format=csv answered before results were streamed, and a client
	// that pages a CSV must not get the whole result for every page.
	// With neither, CSV and NDJSON stream every row.
	if asFile && !q.Has("offset") && !q.Has("count") {
		s.streamResults(w, r, j.ID, res, format)
		return
	}
	offset, _ := strconv.Atoi(q.Get("offset")) // best effort: a bad offset= is the start
	count, _ := strconv.Atoi(q.Get("count"))   // best effort: a bad count= is everything
	total := res.Count
	if !res.kept {
		total = len(res.Rows)
	}
	offset = max(0, min(offset, total))
	if count <= 0 || offset+count > total {
		count = total - offset
	}
	var rows []map[string]any
	if res.kept {
		var err error
		if rows, err = s.kept.rows(r.Context(), j.ID, offset, count, res.keptShared); err != nil {
			writeError(w, http.StatusBadGateway, "reading the kept result: "+err.Error())
			return
		}
	} else {
		rows = res.Rows[offset : offset+count]
	}
	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+j.ID+`.csv"`)
		writeCSV(w, res.Columns, rows)
		return
	case "ndjson":
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="`+j.ID+`.ndjson"`)
		enc := json.NewEncoder(w) // a line each, as the stream writes them
		for _, row := range rows {
			if err := enc.Encode(row); err != nil {
				s.cfg.Logger.Warn("job results page cut", "request_id", RequestID(r.Context()), "job", j.ID, "err", err.Error())
				return
			}
		}
		return
	}
	page := JobResults{SearchResponse: *res, Offset: offset, Total: total}
	page.Rows, page.Count = rows, len(rows)
	if q.Get("brief") != "" {
		// A later page of a result already shown: the rows alone, without
		// the field summary, the timeline, the stages and the SQL.
		page.Fields, page.Timeline, page.Stages, page.Residual, page.SQL = nil, nil, nil, nil, ""
	}
	writeJSON(w, http.StatusOK, page)
}

// streamResults writes every row of a done job as CSV or NDJSON (one
// JSON object a line), flushed as it goes: from memory, or from
// ClickHouse a row at a time for a kept result (D134-3).
func (s *Server) streamResults(w http.ResponseWriter, r *http.Request, id string, res *SearchResponse, format string) {
	flusher, _ := w.(http.Flusher)
	var cw *csv.Writer
	switch format {
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.csv"`)
		cw = csv.NewWriter(w)
		cw.UseCRLF = true
		cw.Write(res.Columns) // best effort: a failed write shows at the flush
	default:
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.ndjson"`)
	}
	rec := make([]string, len(res.Columns))
	n := 0
	write := func(row map[string]any, line []byte) error {
		if cw != nil {
			for i, c := range res.Columns {
				rec[i] = csvCell(row[c])
			}
			if err := cw.Write(rec); err != nil {
				return err
			}
		} else {
			if line == nil {
				b, err := json.Marshal(row)
				if err != nil {
					return err
				}
				line = b
			}
			if _, err := w.Write(append(line, '\n')); err != nil {
				return err
			}
		}
		if n++; n%1000 == 0 {
			if cw != nil {
				cw.Flush()
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		return nil
	}
	var err error
	if res.kept {
		err = s.kept.stream(r.Context(), id, res.keptShared, func(line []byte) error {
			if cw == nil {
				return write(nil, line)
			}
			var row map[string]any
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.UseNumber()
			if derr := dec.Decode(&row); derr != nil {
				return derr
			}
			return write(plainNumbers(row), nil)
		})
	} else {
		for _, row := range res.Rows {
			if err = write(row, nil); err != nil {
				break
			}
		}
	}
	if cw != nil {
		cw.Flush()
	}
	if err != nil {
		// The status is sent; the stream stops short and the log says why.
		s.cfg.Logger.Warn("job results stream cut", "request_id", RequestID(r.Context()), "job", id, "rows", n, "err", err.Error())
	}
}

// writeCSV writes a result as CSV: the columns as the header, cells as
// their JSON text (so a time is RFC 3339 and a null is empty).
func writeCSV(w http.ResponseWriter, columns []string, rows []map[string]any) {
	cw := csv.NewWriter(w)
	cw.UseCRLF = true
	cw.Write(columns)
	rec := make([]string, len(columns))
	for _, row := range rows {
		for i, c := range columns {
			rec[i] = csvCell(row[c])
		}
		cw.Write(rec)
	}
	cw.Flush()
}

func csvCell(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool, int, int64, uint64:
		return fmt.Sprint(x)
	default:
		b, err := json.Marshal(x)
		if err != nil {
			return fmt.Sprint(x)
		}
		return string(b)
	}
}

func (s *Server) handleDeleteJob(w http.ResponseWriter, r *http.Request) {
	j, ok := s.visibleJob(r, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "no such job", "kind": "not_found"})
		return
	}
	before := j.State
	snap, held := s.jobs.Delete(j.ID)
	if !held {
		snap = j
	}
	if s.kept != nil {
		if err := s.kept.remove(r.Context(), j.ID, j.Owner.User); err != nil {
			s.cfg.Logger.Warn("a deleted job stays kept", "request_id", RequestID(r.Context()), "job", j.ID, "err", err.Error())
		}
	}
	event := "job.delete"
	if !before.Finished() {
		event = "job.cancel"
	}
	s.audit(r, event, j.ID, nil, map[string]any{"owner": j.Owner.User, "query": j.Query, "state": string(before)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": j.ID, "state": string(snap.State), "was": string(before)})
}
