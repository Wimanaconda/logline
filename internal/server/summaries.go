// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/spl"
	"github.com/Wimanaconda/logline/internal/summary"
)

// ---- summaries (docs/SUMMARIES.md, #337) --------------------------------------------
// A summary is owned like a saved search: its owner sees and changes
// it; shared, everyone who may search and reads all of its indexes sees
// it and has matching searches read it. summaries.write makes and
// changes one's own; summaries.admin anyone's.

func (s *Server) summariesOn(w http.ResponseWriter) bool {
	if s.cfg.Summaries == nil {
		writeError(w, http.StatusNotFound, "summaries are not available here")
		return false
	}
	return true
}

// summaryCluster is the cluster of shards the summaries' tables are
// made on and read across, "" on one host or a cluster of replicas.
func (s *Server) summaryCluster() string {
	if s.cfg.Replicas != nil && s.cfg.Replicas.ReadsShards() {
		return install.ClusterName
	}
	return ""
}

// summaryOptions are the planning options an account's searches compile
// under, for its summaries' fill queries: its search-time fields and the
// lookups.
func (s *Server) summaryOptions(owner string) plan.Options {
	return plan.Options{Database: s.cfg.Database, SearchTime: s.searchTime(actor{user: owner}),
		Lookups: lookupResolver{s: s, ctx: context.Background(), shards: s.summaryCluster() != ""}}
}

// wireSummaries gives the manager what it needs of the server.
func (s *Server) wireSummaries() {
	m := s.cfg.Summaries
	if m == nil {
		return
	}
	if m.Client == nil {
		m.Client = s.cfg.Client
	}
	if m.HoldBackfills == nil && s.cfg.Guard != nil {
		// Resource protection: the backfills wait while ingestion is
		// halted or memory is critical; the regular fills go on.
		g := s.cfg.Guard
		m.HoldBackfills = func() bool {
			halted, _ := g.Halted()
			return halted || g.Shedding()
		}
	}
	if m.Database == "" {
		m.Database = s.cfg.Database
	}
	if m.Logger == nil {
		m.Logger = s.cfg.Logger
	}
	if m.Cluster == nil {
		m.Cluster = s.summaryCluster
	}
	if m.Options == nil {
		m.Options = s.summaryOptions
	}
}

// RunSummaries fills the summaries until ctx ends (summary.Manager.Run).
func (s *Server) RunSummaries(ctx context.Context) {
	if s.cfg.Summaries == nil {
		return
	}
	s.cfg.Summaries.Run(ctx, s.cfg.Leader)
}

// summaryReadable says an account may read a summary: its own, or a
// shared one, and every index the summary holds is one it may read.
func summaryReadable(sm *summary.Summary, user string, indexes []string) bool {
	if sm.Owner != user && !sm.Shared {
		return false
	}
	for _, ix := range sm.Indexes {
		if !auth.IndexAllowed(indexes, ix) {
			return false
		}
	}
	return true
}

// summariesCheck is the "summaries" health check: a summary whose fills
// were stopped because its search names indexes its readers were not
// checked for (Summary.Refused) is a warning until it is rebuilt or
// removed. Nothing to say without summaries.
func summariesCheck(all []*summary.Summary) (health.Check, bool) {
	if len(all) == 0 {
		return health.Check{}, false
	}
	var refused []string
	for _, sm := range all {
		if sm.Refused != "" {
			refused = append(refused, sm.Name)
		}
	}
	if len(refused) > 0 {
		return health.Check{Name: "summaries", Status: health.Warn,
			Message: strings.Join(refused, ", ") + ": the summary's search reads indexes its readers were not checked for; rebuild it to check them again",
			Fix:     "open it on the Summaries page and rebuild it (its owner or summaries.admin), or remove it"}, true
	}
	return health.Check{Name: "summaries", Status: health.OK, Message: fmt.Sprintf("%d, each filled from its search as it was checked", len(all))}, true
}

// indexesAllowed refuses indexes an account's index list does not
// reach, naming who: "you", or "its owner <name>".
func indexesAllowed(access, indexes []string, who string) error {
	var missing []string
	for _, ix := range indexes {
		if !auth.IndexAllowed(access, ix) {
			missing = append(missing, ix)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s may not read the index %s the search names", who, strings.Join(missing, ", "))
	}
	return nil
}

// summaryDefs are the summaries a search of user's, under indexes, may
// read.
func (s *Server) summaryDefs(user string, indexes []string) []plan.SummaryDef {
	if s.cfg.Summaries == nil {
		return nil
	}
	all, err := s.cfg.Summaries.List()
	if err != nil {
		s.cfg.Logger.Warn("summaries: not read; searches read the events", "err", err.Error())
		return nil
	}
	now := time.Now()
	var out []plan.SummaryDef
	for _, sm := range all {
		if sm.State == summary.StateFailed || !summaryReadable(sm, user, indexes) {
			continue
		}
		out = append(out, s.summaryDef(sm, now))
	}
	return out
}

func (s *Server) summaryDef(sm *summary.Summary, now time.Time) plan.SummaryDef {
	// Matched by the search it was filled from, its macros as they were.
	query := sm.ExpandedQuery
	if query == "" {
		query = sm.Query
	}
	return plan.SummaryDef{ID: sm.ID, Name: sm.Name, Query: query, Span: sm.Span, Table: s.cfg.Summaries.ReadTable(sm),
		Template: sm.Template, States: sm.States, Covered: sm.ReadCovered(now)}
}

// summaryUser is a dashboard panel or a saved search whose search reads
// a summary.
type summaryUser struct {
	Kind  string `json:"kind"` // dashboard or saved search
	ID    string `json:"id"`
	Title string `json:"title"`
	Panel string `json:"panel,omitempty"`
}

// summaryUsers lists the dashboard panels and saved searches whose
// searches match sm.
func (s *Server) summaryUsers(sm *summary.Summary) []summaryUser {
	out := []summaryUser{}
	def := s.summaryDef(sm, time.Now())
	opts := s.summaryOptions(sm.Owner)
	opts.DefaultEarliest, opts.DefaultLatest = "-30d", "now"
	if s.cfg.Dashboards != nil {
		if all, err := s.cfg.Dashboards.List(); err == nil {
			for _, d := range all {
				for _, p := range d.Panels {
					if plan.MatchesSummary(d.PanelQuery(p), def, opts) {
						out = append(out, summaryUser{Kind: "dashboard", ID: d.ID, Title: d.Title, Panel: p.Title})
					}
				}
			}
		}
	}
	if s.cfg.Saved != nil {
		if all, err := s.cfg.Saved.List(); err == nil {
			for _, sv := range all {
				if sv.Query != "" && plan.MatchesSummary(sv.Query, def, opts) {
					out = append(out, summaryUser{Kind: "saved search", ID: sv.ID, Title: sv.Title})
				}
			}
		}
	}
	return out
}

// summaryView is a summary as the page lists it.
type summaryView struct {
	*summary.Summary
	// OwnerProblem says the summary's owner can no longer have it act
	// as them (#412): it keeps filling for its readers, who are checked
	// against its indexes themselves, but a rebuild waits for an owner
	// who may.
	OwnerProblem *ownerProblem `json:"owner_problem,omitempty"`
	// Status is what the page says first: live, rolling up, backfilling,
	// waiting, paused, failed or stale.
	Status      string     `json:"status"`
	CoveredFrom *time.Time `json:"covered_from,omitempty"`
	// CoveredTo is the end of what it holds, nil when it runs to now.
	CoveredTo *time.Time `json:"covered_to,omitempty"`
	LagS      float64    `json:"lag_s"`
	Rows      int64      `json:"rows"`
	Bytes     int64      `json:"bytes"`
	// Progress is the running backfill's share done, 0 to 1.
	Progress float64       `json:"progress"`
	Stale    bool          `json:"stale"`
	UsedBy   []summaryUser `json:"used_by"`
	CanEdit  bool          `json:"can_edit"`
	Table    string        `json:"table"`
	// ReadFrom is what a search may read from it now.
	ReadFrom []chsql.TimeRange `json:"read_from"`
}

// summarySizes reads each summary table's rows and bytes, one replica
// of every shard on a cluster.
func (s *Server) summarySizes(ctx context.Context) map[string][2]int64 {
	out := map[string][2]int64{}
	if s.cfg.Client == nil {
		return out
	}
	from := "system.parts"
	if c := s.summaryCluster(); c != "" {
		from = "cluster(" + chsql.Literal(c) + ", system.parts)"
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := s.cfg.Client.Query(qctx, "SELECT table, sum(rows), sum(bytes_on_disk) FROM "+from+" WHERE active AND database = "+chsql.Literal(s.cfg.Database)+" AND startsWith(table, 'summary_') GROUP BY table")
	if err != nil {
		s.cfg.Logger.Debug("summaries: sizes not read", "err", err.Error())
		return out
	}
	for _, r := range res.Rows {
		if len(r) == 3 {
			out[fmt.Sprint(r[0])] = [2]int64{int64(num(r[1])), int64(num(r[2]))}
		}
	}
	return out
}

func (s *Server) viewSummary(sm *summary.Summary, sizes map[string][2]int64, p principal, users bool) summaryView {
	now := time.Now()
	v := summaryView{Summary: sm, LagS: sm.Lag(now).Seconds(), Table: sm.Table(), ReadFrom: sm.ReadCovered(now)}
	v.OwnerProblem = s.ownerIssue(sm.Owner, auth.CapSearch)
	sz := sizes[sm.Table()]
	v.Rows, v.Bytes = sz[0], sz[1]
	if len(sm.Covered) > 0 {
		f := sm.Covered[0].From
		v.CoveredFrom = &f
		if last := sm.Covered[len(sm.Covered)-1]; !last.Open() {
			t := last.To
			v.CoveredTo = &t
		}
	}
	v.Stale = s.cfg.Summaries.Stale(sm)
	if b := sm.Backfill; b != nil && b.Total() > 0 {
		v.Progress = float64(b.Filled) / float64(b.Total())
	}
	switch {
	case sm.State == summary.StateFailed:
		v.Status = "failed"
	case sm.State == summary.StatePaused:
		v.Status = "paused"
	case v.Stale:
		v.Status = "stale"
	case sm.Backfill != nil && sm.Backfill.State == summary.BackfillRunning && !sm.Backfill.Next.After(sm.Backfill.From) && len(sm.Backfill.Waiting) > 0:
		// Everything filled but the newest buckets, which wait to close.
		v.Status = "finishing"
	case sm.Backfill != nil && sm.Backfill.State == summary.BackfillRunning:
		v.Status = "backfilling"
	case sm.Mode == summary.ModeView && len(sm.Covered) > 0 && sm.Covered[0].From.After(now):
		v.Status = "starting"
	case sm.Mode == summary.ModeView:
		v.Status = "live"
	default:
		v.Status = "rolling up"
	}
	v.CanEdit = sm.Owner == p.User.Name && p.can(auth.CapSummariesWrite) || p.can(auth.CapSummariesAdmin)
	if users {
		v.UsedBy = s.summaryUsers(sm)
	}
	return v
}

// visibleSummary returns the summary the request names when the caller
// may see it (an admin sees every one), answering 404 otherwise.
func (s *Server) visibleSummary(w http.ResponseWriter, r *http.Request) (*summary.Summary, principal, bool) {
	p, _ := principalFrom(r.Context())
	sm, err := s.cfg.Summaries.Get(r.PathValue("id"))
	if err != nil || !(p.can(auth.CapSummariesAdmin) || summaryReadable(sm, p.User.Name, p.Access.Indexes)) {
		writeError(w, http.StatusNotFound, "no such summary")
		return nil, p, false
	}
	return sm, p, true
}

// editableSummary is visibleSummary for a change: the owner with
// summaries.write, or summaries.admin.
func (s *Server) editableSummary(w http.ResponseWriter, r *http.Request) (*summary.Summary, bool) {
	sm, p, ok := s.visibleSummary(w, r)
	if !ok {
		return nil, false
	}
	if !(sm.Owner == p.User.Name && p.can(auth.CapSummariesWrite) || p.can(auth.CapSummariesAdmin)) {
		writeError(w, http.StatusForbidden, "only its owner with "+string(auth.CapSummariesWrite)+", or "+string(auth.CapSummariesAdmin)+", changes this summary")
		return nil, false
	}
	return sm, true
}

func (s *Server) handleSummaries(w http.ResponseWriter, r *http.Request) {
	if !s.summariesOn(w) {
		return
	}
	all, err := s.cfg.Summaries.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	p, _ := principalFrom(r.Context())
	sizes := s.summarySizes(r.Context())
	out := []summaryView{}
	for _, sm := range all {
		if p.can(auth.CapSummariesAdmin) || summaryReadable(sm, p.User.Name, p.Access.Indexes) {
			out = append(out, s.viewSummary(sm, sizes, p, r.URL.Query().Get("users") != ""))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"summaries": out, "can_write": p.can(auth.CapSummariesWrite), "can_admin": p.can(auth.CapSummariesAdmin),
		"cluster": s.summaryCluster(), "spans": summarySpans, "settle_s": summary.Settle.Seconds(),
	})
}

// summarySpans are the spans the page offers.
var summarySpans = []string{"1m", "5m", "10m", "15m", "30m", "1h", "2h", "1d"}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	if !s.summariesOn(w) {
		return
	}
	sm, p, ok := s.visibleSummary(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"summary": s.viewSummary(sm, s.summarySizes(r.Context()), p, true)})
}

// summaryCheckRequest asks what a search would make as a summary, and
// how much faster its searches would be.
type summaryCheckRequest struct {
	Query    string `json:"query"`
	Span     string `json:"span"`
	Earliest string `json:"earliest"`
	Latest   string `json:"latest"`
	TZ       string `json:"tz"`
	// Estimate measures the events and the summary's rows over the
	// last day.
	Estimate bool `json:"estimate"`
}

// summaryShapeOf takes a search apart for a summary: the part up to its
// first stats or timechart without a time range, the span a dashboard
// over the range would want, and what comes after.
func summaryShapeOf(query string, rng time.Duration) (sumQuery, span, rest string, err error) {
	pl, err := spl.Parse(query)
	if err != nil {
		return "", "", "", err
	}
	first, ok := pl.Commands[0].(*spl.SearchCmd)
	if !ok {
		return "", "", "", fmt.Errorf("a summary's search starts with search terms, not the %s command", pl.Commands[0].Name())
	}
	at := -1
	for i, c := range pl.Commands {
		if _, ok := c.(*spl.StatsCmd); ok {
			at = i
			break
		}
		if _, ok := c.(*spl.TimechartCmd); ok {
			at = i
			break
		}
	}
	if at < 0 {
		return "", "", "", errors.New("only a search with stats or timechart can be summarized")
	}
	// The query as written, cut after its stats or timechart, without
	// the first search's time range; formatted from the parse when the
	// text cannot be cut the same way (a macro expanded, say).
	if parts := splitPipes(query); len(parts) == len(pl.Commands) && first.Earliest == "" && first.Latest == "" {
		sumQuery = strings.TrimSpace(strings.Join(parts[:at+1], "|"))
		if at+1 < len(parts) {
			rest = "|" + strings.Join(parts[at+1:], "|")
		}
	} else {
		base := *first
		base.Earliest, base.Latest = "", ""
		cmds := append([]spl.Command{&base}, pl.Commands[1:at+1]...)
		sumQuery = strings.TrimPrefix(spl.Format(&spl.Pipeline{Commands: cmds}), "search ")
		if at+1 < len(pl.Commands) {
			rest = spl.Format(&spl.Pipeline{Commands: pl.Commands[at+1:]})
		}
	}
	rest = strings.TrimSpace(rest)
	span = "1h"
	if rng > 0 && rng <= 2*24*time.Hour {
		span = "5m"
	}
	if tc, ok := pl.Commands[at].(*spl.TimechartCmd); ok {
		u := tc.Span
		if u == "" || strings.EqualFold(u, "auto") {
			u = chsql.AutoSpan(rng)
		}
		if d, err := chsql.SpanDuration(u); err == nil && d > 0 {
			// The longest offered span the search's divides.
			for i := len(summarySpans) - 1; i >= 0; i-- {
				sd, _ := plan.ValidSummarySpan(summarySpans[i]) // cannot fail: summarySpans are valid spans
				if sd <= d && d%sd == 0 {
					span = summarySpans[i]
					break
				}
			}
		}
	}
	return sumQuery, span, rest, nil
}

// splitPipes splits a query at its top-level pipes: not inside quotes,
// brackets or parentheses. A leading pipe gives an empty first part.
func splitPipes(q string) []string {
	var parts []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '[' || c == '(':
			depth++
		case c == ']' || c == ')':
			depth--
		case c == '|' && depth == 0:
			parts = append(parts, q[start:i])
			start = i + 1
		}
	}
	return append(parts, q[start:])
}

func (s *Server) handleSummaryCheck(w http.ResponseWriter, r *http.Request) {
	if !s.summariesOn(w) {
		return
	}
	var req summaryCheckRequest
	if !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	loc, err := timeZone(req.TZ)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Earliest == "" {
		req.Earliest = "-30d"
	}
	if req.Latest == "" {
		req.Latest = "now"
	}
	now := time.Now()
	e, err1 := spl.ParseTimeIn(req.Earliest, now, loc)
	l, err2 := spl.ParseTimeIn(req.Latest, now, loc)
	rng := time.Duration(0)
	if err1 == nil && err2 == nil {
		rng = l.Sub(e)
	}
	out := map[string]any{"query": req.Query}
	sumQuery, span, rest, err := summaryShapeOf(strings.TrimSpace(req.Query), rng)
	if err != nil {
		out["ok"], out["problem"] = false, err.Error()
		writeJSON(w, http.StatusOK, out)
		return
	}
	if req.Span != "" {
		span = req.Span
	}
	out["summary_query"], out["span"], out["after"], out["range_s"] = sumQuery, span, rest, rng.Seconds()
	// The macros are expanded once: the indexes checked below and the
	// estimate's fill read the same text.
	expanded, err := spl.Expand(sumQuery)
	if err != nil {
		out["ok"], out["problem"] = false, err.Error()
		writeJSON(w, http.StatusOK, out)
		return
	}
	sh, err := plan.CompileSummaryExpanded(expanded, span, s.summaryOptions(p.User.Name))
	if err != nil {
		out["ok"], out["problem"] = false, err.Error()
		writeJSON(w, http.StatusOK, out)
		return
	}
	var missing []string
	for _, ix := range sh.Indexes {
		if !auth.IndexAllowed(p.Access.Indexes, ix) {
			missing = append(missing, ix)
		}
	}
	if len(missing) > 0 {
		out["ok"], out["problem"] = false, "you may not read the index "+strings.Join(missing, ", ")+" the search names"
		writeJSON(w, http.StatusOK, out)
		return
	}
	mode, why := summary.ModeView, ""
	if !sh.Viewable {
		mode, why = summary.ModeRollup, sh.Why
	}
	out["ok"], out["kind"], out["by"], out["indexes"], out["mode"], out["mode_why"], out["states"] = true, sh.Kind, sh.By, sh.Indexes, mode, why, len(sh.States)
	// Summaries that serve this search already.
	var existing []map[string]any
	if all, err := s.cfg.Summaries.List(); err == nil {
		opts := s.summaryOptions(p.User.Name)
		opts.DefaultEarliest, opts.DefaultLatest, opts.TimeZone = req.Earliest, req.Latest, loc
		for _, sm := range all {
			if summaryReadable(sm, p.User.Name, p.Access.Indexes) && plan.MatchesSummary(req.Query, s.summaryDef(sm, now), opts) {
				existing = append(existing, map[string]any{"id": sm.ID, "name": sm.Name, "span": sm.Span})
			}
		}
	}
	out["existing"] = existing
	if req.Estimate {
		if est, err := s.estimateSummary(r.Context(), expanded, span, p, rng); err != nil {
			out["estimate_error"] = err.Error()
		} else {
			out["estimate"] = est
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// summaryEstimate compares, over the last day, the events a search
// reads with the rows a summary at the span would hold.
type summaryEstimate struct {
	Events     int64   `json:"events_per_day"`
	Rows       int64   `json:"rows_per_day"`
	EventsMS   float64 `json:"events_ms"`
	Ratio      float64 `json:"ratio"`
	RangeDays  float64 `json:"range_days"`
	EventsRead int64   `json:"events_in_range"`
	RowsRead   int64   `json:"rows_in_range"`
	// Speedup is the estimated factor: the rows the search reads now over
	// the rows it would read, bounded below by 1.
	Speedup float64 `json:"speedup"`
}

func (s *Server) estimateSummary(ctx context.Context, expanded, span string, p principal, rng time.Duration) (*summaryEstimate, error) {
	now := time.Now().UTC()
	day := []chsql.TimeRange{{From: now.Add(-24 * time.Hour), To: now}}
	opts := s.summaryOptions(p.User.Name)
	fill, err := plan.SummaryFillExpanded(expanded, span, day, nil, opts)
	if err != nil {
		return nil, err
	}
	// The events the same search reads in that day: its filters, counted.
	pl, err := spl.ParseExpanded(expanded)
	if err != nil {
		return nil, err
	}
	pl.Commands[len(pl.Commands)-1] = &spl.StatsCmd{Aggs: []spl.Agg{{Func: "count"}}}
	po := opts
	po.Now, po.DefaultEarliest, po.DefaultLatest, po.Indexes = now, "-24h", "now", p.Access.Indexes
	if c := s.summaryCluster(); c != "" {
		po.Cluster = c
		fill = "SELECT * FROM cluster(" + chsql.Literal(c) + ", view(\n" + fill + "\n))"
	}
	countPlan, err := plan.Build(pl, po)
	if err != nil {
		return nil, err
	}
	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	start := time.Now()
	ev, err := s.cfg.SearchClient.Query(qctx, countPlan.SQL)
	if err != nil {
		return nil, err
	}
	est := &summaryEstimate{EventsMS: float64(time.Since(start).Microseconds()) / 1000}
	if len(ev.Rows) > 0 && len(ev.Rows[0]) > 0 {
		est.Events = int64(num(ev.Rows[0][0]))
	}
	rows, err := s.cfg.SearchClient.Query(qctx, "SELECT count() FROM (\n"+fill+"\n)")
	if err != nil {
		return nil, err
	}
	if len(rows.Rows) > 0 && len(rows.Rows[0]) > 0 {
		est.Rows = int64(num(rows.Rows[0][0]))
	}
	est.RangeDays = rng.Hours() / 24
	est.EventsRead = int64(float64(est.Events) * est.RangeDays)
	est.RowsRead = int64(float64(est.Rows) * est.RangeDays)
	if est.Rows > 0 {
		est.Ratio = float64(est.Events) / float64(est.Rows)
	}
	est.Speedup = max(1, est.Ratio)
	return est, nil
}

func (s *Server) handleCreateSummary(w http.ResponseWriter, r *http.Request) {
	if !s.summariesOn(w) {
		return
	}
	var req summary.Request
	if !decode(w, r, &req) {
		return
	}
	p, _ := principalFrom(r.Context())
	if req.Shared && !p.can(auth.CapSearchesShare) && !p.can(auth.CapSummariesAdmin) {
		writeError(w, http.StatusForbidden, "sharing a summary needs "+string(auth.CapSearchesShare))
		return
	}
	// The maker must read every index the summary holds.
	if sh, err := s.cfg.Summaries.Check(req, p.User.Name); err == nil {
		for _, ix := range sh.Indexes {
			if !auth.IndexAllowed(p.Access.Indexes, ix) {
				writeError(w, http.StatusForbidden, "you may not read the index "+ix+" the search names")
				return
			}
		}
	}
	// And again on the text the summary keeps, expanded once in Create,
	// so a macro changed meanwhile cannot slip past the check above.
	var denied error
	req.Allow = func(indexes []string) error {
		denied = indexesAllowed(p.Access.Indexes, indexes, "you")
		return denied
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	sm, err := s.cfg.Summaries.Create(ctx, req, p.User.Name, p.User.Name)
	details := map[string]any{"query": req.Query, "span": req.Span, "backfill_days": req.BackfillDays, "shared": req.Shared}
	if sm != nil {
		details["id"], details["mode"] = sm.ID, sm.Mode
	}
	s.audit(r, "summary.create", req.Name, err, details)
	if err != nil {
		status := http.StatusBadRequest
		if denied != nil {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"summary": s.viewSummary(sm, nil, p, false)})
}

func (s *Server) handleUpdateSummary(w http.ResponseWriter, r *http.Request) {
	if !s.summariesOn(w) {
		return
	}
	sm, ok := s.editableSummary(w, r)
	if !ok {
		return
	}
	var c summary.Change
	if !decode(w, r, &c) {
		return
	}
	p, _ := principalFrom(r.Context())
	if !s.ownerCovered(w, r, p, sm.Owner, "summary.update", sm.Name, auth.CapSearch) {
		return
	}
	if c.Shared != nil && *c.Shared && !sm.Shared && !p.can(auth.CapSearchesShare) && !p.can(auth.CapSummariesAdmin) {
		writeError(w, http.StatusForbidden, "sharing a summary needs "+string(auth.CapSearchesShare))
		return
	}
	out, err := s.cfg.Summaries.Update(r.Context(), sm.ID, c, p.User.Name)
	s.audit(r, "summary.update", sm.Name, err, map[string]any{"id": sm.ID})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"summary": s.viewSummary(out, nil, p, false)})
}

// handleSummaryAction runs pause, resume and the backfill's start and
// cancel.
func (s *Server) handleSummaryAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.summariesOn(w) {
			return
		}
		sm, ok := s.editableSummary(w, r)
		if !ok {
			return
		}
		p, _ := principalFrom(r.Context())
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		var out *summary.Summary
		var err error
		details := map[string]any{"id": sm.ID}
		switch action {
		case "pause":
			out, err = s.cfg.Summaries.Pause(ctx, sm.ID, p.User.Name)
		case "resume":
			out, err = s.cfg.Summaries.Resume(ctx, sm.ID, p.User.Name)
		case "backfill":
			var req struct {
				Days int `json:"days"`
			}
			if !decode(w, r, &req) {
				return
			}
			if !s.ownerCovered(w, r, p, sm.Owner, "summary.backfill", sm.Name, auth.CapSearch) {
				return
			}
			details["days"] = req.Days
			out, err = s.cfg.Summaries.StartBackfill(sm.ID, req.Days, p.User.Name)
		case "cancel-backfill":
			out, err = s.cfg.Summaries.CancelBackfill(sm.ID, p.User.Name)
		}
		s.audit(r, "summary."+action, sm.Name, err, details)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"summary": s.viewSummary(out, s.summarySizes(r.Context()), p, false)})
	}
}

// summaryPreview says what a rebuild or a delete would do: the rows and
// bytes that go, what it covers, and the searches that would read the
// events again.
func (s *Server) handleSummaryPreview(w http.ResponseWriter, r *http.Request) {
	if !s.summariesOn(w) {
		return
	}
	sm, ok := s.editableSummary(w, r)
	if !ok {
		return
	}
	p, _ := principalFrom(r.Context())
	action := r.URL.Query().Get("action")
	if action != "rebuild" && action != "delete" {
		writeError(w, http.StatusBadRequest, "action is rebuild or delete")
		return
	}
	v := s.viewSummary(sm, s.summarySizes(r.Context()), p, true)
	out := map[string]any{"summary": v, "action": action, "confirm": sm.Name}
	var steps []string
	switch action {
	case "rebuild":
		steps = append(steps, fmt.Sprintf("Drop the summary's table (%s rows, %s) and make it again from the search as it compiles now.", strconv.FormatInt(v.Rows, 10), humanBytes(v.Bytes)))
		if sm.Mode == summary.ModeView {
			steps = append(steps, "Make its materialized view again; it fills from the next bucket on.")
		} else {
			steps = append(steps, "Roll up each bucket again as it closes.")
		}
		if !sm.BackfillFrom.IsZero() {
			steps = append(steps, "Backfill from "+sm.BackfillFrom.UTC().Format("2006-01-02 15:04 UTC")+", newest day first.")
		}
		steps = append(steps, "Until the backfill reaches them, searches read those times from the events.")
	case "delete":
		steps = append(steps, fmt.Sprintf("Drop the summary's table (%s rows, %s)%s.", strconv.FormatInt(v.Rows, 10), humanBytes(v.Bytes), map[bool]string{true: " and its materialized view", false: ""}[sm.Mode == summary.ModeView]))
		steps = append(steps, "Searches that read it read the events again; `| from summary="+sm.Name+"` stops working.")
	}
	out["steps"] = steps
	writeJSON(w, http.StatusOK, out)
}

func humanBytes(n int64) string {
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

// confirmed reads {"confirm": "<name>"} and checks it names sm.
func confirmed(w http.ResponseWriter, r *http.Request, sm *summary.Summary) bool {
	var req struct {
		Confirm string `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return false
	}
	if req.Confirm != sm.Name {
		writeError(w, http.StatusBadRequest, "confirm with the summary's name, "+sm.Name+", after reading the preview")
		return false
	}
	return true
}

func (s *Server) handleRebuildSummary(w http.ResponseWriter, r *http.Request) {
	if !s.summariesOn(w) {
		return
	}
	sm, ok := s.editableSummary(w, r)
	if !ok || !confirmed(w, r, sm) {
		return
	}
	p, _ := principalFrom(r.Context())
	if !s.ownerCovered(w, r, p, sm.Owner, "summary.rebuild", sm.Name, auth.CapSearch) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	// The summary fills as its owner, so the owner's access now decides
	// the indexes its search may name, whoever rebuilds it.
	var denied error
	allow := func(indexes []string) error {
		access, err := s.cfg.Auth.Access(sm.Owner)
		if err != nil {
			denied = fmt.Errorf("the summary's owner %s cannot be read: %w", sm.Owner, err)
			return denied
		}
		denied = indexesAllowed(access.Indexes, indexes, "its owner "+sm.Owner)
		return denied
	}
	out, err := s.cfg.Summaries.Rebuild(ctx, sm.ID, p.User.Name, allow)
	s.audit(r, "summary.rebuild", sm.Name, err, map[string]any{"id": sm.ID})
	if err != nil {
		status := http.StatusInternalServerError
		if denied != nil {
			status = http.StatusForbidden
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"summary": s.viewSummary(out, nil, p, false)})
}

func (s *Server) handleDeleteSummary(w http.ResponseWriter, r *http.Request) {
	if !s.summariesOn(w) {
		return
	}
	sm, ok := s.editableSummary(w, r)
	if !ok || !confirmed(w, r, sm) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	_, err := s.cfg.Summaries.Delete(ctx, sm.ID)
	s.audit(r, "summary.delete", sm.Name, err, map[string]any{"id": sm.ID, "query": sm.Query})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": sm.ID})
}

// noteSummaryUse counts a search's read of a summary.
func (s *Server) noteSummaryUse(u *plan.SummaryUse) {
	if u != nil && s.cfg.Summaries != nil {
		s.cfg.Summaries.Used(u.ID, time.Now())
	}
}
