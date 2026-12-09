// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package search runs an SPL query end to end: parse, plan, query
// ClickHouse, apply the residual steps. The CLI and the HTTP API share it.
package search

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/plan"
	"github.com/Wimanaconda/logline/internal/spl"
)

// Options control one search.
type Options struct {
	Database string
	Earliest string    // Splunk time modifier used when the query has no earliest=
	Latest   string    // likewise for latest=
	Limit    int       // cap on raw events; 0 means none
	Now      time.Time // zero means wall clock
	// TimeZone is the zone earliest= and latest= are read in; nil means UTC.
	TimeZone *time.Location
	// QueryID names the ClickHouse query (the timeline's gets "-timeline"
	// appended), so it can be killed. Empty lets ClickHouse pick one,
	// which cannot be killed.
	QueryID string
	// Killer runs KILL QUERY when the search's context ends before
	// ClickHouse answers: a client whose account may kill the search
	// user's queries. nil leaves the query to ClickHouse's own limits.
	Killer *ch.Client
	// TableRows caps the rows of a results table and MaxBytes the bytes of
	// any result as read from ClickHouse; 0 means no cap. A cut result
	// says so, as the event cap does.
	TableRows int
	MaxBytes  int64
	// Indexes are the index patterns the caller may read: no list reads
	// nothing, chsql.EveryIndex everything. The planner puts them in the
	// query (plan.Options.Indexes).
	Indexes []string
	// SearchTime are the sourcetypes' search-time halves (SearchTimeDefs),
	// which the planner applies to their events.
	SearchTime []plan.SearchTimeDef
	// Lookups resolves the lookup tables the search names; nil means
	// lookup and inputlookup fail.
	Lookups plan.Lookups
	// Settings are ClickHouse settings sent with the query (ch.QueryOptions);
	// `bench search` runs a search with and without the skip indexes.
	Settings map[string]string
	// Cluster names the ClickHouse cluster the events table is split
	// across (plan.Options.Cluster); "" searches one host.
	Cluster string
	// Subsearch are the account's subsearch limits; zero takes the
	// defaults.
	Subsearch SubsearchLimits
	// GeoIP resolves the GeoIP database iplocation reads
	// (plan.Options.GeoIP); nil makes iplocation fail.
	GeoIP func() (*chsql.GeoIPDef, error)
	// Intel resolves the threat intelligence ioc matches against
	// (plan.Options.Intel); nil makes ioc fail and leaves events
	// searches without the automatic enrichment.
	Intel func() (*chsql.IntelDef, error)
	// Baselines resolves the kept baselines `baseline model=` reads
	// (plan.Options.Baselines); nil makes it fail.
	Baselines func(id string) (*chsql.BaselineDef, error)
	// Summaries are the summaries the search may read in place of the
	// events, NoSummary reads the events whatever matches
	// (plan.Options.Summaries).
	Summaries []plan.SummaryDef
	NoSummary bool
}

// querySettings are the ClickHouse settings a search's query carries:
// the caller's, and on a cluster of shards the two that make the shard
// the initiator belongs to follow the same rule as the others
// (docs/decisions/CLUSTER-STEP-TWO.md, D129-4): cluster(view()) reads
// a replica of every shard by the cluster's load balancing rather than
// the initiator's own, and a replica further behind than the picker
// allows is not read while another is in step.
func querySettings(opts Options) map[string]string {
	if opts.Cluster == "" {
		return opts.Settings
	}
	s := make(map[string]string, len(opts.Settings)+2)
	for k, v := range opts.Settings {
		s[k] = v
	}
	s["prefer_localhost_replica"] = "0"
	s["max_replica_delay_for_distributed_queries"] = strconv.Itoa(cluster.LagMax)
	return s
}

// Subsearch limits (docs/LOOKUPS.md) by default: a subsearch returns at
// most SubsearchRows rows, takes at most SubsearchTimeout, and nests at
// most SubsearchDepth deep. The host and an account's role may set their
// own (Options.Subsearch).
const (
	SubsearchRows    = 10000
	SubsearchTimeout = 60 * time.Second
	SubsearchDepth   = 3
)

// SubsearchLimits bound a search's subsearches; zero takes the default.
type SubsearchLimits struct {
	Rows    int
	Timeout time.Duration
	Depth   int
}

// withDefaults fills what is not set.
func (l SubsearchLimits) withDefaults() SubsearchLimits {
	if l.Rows <= 0 {
		l.Rows = SubsearchRows
	}
	if l.Timeout <= 0 {
		l.Timeout = SubsearchTimeout
	}
	if l.Depth <= 0 {
		l.Depth = SubsearchDepth
	}
	return l
}

func (o Options) planOptions() plan.Options {
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	po := plan.Options{Database: o.Database, Now: now, DefaultEarliest: o.Earliest, DefaultLatest: o.Latest, EventLimit: o.Limit, TimeZone: o.TimeZone, Indexes: o.Indexes, SearchTime: o.SearchTime, Lookups: o.Lookups, Cluster: o.Cluster, GeoIP: o.GeoIP, Intel: o.Intel, Baselines: o.Baselines, Summaries: o.Summaries, NoSummary: o.NoSummary}
	if o.TableRows > 0 {
		po.ResultLimit = o.TableRows + 1 // one more shows whether the cap cut it
	}
	return po
}

// What cut a result short.
const (
	CutEvents = "events" // the event cap
	CutRows   = "rows"   // the table row cap
	CutBytes  = "bytes"  // the result byte cap
)

// Result is a finished search.
type Result struct {
	Query   string
	Columns []string
	Rows    []exec.Row
	Events  bool // rows are raw events rather than a transformed table
	Limited bool // a cap cut the result: LimitedBy says which
	// LimitedBy is CutEvents, CutRows or CutBytes when Limited.
	LimitedBy string
	SQL       string
	Residual  []string
	Earliest  time.Time
	Latest    time.Time
	Elapsed   time.Duration
	// Stages is where the time went: the parse, the plan, the
	// ClickHouse query, then each command that ran in the engine.
	Stages []Stage
	// OutputLookup names the lookup the rows are to replace (`|
	// outputlookup`); empty for none. The caller writes it, as the
	// search package has no store, as Output says.
	OutputLookup string
	Output       *spl.OutputlookupCmd
	// Summary says the search read a summary, and for which times
	// (plan.Plan.Summary); nil when it read the events alone.
	Summary *plan.SummaryUse
}

// Stage is one step of a search and how long it took. Rows is how many
// rows the step left, for the steps that have rows (the query and the
// engine's commands); the parse and the plan have none.
type Stage struct {
	Name   string  `json:"name"`             // parse, plan, clickhouse, residual, fields, timeline
	Detail string  `json:"detail,omitempty"` // the command, for a residual step
	Rows   *int    `json:"rows,omitempty"`
	MS     float64 `json:"ms"`
}

// Count says "1 command" or "3 commands", for a stage's detail.
func Count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// NewStage makes a stage from a duration; rows under 0 is "no rows".
func NewStage(name, detail string, rows int, elapsed time.Duration) Stage {
	st := Stage{Name: name, Detail: detail, MS: float64(elapsed.Microseconds()) / 1000}
	if rows >= 0 {
		st.Rows = &rows
	}
	return st
}

// Plan parses and plans a query as Run would, without running it, for
// a caller that runs the SQL itself: an Unusual activity alert's build
// inserts what its summary selects (docs/BASELINES.md). Subsearches and
// wildcard probes run through client while planning.
func Plan(ctx context.Context, client *ch.Client, query string, opts Options) (*plan.Plan, error) {
	pl, err := spl.Parse(query)
	if err != nil {
		return nil, err
	}
	po := opts.planOptions()
	po.RunSubsearch = subsearchRunner(ctx, client, opts, 0)
	po.Paths = pathsProber(ctx, client, opts)
	return plan.Build(pl, po)
}

// QuerySettings are the ClickHouse settings a search's query carries
// (the caller's, and on a cluster of shards the two that pick the
// replicas), for a caller that runs a plan's SQL itself.
func QuerySettings(opts Options) map[string]string { return querySettings(opts) }

// Run executes a query.
func Run(ctx context.Context, client *ch.Client, query string, opts Options) (*Result, error) {
	start := time.Now()
	pl, err := spl.Parse(query)
	if err != nil {
		return nil, err
	}
	parsed := NewStage("parse", Count(len(pl.Commands), "command"), -1, time.Since(start))
	return runPipeline(ctx, client, query, pl, opts, 0, parsed)
}

// subsearchRunner runs the [subsearches] of a search at the given depth:
// each is a search of its own, within the subsearch limits, under the
// same account and the same time range defaults, named after the
// search's query id so it can be killed with it.
func subsearchRunner(ctx context.Context, client *ch.Client, opts Options, depth int) func(*spl.Pipeline, plan.SubsearchLimits) (*exec.Table, error) {
	n := 0
	lim := opts.Subsearch.withDefaults()
	return func(p *spl.Pipeline, own plan.SubsearchLimits) (*exec.Table, error) {
		if depth+1 > lim.Depth {
			return nil, fmt.Errorf("subsearches nest at most %d deep", lim.Depth)
		}
		n++
		o := opts
		if o.QueryID != "" {
			o.QueryID = fmt.Sprintf("%s-sub%d", opts.QueryID, n)
		}
		sctx, cancel := ctx, context.CancelFunc(func() {})
		if own.Dataset {
			// A dataset of union or multisearch is a search of its own,
			// under the search's limits: its events cap, and its row cap
			// with one row more so a cut shows once the datasets are
			// together.
			if o.TableRows > 0 {
				o.TableRows++
			}
		} else {
			// A command's own limits (append's maxout, maxtime) apply
			// below the account's, never above them.
			rows, timeout := lim.Rows, lim.Timeout
			if own.Rows > 0 && own.Rows < rows {
				rows = own.Rows
			}
			if own.Timeout > 0 && own.Timeout < timeout {
				timeout = own.Timeout
			}
			o.Limit = rows
			o.TableRows = rows
			sctx, cancel = context.WithTimeout(ctx, timeout)
		}
		defer cancel()
		res, err := runPipeline(sctx, client, spl.Format(p), p, o, depth+1)
		if err != nil {
			return nil, err
		}
		if res.OutputLookup != "" {
			return nil, errors.New("outputlookup is not allowed in a subsearch")
		}
		return &exec.Table{Columns: res.Columns, Rows: res.Rows, Events: res.Events}, nil
	}
}

// pathsProber runs the probe a wildcard in table or `fields +` makes for
// the search-time field paths it names (plan.Options.Paths): under the
// search's settings and byte cap, named after its query id so it is
// killed with it, each probe of a search numbered.
func pathsProber(ctx context.Context, client *ch.Client, opts Options) func(sql, pattern string) ([]string, error) {
	n := 0
	return func(sql, _ string) ([]string, error) {
		n++
		qo := ch.QueryOptions{MaxBytes: opts.MaxBytes, Settings: querySettings(opts)}
		if opts.QueryID != "" {
			qo.QueryID = fmt.Sprintf("%s-paths%d", opts.QueryID, n)
		}
		res, err := client.QueryWith(ctx, sql, qo)
		if err != nil {
			if ctx.Err() != nil {
				return nil, stop(ctx, opts)
			}
			if le := limitError(err); le != nil {
				le.SQL = sql
				return nil, le
			}
			return nil, &QueryError{Err: err, SQL: sql}
		}
		out := make([]string, 0, len(res.Rows))
		for _, r := range res.Rows {
			if len(r) > 0 {
				out = append(out, fmt.Sprint(r[0]))
			}
		}
		return out, nil
	}
}

// runPipeline runs a parsed pipeline; the stages given come first in
// the result's, before the plan's and the query's. depth is how many
// subsearches deep the pipeline is, 0 for the search itself.
func runPipeline(ctx context.Context, client *ch.Client, query string, pl *spl.Pipeline, opts Options, depth int, stages ...Stage) (*Result, error) {
	start := time.Now()
	po := opts.planOptions()
	po.RunSubsearch = subsearchRunner(ctx, client, opts, depth)
	po.Paths = pathsProber(ctx, client, opts)
	p, err := plan.Build(pl, po)
	if err != nil {
		return nil, err
	}
	stages = append(stages, NewStage("plan", Count(len(p.Residual), "command")+" in the engine", -1, time.Since(start)))
	if p.SQL == "" {
		return runDatasets(query, p, opts, start, stages)
	}
	qstart := time.Now()
	res, err := client.QueryWith(ctx, p.SQL, ch.QueryOptions{QueryID: opts.QueryID, MaxBytes: opts.MaxBytes, Settings: querySettings(opts)})
	if err != nil {
		if ctx.Err() != nil {
			return nil, stop(ctx, opts)
		}
		if le := limitError(err); le != nil {
			le.SQL = p.SQL
			return nil, le
		}
		return nil, &QueryError{Err: err, SQL: p.SQL}
	}
	// The query stage counts what ClickHouse returned, before a cap trims it.
	stages = append(stages, NewStage("clickhouse", "", len(res.Rows), time.Since(qstart)))
	cut := ""
	switch {
	case res.Truncated:
		cut = CutBytes
		// Reading stopped early; the query may still be producing rows.
		if opts.Killer != nil && opts.QueryID != "" {
			kctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_, _ = opts.Killer.KillQuery(kctx, opts.QueryID) // best effort: the query may have finished on its own; a kill that fails leaves it to its time limit
			cancel()
		}
	case !p.SQLEvents && opts.TableRows > 0 && len(res.Rows) > opts.TableRows:
		cut = CutRows
		res.Rows = res.Rows[:opts.TableRows]
	case p.SQLEvents && opts.Limit > 0 && len(res.Rows) >= opts.Limit:
		cut = CutEvents
	}
	table := ToTable(res, p.SQLEvents)
	table, err = exec.RunTimed(table, p.Residual, func(s exec.Step, rows int, d time.Duration) {
		stages = append(stages, NewStage("residual", s.Describe(), rows, d))
	})
	if err != nil {
		return nil, err
	}
	if !p.Events && opts.TableRows > 0 && len(table.Rows) > opts.TableRows {
		// A results table the residual made is capped like one from SQL.
		cut = CutRows
		table.Rows = table.Rows[:opts.TableRows]
	}
	out := &Result{
		Query:     query,
		Columns:   table.Columns,
		Rows:      table.Rows,
		Events:    p.Events,
		Limited:   cut != "",
		LimitedBy: cut,
		SQL:       p.SQL,
		Earliest:  p.Earliest,
		Latest:    p.Latest,
		Elapsed:   time.Since(start),
		Stages:    stages,

		OutputLookup: p.OutputLookup,
		Output:       p.Output,
		Summary:      p.Summary,
	}
	for _, s := range p.Residual {
		out.Residual = append(out.Residual, s.Describe())
	}
	return out, nil
}

// runDatasets finishes a search that starts with union or multisearch:
// the plan ran its datasets, and there is no query; the rows come from
// the engine's steps alone, capped as a query's would be.
func runDatasets(query string, p *plan.Plan, opts Options, start time.Time, stages []Stage) (*Result, error) {
	table, err := exec.RunTimed(&exec.Table{}, p.Residual, func(s exec.Step, rows int, d time.Duration) {
		stages = append(stages, NewStage("residual", s.Describe(), rows, d))
	})
	if err != nil {
		return nil, err
	}
	cut := ""
	switch {
	case p.Events && opts.Limit > 0 && len(table.Rows) >= opts.Limit:
		cut = CutEvents
		table.Rows = table.Rows[:opts.Limit]
	case !p.Events && opts.TableRows > 0 && len(table.Rows) > opts.TableRows:
		cut = CutRows
		table.Rows = table.Rows[:opts.TableRows]
	}
	out := &Result{
		Query: query, Columns: table.Columns, Rows: table.Rows, Events: p.Events, Limited: cut != "", LimitedBy: cut,
		Earliest: p.Earliest, Latest: p.Latest, Elapsed: time.Since(start), Stages: stages, OutputLookup: p.OutputLookup, Output: p.Output,
	}
	for _, s := range p.Residual {
		out.Residual = append(out.Residual, s.Describe())
	}
	return out, nil
}

// QueryError wraps a ClickHouse failure with the SQL that caused it.
type QueryError struct {
	Err error
	SQL string
}

func (e *QueryError) Error() string { return e.Err.Error() }
func (e *QueryError) Unwrap() error { return e.Err }

// ErrCancelled is the cause to cancel a search's context with when
// someone stops it on purpose (context.WithCancelCause), so it is told
// apart from a client that went away.
var ErrCancelled = errors.New("cancelled")

// Why a search stopped before ClickHouse answered.
const (
	StopTimeout   = "timeout"       // the engine's time limit
	StopCancelled = "cancelled"     // someone cancelled it
	StopClosed    = "client_closed" // the client went away
)

// StoppedError is a search whose context ended before ClickHouse answered.
// The engine then kills the query, so ClickHouse does not keep running a
// search nobody will read.
type StoppedError struct {
	Reason  string // StopTimeout, StopCancelled or StopClosed
	QueryID string
	// Killed says KILL QUERY found the query still running and stopped
	// it; false with KillErr nil means it had already finished.
	Killed  bool
	KillErr error
	Err     error // the context's error
	// Why is a cancel's own reason when it gave one (an error wrapping
	// ErrCancelled: resource protection stopping the heaviest search).
	Why string
}

func (e *StoppedError) Error() string {
	switch e.Reason {
	case StopTimeout:
		return "search timed out"
	case StopCancelled:
		if e.Why != "" {
			return "search " + e.Why
		}
		return "search cancelled"
	}
	return "search abandoned: the client went away"
}

func (e *StoppedError) Unwrap() error { return e.Err }

// stop kills the search's query, if it can, and says why it stopped.
func stop(ctx context.Context, opts Options) *StoppedError {
	e := &StoppedError{Reason: StopClosed, QueryID: opts.QueryID, Err: ctx.Err()}
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, context.DeadlineExceeded):
		e.Reason = StopTimeout
	case errors.Is(cause, ErrCancelled):
		e.Reason = StopCancelled
		if cause != ErrCancelled {
			e.Why = cause.Error()
		}
	}
	if opts.Killer == nil || opts.QueryID == "" {
		return e
	}
	// The search's own context is over; the kill gets a fresh one.
	kctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n, err := opts.Killer.KillQuery(kctx, opts.QueryID)
	e.Killed, e.KillErr = n > 0, err
	return e
}

// Which limit of the search profile stopped a query.
const (
	LimitTime    = "time"    // max_execution_time
	LimitMemory  = "memory"  // max_memory_usage
	LimitScan    = "scan"    // max_rows_to_read, max_bytes_to_read
	LimitResult  = "result"  // max_result_rows, max_result_bytes
	LimitSetting = "setting" // a query tried to change a pinned limit
)

// LimitError is a search ClickHouse stopped because it went past one of
// the search profile's limits.
type LimitError struct {
	Limit string
	Err   *ch.Error
	SQL   string
}

func (e *LimitError) Error() string {
	switch e.Limit {
	case LimitTime:
		return "the search ran past its time limit"
	case LimitMemory:
		return "the search needed more memory than one search may use"
	case LimitScan:
		return "the search would read more data than one search may; narrow the time range or the index"
	case LimitResult:
		return "the search's result is larger than one search may return"
	}
	return "the search tried to change a limit that searches cannot change"
}

func (e *LimitError) Unwrap() error { return e.Err }

// limitError recognizes ClickHouse's errors for the profile's limits.
func limitError(err error) *LimitError {
	var ce *ch.Error
	if !errors.As(err, &ce) {
		return nil
	}
	var limit string
	switch ce.Name {
	case "TIMEOUT_EXCEEDED":
		limit = LimitTime
	case "MEMORY_LIMIT_EXCEEDED":
		limit = LimitMemory
	case "TOO_MANY_ROWS", "TOO_MANY_BYTES":
		limit = LimitScan
	case "TOO_MANY_ROWS_OR_BYTES":
		limit = LimitResult
		if strings.Contains(ce.Message, "to read") {
			limit = LimitScan
		}
	case "SETTING_CONSTRAINT_VIOLATION":
		limit = LimitSetting
	default:
		return nil
	}
	return &LimitError{Limit: limit, Err: ce}
}

// Bucket is one timeline bar.
type Bucket struct {
	Time  time.Time `json:"time"`
	Count int64     `json:"count"`
}

// Timeline counts the events matching a query's search terms per automatic
// time bucket, the histogram shown above the event list. Only the leading
// search command is used, so the counts cover the events the whole pipeline
// started from.
func Timeline(ctx context.Context, client *ch.Client, query string, opts Options) ([]Bucket, error) {
	pl, err := spl.Parse(query)
	if err != nil {
		return nil, err
	}
	first, ok := pl.Commands[0].(*spl.SearchCmd)
	if !ok {
		switch pl.Commands[0].(type) {
		case *spl.UnionCmd, *spl.MultisearchCmd:
			return nil, nil // no timeline: the events come from several searches
		case *spl.MakeresultsCmd, *spl.EventcountCmd:
			return nil, nil // no timeline: the results are made, not found
		}
		return nil, fmt.Errorf("a search must start with search terms")
	}
	tl := &spl.Pipeline{Commands: []spl.Command{first, &spl.TimechartCmd{Span: "auto", Aggs: []spl.Agg{{Func: "count"}}}}}
	o := opts
	o.Limit = 0
	if o.QueryID != "" {
		o.QueryID += "-timeline"
	}
	res, err := runPipeline(ctx, client, query, tl, o, 0)
	if err != nil {
		return nil, err
	}
	buckets := make([]Bucket, 0, len(res.Rows))
	for _, r := range res.Rows {
		t, _ := r["_time"].(time.Time)
		var n int64
		switch v := r["count"].(type) {
		case int64:
			n = v
		case float64:
			n = int64(v)
		}
		buckets = append(buckets, Bucket{Time: t, Count: n})
	}
	return buckets, nil
}

// ValueCount is one entry of a field's top values.
type ValueCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// FieldSummary describes one field across the returned events, the way the
// field sidebar does: in how many events it occurs and its top values.
type FieldSummary struct {
	Name   string       `json:"name"`
	Count  int          `json:"count"`
	Values []ValueCount `json:"values"`
	Total  int          `json:"distinct"`
}

// Summarize computes the field sidebar for a result. Internal columns other
// than the core ones are skipped. Top keeps at most that many values per
// field. A field with several values in an event (a JSON array among its
// search-time fields, repeated XML elements after spath, a multivalue
// column) counts the event once for each of its values; the keys of the
// objects inside an array are fields of their own, named the way spath
// names them (items{}.id), so the array itself is not listed with the
// objects' JSON as its values.
func Summarize(res *Result, top int) []FieldSummary {
	counts := map[string]map[string]int{}
	occur := map[string]int{}
	for _, row := range res.Rows {
		vals := map[string][]string{}
		for _, c := range res.Columns {
			if c == "_raw" || c == "_indextime" || c == "_time" {
				continue
			}
			if v, ok := row[c]; ok {
				fieldValues(c, v, vals)
			}
		}
		for name, vs := range vals {
			occur[name]++
			if counts[name] == nil {
				counts[name] = map[string]int{}
			}
			seen := map[string]bool{}
			for _, s := range vs {
				if !seen[s] {
					seen[s] = true
					counts[name][s]++
				}
			}
		}
	}
	out := make([]FieldSummary, 0, len(occur))
	for name, n := range occur {
		vals := make([]ValueCount, 0, len(counts[name]))
		for v, c := range counts[name] {
			vals = append(vals, ValueCount{Value: v, Count: c})
		}
		sort.Slice(vals, func(i, j int) bool {
			if vals[i].Count != vals[j].Count {
				return vals[i].Count > vals[j].Count
			}
			return vals[i].Value < vals[j].Value
		})
		fs := FieldSummary{Name: name, Count: n, Total: len(vals)}
		if len(vals) > top {
			vals = vals[:top]
		}
		fs.Values = vals
		out = append(out, fs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// fieldValues adds the values of field name holding v to vals: each
// element of an array under the field's own name, and the keys of an
// object inside an array under name{}.key; an empty value is no value.
func fieldValues(name string, v any, vals map[string][]string) {
	switch x := v.(type) {
	case nil:
	case []any:
		for _, e := range x {
			switch e.(type) {
			case map[string]any, []any:
				fieldValues(name+"{}", e, vals)
			default:
				fieldValues(name, e, vals)
			}
		}
	case map[string]any:
		for k, e := range x {
			fieldValues(name+"."+k, e, vals)
		}
	default:
		if s := exec.Format(x); s != "" {
			vals[name] = append(vals[name], s)
		}
	}
}

// ToTable converts a ClickHouse result into rows. For events, the `fields`
// JSON column is flattened into top-level columns, so search-time fields
// show up next to the core ones like they do in Splunk's event view.
func ToTable(res *ch.Result, events bool) *exec.Table {
	t := &exec.Table{}
	extra := map[string]bool{}
	fieldsIdx := -1
	for i, c := range res.Columns {
		if c == "fields" && events {
			fieldsIdx = i
			continue
		}
		t.Columns = append(t.Columns, c)
	}
	for _, r := range res.Rows {
		row := exec.Row{}
		for i, c := range res.Columns {
			if i == fieldsIdx {
				if m, ok := r[i].(map[string]any); ok {
					flatten("", m, row, extra)
				}
				continue
			}
			row[c] = r[i]
		}
		t.Rows = append(t.Rows, row)
	}
	if len(extra) > 0 {
		names := make([]string, 0, len(extra))
		for n := range extra {
			names = append(names, n)
		}
		sort.Strings(names)
		t.Columns = append(t.Columns, names...)
	}
	return t
}

func flatten(prefix string, m map[string]any, row exec.Row, extra map[string]bool) {
	for k, v := range m {
		name := prefix + k
		if sub, ok := v.(map[string]any); ok {
			flatten(name+".", sub, row, extra)
			continue
		}
		if _, exists := row[name]; exists {
			continue
		}
		row[name] = v
		extra[name] = true
	}
}
