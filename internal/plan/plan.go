// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package plan splits an SPL pipeline into the longest prefix ClickHouse can
// run as one query and a residual that runs in-process on the result.
package plan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/devdata"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/intel"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/spl"
)

// Options configures planning.
type Options struct {
	Database        string
	Table           string
	Now             time.Time
	DefaultEarliest string // Splunk time modifier used when the search has no earliest=
	DefaultLatest   string
	EventLimit      int // cap on raw events returned; 0 means none
	// ResultLimit caps the rows of a results table the query returns (the
	// rows before any in-process step such as the timechart pivot); 0
	// means none. Search asks for one row more than its cap to see
	// whether the cap cut the result.
	ResultLimit int
	// TimeZone is the zone earliest= and latest= are read in, as Splunk
	// reads them in the user's, and the zone of relative_time, strftime and
	// strptime. nil means UTC. Time buckets (timechart, bin) are UTC either
	// way for now.
	TimeZone *time.Location
	// Indexes are the index patterns the search may read
	// (chsql.Options.Indexes): no list reads nothing, chsql.EveryIndex
	// everything.
	Indexes []string
	// SearchTime are the sourcetypes' search-time halves (searchtime.go),
	// applied to their events right after the base search.
	SearchTime []SearchTimeDef
	// Lookups resolves the lookup tables the search names (knowledge.go);
	// nil means lookup and inputlookup fail.
	Lookups Lookups
	// Cluster names the ClickHouse cluster the events table is split
	// across (chsql.Options.Cluster); "" plans for one host.
	Cluster string
	// RunSubsearch runs a [subsearch] and returns its rows; Build calls it
	// while planning, for the subsearches in search terms and the ones
	// join and append take. The limits are the command's own (append's
	// maxout and maxtime), zero for the account's. nil makes a search
	// with a subsearch fail with ErrNoSubsearch.
	RunSubsearch func(*spl.Pipeline, SubsearchLimits) (*exec.Table, error)
	// Paths answers the probe a wildcard in table or `fields +` makes
	// for the search-time field paths it names when no column the
	// planner knows matches it (chsql.Options.Paths): sql selects the
	// distinct paths from the events of the search so far, pattern is
	// the wildcard. nil leaves such a wildcard matching nothing.
	Paths func(sql, pattern string) ([]string, error)
	// GeoIP resolves the GeoIP database iplocation reads
	// (chsql.Options.GeoIP); nil makes iplocation fail with
	// chsql.ErrNoGeoIP.
	GeoIP func() (*chsql.GeoIPDef, error)
	// Intel resolves the threat intelligence ioc matches against
	// (chsql.Options.Intel); nil makes ioc fail with chsql.ErrNoIntel
	// and leaves events searches without the automatic enrichment.
	Intel func() (*chsql.IntelDef, error)
	// Baselines resolves the kept baselines `baseline model=` reads
	// (chsql.Options.Baselines); nil makes it fail with
	// chsql.ErrNoBaselines.
	Baselines func(id string) (*chsql.BaselineDef, error)
	// Summaries are the summaries the search may read (summary.go): the
	// planner reads the one that covers most of a matching search's
	// range, and `from summary=` names one. NoSummary reads the events
	// whatever matches, as the search page's bypass asks.
	Summaries []SummaryDef
	NoSummary bool

	// summary compiles the search against a summary (chsql.Summary).
	summary *chsql.Summary
}

// SubsearchLimits are a command's own limits on its subsearch: rows and
// time, zero for the account's. The runner never goes above the
// account's own. Dataset marks a dataset of a search that starts with
// union or multisearch: it is a search of its own, under the search's
// limits on events and rows rather than the subsearch limits.
type SubsearchLimits struct {
	Rows    int
	Timeout time.Duration
	Dataset bool
}

// FixedNow is the clock the test corpus is planned against, so golden SQL
// and expected results stay stable across runs.
var FixedNow = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

// CorpusOptions are the planning options the corpus tests use.
func CorpusOptions() Options {
	return Options{Database: "logline", Now: FixedNow, DefaultEarliest: "-30d", DefaultLatest: "now", EventLimit: 1000, Indexes: chsql.EveryIndex}
}

// CaseOptions are the planning options for one corpus case directory: the
// corpus defaults, in the time zone its optional `tz` file names, with
// the lookups in testdata/lookups, subsearches run in the engine from
// those lookups (RunStatic), and the sourcetypes' search-time halves in
// its optional `searchtime.json` (sourcetype -> ingest.SearchTime).
func CaseOptions(dir string) (Options, error) {
	opts := CorpusOptions()
	lookups, err := LoadLookupDir(filepath.Join(filepath.Dir(filepath.Dir(dir)), "lookups"))
	if err != nil {
		return opts, err
	}
	opts.Lookups = lookups
	// The GeoIP database is the one geoiptest writes, which the e2e
	// suite loads as version 1.
	opts.GeoIP = func() (*chsql.GeoIPDef, error) {
		return &chsql.GeoIPDef{Net: geoip.NetDict(1), Loc: geoip.LocDict(1)}, nil
	}
	// The indicators are inteltest's, which the e2e suite builds as
	// build 1; the automatic enrichment is off, so the events cases plan
	// as they always have.
	opts.Intel = func() (*chsql.IntelDef, error) {
		return &chsql.IntelDef{Net: intel.NetDict(1), Val: intel.ValDict(1), Ind: intel.IndDict(1), Fields: intel.DefaultFields}, nil
	}
	opts.RunSubsearch = func(p *spl.Pipeline, lim SubsearchLimits) (*exec.Table, error) {
		t, err := RunStatic(p, opts)
		if err == nil && lim.Rows > 0 && len(t.Rows) > lim.Rows {
			t.Rows = t.Rows[:lim.Rows]
		}
		return t, err
	}
	// A wildcard over search-time fields is answered from the fixture
	// dataset itself, the whole of it rather than the events the search
	// reads, so the corpus plans without ClickHouse; the e2e run of the
	// same case probes the real table.
	opts.Paths = func(_, pattern string) ([]string, error) {
		return devdata.FieldPaths(pattern), nil
	}
	if data, err := os.ReadFile(filepath.Join(dir, "searchtime.json")); err == nil { // #nosec G304 -- a fixed name in the engine's data directory
		var sts map[string]*ingest.SearchTime
		if err := json.Unmarshal(data, &sts); err != nil {
			return opts, fmt.Errorf("%s/searchtime.json: %w", dir, err)
		}
		names := make([]string, 0, len(sts))
		for name := range sts {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if err := sts[name].Validate(name); err != nil {
				return opts, fmt.Errorf("%s/searchtime.json: %w", dir, err)
			}
			opts.SearchTime = append(opts.SearchTime, SearchTimeDefOf(name, sts[name]))
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return opts, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "tz")) // #nosec G304 -- a fixed name in the engine's data directory
	if errors.Is(err, fs.ErrNotExist) {
		return opts, nil
	}
	if err != nil {
		return opts, err
	}
	loc, err := time.LoadLocation(strings.TrimSpace(string(b)))
	if err != nil {
		return opts, fmt.Errorf("%s/tz: %w", dir, err)
	}
	opts.TimeZone = loc
	return opts, nil
}

// Plan is the executable form of a search.
type Plan struct {
	SQL      string
	Residual []exec.Step
	// Events says the search's output is events, with a field sidebar;
	// SQLEvents that the query's rows are, which the residual may still
	// turn into results. The events' search-time fields are flattened
	// into the rows before the residual runs when SQLEvents is set.
	Events    bool
	SQLEvents bool
	Schema    *chsql.Schema
	Earliest  time.Time
	Latest    time.Time
	TimeZone  *time.Location // nil for UTC
	// Cluster is the cluster the query scatters over; "" on one host.
	Cluster string
	// OutputLookup names the lookup the results replace (`| outputlookup
	// <table>` at the end); empty for none. The caller writes it, as
	// Output says (append, create_empty, override_if_empty, max).
	OutputLookup string
	Output       *spl.OutputlookupCmd
	// Summary says the query reads a summary, and for which times;
	// nil when it reads the events alone.
	Summary *SummaryUse
}

// Build compiles a parsed pipeline.
func Build(p *spl.Pipeline, opts Options) (*Plan, error) {
	if len(p.Commands) == 0 {
		return nil, errors.New("empty pipeline")
	}
	// The planner and the compiler recurse over the tree: one nested
	// deeper than the parser allows is refused before either walks it.
	if err := spl.CheckDepth(p); err != nil {
		return nil, err
	}
	outputLookup := ""
	var output *spl.OutputlookupCmd
	if last, ok := p.Commands[len(p.Commands)-1].(*spl.OutputlookupCmd); ok {
		name, err := lookup.CleanName(last.Table)
		if err != nil {
			return nil, fmt.Errorf("outputlookup: %w", err)
		}
		outputLookup, output = name, last
		p = &spl.Pipeline{Commands: p.Commands[:len(p.Commands)-1]}
		if len(p.Commands) == 0 {
			return nil, errors.New("outputlookup needs results to write")
		}
	}
	p, err := opts.resolveSubsearches(p)
	if err != nil {
		return nil, err
	}
	if fc, ok := p.Commands[0].(*spl.FromCmd); ok {
		return opts.buildFrom(fc, p, outputLookup, output)
	}
	if !opts.NoSummary && len(opts.Summaries) > 0 {
		if pl := opts.trySummaries(p, outputLookup, output); pl != nil {
			return pl, nil
		}
	}
	return opts.buildBody(p, outputLookup, output)
}

// buildBody plans a pipeline whose outputlookup and subsearches Build
// has taken care of.
func (opts Options) buildBody(p *spl.Pipeline, outputLookup string, output *spl.OutputlookupCmd) (*Plan, error) {
	switch p.Commands[0].(type) {
	case *spl.UnionCmd, *spl.MultisearchCmd:
		pl, err := opts.buildDatasets(p, outputLookup)
		if pl != nil {
			pl.Output = output
		}
		return pl, err
	}
	first, ok := p.Commands[0].(*spl.SearchCmd)
	fromLookup, _ := p.Commands[0].(*spl.InputlookupCmd)
	makeresults, _ := p.Commands[0].(*spl.MakeresultsCmd)
	eventcount, _ := p.Commands[0].(*spl.EventcountCmd)
	if !ok && fromLookup == nil && makeresults == nil && eventcount == nil {
		return nil, fmt.Errorf("a search must start with search terms, not the %s command", p.Commands[0].Name())
	}
	earliest, latest, err := opts.timeRange()
	if err != nil {
		return nil, err
	}
	b := chsql.New(chsql.Options{Database: opts.Database, Table: opts.Table, Now: opts.Now, Earliest: earliest, Latest: latest, TimeZone: opts.TimeZone, Indexes: opts.Indexes, Lookup: opts.chsqlLookup(), Cluster: opts.Cluster, Paths: opts.Paths, GeoIP: opts.GeoIP, Intel: opts.Intel, Baselines: opts.Baselines, Summary: opts.summary, MaxBuckets: opts.maxBuckets()})
	if opts.summary != nil && first == nil {
		return nil, fmt.Errorf("%w: it does not start with search terms", chsql.ErrSummaryShape)
	}
	var stAfter []spl.Command // the search-time layers after the base search
	switch {
	case makeresults != nil:
		if err := b.BaseMakeresults(makeresults); err != nil {
			return nil, err
		}
	case eventcount != nil:
		// Every event of the indexes, whatever its time, counted per
		// index, or in all with summarize (the default).
		if err := b.BaseEventcount(eventcount); err != nil {
			return nil, err
		}
		counts := []spl.Command{&spl.StatsCmd{Aggs: []spl.Agg{{Func: "count"}}}}
		if !eventcount.Summarize {
			counts = []spl.Command{&spl.StatsCmd{Aggs: []spl.Agg{{Func: "count"}}, By: []string{"index"}}, &spl.TableCmd{Fields: []string{"count", "index"}}}
		}
		for _, c := range counts {
			if err := b.Push(c); err != nil {
				return nil, fmt.Errorf("eventcount: %w", err)
			}
		}
	case fromLookup != nil:
		ref, err := opts.resolve(fromLookup.Table)
		if err != nil {
			return nil, fmt.Errorf("inputlookup: %w", err)
		}
		if err := b.BaseLookup(lookupDef(ref), fromLookup.Start, fromLookup.Max); err != nil {
			return nil, err
		}
		if fromLookup.Where != nil {
			if err := b.Push(&spl.SearchCmd{Expr: fromLookup.Where}); err != nil {
				return nil, fmt.Errorf("inputlookup's where: %w", err)
			}
		}
	default:
		base, after, err := searchTime(b, p, first, opts.SearchTime, func(name string) bool { _, err := opts.resolve(name); return err == nil })
		if err != nil {
			return nil, fmt.Errorf("search-time fields: %w", err)
		}
		if err := b.Base(base); err != nil {
			return nil, err
		}
		stAfter = after
	}
	env := &exec.Env{Now: opts.Now, Loc: opts.TimeZone, MaxBuckets: opts.maxBuckets()}
	env.Earliest, env.Latest = b.Range()
	var residual []exec.Step
	// The search-time layers, then the pipeline's commands: pushed into the
	// query until one cannot be, then every one after in the engine.
	cmds := append(append([]spl.Command(nil), stAfter...), p.Commands[1:]...)
	for i, cmd := range cmds {
		err := b.Push(cmd)
		if err == nil {
			continue
		}
		if !errors.Is(err, chsql.ErrNotPushable) {
			if i < len(stAfter) {
				return nil, fmt.Errorf("search-time fields: %w", err)
			}
			return nil, fmt.Errorf("command %d (%s): %w", i-len(stAfter)+2, cmd.Name(), err)
		}
		for _, rest := range cmds[i:] {
			step, err := opts.step(rest, env)
			if err != nil {
				return nil, fmt.Errorf("command %s after %s: %w", rest.Name(), b.InProcess(), err)
			}
			residual = append(residual, step)
		}
		break
	}
	// The SQL is finished before the post steps are read: the automatic
	// threat intelligence enrichment of an events search adds its fields
	// as columns, which the search-time fields step must leave alone.
	var sql string
	if opts.Intel != nil && !hasIoc(p) && opts.summary == nil {
		sql = b.FinishEnriched(opts.EventLimit, opts.ResultLimit)
	} else {
		sql = b.FinishWith(opts.EventLimit, opts.ResultLimit)
	}
	if opts.summary != nil {
		if err := b.SummaryErr(); err != nil {
			return nil, err
		}
	}
	var steps []exec.Step
	for _, post := range b.Post() {
		switch x := post.(type) {
		case *chsql.Pivot:
			pivot := &exec.Pivot{RowField: x.RowField, SeriesField: x.SeriesField, Values: x.Values, Start: x.Start, End: x.End, Step: x.Step, FillN: x.FillN, FillUnit: x.FillUnit, Loc: x.Loc,
				Limit: x.Limit, Bottom: x.Bottom, UseOther: x.UseOther, OtherStr: x.OtherStr, Zero: x.Zero, MaxBuckets: x.MaxBuckets}
			if w := x.Where; w != nil {
				pivot.Where = &exec.SeriesWhere{Agg: w.Agg, Top: w.Top, Bottom: w.Bottom, NotIn: w.NotIn, Op: w.Op, Value: w.Value}
			}
			steps = append(steps, pivot)
		case *chsql.SearchTimeFields:
			st := &exec.SearchTimeFields{Columns: x.Columns}
			for _, op := range x.Ops {
				st.Ops = append(st.Ops, exec.FieldOp{Remove: op.Remove, From: op.From, To: op.To})
			}
			steps = append(steps, st)
		default:
			return nil, fmt.Errorf("unknown post step %T", post)
		}
	}
	steps = append(steps, residual...)
	e, l := b.Range()
	return &Plan{
		SQL:          sql,
		Residual:     steps,
		Events:       b.Events() && !exec.Transforms(residual),
		SQLEvents:    b.Events(),
		Schema:       b.Schema(),
		Earliest:     e,
		Latest:       l,
		TimeZone:     opts.TimeZone,
		Cluster:      opts.Cluster,
		OutputLookup: outputLookup,
		Output:       output,
	}, nil
}

// hasIoc says the pipeline runs ioc itself, which the automatic
// enrichment then leaves to it.
func hasIoc(p *spl.Pipeline) bool {
	for _, c := range p.Commands {
		if _, ok := c.(*spl.IocCmd); ok {
			return true
		}
	}
	return false
}

// timeRange fills in the clock and the default range, and reads the range.
func (opts *Options) timeRange() (earliest, latest time.Time, err error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.DefaultEarliest == "" {
		opts.DefaultEarliest = "-24h"
	}
	if opts.DefaultLatest == "" {
		opts.DefaultLatest = "now"
	}
	if opts.TimeZone != nil && opts.TimeZone.String() == "Local" {
		return earliest, latest, errors.New("the time zone must be named, such as Europe/Berlin, not Local")
	}
	if earliest, err = spl.ParseTimeIn(opts.DefaultEarliest, opts.Now, opts.TimeZone); err != nil {
		return earliest, latest, fmt.Errorf("default earliest: %w", err)
	}
	if latest, err = spl.ParseTimeIn(opts.DefaultLatest, opts.Now, opts.TimeZone); err != nil {
		return earliest, latest, fmt.Errorf("default latest: %w", err)
	}
	return earliest, latest, nil
}

// buildDatasets plans a search that starts with union or multisearch:
// each dataset runs as a search of its own while planning, and the plan
// has no query; its rows and the rest of the pipeline run in the engine.
func (opts Options) buildDatasets(p *spl.Pipeline, outputLookup string) (*Plan, error) {
	earliest, latest, err := opts.timeRange()
	if err != nil {
		return nil, err
	}
	name := p.Commands[0].Name()
	var datasets []*spl.Pipeline
	switch c := p.Commands[0].(type) {
	case *spl.UnionCmd:
		datasets = c.Datasets
	case *spl.MultisearchCmd:
		datasets = c.Datasets
	}
	if len(datasets) == 0 {
		return nil, fmt.Errorf("%s needs at least one [search]", name)
	}
	if opts.RunSubsearch == nil {
		return nil, ErrNoSubsearch
	}
	union := &exec.Union{Name: name, ByTime: true}
	for i, d := range datasets {
		t, err := opts.RunSubsearch(d, SubsearchLimits{Dataset: true})
		if err != nil {
			return nil, fmt.Errorf("%s, search %d: %w", name, i+1, err)
		}
		union.Datasets = append(union.Datasets, t)
		union.ByTime = union.ByTime && t.Events
	}
	env := &exec.Env{Now: opts.Now, Loc: opts.TimeZone, Earliest: earliest, Latest: latest, MaxBuckets: opts.maxBuckets()}
	steps := []exec.Step{union}
	for _, cmd := range p.Commands[1:] {
		step, err := opts.step(cmd, env)
		if err != nil {
			return nil, fmt.Errorf("command %s after %s: %w", cmd.Name(), name, err)
		}
		steps = append(steps, step)
	}
	return &Plan{
		Residual:     steps,
		Events:       union.ByTime && !exec.Transforms(steps[1:]),
		Earliest:     earliest,
		Latest:       latest,
		TimeZone:     opts.TimeZone,
		Cluster:      opts.Cluster,
		OutputLookup: outputLookup,
	}, nil
}

// Describe renders the plan for humans and golden files.
func (p *Plan) Describe() string {
	var sb strings.Builder
	sb.WriteString("-- range: ")
	sb.WriteString(p.Earliest.UTC().Format(time.RFC3339))
	sb.WriteString(" to ")
	sb.WriteString(p.Latest.UTC().Format(time.RFC3339))
	if p.TimeZone != nil && p.TimeZone != time.UTC {
		sb.WriteString("\n-- time zone: ")
		sb.WriteString(p.TimeZone.String())
	}
	if p.Cluster != "" {
		sb.WriteString("\n-- cluster: ")
		sb.WriteString(p.Cluster)
	}
	if p.Summary != nil {
		sb.WriteString("\n")
		sb.WriteString(strings.TrimSuffix(describeSummary(p.Summary), "\n"))
	}
	sb.WriteString("\n-- output: ")
	if p.Events {
		sb.WriteString("events")
	} else {
		sb.WriteString("results")
	}
	if p.SQL == "" {
		sb.WriteString("\n-- sql: none, every dataset runs as a search of its own\n")
	} else {
		sb.WriteString("\n-- schema: ")
		sb.WriteString(p.Schema.String())
		sb.WriteString("\n-- sql:\n")
		sb.WriteString(p.SQL)
		sb.WriteString("\n")
	}
	if len(p.Residual) > 0 {
		sb.WriteString("-- residual:\n")
		for _, s := range p.Residual {
			sb.WriteString("  ")
			sb.WriteString(s.Describe())
			sb.WriteString("\n")
		}
	}
	if p.OutputLookup != "" {
		sb.WriteString("-- outputlookup: ")
		sb.WriteString(p.OutputLookup)
		sb.WriteString("\n")
	}
	return sb.String()
}

// maxBuckets is the most buckets timechart fills in (spl.CheckBuckets):
// ClickHouse's max_result_rows for the search's caps, as the search
// profile sets it (limits.Limits.ClickHouseResultRows), and never under
// the default limits', which the smallest host's profile has.
func (opts Options) maxBuckets() int {
	n := limits.Limits{TableRows: opts.ResultLimit, Events: opts.EventLimit}.ClickHouseResultRows()
	return int(max(n, spl.DefaultMaxBuckets))
}
