// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// ErrNotPushable marks a command the SQL layer cannot absorb; the planner
// hands it and everything after it to the in-process executor.
var ErrNotPushable = errors.New("not pushable")

func notPushable(cmd spl.Command, reason string) error {
	return fmt.Errorf("%w: %s: %s", ErrNotPushable, cmd.Name(), reason)
}

// Options configures a compilation.
type Options struct {
	Database string
	Table    string
	Now      time.Time
	Earliest time.Time // default range when the search has no earliest=
	Latest   time.Time
	// TimeZone resolves earliest= and latest= and is the zone of
	// relative_time, strftime and strptime; nil means UTC. It must be an
	// IANA zone ClickHouse knows.
	TimeZone *time.Location
	// Indexes are the index patterns the search may read (auth.IndexAllowed
	// has their meaning). No list at all reads nothing, as an empty one
	// does; EveryIndex lifts the condition. The condition joins the base
	// WHERE, which every later command only narrows, so an index the
	// caller may not read gives no rows, as one that does not exist.
	Indexes []string
	// Lookup resolves a lookup table's name for `lookup` and
	// `inputlookup` (lookup.go); nil means no lookups are available.
	Lookup func(name string) (*LookupDef, error)
	// Cluster names the ClickHouse cluster the events table is split
	// across, in remote_servers; "" compiles for one host. With it the
	// query runs on every shard up to the first command that needs every
	// row, and the rest on the node that runs the search (shards.go).
	Cluster string
	// Paths answers a probe for the search-time field paths a wildcard
	// in `table` or `fields +` names when no column the compiler knows
	// matches it (wildcardPaths): sql selects the distinct paths, one
	// string column, from the events of the query so far; pattern is the
	// SPL wildcard, for a caller that answers without ClickHouse. nil
	// leaves such a wildcard matching nothing.
	Paths func(sql, pattern string) ([]string, error)
	// GeoIP resolves the GeoIP database iplocation reads (iplocation.go);
	// nil, or an error, makes iplocation fail with what it says.
	GeoIP func() (*GeoIPDef, error)
	// Intel resolves the threat intelligence ioc matches against
	// (ioc.go); nil, or an error, makes ioc fail with what it says, and
	// leaves events searches without the automatic enrichment.
	Intel func() (*IntelDef, error)
	// Baselines resolves an Unusual activity alert's kept baseline for
	// `baseline model=` (baseline.go); nil makes it fail with
	// ErrNoBaselines.
	Baselines func(id string) (*BaselineDef, error)
	// Summary compiles the first stats or timechart for a summary, to
	// fill it or to read it (summary.go); nil compiles as usual.
	Summary *Summary
	// MaxBuckets bounds the buckets timechart fills in (cont=true), in
	// SQL or in the pivot: ClickHouse's max_result_rows for the search's
	// limits; 0 is spl.DefaultMaxBuckets.
	MaxBuckets int
}

// maxWildcardPaths caps the paths one wildcard expands to.
const maxWildcardPaths = 1000

// EveryIndex is the index list that reaches every index, the platform's
// own included, and the only one IndexAccess renders as no condition.
// It is what an admin holds (auth.EveryIndex is the same list) and what
// the terminal and the test corpus plan with; a caller with no list gets
// a query that reads nothing, so a list lost on the way cannot widen a
// search.
var EveryIndex = []string{"*", "_*"}

// Post is a step the in-process executor must apply to the SQL result before
// any residual commands run: the timechart pivot, and the search-time field
// changes for an events result.
type Post interface{ post() }

// Pivot turns long rows (row, series, values...) into one row per row
// value with one column per series value, which is how Splunk presents
// `timechart ... by` (the row field is _time) and `chart ... over x by y`.
type Pivot struct {
	RowField    string
	SeriesField string
	Values      []string
	// Start, End and Step fill in the time buckets with no rows;
	// Step is 0 when the span is calendar based (months), or for chart.
	Start, End time.Time
	Step       time.Duration
	// FillN and FillUnit are the span, and Loc the search's zone, which a
	// span of a day or longer fills by.
	FillN    int
	FillUnit string
	Loc      *time.Location
	// Limit keeps the series with the largest sums of the first value (the
	// smallest with Bottom), 0 meaning all; UseOther sums the rest into a
	// series named OtherStr.
	Limit    int
	Bottom   bool
	UseOther bool
	OtherStr string
	// Zero names the values an empty cell reads 0 for: a timechart's
	// counting aggregations (spl.CountingNames). Every other cell with
	// no value is null, as an aggregate of no events is; chart names
	// none.
	Zero []string
	// Where, when set, picks the series in place of Limit: chart's where
	// clause.
	Where *SeriesWhere
	// MaxBuckets bounds a fill: buckets times series (Options.MaxBuckets).
	MaxBuckets int
}

// SeriesWhere is chart's where clause: Agg (count, sum, avg, min or max)
// over a series' cells of the first value, kept when it is among the
// Top or Bottom N (not, with NotIn) or compares to Value by Op.
type SeriesWhere struct {
	Agg    string
	Top    int
	Bottom int
	NotIn  bool
	Op     string
	Value  float64
}

func (*Pivot) post() {}

// SearchTimeFields carries the removals and wildcard renames of search-time
// fields to the events result, where the `fields` JSON column is flattened
// into one column per key. Columns are the ones the query materialized; the
// ops only touch the others.
type SearchTimeFields struct {
	Columns []string
	Ops     []FieldOp
}

func (*SearchTimeFields) post() {}

// orderKey is one key of the pending order. A Hidden key names a helper
// column the SQL carries but the schema does not (mvexpand's position of
// a value in its array): it breaks ties while the column is there, and
// the final layer strips the column. A Raw key orders by the column as
// it is, the way the layer that produced it sorted it (stats by its
// groups), rather than numbers first as sort does.
type orderKey struct {
	Name   string
	Desc   bool
	Hidden bool
	Raw    bool
}

// Builder accumulates one ClickHouse query layer by layer.
type Builder struct {
	opts   Options
	sql    string
	n      int
	in     string // alias of the subquery the current layer reads from
	schema *Schema
	events bool // output is raw events rather than a results table
	order  []orderKey
	post   []Post

	earliest, latest time.Time

	// hidden lists the helper columns the current query carries that are
	// not in the schema; a layer that lists its columns drops them.
	hidden []string

	// inProcess names what moved the rest of the pipeline in-process,
	// such as "a timechart pivot", once a command could not be pushed.
	inProcess string

	// bound maps field names to SQL while compiling a lambda body, as
	// mvfilter does for the field it filters.
	bound map[string]string

	// The distributed forms (shards.go). shards says the query so far is
	// the shard-side one, run on every shard; gather makes the next layer
	// read the union of the shards' results and ends the shard side;
	// states are the aggregate states the shard-side layer being built
	// returns, which the initiator's layer merges.
	shards bool
	gather bool
	states []string

	// The summary forms (summary.go): splice is what the next gathering
	// layer reads instead of the shards' union; sumDone says the
	// summary's layer was built; sumErr why the search cannot use the
	// summary; sumStates and sumKeyNames what a build fills.
	splice      string
	sumDone     bool
	sumErr      error
	sumStates   []SummaryState
	sumKeyNames []string
}

// New returns a builder; call Base before Push.
func New(opts Options) *Builder {
	if opts.Database == "" {
		opts.Database = "logline"
	}
	if opts.Table == "" {
		opts.Table = "events"
	}
	return &Builder{opts: opts}
}

func (b *Builder) Schema() *Schema               { return b.schema }
func (b *Builder) Events() bool                  { return b.events }
func (b *Builder) Range() (time.Time, time.Time) { return b.earliest, b.latest }

// InProcess names what moved the rest of the pipeline in-process, or is
// empty while everything is pushed.
func (b *Builder) InProcess() string { return b.inProcess }

// stayInProcess records that cmd and everything after it run in-process
// because of what, and returns the error Push reports for it.
func (b *Builder) stayInProcess(cmd spl.Command, what, reason string) error {
	b.inProcess = what
	b.in = ""
	return notPushable(cmd, reason)
}

// Post lists the steps the executor applies to the query result before any
// residual command.
func (b *Builder) Post() []Post {
	if b.events && b.schema.Dynamic && len(b.schema.ops) > 0 {
		return append(append([]Post(nil), b.post...), &SearchTimeFields{Columns: b.schema.Names(), Ops: b.schema.Ops()})
	}
	return b.post
}

// timeZone is the zone time snapping and formatting use in SQL.
func (b *Builder) timeZone() string { return b.location().String() }

func (b *Builder) location() *time.Location {
	if b.opts.TimeZone == nil {
		return time.UTC
	}
	return b.opts.TimeZone
}

func ts(t time.Time) string {
	return fmt.Sprintf("fromUnixTimestamp64Milli(%d, 'UTC')", t.UnixMilli())
}

// ref resolves a field name to a SQL expression in the current layer.
func (b *Builder) ref(name string) (expr string, kind Kind, ok bool) {
	prefix := ""
	if b.in != "" {
		prefix = b.in + "."
	}
	if f, ok := b.schema.Lookup(name); ok {
		return prefix + q(name), f.Kind, true
	}
	paths := b.schema.resolve(name)
	switch len(paths) {
	case 0:
		return "NULL", KString, false
	case 1:
		if arr, ok := arrayPath(prefix, paths[0]); ok {
			return arr, KArray, true
		}
		return prefix + "`fields`." + q(paths[0]), KDynamic, true
	}
	parts := make([]string, len(paths))
	for i, p := range paths {
		parts[i] = prefix + "`fields`." + q(p)
	}
	return "coalesce(" + strings.Join(parts, ", ") + ")", KDynamic, true
}

func strOf(expr string, kind Kind) string {
	switch kind {
	case KString:
		return expr
	case KBool:
		return "if(" + expr + ", 'true', 'false')"
	case KArray:
		return "arrayStringConcat(" + expr + ", ',')"
	case KTime:
		return "toString(toFloat64(toUnixTimestamp64Milli(" + expr + ")) / 1000)"
	}
	return "toString(" + expr + ")"
}

// strKeepNull is strOf for a value that becomes a string column of its own
// (table, fields, rename): a missing search-time field stays null there,
// where toString of a missing JSON path would give an empty string, so
// fillnull and isnull see it as missing, as in Splunk.
func strKeepNull(expr string, kind Kind) string {
	if kind == KDynamic {
		return "if(" + expr + " IS NULL, NULL, toString(" + expr + "))"
	}
	return strOf(expr, kind)
}

// strOrNull is strOf for an operand of an eval or where comparison, LIKE,
// like() or match(): null where the value is missing, so the comparison
// is null there as in-process (decision D386-3), where a missing
// search-time field would read as an empty string and a missing boolean
// as 'false'.
func strOrNull(expr string, kind Kind) string {
	if kind == KDynamic || kind == KBool {
		return "if(" + expr + " IS NULL, NULL, " + strOf(expr, kind) + ")"
	}
	return strOf(expr, kind)
}

func numOf(expr string, kind Kind) string {
	switch kind {
	case KNumber:
		return expr
	case KBool:
		return "toFloat64(" + expr + ")"
	case KTime:
		return "(toFloat64(toUnixTimestamp64Milli(" + expr + ")) / 1000)"
	case KDynamic:
		return "toFloat64OrNull(toString(" + expr + "))"
	case KArray:
		return "NULL"
	}
	return "toFloat64OrNull(" + expr + ")"
}

func boolOf(expr string, kind Kind) string {
	if kind == KBool {
		return expr
	}
	return "(" + numOf(expr, kind) + " != 0)"
}

// begin starts a new layer that reads from the current query.
func (b *Builder) begin() {
	b.in = fmt.Sprintf("t%d", b.n)
}

// wrap renders a layer around the current query.
func (b *Builder) wrap(selectList string, clauses ...string) string {
	var sb strings.Builder
	sb.WriteString("SELECT ")
	sb.WriteString(selectList)
	if b.gather && b.splice != "" {
		// A summary's states and the events' (summary.go).
		sb.WriteString("\nFROM (\n")
		sb.WriteString(indent(b.splice))
		sb.WriteString("\n) AS ")
		b.gather, b.shards, b.splice = false, false, ""
	} else if b.gather {
		// The union of what every shard returns for the query so far,
		// read from one replica of each (shards.go).
		if b.opts.Summary != nil && !b.sumDone {
			b.summaryFail("a command before the stats or timechart needs every row at once")
		}
		sb.WriteString("\nFROM cluster(")
		sb.WriteString(lit(b.opts.Cluster))
		sb.WriteString(", view(\n")
		sb.WriteString(indent(b.sql))
		sb.WriteString("\n)) AS ")
		b.gather, b.shards = false, false
	} else {
		sb.WriteString("\nFROM (\n")
		sb.WriteString(indent(b.sql))
		sb.WriteString("\n) AS ")
	}
	sb.WriteString(b.in)
	for _, c := range clauses {
		if c == "" {
			continue
		}
		sb.WriteString("\n")
		sb.WriteString(c)
	}
	return sb.String()
}

func (b *Builder) commit(sql string, schema *Schema) {
	b.sql = sql
	b.schema = schema
	b.n++
	b.in = ""
}

func indent(s string) string {
	return "    " + strings.ReplaceAll(s, "\n", "\n    ")
}

// orderSQL renders the current ordering against the current layer, dropping
// keys whose columns no longer exist. With no explicit sort, events are
// ordered newest first like Splunk. Strings sort numerically where they
// hold numbers, as Splunk's automatic sort does; `table` and `fields` turn
// search-time fields into strings, so this keeps a numeric sort numeric.
func (b *Builder) orderSQL() string {
	keys := b.order
	if keys == nil && b.events {
		keys = []orderKey{{Name: "_time", Desc: true}}
	}
	var parts []string
	for _, k := range keys {
		dir := " ASC"
		if k.Desc {
			dir = " DESC"
		}
		if k.Hidden {
			if b.hasHidden(k.Name) {
				parts = append(parts, b.column(k.Name)+dir)
			}
			continue
		}
		expr, kind, ok := b.ref(k.Name)
		if !ok {
			continue
		}
		if k.Raw {
			parts = append(parts, expr+dir)
			continue
		}
		if kind == KDynamic || kind == KString {
			parts = append(parts, numOf(expr, kind)+dir+" NULLS LAST", strOf(expr, kind)+dir)
			continue
		}
		parts = append(parts, expr+dir)
	}
	return strings.Join(parts, ", ")
}

// column refers to a column of the current layer by name.
func (b *Builder) column(name string) string {
	if b.in == "" {
		return q(name)
	}
	return b.in + "." + q(name)
}

func (b *Builder) hasHidden(name string) bool {
	for _, h := range b.hidden {
		if h == name {
			return true
		}
	}
	return false
}

// dropHidden is for a layer that lists its columns and starts a new
// order (stats, top, timechart, chart), leaving the helper columns behind.
func (b *Builder) dropHidden() { b.hidden = nil }

// keepHidden adds the helper columns to a layer that lists its columns
// but keeps the pending order (table, fields), so they still break ties.
func (b *Builder) keepHidden(sel []string) []string {
	for _, h := range b.hidden {
		sel = append(sel, b.column(h)+" AS "+q(h))
	}
	return sel
}

// hiddenExcept is the select list that passes every column but the
// helper ones.
func (b *Builder) hiddenExcept() string {
	if len(b.hidden) == 0 {
		return "*"
	}
	names := make([]string, len(b.hidden))
	for i, h := range b.hidden {
		names[i] = q(h)
	}
	return "* EXCEPT (" + strings.Join(names, ", ") + ")"
}

// Base compiles the leading search command.
func (b *Builder) Base(cmd *spl.SearchCmd) error {
	// The compiler recurses over the tree; one nested deeper than the
	// parser allows is refused before it walks it.
	if err := spl.CheckDepth(cmd); err != nil {
		return err
	}
	earliest, latest := b.opts.Earliest, b.opts.Latest
	if cmd.Earliest != "" {
		t, err := spl.ParseTimeIn(cmd.Earliest, b.opts.Now, b.location())
		if err != nil {
			return fmt.Errorf("earliest: %w", err)
		}
		earliest = t
	}
	if cmd.Latest != "" {
		t, err := spl.ParseTimeIn(cmd.Latest, b.opts.Now, b.location())
		if err != nil {
			return fmt.Errorf("latest: %w", err)
		}
		latest = t
	}
	if !latest.After(earliest) {
		return fmt.Errorf("latest (%s) must be after earliest (%s)", latest.Format(time.RFC3339), earliest.Format(time.RFC3339))
	}
	b.earliest, b.latest = earliest, latest
	if b.opts.Summary != nil {
		return b.baseEvents(cmd, b.summaryTimeConds())
	}
	return b.baseEvents(cmd, []string{
		"`_time` >= " + ts(earliest),
		"`_time` < " + ts(latest),
	})
}

// baseEvents starts the query from the events the search terms of cmd
// match, under the conditions conds (the time range) and the index
// access.
func (b *Builder) baseEvents(cmd *spl.SearchCmd, conds []string) error {
	b.schema = baseSchema()
	b.in = ""
	if c := IndexAccess(b.opts.Indexes); c != "" {
		conds = append(conds, c)
	}
	if cmd.Expr != nil {
		c, err := b.searchCond(cmd.Expr)
		if err != nil {
			return err
		}
		conds = append(conds, c)
	}
	if cmd.Expr == nil || !mentionsField(cmd.Expr, "index") {
		// As in Splunk, a search that names no index skips the platform's
		// own indexes (_internal, _audit); index=_* or index=_internal
		// reaches them.
		conds = append(conds, internalIndexExcluded)
	}
	if len(conds) == 0 {
		conds = []string{"1"} // a summary's build over every time and index
	}
	b.sql = fmt.Sprintf("SELECT `_time`, `_raw`, `host`, `source`, `sourcetype`, `index`, `_indextime`, `fields`\nFROM %s.%s\nWHERE %s",
		q(b.opts.Database), q(b.opts.Table), strings.Join(conds, "\n  AND "))
	b.events = true
	b.n = 1
	b.shards, b.gather, b.states = b.opts.Cluster != "" || b.opts.Summary != nil, false, nil
	return nil
}

// Push compiles one more command onto the query. It returns an error
// wrapping ErrNotPushable when the command must run in-process instead; the
// builder is unchanged in that case.
func (b *Builder) Push(cmd spl.Command) error {
	if b.schema == nil {
		return errors.New("Base must be called before Push")
	}
	if err := spl.CheckDepth(cmd); err != nil {
		return err
	}
	if b.inProcess != "" {
		return notPushable(cmd, "follows "+b.inProcess)
	}
	b.begin()
	switch c := cmd.(type) {
	case *spl.SearchCmd:
		return b.search(c)
	case *spl.WhereCmd:
		return b.where(c)
	case *spl.EvalCmd:
		return b.eval(c)
	case *spl.FieldsCmd:
		return b.fields(c)
	case *spl.RenameCmd:
		return b.rename(c)
	case *spl.TableCmd:
		return b.table(c)
	case *spl.StatsCmd:
		return b.stats(c)
	case *spl.SortCmd:
		return b.sort(c)
	case *spl.HeadCmd:
		return b.head(c)
	case *spl.DedupCmd:
		return b.dedup(c)
	case *spl.TopCmd:
		return b.top(c)
	case *spl.TimechartCmd:
		return b.timechart(c)
	case *spl.BinCmd:
		return b.bin(c)
	case *spl.RexCmd:
		return b.rex(c, "")
	case *GuardedRex:
		return b.rex(c.RexCmd, c.Sourcetype)
	case *GuardedEval:
		return b.guardedEval(c)
	case *spl.FillnullCmd:
		return b.fillnull(c)
	case *spl.ChartCmd:
		return b.chart(c)
	case *spl.SpathCmd:
		return b.spath(c)
	case *spl.FieldsummaryCmd:
		return b.fieldsummary(c)
	case *spl.MvexpandCmd:
		return b.mvexpand(c)
	case *spl.EventstatsCmd:
		return b.eventstats(c)
	case *spl.StreamstatsCmd:
		return b.streamstats(c)
	case *spl.LookupCmd:
		return b.lookup(c, c, "")
	case *GuardedLookup:
		return b.lookup(c, c.LookupCmd, c.Sourcetype)
	case *spl.IplocationCmd:
		return b.iplocation(c)
	case *spl.IocCmd:
		return b.ioc(c)
	case *spl.BaselineCmd:
		return b.baseline(c)
	case *spl.InputlookupCmd:
		if c.Append {
			return b.stayInProcess(cmd, "inputlookup append=true", "inputlookup append=true runs in the engine")
		}
		return errors.New("inputlookup is only allowed as the first command, or with append=true")
	case *spl.OutputlookupCmd:
		return errors.New("outputlookup is only allowed as the last command")
	case *spl.JoinCmd:
		return b.stayInProcess(cmd, "join", "join runs in the engine")
	case *spl.AppendCmd:
		return b.stayInProcess(cmd, "append", "append runs in the engine")
	case *spl.ReturnCmd:
		return b.stayInProcess(cmd, "return", "return runs in the engine")
	case *spl.FormatCmd:
		return b.stayInProcess(cmd, "format", "format runs in the engine")
	case *spl.AppendcolsCmd, *spl.AppendpipeCmd, *spl.UnionCmd, *spl.SelfjoinCmd, *spl.TransactionCmd:
		return b.stayInProcess(cmd, cmd.Name(), cmd.Name()+" runs in the engine")
	case *spl.MultisearchCmd:
		return errors.New("multisearch is only allowed as the first command")
	case *spl.GenericCmd:
		return fmt.Errorf("the %s command is not supported yet", c.Cmd)
	}
	if handled, err := b.pushEveryday(cmd); handled {
		return err
	}
	return fmt.Errorf("the %s command is not supported yet", cmd.Name())
}

// Finish returns the complete query. Events get Splunk's default newest-first
// order and an optional cap.
func (b *Builder) Finish(eventLimit int) string { return b.FinishWith(eventLimit, 0) }

// FinishWith is Finish with a cap on the rows of a results table too:
// resultLimit rows at most, 0 meaning none. A table keeps the order its
// last layer produced; only helper columns make it re-sort.
func (b *Builder) FinishWith(eventLimit, resultLimit int) string {
	if !b.shards && !b.events && len(b.hidden) == 0 && resultLimit <= 0 {
		return b.sql
	}
	b.begin()
	clauses := func() []string {
		var c []string
		if b.events || len(b.hidden) > 0 {
			if o := b.orderSQL(); o != "" {
				c = append(c, "ORDER BY "+o)
			}
		}
		switch {
		case b.events && eventLimit > 0:
			c = append(c, fmt.Sprintf("LIMIT %d", eventLimit))
		case !b.events && resultLimit > 0:
			c = append(c, fmt.Sprintf("LIMIT %d", resultLimit))
		}
		return c
	}
	defer func() { b.in = "" }()
	if b.shards {
		// Nothing gathered the shards yet: the order and the cap on each,
		// then on the union, so a shard sends at most what the whole
		// keeps; with neither, the union as it is.
		if len(clauses()) > 0 {
			return b.twice(b.hiddenExcept(), clauses)
		}
		b.gather = true
		return b.wrap(b.hiddenExcept())
	}
	cl := clauses()
	if len(cl) == 0 && len(b.hidden) == 0 {
		return b.sql
	}
	return b.wrap(b.hiddenExcept(), cl...)
}

// ---- search ---------------------------------------------------------------

func (b *Builder) search(cmd *spl.SearchCmd) error {
	if cmd.Earliest != "" || cmd.Latest != "" {
		return errors.New("earliest= and latest= are only allowed in the first search")
	}
	if cmd.Expr == nil {
		b.in = ""
		return nil
	}
	cond, err := b.searchCond(cmd.Expr)
	if err != nil {
		return err
	}
	b.commit(b.wrap("*", "WHERE "+cond), b.schema.clone())
	return nil
}

func (b *Builder) searchCond(e spl.SearchExpr) (string, error) {
	switch x := e.(type) {
	case *spl.AndExpr:
		return b.joinCond(x.Terms, " AND ")
	case *spl.OrExpr:
		if len(x.Terms) == 0 {
			return "0", nil // a subsearch that returned nothing matches nothing
		}
		return b.joinCond(x.Terms, " OR ")
	case *spl.NotExpr:
		inner, err := b.searchCond(x.X)
		if err != nil {
			return "", err
		}
		return "NOT " + inner, nil
	case *spl.TermExpr:
		return b.termCond(x)
	case *spl.CmpExpr:
		return b.cmpCond(x.Field, x.Op, x.Value, x.Quoted)
	case *spl.InExpr:
		expr, kind, ok := b.ref(x.Field)
		parts := make([]string, 0, len(x.Values))
		own := ok && !b.multi(kind) // the list's own presence, not each value's
		needed := kind != KDynamic
		for _, v := range x.Values {
			var c string
			var err error
			if own {
				c, err = b.cmpOn(x.Field, expr, kind, "=", v)
				needed = needed || emptyMatches(v)
			} else {
				c, err = b.cmpCond(x.Field, "=", v, false)
			}
			if err != nil {
				return "", err
			}
			parts = append(parts, c)
		}
		cond := "(" + strings.Join(parts, " OR ") + ")"
		if !own || !needed {
			return cond, nil
		}
		return b.present(x.Field, expr, cond), nil
	case *spl.SubsearchExpr:
		return "", errors.New("a subsearch must be resolved before the search is compiled")
	}
	return "", fmt.Errorf("unknown search expression %T", e)
}

func (b *Builder) joinCond(terms []spl.SearchExpr, sep string) (string, error) {
	parts := make([]string, 0, len(terms))
	for _, t := range terms {
		c, err := b.searchCond(t)
		if err != nil {
			return "", err
		}
		parts = append(parts, c)
	}
	return "(" + strings.Join(parts, sep) + ")", nil
}

func (b *Builder) termCond(t *spl.TermExpr) (string, error) {
	if !t.Quoted && t.Value == "*" {
		return "1", nil
	}
	rawExpr, kind, ok := b.ref("_raw")
	if !ok {
		return "", fmt.Errorf("the term %q needs _raw, which is no longer in the results", t.Value)
	}
	raw := strOf(rawExpr, kind)
	// The forms the events table's skip indexes serve (schema.Statements):
	// hasToken and LIKE over lower(_raw), the expression both indexes are
	// built on, with the term lower-cased too. A term with a byte beyond
	// ASCII keeps the functions that fold the whole of Unicode, which the
	// indexes do not serve.
	if hasWildcard(t.Value) {
		if isASCII(t.Value) {
			return "(lower(" + raw + ") LIKE " + likePattern(strings.ToLower("*"+t.Value+"*")) + ")", nil
		}
		return "(" + raw + " ILIKE " + likePattern("*"+t.Value+"*") + ")", nil
	}
	if !t.Quoted && isToken(t.Value) {
		return "hasToken(lower(" + raw + "), " + lit(strings.ToLower(t.Value)) + ")", nil
	}
	if isASCII(t.Value) {
		return "(lower(" + raw + ") LIKE " + substringPattern(strings.ToLower(t.Value)) + ")", nil
	}
	return "(positionCaseInsensitiveUTF8(" + raw + ", " + lit(t.Value) + ") > 0)", nil
}

func (b *Builder) cmpCond(field, op, value string, quoted bool) (string, error) {
	expr, kind, ok := b.ref(field)
	if !ok {
		return "0", nil
	}
	if b.multi(kind) {
		// A multivalue field matches when one of its values does; != when
		// it has values and none is equal.
		return anyValue(valuesOfMulti(expr, kind), op, "`__v`", func(op, v string) (string, error) {
			return b.cmpOn(field, v, KString, op, value)
		})
	}
	c, err := b.cmpOn(field, expr, kind, op, value)
	if err != nil {
		return "", err
	}
	if kind == KDynamic && op == "=" && !emptyMatches(value) {
		// A missing search-time field's text is empty, which the value
		// cannot equal: false without the field already, and never null,
		// so the common field=value keeps its form.
		return c, nil
	}
	return b.present(field, expr, c), nil
}

// emptyMatches says a search value equals empty text: "" or wildcards
// only.
func emptyMatches(value string) bool { return strings.Trim(value, "*") == "" }

// present limits a search comparison on a field to the rows that have the
// field (decision D386-1): an event without the field matches no
// comparison on it, = != < > and IN alike, and field=* means "has the
// field". A search-time field missing from an event is a null path, whose
// text would otherwise read as empty and pass != and =""; a column made
// by eval, rex or a lookup is null where the field is missing, and the
// condition stays false there rather than null, so NOT of it matches the
// event, as in-process (exec.cmpMatch). A field is there when it is not
// null, the presence stats BY and count(field) use too: a field present
// with an empty value is there. The events table's own columns are never
// null and are left as they are, so index= keeps its primary key form,
// as is a search-time field's = with a value empty text cannot equal
// (cmpCond). A multivalue field's comparisons (anyValue) need a value
// already.
func (b *Builder) present(field, expr, cond string) string {
	if b.schema.Always(field) {
		return cond
	}
	return "(" + expr + " IS NOT NULL AND " + cond + ")"
}

// cmpOn is a comparison of one value, the field's or one of a multivalue
// field's.
func (b *Builder) cmpOn(field, expr string, kind Kind, op, value string) (string, error) {
	switch op {
	case "=":
		return b.eqCond(field, expr, kind, value), nil
	case "!=":
		return "NOT " + b.eqCond(field, expr, kind, value), nil
	case "<", "<=", ">", ">=":
		if kind == KTime {
			return "", fmt.Errorf("comparing %s in search is not supported; use earliest= and latest=", field)
		}
		if finite(value) {
			return "(" + numOf(expr, kind) + " " + op + " " + numberSQL(value) + ")", nil
		}
		return "(" + strOf(expr, kind) + " " + op + " " + lit(value) + ")", nil
	}
	return "", fmt.Errorf("unknown comparison %s", op)
}

// internalIndexExcluded keeps the platform's own indexes out of a search
// that does not ask for them.
const internalIndexExcluded = "NOT startsWith(`index`, '_')"

// IndexAccess renders the condition that keeps a query to the index
// patterns an account may read: "" for a list that reaches every index
// (EveryIndex), and "0" for an empty list or no list at all. A pattern
// that does not start with an underscore never reaches the platform's
// own indexes, as auth.IndexAllowed matches them.
func IndexAccess(patterns []string) string {
	var exact, parts []string
	ordinary, internal := false, false
	for _, p := range patterns {
		p = strings.ToLower(p)
		switch {
		case p == "*":
			ordinary = true
		case p == "_*":
			internal = true
		case strings.Contains(p, "*"):
			like := "`index` LIKE " + likePattern(p)
			if strings.HasPrefix(p, "*") {
				like = "(" + like + " AND " + internalIndexExcluded + ")"
			}
			parts = append(parts, like)
		default:
			exact = append(exact, lit(p))
		}
	}
	if ordinary && internal {
		return ""
	}
	if ordinary {
		parts = append(parts, internalIndexExcluded)
	}
	if internal {
		parts = append(parts, "startsWith(`index`, '_')")
	}
	switch len(exact) {
	case 0:
	case 1:
		parts = append(parts, "`index` = "+exact[0])
	default:
		parts = append(parts, "`index` IN ("+strings.Join(exact, ", ")+")")
	}
	if len(parts) == 0 {
		return "0"
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// mentionsField reports whether a search expression constrains the field.
func mentionsField(e spl.SearchExpr, name string) bool {
	switch x := e.(type) {
	case *spl.AndExpr:
		for _, t := range x.Terms {
			if mentionsField(t, name) {
				return true
			}
		}
	case *spl.OrExpr:
		for _, t := range x.Terms {
			if mentionsField(t, name) {
				return true
			}
		}
	case *spl.NotExpr:
		return mentionsField(x.X, name)
	case *spl.CmpExpr:
		return strings.EqualFold(x.Field, name)
	case *spl.InExpr:
		return strings.EqualFold(x.Field, name)
	}
	return false
}

func (b *Builder) eqCond(field, expr string, kind Kind, value string) string {
	if field == "index" && value == "*" {
		// index=* means every ordinary index, not the platform's own.
		return "(" + internalIndexExcluded + ")"
	}
	if hasWildcard(value) {
		return "(" + strOf(expr, kind) + " ILIKE " + likePattern(value) + ")"
	}
	if kind == KTime {
		return "(" + numOf(expr, kind) + " = " + numOf(lit(value), KString) + ")"
	}
	if kind == KNumber {
		if finite(value) {
			return "(" + expr + " = " + numberSQL(value) + ")"
		}
		return "(toString(" + expr + ") = " + lit(value) + ")"
	}
	if field == "index" {
		// Index names are always lower case, and an exact match lets
		// ClickHouse use the primary key.
		return "(" + expr + " = " + lit(strings.ToLower(value)) + ")"
	}
	return "(lowerUTF8(" + strOf(expr, kind) + ") = " + lit(strings.ToLower(value)) + ")"
}

// ---- where / eval -----------------------------------------------------------

func (b *Builder) where(cmd *spl.WhereCmd) error {
	expr, kind, err := b.evalExpr(cmd.Expr)
	if err != nil {
		return err
	}
	b.commit(b.wrap("*", "WHERE "+boolOf(expr, kind)), b.schema.clone())
	return nil
}

func (b *Builder) eval(cmd *spl.EvalCmd) error {
	for i, a := range cmd.Assigns {
		if i > 0 {
			b.begin()
		}
		expr, kind, err := b.evalExpr(a.Expr)
		if err != nil {
			return err
		}
		if kind == KBool {
			expr, kind = "toUInt8("+expr+")", KNumber
		}
		sel := "*"
		if _, exists := b.schema.Lookup(a.Field); exists {
			sel = "* EXCEPT (" + q(a.Field) + ")"
		}
		schema := b.schema.clone()
		schema.set(a.Field, kind)
		b.commit(b.wrap(sel+", "+expr+" AS "+q(a.Field)), schema)
	}
	return nil
}

// ---- fields / rename / table ----------------------------------------------

func (b *Builder) fields(cmd *spl.FieldsCmd) error {
	schema := b.schema.clone()
	if cmd.Remove {
		var except []string
		seen := map[string]bool{}
		for _, pat := range cmd.Fields {
			for _, f := range b.schema.Fields {
				if globMatch(pat, f.Name) && !seen[f.Name] {
					seen[f.Name] = true
					except = append(except, q(f.Name))
				}
			}
			schema.remove(pat)
		}
		if len(except) == 0 {
			b.in = ""
			b.schema = schema
			return nil
		}
		b.commit(b.wrap("* EXCEPT ("+strings.Join(except, ", ")+")"), schema)
		return nil
	}
	out := &Schema{Multi: b.schema.Multi}
	mv := &multiValues{b: b}
	var sel []string
	keep := func(f Field) {
		if _, dup := out.Lookup(f.Name); dup {
			return
		}
		expr, _, _ := b.ref(f.Name)
		sel = append(sel, expr+" AS "+q(f.Name))
		out.Fields = append(out.Fields, f)
	}
	for _, f := range b.schema.Fields {
		if strings.HasPrefix(f.Name, "_") {
			keep(f) // internal fields survive `fields +`, as in Splunk
		}
	}
	for _, pat := range cmd.Fields {
		matched := false
		for _, f := range b.schema.Fields {
			if globMatch(pat, f.Name) {
				keep(f)
				matched = true
			}
		}
		if matched {
			continue
		}
		if hasWildcard(pat) {
			if err := b.selectPaths(pat, out, &sel, mv); err != nil {
				return err
			}
			continue
		}
		if expr, kind, ok := b.ref(pat); ok && (kind == KDynamic || kind == KArray) {
			if _, dup := out.Lookup(pat); !dup {
				// a{}.b (arrayPath) is KArray and kept as it is.
				expr, outKind := mv.keep(expr, kind)
				sel = append(sel, expr+" AS "+q(pat))
				out.Fields = append(out.Fields, Field{Name: pat, Kind: outKind})
			}
		}
	}
	if len(sel) == 0 {
		return errors.New("fields would remove every column")
	}
	b.commit(mv.prefix()+b.wrap(strings.Join(b.keepHidden(sel), ", ")), out)
	return nil
}

// rename compiles one layer per pair, so `rename a AS b, b AS c` applies
// in order like successive eval assignments.
func (b *Builder) rename(cmd *spl.RenameCmd) error {
	for i, p := range cmd.Pairs {
		if i > 0 {
			b.begin()
		}
		var err error
		if hasWildcard(p.From) {
			err = b.renameWildcard(p)
		} else {
			err = b.renameField(p)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *Builder) renameField(p spl.RenamePair) error {
	expr, kind, ok := b.ref(p.From)
	if !ok || p.From == p.To {
		b.in = "" // renaming a field that does not exist is a no-op
		return nil
	}
	var except []string
	if _, exists := b.schema.Lookup(p.From); exists {
		except = append(except, q(p.From))
	}
	if _, exists := b.schema.Lookup(p.To); exists {
		except = append(except, q(p.To))
	}
	expr, kind = b.keepValue(expr, kind, "")
	schema := b.schema.clone()
	schema.remove(p.From)
	schema.drop(p.To)
	schema.set(p.To, kind)
	b.renameOrder(p.From, p.To)
	b.commitRename(except, []string{expr + " AS " + q(p.To)}, schema)
	return nil
}

// renameWildcard renames every materialized column matching the pattern in
// SQL, and records the rename for search-time fields, whose names are only
// known per event: later references resolve through it and an events
// result applies it to the flattened JSON keys.
func (b *Builder) renameWildcard(p spl.RenamePair) error {
	type move struct {
		from, to, expr string
		kind           Kind
	}
	var moves []move
	target := map[string]int{}
	for _, f := range b.schema.Fields {
		to, ok := spl.WildcardRename(p.From, p.To, f.Name)
		if !ok || to == f.Name {
			continue
		}
		if to == "" {
			return fmt.Errorf("rename %s AS %s would give %s an empty name", p.From, p.To, f.Name)
		}
		expr, kind, _ := b.ref(f.Name)
		m := move{f.Name, to, expr, kind}
		if i, dup := target[to]; dup {
			moves[i] = m // two columns land on one name: the later one wins
			continue
		}
		target[to] = len(moves)
		moves = append(moves, m)
	}
	schema := b.schema.clone()
	schema.renameDynamic(p.From, p.To)
	if len(moves) == 0 {
		b.in = ""
		b.schema = schema
		b.renameOrder(p.From, p.To)
		return nil
	}
	var except, sel []string
	excepted := map[string]bool{}
	exclude := func(name string) {
		if _, exists := b.schema.Lookup(name); exists && !excepted[name] {
			excepted[name] = true
			except = append(except, q(name))
		}
	}
	for _, m := range moves {
		exclude(m.from)
		schema.drop(m.from)
	}
	for _, m := range moves {
		exclude(m.to)
		schema.drop(m.to)
	}
	for _, m := range moves {
		sel = append(sel, m.expr+" AS "+q(m.to))
		schema.set(m.to, m.kind)
	}
	b.renameOrder(p.From, p.To)
	b.commitRename(except, sel, schema)
	return nil
}

// renameOrder keeps a pending sort order pointing at renamed fields.
func (b *Builder) renameOrder(from, to string) {
	for i := range b.order {
		if name, ok := spl.WildcardRename(from, to, b.order[i].Name); ok && name != "" {
			b.order[i].Name = name
		}
	}
}

func (b *Builder) commitRename(except, sel []string, schema *Schema) {
	list := "*"
	if len(except) > 0 {
		list = "* EXCEPT (" + strings.Join(except, ", ") + ")"
	}
	b.commit(b.wrap(list+", "+strings.Join(sel, ", ")), schema)
}

func (b *Builder) table(cmd *spl.TableCmd) error {
	out := &Schema{Multi: b.schema.Multi}
	mv := &multiValues{b: b}
	var sel []string
	for _, pat := range cmd.Fields {
		matched := false
		for _, f := range b.schema.Fields {
			if globMatch(pat, f.Name) {
				if _, dup := out.Lookup(f.Name); dup {
					continue
				}
				expr, _, _ := b.ref(f.Name)
				sel = append(sel, expr+" AS "+q(f.Name))
				out.Fields = append(out.Fields, f)
				matched = true
			}
		}
		if matched {
			continue
		}
		if hasWildcard(pat) {
			if err := b.selectPaths(pat, out, &sel, mv); err != nil {
				return err
			}
			continue
		}
		if _, dup := out.Lookup(pat); dup {
			continue
		}
		expr, kind, ok := b.ref(pat)
		switch {
		case ok && kind == KDynamic:
			expr, kind = mv.keep(expr, kind)
			sel = append(sel, expr+" AS "+q(pat))
			out.Fields = append(out.Fields, Field{Name: pat, Kind: kind})
		case ok && kind == KArray:
			// a{}.b: the values in a search-time array (arrayPath)
			sel = append(sel, expr+" AS "+q(pat))
			out.Fields = append(out.Fields, Field{Name: pat, Kind: KArray})
		default:
			sel = append(sel, "NULL AS "+q(pat))
			out.Fields = append(out.Fields, Field{Name: pat, Kind: KString})
		}
	}
	b.commit(mv.prefix()+b.wrap(strings.Join(b.keepHidden(sel), ", ")), out)
	return nil
}

// selectPaths adds to a table or fields layer the search-time fields a
// wildcard names when no column the compiler knows matches it: the paths
// inside the `fields` JSON column, which are only known from the events
// themselves, read once by a probe over the query so far (Options.Paths).
// A path a `fields -` hid or a rename moved away resolves to nothing and
// is left out; the name a wildcard rename gave a search-time field is not
// found, since the probe sees the paths as the events hold them.
func (b *Builder) selectPaths(pat string, out *Schema, sel *[]string, mv *multiValues) error {
	paths, err := b.wildcardPaths(pat)
	if err != nil {
		return err
	}
	for _, p := range paths {
		if _, dup := out.Lookup(p); dup {
			continue
		}
		expr, kind, _ := b.ref(p)
		expr, kind = mv.keep(expr, kind)
		*sel = append(*sel, expr+" AS "+q(p))
		out.Fields = append(out.Fields, Field{Name: p, Kind: kind})
	}
	return nil
}

// wildcardPaths lists the search-time field paths matching an SPL
// wildcard among the events of the query so far, sorted, at most
// maxWildcardPaths of them: nothing while the `fields` column is no
// longer carried, or without Options.Paths. On the shard side of a
// cluster query the probe reads the union of the shards, as the next
// layer that needs every row would.
func (b *Builder) wildcardPaths(pat string) ([]string, error) {
	if !b.schema.Dynamic || b.opts.Paths == nil {
		return nil, nil
	}
	var sb strings.Builder
	sb.WriteString("SELECT DISTINCT `path`\nFROM (\n    SELECT arrayJoin(JSONAllPaths(p.`fields`)) AS `path`\n    FROM ")
	if b.shards {
		sb.WriteString("cluster(" + lit(b.opts.Cluster) + ", view(\n" + indent(indent(b.sql)) + "\n    )) AS p")
	} else {
		sb.WriteString("(\n" + indent(indent(b.sql)) + "\n    ) AS p")
	}
	sb.WriteString("\n) AS paths\nWHERE `path` LIKE " + likePattern(pat) + "\nORDER BY `path`\nLIMIT " + strconv.Itoa(maxWildcardPaths))
	found, err := b.opts.Paths(sb.String(), pat)
	if err != nil {
		return nil, fmt.Errorf("the fields %s names: %w", pat, err)
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range found {
		if seen[p] || !globMatch(pat, p) {
			continue
		}
		if _, kind, ok := b.ref(p); !ok || kind != KDynamic {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) == maxWildcardPaths {
			break
		}
	}
	sort.Strings(out)
	return out, nil
}

// ---- sort / head / dedup -------------------------------------------------------

// sort orders by its keys and then by the order the results already had,
// so ties keep the order the rows came in, as Splunk's stable sort does;
// ClickHouse keeps no subquery order through an outer ORDER BY.
func (b *Builder) sort(cmd *spl.SortCmd) error {
	b.order = b.sortByOrder(cmd.Keys)
	limit := cmd.Limit
	if limit < 0 {
		limit = 10000 // Splunk's default sort limit
	}
	clauses := func() []string {
		var c []string
		if o := b.orderSQL(); o != "" {
			c = append(c, "ORDER BY "+o)
		}
		if limit > 0 {
			c = append(c, fmt.Sprintf("LIMIT %d", limit))
		}
		return c
	}
	if limit > 0 {
		b.commit(b.twice("*", clauses), b.schema.clone())
		return nil
	}
	// Without a limit every row is kept, so sorting on each shard would
	// buy nothing: the union is sorted once.
	b.gatherFirst()
	b.commit(b.wrap("*", clauses()...), b.schema.clone())
	return nil
}

func (b *Builder) head(cmd *spl.HeadCmd) error {
	if cmd.Expr != nil {
		return b.headWhile(cmd)
	}
	clauses := func() []string {
		var c []string
		if o := b.orderSQL(); o != "" {
			c = append(c, "ORDER BY "+o)
		}
		return append(c, fmt.Sprintf("LIMIT %d", cmd.N))
	}
	b.commit(b.twice("*", clauses), b.schema.clone())
	return nil
}

// headWhile compiles `head (expr)`: a running count of the rows where the
// expression is false (or null, unless null=true), in result order, keeps
// the rows before the first such row, and that row too with keeplast=true.
// The position comes from the same window, so ties in the sort order break
// the same way for the count and for the output order. Without an explicit
// order the window reads the rows in the order the previous layer produced
// them, which is what the other commands rely on too.
func (b *Builder) headWhile(cmd *spl.HeadCmd) error {
	b.gatherFirst()
	cond, kind, err := b.evalExpr(cmd.Expr)
	if err != nil {
		return fmt.Errorf("head: %w", err)
	}
	nullAs := "0"
	if cmd.Null {
		nullAs = "1"
	}
	stop := "toUInt8(not(ifNull(" + boolOf(cond, kind) + ", " + nullAs + ")))"
	over := "ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW"
	if o := b.orderSQL(); o != "" {
		over = "ORDER BY " + o + " " + over
	}
	b.commit(b.wrap("*, "+stop+" AS `__head_stop`, sum("+stop+") OVER ("+over+") AS `__head_stops`, row_number() OVER ("+over+") AS `__head_pos`"), b.schema.clone())
	b.begin()
	keep := b.in + ".`__head_stops` = 0"
	if cmd.KeepLast {
		keep = "(" + keep + " OR (" + b.in + ".`__head_stops` = 1 AND " + b.in + ".`__head_stop` = 1))"
	}
	clauses := []string{"WHERE " + keep, "ORDER BY " + b.in + ".`__head_pos` ASC"}
	if cmd.N >= 0 {
		clauses = append(clauses, fmt.Sprintf("LIMIT %d", cmd.N))
	}
	b.commit(b.wrap("* EXCEPT (`__head_stop`, `__head_stops`, `__head_pos`)", clauses...), b.schema.clone())
	return nil
}

func (b *Builder) dedup(cmd *spl.DedupCmd) error {
	for _, f := range cmd.Fields {
		if _, _, ok := b.ref(f); !ok && !cmd.KeepEmpty && !cmd.KeepEvents {
			// Splunk drops every event when a dedup field never exists.
			b.commit(b.wrap("*", "WHERE 0"), b.schema.clone())
			return nil
		}
	}
	if len(cmd.SortBy) > 0 {
		b.order = b.sortByOrder(cmd.SortBy)
	}
	if cmd.KeepEvents || cmd.KeepEmpty || cmd.Consecutive {
		return b.dedupWindow(cmd)
	}
	clauses := func() []string {
		var notNull, by []string
		for _, f := range cmd.Fields {
			expr, kind, _ := b.ref(f)
			notNull = append(notNull, expr+" IS NOT NULL")
			if kind == KDynamic {
				expr = strOf(expr, kind)
			}
			by = append(by, expr)
		}
		c := []string{"WHERE " + strings.Join(notNull, " AND ")}
		if o := b.orderSQL(); o != "" {
			c = append(c, "ORDER BY "+o)
		}
		return append(c, fmt.Sprintf("LIMIT %d BY %s", cmd.Count, strings.Join(by, ", ")))
	}
	b.commit(b.twice("*", clauses), b.schema.clone())
	return nil
}

// sortByOrder is the order for sort and dedup's sortby clause: its keys first, then
// the order the results already had, so ties keep that order as Splunk's
// stable sort does (newest first for events).
func (b *Builder) sortByOrder(sortBy []spl.SortKey) []orderKey {
	prev := b.order
	if prev == nil && b.events {
		prev = []orderKey{{Name: "_time", Desc: true}}
	}
	var keys []orderKey
	seen := map[string]bool{}
	for _, k := range sortBy {
		if _, _, ok := b.ref(k.Field); !ok || seen[k.Field] {
			continue
		}
		seen[k.Field] = true
		keys = append(keys, orderKey{Name: k.Field, Desc: k.Desc})
	}
	for _, k := range prev {
		if !seen[k.Name] {
			seen[k.Name] = true
			keys = append(keys, k)
		}
	}
	return keys
}

// ---- top / rare -----------------------------------------------------------------

func (b *Builder) top(cmd *spl.TopCmd) error {
	b.dropHidden()
	out := &Schema{}
	var sel, group, notNull, byNames []string
	add := func(name string) error {
		expr, kind, ok := b.ref(name)
		if !ok {
			return fmt.Errorf("%s: field %s does not exist", cmd.Name(), name)
		}
		notNull = append(notNull, expr+" IS NOT NULL")
		if kind == KDynamic {
			expr, kind = strOf(expr, kind), KString
		}
		sel = append(sel, expr+" AS "+q(name))
		group = append(group, q(name))
		out.Fields = append(out.Fields, Field{Name: name, Kind: kind})
		return nil
	}
	for _, f := range cmd.By {
		if err := add(f); err != nil {
			return err
		}
		byNames = append(byNames, q(f))
	}
	for _, f := range cmd.Fields {
		if err := add(f); err != nil {
			return err
		}
	}
	partition := ""
	if len(byNames) > 0 {
		partition = "PARTITION BY " + strings.Join(byNames, ", ")
	}
	cnt := b.shardAgg("count()")
	aggs := []string{cnt + " AS " + q(cmd.CountField)}
	out.Fields = append(out.Fields, Field{Name: cmd.CountField, Kind: KNumber})
	if cmd.ShowPerc {
		aggs = append(aggs, cnt+" * 100 / sum("+cnt+") OVER ("+partition+") AS "+q(cmd.PercentField))
		out.Fields = append(out.Fields, Field{Name: cmd.PercentField, Kind: KNumber})
	}
	dir := "DESC"
	if cmd.Rare {
		dir = "ASC"
	}
	where := "WHERE " + strings.Join(notNull, " AND ")
	var sql string
	if cmd.UseOther && cmd.Limit > 0 {
		var err error
		if sql, out, err = b.topOther(cmd, sel, group, aggs, where, cnt, out, byNames, dir); err != nil {
			return err
		}
	} else {
		orderParts := append(append([]string{}, byNames...), q(cmd.CountField)+" "+dir)
		orderParts = append(orderParts, group[len(byNames):]...)
		rest := []string{"ORDER BY " + strings.Join(orderParts, ", ")}
		switch {
		case cmd.Limit == 0:
			// limit=0 keeps every value, as in Splunk.
		case len(byNames) > 0:
			rest = append(rest, fmt.Sprintf("LIMIT %d BY %s", cmd.Limit, strings.Join(byNames, ", ")))
		default:
			rest = append(rest, fmt.Sprintf("LIMIT %d", cmd.Limit))
		}
		// A count by the fields: from a summary's counts when the search
		// reads one (summary.go).
		var err error
		if sql, err = b.summaryLayer(cmd.Name(), sel, group, summaryColumns(group), aggs, where, rest...); err != nil {
			return err
		}
	}
	if !cmd.ShowCount {
		// ClickHouse needs the count for ordering; strip it in an outer layer.
		b.commit(sql, out)
		b.begin()
		out = out.clone()
		out.remove(cmd.CountField)
		sql = b.wrap("* EXCEPT (" + q(cmd.CountField) + ")")
	}
	b.commit(sql, out)
	b.events = false
	b.order = nil
	return nil
}

// topOther compiles top/rare with useother=true. The values are ranked
// within each group, everything past the limit is folded into one row
// whose fields read otherstr and whose count and percent are the sums of
// the folded rows, and that row sorts last in its group. It returns the
// last layer's SQL uncommitted, like the plain path. keys, group, aggs,
// where and cnt are the count layer's parts as top built them (cnt the
// count's SQL, which on shards is the merge of the shards' counts).
func (b *Builder) topOther(cmd *spl.TopCmd, keys, group, aggs []string, where, cnt string, out *Schema, byNames []string, dir string) (string, *Schema, error) {
	fields := group[len(byNames):]
	partition := ""
	if len(byNames) > 0 {
		partition = "PARTITION BY " + strings.Join(byNames, ", ") + " "
	}
	rank := "row_number() OVER (" + partition + "ORDER BY " + cnt + " " + dir + ", " + strings.Join(fields, ", ") + ") AS `__top_rank`"
	counts, err := b.summaryLayer(cmd.Name(), keys, group, summaryColumns(group), append(append([]string{}, aggs...), rank), where)
	if err != nil {
		return "", nil, err
	}
	b.commit(counts, out)

	b.begin()
	in := b.in + "."
	folded := &Schema{}
	var sel2, group2 []string
	for _, f := range cmd.By {
		fd, _ := out.Lookup(f)
		sel2 = append(sel2, in+q(f)+" AS "+q(f))
		group2 = append(group2, q(f))
		folded.Fields = append(folded.Fields, fd)
	}
	for _, f := range cmd.Fields {
		fd, _ := out.Lookup(f)
		sel2 = append(sel2, fmt.Sprintf("if(%s`__top_rank` <= %d, %s, %s) AS %s", in, cmd.Limit, strOf(in+q(f), fd.Kind), lit(cmd.OtherStr), q(f)))
		group2 = append(group2, q(f))
		folded.Fields = append(folded.Fields, Field{Name: f, Kind: KString})
	}
	sel2 = append(sel2, "sum("+in+q(cmd.CountField)+") AS "+q(cmd.CountField))
	folded.Fields = append(folded.Fields, Field{Name: cmd.CountField, Kind: KNumber})
	if cmd.ShowPerc {
		sel2 = append(sel2, "sum("+in+q(cmd.PercentField)+") AS "+q(cmd.PercentField))
		folded.Fields = append(folded.Fields, Field{Name: cmd.PercentField, Kind: KNumber})
	}
	sel2 = append(sel2, "min("+in+"`__top_rank`) AS `__top_rank`")
	b.commit(b.wrap(strings.Join(sel2, ", "), "GROUP BY "+strings.Join(group2, ", ")), folded)

	b.begin()
	var order []string
	for _, f := range cmd.By {
		order = append(order, b.in+"."+q(f))
	}
	order = append(order, b.in+".`__top_rank`")
	return b.wrap("* EXCEPT (`__top_rank`)", "ORDER BY "+strings.Join(order, ", ")), folded, nil
}

// ---- timechart / bin --------------------------------------------------------------

var spanRe = regexp.MustCompile(`^(\d+)?\s*([a-zA-Z]+)$`)

type span struct {
	N    int
	Unit string // ClickHouse interval unit
	Dur  time.Duration
}

func (s span) interval() string { return fmt.Sprintf("INTERVAL %d %s", s.N, s.Unit) }

func parseSpan(s string) (span, error) {
	m := spanRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return span{}, fmt.Errorf("bad span %q", s)
	}
	n := 1
	if m[1] != "" {
		n, _ = strconv.Atoi(m[1]) // cannot fail: spanRe matched a run of digits
		if n <= 0 {
			return span{}, fmt.Errorf("bad span %q", s)
		}
	}
	switch strings.ToLower(m[2]) {
	case "s", "sec", "secs", "second", "seconds":
		return span{n, "SECOND", time.Duration(n) * time.Second}, nil
	case "m", "min", "mins", "minute", "minutes":
		return span{n, "MINUTE", time.Duration(n) * time.Minute}, nil
	case "h", "hr", "hrs", "hour", "hours":
		return span{n, "HOUR", time.Duration(n) * time.Hour}, nil
	case "d", "day", "days":
		return span{n, "DAY", time.Duration(n) * 24 * time.Hour}, nil
	case "w", "week", "weeks":
		return span{n, "WEEK", time.Duration(n) * 7 * 24 * time.Hour}, nil
	case "mon", "month", "months":
		return span{n, "MONTH", 0}, nil
	case "q", "qtr", "quarter", "quarters":
		return span{n, "QUARTER", 0}, nil
	case "y", "yr", "year", "years":
		return span{n, "YEAR", 0}, nil
	}
	return span{}, fmt.Errorf("unknown span unit %q", m[2])
}

// autoSpan picks a bucket size giving roughly a hundred buckets, the way
// Splunk's timechart does without span=.
func autoSpan(rng time.Duration) span {
	candidates := autoSpans()
	for _, c := range candidates {
		if rng/c.Dur <= 100 {
			return c
		}
	}
	return candidates[len(candidates)-1]
}

// autoSpans are the spans autoSpan picks from, shortest first.
func autoSpans() []span {
	return []span{
		{1, "SECOND", time.Second}, {5, "SECOND", 5 * time.Second}, {10, "SECOND", 10 * time.Second}, {30, "SECOND", 30 * time.Second},
		{1, "MINUTE", time.Minute}, {5, "MINUTE", 5 * time.Minute}, {10, "MINUTE", 10 * time.Minute}, {30, "MINUTE", 30 * time.Minute},
		{1, "HOUR", time.Hour}, {4, "HOUR", 4 * time.Hour}, {12, "HOUR", 12 * time.Hour},
		{1, "DAY", 24 * time.Hour}, {7, "DAY", 7 * 24 * time.Hour}, {30, "DAY", 30 * 24 * time.Hour},
	}
}

// bucket is the start of the span-sized interval expr falls in. A span
// of a day or longer starts at the search's midnight, and its column is
// in that zone so WITH FILL steps by the zone's days; shorter spans count
// from the epoch in UTC whatever the zone.
func (b *Builder) bucket(expr string, sp span) string {
	tz := "UTC"
	if sp.zoned() {
		tz = b.timeZone()
	}
	return fmt.Sprintf("toDateTime64(toStartOfInterval(%s, %s, %s), 3, %s)", expr, sp.interval(), lit(tz), lit(tz))
}

// zoned reports whether a span's buckets follow the search's zone: a day
// or longer.
func (s span) zoned() bool {
	switch s.Unit {
	case "DAY", "WEEK", "MONTH", "QUARTER", "YEAR":
		return true
	}
	return false
}

func (b *Builder) timechart(cmd *spl.TimechartCmd) error {
	timeExpr, kind, ok := b.ref("_time")
	if !ok || kind != KTime {
		return errors.New("timechart needs the _time field")
	}
	var sp span
	if cmd.Span == "" || strings.EqualFold(cmd.Span, "auto") {
		sp = autoSpan(b.latest.Sub(b.earliest))
	} else {
		var err error
		if sp, err = parseSpan(cmd.Span); err != nil {
			return fmt.Errorf("timechart: %w", err)
		}
	}
	summary := b.opts.Summary != nil && !b.sumDone
	build := summary && b.opts.Summary.Build
	if build {
		// A summary keeps the buckets of its own span.
		var err error
		if sp, err = b.summarySpan(); err != nil {
			return err
		}
	}
	b.dropHidden()
	out := &Schema{Fields: []Field{{"_time", KTime}}}
	sel := []string{b.bucket(timeExpr, sp) + " AS `_time`"}
	group := []string{"`_time`"}
	var where []string
	if cmd.By != "" {
		// Events without the BY field count under nullstr with
		// usenull=true (Splunk's default), and are left out otherwise.
		expr, kind, ok := b.ref(cmd.By)
		switch {
		case !ok && cmd.UseNull:
			expr, kind = lit(cmd.NullStr), KString
		case !ok:
			return fmt.Errorf("timechart: field %s does not exist", cmd.By)
		case cmd.UseNull:
			expr, kind = "if("+expr+" IS NULL, "+lit(cmd.NullStr)+", "+strOf(expr, kind)+")", KString
		default:
			where = append(where, expr+" IS NOT NULL")
			if kind == KDynamic {
				expr, kind = strOf(expr, kind), KString
			}
		}
		sel = append(sel, expr+" AS "+q(cmd.By))
		group = append(group, q(cmd.By))
		out.Fields = append(out.Fields, Field{Name: cmd.By, Kind: kind})
	}
	var values, aggs []string
	for _, a := range cmd.Aggs {
		expr, kind, name, err := b.agg(a)
		if err != nil {
			return fmt.Errorf("timechart: %w", err)
		}
		aggs = append(aggs, expr+" AS "+q(name))
		out.Fields = append(out.Fields, Field{Name: name, Kind: kind})
		values = append(values, name)
	}
	cond := ""
	if len(where) > 0 {
		cond = "WHERE " + strings.Join(where, " AND ")
	}
	if build {
		b.commit(b.summaryAggregate(sel, group, nil, aggs, cond), out)
		b.events = false
		b.order = nil
		return nil
	}
	var order string
	// cont=true (the default) fills the buckets no event fell in: in SQL
	// without a split, in the pivot with one. cont=false leaves them out.
	// A fill is bounded first: one bucket a second over years is billions.
	if cmd.Cont {
		n := spl.TimechartBuckets(b.earliest, b.latest, sp.N, sp.Unit, sp.Dur)
		if err := spl.CheckBuckets(n, 1, b.opts.MaxBuckets); err != nil {
			return err
		}
	}
	switch {
	case cmd.By == "" && cmd.Cont:
		order = fmt.Sprintf("ORDER BY `_time` WITH FILL FROM %s TO %s STEP %s",
			b.bucket(ts(b.earliest), sp), ts(b.latest), sp.interval())
	case cmd.By == "":
		order = "ORDER BY `_time`"
	default:
		order = "ORDER BY " + strings.Join(group, ", ")
		b.inProcess = "a timechart pivot"
		pivot := &Pivot{RowField: "_time", SeriesField: cmd.By, Values: values, Zero: spl.CountingNames(cmd.Aggs),
			Limit: cmd.Limit, Bottom: cmd.Bottom, UseOther: cmd.UseOther, OtherStr: cmd.OtherStr}
		if cmd.Cont {
			pivot.Start, pivot.End, pivot.Step = b.earliest, b.latest, sp.Dur
			pivot.FillN, pivot.FillUnit, pivot.Loc = sp.N, sp.Unit, b.opts.TimeZone
			pivot.MaxBuckets = b.opts.MaxBuckets
		}
		b.post = append(b.post, pivot)
	}
	if summary {
		// The summary's buckets regrouped into the search's own.
		sumKeys := []string{b.bucket(summaryAlias+".`_time`", sp) + " AS `_time`"}
		if cmd.By != "" {
			sumKeys = append(sumKeys, summaryAlias+"."+q(cmd.By)+" AS "+q(cmd.By))
		}
		b.commit(b.summaryAggregate(sel, group, sumKeys, aggs, cond, order), out)
	} else {
		b.commit(b.aggregate(sel, group, aggs, cond, order), out)
	}
	b.events = false
	b.order = nil
	return nil
}

func (b *Builder) bin(cmd *spl.BinCmd) error {
	expr, kind, ok := b.ref(cmd.Field)
	if !ok {
		return fmt.Errorf("bin: field %s does not exist", cmd.Field)
	}
	target := cmd.Field
	if cmd.As != "" {
		target = cmd.As
	}
	var binned string
	var outKind Kind
	if _, err := strconv.ParseFloat(cmd.Span, 64); err == nil && kind != KTime {
		if !finite(cmd.Span) {
			return fmt.Errorf("bin: span %q is not a finite number", cmd.Span)
		}
		binned = fmt.Sprintf("floor(%s / %s) * %s", numOf(expr, kind), numberSQL(cmd.Span), numberSQL(cmd.Span))
		outKind = KNumber
	} else {
		sp, err := parseSpan(cmd.Span)
		if err != nil {
			return fmt.Errorf("bin: %w", err)
		}
		if kind != KTime {
			return fmt.Errorf("bin: a time span needs a time field, and %s is %s", cmd.Field, kind)
		}
		binned = b.bucket(expr, sp)
		outKind = KTime
	}
	sel := "*"
	if _, exists := b.schema.Lookup(target); exists {
		sel = "* EXCEPT (" + q(target) + ")"
	}
	schema := b.schema.clone()
	schema.set(target, outKind)
	b.commit(b.wrap(sel+", "+binned+" AS "+q(target)), schema)
	return nil
}

// ---- rex ---------------------------------------------------------------------------

var namedGroup = regexp.MustCompile(`\(\?<([A-Za-z_][A-Za-z0-9_]*)>`)

// GuardedRex is a rex the planner adds for a sourcetype's search-time
// extraction (plan.SearchTimeDef): it runs on the rows of that sourcetype
// only, and where it does not match a field keeps the value it had (from
// index time, or from another sourcetype's extraction), where a rex the
// user wrote replaces it. It is not SPL syntax.
type GuardedRex struct {
	*spl.RexCmd
	Sourcetype string
}

// GuardedEval is an eval the planner adds for a sourcetype's search-time
// alias or calculated field (plan.SearchTimeDef): the expression's value
// on the rows of that sourcetype, and on the rest what the field held,
// missing where it was missing, so one name merges across sourcetypes.
// The column is a string, as a search-time field is. Not SPL syntax.
type GuardedEval struct {
	Assign     spl.Assign
	Sourcetype string
}

func (*GuardedEval) Name() string { return "eval" }

func (b *Builder) guardedEval(cmd *GuardedEval) error {
	expr, kind, err := b.evalExpr(cmd.Assign.Expr)
	if err != nil {
		return err
	}
	field := cmd.Assign.Field
	miss, sel := "NULL", "*"
	if f, exists := b.schema.Lookup(field); exists {
		miss, sel = strKeepNull(b.column(field), f.Kind), "* EXCEPT ("+q(field)+")"
	} else if prev, pkind, ok := b.ref(field); ok {
		miss = strKeepNull(prev, pkind)
	}
	schema := b.schema.clone()
	schema.set(field, KString)
	value := "if(" + b.column("sourcetype") + " = " + lit(cmd.Sourcetype) + ", " + strOf(expr, kind) + ", " + miss + ")"
	b.commit(b.wrap(sel+", "+value+" AS "+q(field)), schema)
	return nil
}

func (b *Builder) rex(cmd *spl.RexCmd, only string) error {
	if cmd.Sed != nil {
		return b.rexSed(cmd)
	}
	expr, kind, ok := b.ref(cmd.Field)
	if !ok {
		return fmt.Errorf("rex: field %s does not exist", cmd.Field)
	}
	re := namedGroup.ReplaceAllString(cmd.Regex, "(?P<$1>")
	compiled, err := regexp.Compile(re)
	if err != nil {
		return fmt.Errorf("rex: %v", err)
	}
	var sel, except []string
	schema := b.schema.clone()
	for i, name := range compiled.SubexpNames() {
		if i == 0 || name == "" {
			continue
		}
		// What a row keeps where the regex does not match: nothing for
		// the user's rex, the field's own value for a search-time one.
		miss := "NULL"
		if f, exists := b.schema.Lookup(name); exists {
			except = append(except, q(name))
			if only != "" {
				miss = strKeepNull(b.column(name), f.Kind)
			}
		} else if only != "" {
			if prev, pkind, ok := b.ref(name); ok {
				miss = strKeepNull(prev, pkind)
			}
		}
		fieldKind := KString
		switch cmd.MaxMatch {
		case 1:
			sel = append(sel, fmt.Sprintf("if(length(__rex) = 0, %s, __rex[%d]) AS %s", miss, i, q(name)))
		case 0:
			sel = append(sel, fmt.Sprintf("__rex[%d] AS %s", i, q(name)))
			fieldKind = KArray
		default:
			sel = append(sel, fmt.Sprintf("arraySlice(__rex[%d], 1, %d) AS %s", i, cmd.MaxMatch, q(name)))
			fieldKind = KArray
		}
		schema.drop(name)
		schema.set(name, fieldKind)
	}
	if len(sel) == 0 {
		return errors.New("rex: the regular expression has no named groups")
	}
	list := "*"
	if len(except) > 0 {
		list = "* EXCEPT (" + strings.Join(except, ", ") + ")"
	}
	// One match gives the groups of the first match; more give, per group,
	// the array of what it captured in each match.
	extract := "extractGroups"
	if cmd.MaxMatch != 1 {
		extract = "extractAllGroupsHorizontal"
	}
	with := extract + "(" + strOf(expr, kind) + ", " + lit(re) + ")"
	if only != "" {
		// Rows of another sourcetype match nothing, and keep their values.
		with = "if(" + b.column("sourcetype") + " = " + lit(only) + ", " + with + ", [])"
	}
	sql := "WITH " + with + " AS __rex\n" + b.wrap(list+", "+strings.Join(sel, ", "))
	b.commit(sql, schema)
	return nil
}

// rexSed compiles `rex mode=sed`, which rewrites the field in place:
// s/// through replaceRegexpOne or, with the g flag, replaceRegexpAll,
// y/// through translateUTF8. A field that does not exist stays absent.
func (b *Builder) rexSed(cmd *spl.RexCmd) error {
	expr, kind, ok := b.ref(cmd.Field)
	if !ok {
		b.in = ""
		return nil
	}
	sed := cmd.Sed
	src := strOf(expr, kind)
	var rewritten string
	switch sed.Op {
	case 'y':
		rewritten = "translateUTF8(" + src + ", " + lit(sed.Regex) + ", " + lit(sed.Replacement) + ")"
	default:
		re := namedGroup.ReplaceAllString(sed.Regex, "(?P<$1>")
		if sed.Fold {
			re = "(?i)" + re
		}
		if _, err := regexp.Compile(re); err != nil {
			return fmt.Errorf("rex mode=sed: %v", err)
		}
		fn := "replaceRegexpOne"
		if sed.Global {
			fn = "replaceRegexpAll"
		}
		// The replacement passes through: \1 to \9 are groups in Splunk
		// and in ClickHouse alike, and & is literal in both.
		rewritten = fn + "(" + src + ", " + lit(re) + ", " + lit(sed.Replacement) + ")"
	}
	// A missing value stays missing rather than becoming an empty string.
	rewritten = "if(" + expr + " IS NULL, NULL, " + rewritten + ")"
	sel := "*"
	if _, exists := b.schema.Lookup(cmd.Field); exists {
		sel = "* EXCEPT (" + q(cmd.Field) + ")"
	}
	schema := b.schema.clone()
	schema.drop(cmd.Field)
	schema.set(cmd.Field, KString)
	b.commit(b.wrap(sel+", "+rewritten+" AS "+q(cmd.Field)), schema)
	return nil
}
