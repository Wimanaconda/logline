// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// agg is one aggregation being computed over a set of rows. It mirrors
// the SQL forms in chsql/stats.go: null values are skipped, count() counts
// rows, count(field) the rows with the field, count(eval(cond)) the rows
// where the condition holds, and the ordered functions (first, last,
// earliest, latest, rate) follow _time when the rows have it, else the
// order the rows came in.
type agg struct {
	spec spl.Agg
	fn   string
	name string
	perc float64 // for percN, as a level from 0 to 1
	env  *Env

	n     int       // rows counted (count)
	vals  []any     // the non-null argument values, in row order
	times []float64 // their _time as epoch seconds, when the rows have _time
}

var percRe = regexp.MustCompile(`^(exact|upper)?(perc|p)(\d+(?:\.\d+)?)$`)

// newAgg checks the function and prepares its state.
func newAgg(a spl.Agg, env *Env) (*agg, error) {
	g := &agg{spec: a, fn: a.Func, name: a.DefaultName(), env: env}
	switch g.fn {
	case "c":
		g.fn = "count"
	case "distinct_count":
		g.fn = "dc"
	case "mean":
		g.fn = "avg"
	}
	switch g.fn {
	case "count", "dc", "estdc", "sum", "sumsq", "avg", "min", "max", "median", "stdev", "stdevp",
		"var", "varp", "range", "mode", "first", "last", "earliest", "latest", "values", "list", "rate":
	default:
		m := percRe.FindStringSubmatch(g.fn)
		if m == nil {
			return nil, fmt.Errorf("the aggregation function %s is not supported yet", a.Func)
		}
		p, err := strconv.ParseFloat(m[3], 64)
		if err != nil || p < 0 || p > 100 {
			return nil, fmt.Errorf("bad percentile in %s", a.Func)
		}
		g.fn, g.perc = "perc", p/100
	}
	if a.Field == "" && a.Expr == nil && g.fn != "count" {
		return nil, fmt.Errorf("%s needs a field", a.Func)
	}
	return g, nil
}

// newAggs prepares every aggregation of a command, refusing two with the
// same output name.
func newAggs(cmd string, specs []spl.Agg, env *Env) ([]*agg, error) {
	var out []*agg
	seen := map[string]bool{}
	for _, a := range specs {
		g, err := newAgg(a, env)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cmd, err)
		}
		if seen[g.name] {
			return nil, fmt.Errorf("%s: the output field %s is produced twice; use AS to name one of them", cmd, g.name)
		}
		seen[g.name] = true
		out = append(out, g)
	}
	return out, nil
}

// add feeds one row.
func (g *agg) add(row Row) error {
	var v any
	switch {
	case g.spec.Expr != nil:
		var err error
		v, err = g.env.Eval(g.spec.Expr, row)
		if err != nil {
			return err
		}
		if g.fn == "count" {
			// count(eval(cond)) counts the rows where it holds.
			if b, ok := v.(bool); ok {
				if b {
					g.n++
				}
				return nil
			}
		}
	case g.spec.Field != "":
		v = row[g.spec.Field]
		if t, ok := v.(time.Time); ok && g.spec.Field == "_time" {
			// Splunk reports _time aggregates as epoch seconds.
			v = epoch(t)
		}
	default:
		g.n++
		return nil
	}
	if v == nil {
		return nil
	}
	g.n++
	if g.fn == "count" {
		return nil
	}
	g.vals = append(g.vals, v)
	if t, ok := row["_time"].(time.Time); ok {
		g.times = append(g.times, epoch(t))
	}
	return nil
}

// reset clears the state for another group.
func (g *agg) reset() {
	g.n, g.vals, g.times = 0, nil, nil
}

// hasTime says whether every value came with a _time.
func (g *agg) hasTime() bool { return len(g.times) == len(g.vals) && len(g.vals) > 0 }

// nums are the values as numbers, skipping those that have none, as the
// SQL side's toFloat64OrNull does.
func (g *agg) nums() []float64 {
	out := make([]float64, 0, len(g.vals))
	for _, v := range g.vals {
		if f, ok := ToNumber(v); ok {
			out = append(out, f)
		}
	}
	return out
}

func (g *agg) strs() []string {
	out := make([]string, 0, len(g.vals))
	for _, v := range g.vals {
		s, _ := ToString(v)
		out = append(out, s)
	}
	return out
}

// empty is the value of an aggregation over no rows: an empty multivalue
// for values and list, null otherwise, as the window forms give.
func (g *agg) empty() any {
	if g.fn == "values" || g.fn == "list" {
		return []any{}
	}
	return nil
}

// result computes the aggregation over the rows fed so far.
func (g *agg) result() (any, error) {
	switch g.fn {
	case "count":
		return int64(g.n), nil
	case "dc", "estdc":
		seen := map[string]bool{}
		for _, s := range g.strs() {
			seen[s] = true
		}
		return int64(len(seen)), nil
	case "sum", "sumsq", "avg", "stdev", "stdevp", "var", "varp", "range", "median", "perc":
		return g.numeric(g.nums()), nil
	case "min", "max":
		return g.extreme(), nil
	case "mode":
		return g.mode(), nil
	case "first", "latest":
		return g.ordered(true), nil
	case "last", "earliest":
		return g.ordered(false), nil
	case "values":
		seen := map[string]bool{}
		var out []string
		for _, s := range g.strs() {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
		sort.Strings(out)
		return toAnys(out), nil
	case "list":
		// Splunk's list keeps the first 100 values (list_maxsize).
		strs := g.strs()
		if len(strs) > 100 {
			strs = strs[:100]
		}
		return toAnys(strs), nil
	case "rate":
		return g.rate()
	}
	return nil, fmt.Errorf("the aggregation function %s is not supported yet", g.spec.Func)
}

func (g *agg) numeric(nums []float64) any {
	if len(nums) == 0 {
		if g.fn == "sum" || g.fn == "sumsq" {
			return float64(0) // SQL sums an empty set to 0
		}
		return nil
	}
	sum := 0.0
	for _, x := range nums {
		sum += x
	}
	switch g.fn {
	case "sum":
		return sum
	case "sumsq":
		sq := 0.0
		for _, x := range nums {
			sq += x * x
		}
		return sq
	case "avg":
		return sum / float64(len(nums))
	case "stdev", "stdevp", "var", "varp":
		mean := sum / float64(len(nums))
		ss := 0.0
		for _, x := range nums {
			ss += (x - mean) * (x - mean)
		}
		div := float64(len(nums))
		if g.fn == "stdev" || g.fn == "var" {
			if len(nums) < 2 {
				return nil // a sample of one has no variance; SQL gives nan
			}
			div = float64(len(nums) - 1)
		}
		v := ss / div
		if g.fn == "stdev" || g.fn == "stdevp" {
			return math.Sqrt(v)
		}
		return v
	case "range":
		lo, hi := nums[0], nums[0]
		for _, x := range nums[1:] {
			lo, hi = math.Min(lo, x), math.Max(hi, x)
		}
		return hi - lo
	case "median", "perc":
		level := g.perc
		if g.fn == "median" {
			level = 0.5
		}
		// ClickHouse's quantileExact: the element at floor(level * n)
		// of the sorted values, the last one for level 1.
		sorted := append([]float64(nil), nums...)
		sort.Float64s(sorted)
		i := len(sorted) - 1
		if level < 1 {
			i = int(level * float64(len(sorted)))
		}
		return sorted[i]
	}
	return nil
}

// extreme is min or max: numeric when every value has a number, as for a
// number column or a search-time field, lexicographic otherwise, as for a
// string column.
func (g *agg) extreme() any {
	if len(g.vals) == 0 {
		return nil
	}
	nums := g.nums()
	if len(nums) == len(g.vals) {
		best := nums[0]
		for _, x := range nums[1:] {
			if (g.fn == "min" && x < best) || (g.fn == "max" && x > best) {
				best = x
			}
		}
		if _, isString := g.vals[0].(string); isString {
			return strconv.FormatFloat(best, 'f', -1, 64)
		}
		return best
	}
	strs := g.strs()
	best := strs[0]
	for _, s := range strs[1:] {
		if (g.fn == "min" && s < best) || (g.fn == "max" && s > best) {
			best = s
		}
	}
	return best
}

// mode is the most frequent value, the first seen among equals.
func (g *agg) mode() any {
	if len(g.vals) == 0 {
		return nil
	}
	counts := map[string]int{}
	var order []string
	for _, s := range g.strs() {
		if counts[s] == 0 {
			order = append(order, s)
		}
		counts[s]++
	}
	best := order[0]
	for _, s := range order[1:] {
		if counts[s] > counts[best] {
			best = s
		}
	}
	return best
}

// ordered is the value with the greatest _time (first, latest) or the
// smallest (last, earliest), the first seen among equals as argMax and
// argMin keep; without _time the first (any) or last (anyLast) value.
func (g *agg) ordered(greatest bool) any {
	if len(g.vals) == 0 {
		return nil
	}
	if !g.hasTime() {
		if greatest {
			return plain(g.vals[0])
		}
		return plain(g.vals[len(g.vals)-1])
	}
	best := 0
	for i := 1; i < len(g.vals); i++ {
		if (greatest && g.times[i] > g.times[best]) || (!greatest && g.times[i] < g.times[best]) {
			best = i
		}
	}
	return plain(g.vals[best])
}

// rate is (latest - earliest) / (latest time - earliest time) over the
// rows with the value, null when those times are equal.
func (g *agg) rate() (any, error) {
	if !g.hasTime() {
		if len(g.vals) == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("rate needs the _time field")
	}
	first, last := -1, -1
	for i, v := range g.vals {
		if _, ok := ToNumber(v); !ok {
			continue
		}
		if first < 0 || g.times[i] < g.times[first] {
			first = i
		}
		if last < 0 || g.times[i] > g.times[last] {
			last = i
		}
	}
	if first < 0 || g.times[last] == g.times[first] {
		return nil, nil
	}
	a, _ := ToNumber(g.vals[first])
	b, _ := ToNumber(g.vals[last])
	return (b - a) / (g.times[last] - g.times[first]), nil
}

// plain is a value as a column holds it: a multivalue joined, as the SQL
// side reads a dynamic field for first and last.
func plain(v any) any {
	if arr, ok := v.([]any); ok {
		s, _ := ToString(arr)
		return s
	}
	return v
}

func epoch(t time.Time) float64 { return float64(t.UnixMilli()) / 1000 }

func toAnys(strs []string) []any {
	out := make([]any, len(strs))
	for i, s := range strs {
		out[i] = s
	}
	return out
}

// ---- groups --------------------------------------------------------------------

// groupKey is the BY key of a row: one string per field, or not ok when
// the row lacks one of them, in which case it belongs to no group.
func groupKey(row Row, by []string) (string, bool) {
	key := ""
	for _, f := range by {
		v := row[f]
		if v == nil {
			return "", false
		}
		s, _ := ToString(v)
		key += s + "\x00"
	}
	return key, true
}

// group is the rows sharing a BY key, with the key's values from the
// first of them.
type group struct {
	key  string
	vals []any
	rows []Row
}

// groupRows splits rows by the BY fields, keeping the groups in the order
// their first rows came; a row without one of the fields is skipped, as
// in SQL. A BY field no row has gives no groups, as Splunk returns
// nothing then.
func groupRows(t *Table, by []string) []*group {
	for _, f := range by {
		if !hasColumn(t, f) {
			return nil
		}
	}
	index := map[string]*group{}
	var groups []*group
	for _, r := range t.Rows {
		key, ok := groupKey(r, by)
		if !ok {
			continue
		}
		g := index[key]
		if g == nil {
			g = &group{key: key}
			for _, f := range by {
				g.vals = append(g.vals, r[f])
			}
			index[key] = g
			groups = append(groups, g)
		}
		g.rows = append(g.rows, r)
	}
	return groups
}

// sortGroups orders groups by their BY values the way ORDER BY on the
// columns would: numbers numerically, strings by bytes.
func sortGroups(groups []*group) {
	sort.SliceStable(groups, func(i, j int) bool {
		for k := range groups[i].vals {
			if c := compareTyped(groups[i].vals[k], groups[j].vals[k]); c != 0 {
				return c < 0
			}
		}
		return false
	})
}

// compareTyped orders two column values as ClickHouse orders a column:
// nulls first, numbers (and times) numerically, strings by bytes, a
// number against a string as strings.
func compareTyped(a, b any) int {
	if a == nil || b == nil {
		switch {
		case a == nil && b == nil:
			return 0
		case a == nil:
			return -1
		}
		return 1
	}
	if isNumeric(a) && isNumeric(b) {
		af, _ := ToNumber(a)
		bf, _ := ToNumber(b)
		switch {
		case af < bf:
			return -1
		case af > bf:
			return 1
		}
		return 0
	}
	as, _ := ToString(a)
	bs, _ := ToString(b)
	if as < bs {
		return -1
	}
	if as > bs {
		return 1
	}
	return 0
}

func isNumeric(v any) bool {
	switch v.(type) {
	case float64, int64, int, bool, time.Time:
		return true
	}
	return false
}

func hasColumn(t *Table, name string) bool {
	for _, c := range t.Columns {
		if c == name {
			return true
		}
	}
	return false
}

// aggregate runs every aggregation over rows and returns the results by
// name.
func aggregate(aggs []*agg, rows []Row) (map[string]any, error) {
	out := map[string]any{}
	for _, g := range aggs {
		g.reset()
		for _, r := range rows {
			if err := g.add(r); err != nil {
				return nil, err
			}
		}
		v, err := g.result()
		if err != nil {
			return nil, err
		}
		out[g.name] = v
	}
	return out, nil
}
