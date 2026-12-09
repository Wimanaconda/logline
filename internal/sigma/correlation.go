// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// A correlation rule (Sigma's correlation rules specification) has no
// detection of its own: it names other rules and says what of their
// matches, over a time window and grouped by fields, makes an alert.
// Three types run here:
//
//   - event_count: at least N of the rules' matches within the window;
//   - value_count: at least N distinct values of a field among them;
//   - temporal: every one of the rules (or at least N of them) matched
//     within the window, in any order.
//
// A rule converts to one search, run on the rule's schedule (D382-1):
// the events the named rules match, put in time order; for each event
// the count over the window that ends at it, per group, with
// streamstats time_window; the events whose count crossed the threshold
// and whose time falls in the run's own slice, the last Every minutes
// of its range; and one row per group with the count and the window. The
// range reaches back the window's length before the slice, so a window
// that straddles two runs is whole in the run its last event falls in,
// and each window is reported by exactly one run. Nothing is kept
// between runs but the schedule's own state.

// The correlation types.
const (
	CorrEventCount = "event_count"
	CorrValueCount = "value_count"
	CorrTemporal   = "temporal"
)

// Limits on a correlation rule.
const (
	MaxCorrRules   = 10
	MaxCorrGroupBy = 5
	// MaxTimespan is the longest window, in seconds: each run reads
	// the window again, so a longer one costs every run.
	MaxTimespan = 24 * 3600
)

// Correlation is a correlation rule's correlation section as read.
type Correlation struct {
	Type string `json:"type"`
	// Rules are the names (or ids) of the rules it correlates.
	Rules []string `json:"rules"`
	// GroupBy are the fields a window is counted per; none counts over
	// every event.
	GroupBy []string `json:"group_by,omitempty"`
	// Timespan is the window as written (5m), Seconds its length.
	Timespan string `json:"timespan"`
	Seconds  int    `json:"seconds"`
	// Op and Value are the threshold, gt or gte a number; Field is the
	// field whose distinct values value_count counts.
	Op    string `json:"op,omitempty"`
	Value int64  `json:"value,omitempty"`
	Field string `json:"field,omitempty"`
	// Aliases name a field the rules carry under names of their own:
	// the alias, then each rule's name and its field.
	Aliases map[string]map[string]string `json:"aliases,omitempty"`
	// Generate says the named rules also alert on their own; it only
	// decides whether an import that turns rules on turns them on.
	Generate bool `json:"generate,omitempty"`
	// Problems are what the section asks for that this engine does not
	// do, said when the rule is converted.
	Problems []string `json:"problems,omitempty"`
}

// Describe is the correlation in words: "event_count >= 10 within 5m
// by src_ip over failed_login".
func (c *Correlation) Describe() string {
	var b strings.Builder
	b.WriteString(c.Type)
	if c.Type == CorrValueCount && c.Field != "" {
		b.WriteString(" of " + c.Field)
	}
	if c.Op != "" {
		b.WriteString(" " + opText[c.Op] + " " + strconv.FormatInt(c.Value, 10))
	}
	if c.Timespan != "" {
		b.WriteString(" within " + c.Timespan)
	}
	if len(c.GroupBy) > 0 {
		b.WriteString(" by " + strings.Join(c.GroupBy, ", "))
	}
	if len(c.Rules) > 0 {
		b.WriteString(" over " + strings.Join(c.Rules, ", "))
	}
	return b.String()
}

var opText = map[string]string{"gt": ">", "gte": ">="}

// groupFieldRe is a field an alert holds and groups its firings by
// (saved searches' throttle fields).
var groupFieldRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:@-]{0,63}$`)

var timespanRe = regexp.MustCompile(`^([0-9]{1,6})\s*([smhd])$`)

// ParseTimespan reads a window: a number and s, m, h or d.
func ParseTimespan(s string) (int, error) {
	m := timespanRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, fmt.Errorf("timespan %q: a number and s, m, h or d (5m, 1h)", s)
	}
	n, _ := strconv.Atoi(m[1]) // cannot fail: digits
	n *= map[string]int{"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]
	if n <= 0 {
		return 0, fmt.Errorf("timespan %q: longer than nothing", s)
	}
	return n, nil
}

// parseCorrelation reads a correlation section. A section that does
// not read is an error; one that reads but asks for what is not done
// here keeps the reasons in Problems, so the rule can be imported and
// says why it cannot run.
func parseCorrelation(v any) (*Correlation, error) {
	m, ok := v.(*Map)
	if !ok {
		return nil, fmt.Errorf("a mapping (type, rules, group-by, timespan, condition) was expected")
	}
	c := &Correlation{}
	text := func(x any) (string, bool) {
		switch s := x.(type) {
		case string:
			return strings.TrimSpace(s), true
		case Num:
			return string(s), true
		}
		return "", false
	}
	list := func(key string) ([]string, error) {
		x, ok := m.Get(key)
		if !ok || x == nil {
			return nil, nil
		}
		if s, ok := text(x); ok {
			return []string{s}, nil
		}
		l, ok := x.([]any)
		if !ok {
			return nil, fmt.Errorf("%s: a list was expected", key)
		}
		var out []string
		for _, e := range l {
			s, ok := text(e)
			if !ok || s == "" {
				return nil, fmt.Errorf("%s: a list of names was expected", key)
			}
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
		return out, nil
	}
	t, _ := m.Get("type")
	ts, ok := text(t)
	if !ok || ts == "" {
		return nil, fmt.Errorf("the correlation has no type (event_count, value_count, temporal)")
	}
	c.Type = strings.ToLower(ts)
	switch c.Type {
	case CorrEventCount, CorrValueCount, CorrTemporal:
	case "temporal_ordered":
		c.Problems = append(c.Problems, "type temporal_ordered: rules that must match in a set order are not supported; temporal, the rules in any order, is")
	case "value_sum", "value_avg", "value_percentile", "value_median":
		c.Problems = append(c.Problems, fmt.Sprintf("type %s: not supported; event_count, value_count and temporal are", c.Type))
	default:
		c.Problems = append(c.Problems, fmt.Sprintf("type %q: not a correlation type this engine knows (event_count, value_count, temporal)", c.Type))
	}
	var err error
	if c.Rules, err = list("rules"); err != nil {
		return nil, err
	}
	if len(c.Rules) == 0 {
		return nil, fmt.Errorf("the correlation names no rules")
	}
	if len(c.Rules) > MaxCorrRules {
		c.Problems = append(c.Problems, fmt.Sprintf("rules: at most %d rules in one correlation", MaxCorrRules))
	}
	if c.GroupBy, err = list("group-by"); err != nil {
		return nil, err
	}
	if len(c.GroupBy) > MaxCorrGroupBy {
		c.Problems = append(c.Problems, fmt.Sprintf("group-by: at most %d fields", MaxCorrGroupBy))
	}
	for _, f := range c.GroupBy {
		if !groupFieldRe.MatchString(f) {
			c.Problems = append(c.Problems, fmt.Sprintf("group-by: %q is not a field name an alert groups by (a letter or _ first, up to 64 characters)", f))
		}
	}
	span, ok := m.Get("timespan")
	if !ok {
		span, ok = m.Get("timeframe")
	}
	if !ok || span == nil {
		return nil, fmt.Errorf("the correlation has no timespan (5m, 1h)")
	}
	if c.Timespan, ok = text(span); !ok {
		return nil, fmt.Errorf("timespan: a text value (5m, 1h) was expected")
	}
	if c.Seconds, err = ParseTimespan(c.Timespan); err != nil {
		return nil, err
	}
	if c.Seconds > MaxTimespan {
		c.Problems = append(c.Problems, fmt.Sprintf("timespan %s: at most a day; every run reads the window again, so a longer one is refused", c.Timespan))
	}
	if g, ok := m.Get("generate"); ok && g != nil {
		b, isBool := g.(bool)
		if !isBool {
			return nil, fmt.Errorf("generate: true or false")
		}
		c.Generate = b
	}
	if a, ok := m.Get("aliases"); ok && a != nil {
		am, ok := a.(*Map)
		if !ok {
			return nil, fmt.Errorf("aliases: a mapping of alias names was expected")
		}
		c.Aliases = map[string]map[string]string{}
		for _, alias := range am.Keys {
			rm, ok := am.Values[alias].(*Map)
			if !ok {
				return nil, fmt.Errorf("aliases: %s: a mapping of rule names to fields was expected", alias)
			}
			if !groupFieldRe.MatchString(alias) {
				c.Problems = append(c.Problems, fmt.Sprintf("aliases: %q is not a field name", alias))
			}
			c.Aliases[alias] = map[string]string{}
			for _, rule := range rm.Keys {
				f, ok := text(rm.Values[rule])
				if !ok || f == "" {
					return nil, fmt.Errorf("aliases: %s: %s: a field name was expected", alias, rule)
				}
				c.Aliases[alias][rule] = f
			}
		}
	}
	cond, hasCond := m.Get("condition")
	if hasCond && cond != nil {
		cm, ok := cond.(*Map)
		if !ok {
			return nil, fmt.Errorf("condition: a mapping (gte: 10) was expected")
		}
		for _, k := range cm.Keys {
			x := cm.Values[k]
			switch k {
			case "field":
				s, ok := text(x)
				if !ok || s == "" {
					return nil, fmt.Errorf("condition: field: a field name was expected")
				}
				c.Field = s
				if !FieldNameRe.MatchString(s) {
					c.Problems = append(c.Problems, fmt.Sprintf("condition: field %q is not a field name", s))
				}
			case "gt", "gte":
				s, _ := text(x)
				n, err := strconv.ParseInt(s, 10, 64)
				if err != nil || n < 0 {
					return nil, fmt.Errorf("condition: %s: a whole number was expected", k)
				}
				if c.Op != "" {
					c.Problems = append(c.Problems, "condition: one threshold, gt or gte, not both")
				}
				c.Op, c.Value = k, n
			case "lt", "lte", "eq", "neq":
				c.Problems = append(c.Problems, fmt.Sprintf("condition: %s: only a threshold to reach (gt or gte) is supported; a count over a sliding window crosses it on the way up", k))
			default:
				return nil, fmt.Errorf("condition: %q is not gt, gte, lt, lte, eq, neq or field", k)
			}
		}
	}
	switch c.Type {
	case CorrEventCount, CorrValueCount:
		if c.Op == "" && !hasProblem(c.Problems, "condition:") {
			c.Problems = append(c.Problems, "condition: a threshold (gte: 10) is needed")
		}
	}
	if c.Type == CorrValueCount && c.Field == "" {
		c.Problems = append(c.Problems, "condition: value_count needs the field whose distinct values it counts (field: User)")
	}
	if (c.Type == CorrEventCount || c.Type == CorrTemporal) && c.Field != "" {
		c.Problems = append(c.Problems, fmt.Sprintf("condition: field: only value_count counts a field's values, not %s", c.Type))
	}
	if c.Type == CorrTemporal && len(c.Rules) < 2 {
		c.Problems = append(c.Problems, "temporal: two or more rules are needed")
	}
	return c, nil
}

func hasProblem(list []string, prefix string) bool {
	for _, p := range list {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// Ref is a rule a correlation names, as the caller found it: the rule
// and the options its own search is converted with, or nil when no
// imported rule has that name or id.
type Ref struct {
	// Name is the name or id as the correlation gives it.
	Name    string
	Title   string
	Rule    *Rule
	Options Options
}

// The fields a correlation's search adds: one per named rule saying the
// event matched it (when it names more than one), and the outputs.
const (
	ruleFlag     = "sigma_rule_"
	firstEnd     = "first_end"
	WindowStart  = "window_start"
	WindowEnd    = "window_end"
	metricEvents = "event_count"
	metricValues = "value_count"
	metricRules  = "rules_seen"
)

var evalNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// evalTarget is a field as an eval assignment names it.
func evalTarget(f string) string {
	if evalNameRe.MatchString(f) {
		return f
	}
	return "'" + f + "'"
}

// ConvertCorrelation converts a correlation rule to its search. refs
// are the rules it names, in its order; every is the schedule in
// minutes, the slice of the range each run reports.
func ConvertCorrelation(r *Rule, refs []Ref, every int) Result {
	res := Result{}
	c := r.Correlation
	if c == nil {
		res.Problems = append(res.Problems, "not a correlation rule")
		return res
	}
	res.Problems = append(res.Problems, c.Problems...)
	var cps []compiled
	var titles []string
	for _, ref := range refs {
		switch {
		case ref.Rule == nil:
			res.Problems = append(res.Problems, fmt.Sprintf("rules: no imported rule has the name or id %q; import it, in the same file or before", ref.Name))
			continue
		case ref.Rule.Correlation != nil:
			res.Problems = append(res.Problems, fmt.Sprintf("rules: %q is a correlation rule; a correlation over another correlation is not supported", ref.Name))
			continue
		}
		cp := compile(ref.Rule, ref.Options)
		for _, p := range cp.res.Problems {
			res.Problems = append(res.Problems, fmt.Sprintf("rule %q cannot run here: %s", ref.Name, p))
		}
		cps = append(cps, cp)
		titles = append(titles, ref.Rule.Title)
	}
	if len(refs) == 0 {
		res.Problems = append(res.Problems, "the correlation names no rules")
	}
	if every <= 0 {
		res.Problems = append(res.Problems, "no schedule to report windows on")
	}
	if len(res.Problems) > 0 {
		return res
	}
	res.Mapping = c.Type + " over " + strings.Join(titles, ", ")
	single := len(cps) == 1

	// The events: one rule's own search, or the rules' searches in one,
	// each event marked with the rules it matches.
	var events string
	if single {
		s, w := cps[0].terms()
		events = s
		if w != "" {
			events += " | where " + w
		}
	} else {
		// Rules over one index scope need it in no mark: the search
		// itself keeps the events to it.
		sameScope := true
		for _, cp := range cps {
			sameScope = sameScope && cp.scope == cps[0].scope
		}
		var branches, flags, anyOf []string
		for i, cp := range cps {
			s, _ := cp.terms()
			branches = append(branches, "("+s+")")
			label, err := cp.label(!sameScope)
			if err != nil {
				res.Problems = append(res.Problems, fmt.Sprintf("rule %q: %v", refs[i].Name, err))
				continue
			}
			flag := ruleFlag + strconv.Itoa(i+1)
			flags = append(flags, flag+"=if("+label+", 1, null())")
			anyOf = append(anyOf, "isnotnull("+flag+")")
		}
		if len(res.Problems) > 0 {
			return res
		}
		events = strings.Join(branches, " OR ") + " | eval " + strings.Join(flags, ", ") + " | where " + strings.Join(anyOf, " OR ")
	}

	// The fields the correlation names, under its own names: a rule
	// whose events carry one under another name (a rename of the
	// logsource table, an alias) has it copied.
	names := slices.Clone(c.GroupBy)
	if c.Type == CorrValueCount {
		names = append(names, c.Field)
	}
	var evals []string
	for _, n := range names {
		per := make([]string, len(cps))
		same := true
		for i, cp := range cps {
			f := n
			if a, ok := c.Aliases[n]; ok {
				af, ok := a[refs[i].Name]
				if !ok {
					res.Problems = append(res.Problems, fmt.Sprintf("aliases: %s names no field for rule %q", n, refs[i].Name))
					continue
				}
				f = af
			}
			mapped, err := cp.c.field(f)
			if err != nil {
				res.Problems = append(res.Problems, fmt.Sprintf("rule %q: %v", refs[i].Name, err))
				continue
			}
			per[i] = mapped
			same = same && mapped == n
		}
		if same || slices.Contains(evals, n) {
			continue
		}
		if !splField(n) {
			res.Problems = append(res.Problems, fmt.Sprintf("%q: the rules' events carry this field under other names, and it cannot be named in a search to copy it", n))
			continue
		}
		var expr string
		if single {
			expr = evalField(per[0])
		} else {
			parts := make([]string, len(per))
			for i, f := range per {
				parts[i] = "if(isnotnull(" + ruleFlag + strconv.Itoa(i+1) + "), " + evalField(f) + ", null())"
			}
			expr = "coalesce(" + strings.Join(parts, ", ") + ")"
		}
		evals = append(evals, evalTarget(n)+"="+expr)
	}
	for _, n := range names {
		if !splField(n) {
			res.Problems = append(res.Problems, fmt.Sprintf("%q cannot be named in a search", n))
		}
	}
	if len(res.Problems) > 0 {
		return res
	}
	if len(evals) > 0 {
		events += " | eval " + strings.Join(evals, ", ")
	}

	// The window: per event, the count over the timespan that ends at
	// it, per group.
	by := ""
	if len(c.GroupBy) > 0 {
		by = " by " + strings.Join(c.GroupBy, ", ")
	}
	var aggs, metric string
	op, value := c.Op, c.Value
	switch c.Type {
	case CorrEventCount:
		aggs, metric = "count AS "+metricEvents, metricEvents
	case CorrValueCount:
		aggs, metric = "dc("+c.Field+") AS "+metricValues, metricValues
	case CorrTemporal:
		var seen, sum []string
		for i := range cps {
			n := strconv.Itoa(i + 1)
			seen = append(seen, "count("+ruleFlag+n+") AS seen_"+n)
			sum = append(sum, "if(seen_"+n+">0, 1, 0)")
		}
		aggs, metric = strings.Join(seen, ", ")+by+" | eval "+metricRules+"="+strings.Join(sum, " + "), metricRules
		by = ""
		if op == "" {
			op, value = "gte", int64(len(cps))
		}
	}
	window := events + " | sort 0 _time | streamstats time_window=" + strconv.Itoa(c.Seconds) + "s " + aggs + by
	threshold := metric + opText[op] + strconv.FormatInt(value, 10)
	groups := ""
	table := []string{}
	if len(c.GroupBy) > 0 {
		groups = " by " + strings.Join(c.GroupBy, ", ")
		table = append(table, c.GroupBy...)
	}
	table = append(table, metric, WindowStart, WindowEnd)
	rows := " | stats min(_time) AS " + firstEnd + ", max(_time) AS " + WindowEnd + ", max(" + metric + ") AS " + metric + groups +
		" | eval " + WindowStart + "=" + firstEnd + "-" + strconv.Itoa(c.Seconds) + " | table " + strings.Join(table, ", ")
	res.Query = window + " | addinfo | where _time>=info_max_time-" + strconv.Itoa(every*60) + " AND " + threshold + rows
	res.Test = window + " | where " + threshold + rows
	res.Events = events
	res.GroupBy = slices.Clone(c.GroupBy)
	res.Metric = metric
	for _, q := range []string{res.Query, res.Test, res.Events} {
		if len(q) > MaxQuery {
			res.Problems = append(res.Problems, fmt.Sprintf("the search would be %d characters, more than the %d a saved search holds", len(q), MaxQuery))
			break
		}
		if _, err := spl.Parse(q); err != nil {
			res.Problems = append(res.Problems, fmt.Sprintf("the converted search does not parse (%v); this is a converter bug, please report the rule", err))
			break
		}
	}
	if len(res.Problems) > 0 {
		return Result{Problems: res.Problems, Mapping: res.Mapping}
	}
	seen := map[string]bool{}
	for _, cp := range cps {
		for _, f := range cp.fieldsRead() {
			if !seen[f] {
				seen[f] = true
				res.Fields = append(res.Fields, f)
			}
		}
	}
	slices.Sort(res.Fields)
	return res
}

// splField says a field name reads back as itself after by in a
// search, as the correlation's fields must.
func splField(name string) bool {
	p, err := spl.Parse("x | stats count by " + name)
	if err != nil || len(p.Commands) != 2 {
		return false
	}
	st, ok := p.Commands[1].(*spl.StatsCmd)
	return ok && len(st.By) == 1 && st.By[0] == name
}

// label is the compiled rule as one eval expression that holds for the
// events it matches: its index scope (withScope), its logsource row's
// terms and its detection. A correlation over several rules marks each
// event with it.
func (cp compiled) label(withScope bool) (string, error) {
	parts := []expr{}
	if withScope {
		scope, err := scopeExpr(cp.c.o.Index)
		if err != nil {
			return "", err
		}
		parts = append(parts, scope)
	}
	if s := strings.TrimSpace(cp.c.row.Search); s != "" {
		row, err := rowExpr(s)
		if err != nil {
			return "", fmt.Errorf("the logsource row's search %q: %v", s, err)
		}
		parts = append(parts, row)
	}
	parts = append(parts, cp.root)
	var e expr = parts[0]
	if len(parts) > 1 {
		e = andE{parts}
	}
	return renderWhere(simplify(e), false, true), nil
}

// scopeExpr is an index scope as an expression: the named indexes, or
// for every ordinary index, none whose name starts with _.
func scopeExpr(scope string) (expr, error) {
	names, err := indexNames(scope)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return notE{leaf{kind: kMatch, field: "index", pat: []seg{{lit: "_"}, {wild: '*'}}}}, nil
	}
	var or []expr
	for _, n := range names {
		or = append(or, leaf{kind: kMatch, field: "index", pat: searchPattern(n)})
	}
	if len(or) == 1 {
		return or[0], nil
	}
	return orE{or}, nil
}

// searchPattern is a search term's value: * is a wildcard, everything
// else itself.
func searchPattern(v string) []seg {
	var out []seg
	for i, part := range strings.Split(v, "*") {
		if i > 0 {
			out = append(out, seg{wild: '*'})
		}
		if part != "" {
			out = append(out, seg{lit: part})
		}
	}
	return out
}

// rowExpr reads a logsource row's search terms as an expression, so a
// correlation over several rules can tell which rule an event matched:
// field comparisons, IN lists, free text, and, or and not.
func rowExpr(search string) (expr, error) {
	p, err := spl.Parse(search)
	if err != nil {
		return nil, err
	}
	if len(p.Commands) != 1 {
		return nil, fmt.Errorf("more than search terms")
	}
	sc, ok := p.Commands[0].(*spl.SearchCmd)
	if !ok || sc.Earliest != "" || sc.Latest != "" {
		return nil, fmt.Errorf("more than search terms")
	}
	if sc.Expr == nil {
		return andE{}, nil
	}
	return searchExpr(sc.Expr)
}

func searchExpr(e spl.SearchExpr) (expr, error) {
	switch x := e.(type) {
	case *spl.AndExpr:
		var out []expr
		for _, t := range x.Terms {
			y, err := searchExpr(t)
			if err != nil {
				return nil, err
			}
			out = append(out, y)
		}
		return andE{out}, nil
	case *spl.OrExpr:
		var out []expr
		for _, t := range x.Terms {
			y, err := searchExpr(t)
			if err != nil {
				return nil, err
			}
			out = append(out, y)
		}
		return orE{out}, nil
	case *spl.NotExpr:
		y, err := searchExpr(x.X)
		if err != nil {
			return nil, err
		}
		return notE{y}, nil
	case *spl.TermExpr:
		return leaf{kind: kMatch, pat: searchPattern(x.Value)}, nil
	case *spl.InExpr:
		var out []expr
		for _, v := range x.Values {
			out = append(out, matchLeaf(x.Field, v))
		}
		return orE{out}, nil
	case *spl.CmpExpr:
		if !FieldNameRe.MatchString(x.Field) {
			return nil, fmt.Errorf("field %q", x.Field)
		}
		switch x.Op {
		case "=":
			return matchLeaf(x.Field, x.Value), nil
		case "!=":
			return notE{matchLeaf(x.Field, x.Value)}, nil
		case "<", "<=", ">", ">=":
			if _, err := strconv.ParseFloat(x.Value, 64); err != nil {
				return nil, fmt.Errorf("%s%s%s: a comparison with a number", x.Field, x.Op, x.Value)
			}
			return leaf{kind: kCmp, field: x.Field, op: x.Op, num: x.Value}, nil
		}
		return nil, fmt.Errorf("the comparison %s", x.Op)
	}
	return nil, fmt.Errorf("a subsearch")
}

func matchLeaf(field, value string) leaf {
	l := leaf{kind: kMatch, field: field, pat: searchPattern(value)}
	if intRe.MatchString(value) {
		l.numeric = value
	}
	return l
}
