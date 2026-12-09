// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

func (b *Builder) stats(cmd *spl.StatsCmd) error {
	b.dropHidden()
	out := &Schema{}
	var keys, group, aggs, notNull []string
	for _, f := range cmd.By {
		expr, kind, ok := b.ref(f)
		if !ok {
			// Splunk returns nothing when a BY field never exists.
			keys = append(keys, "NULL AS "+q(f))
			out.Fields = append(out.Fields, Field{Name: f, Kind: KString})
			group = append(group, q(f))
			notNull = append(notNull, "0")
			continue
		}
		notNull = append(notNull, expr+" IS NOT NULL")
		switch {
		case b.multi(kind):
			// A group per value, the event counted in each of its
			// values' groups; an event with no value is in none.
			expr, kind = "arrayJoin("+valuesOfMulti(expr, kind)+")", KString
		case kind == KDynamic:
			expr, kind = strOf(expr, kind), KString
		}
		keys = append(keys, expr+" AS "+q(f))
		group = append(group, q(f))
		out.Fields = append(out.Fields, Field{Name: f, Kind: kind})
	}
	for _, a := range cmd.Aggs {
		expr, kind, name, err := b.agg(a)
		if err != nil {
			return fmt.Errorf("stats: %w", err)
		}
		if _, dup := out.Lookup(name); dup {
			return fmt.Errorf("stats: the output field %s is produced twice; use AS to name one of them", name)
		}
		aggs = append(aggs, expr+" AS "+q(name))
		out.Fields = append(out.Fields, Field{Name: name, Kind: kind})
	}
	where, order := "", ""
	if len(notNull) > 0 {
		where = "WHERE " + strings.Join(notNull, " AND ")
	}
	if len(group) > 0 {
		order = "ORDER BY " + strings.Join(group, ", ")
	}
	if b.opts.Summary != nil && !b.sumDone {
		// The summary's layer (summary.go): a build groups by the span's
		// bucket too; a read takes the BY fields from the summary's
		// columns of the same names.
		var sumKeys []string
		for _, g := range group {
			sumKeys = append(sumKeys, summaryAlias+"."+g+" AS "+g)
		}
		if b.opts.Summary.Build {
			if slices.Contains(cmd.By, "_time") {
				return errors.New("a summary's stats cannot group by _time; summarize with timechart, or by a span the summary keeps")
			}
			sp, err := b.summarySpan()
			if err != nil {
				return err
			}
			timeExpr, kind, ok := b.ref("_time")
			if !ok || kind != KTime {
				return errors.New("a summary needs the _time field")
			}
			keys = append([]string{b.bucket(timeExpr, sp) + " AS `_time`"}, keys...)
			group = append([]string{"`_time`"}, group...)
		}
		b.commit(b.summaryAggregate(keys, group, sumKeys, aggs, where, order), out)
	} else {
		b.commit(b.aggregate(keys, group, aggs, where, order), out)
	}
	b.events = false
	// The groups come out in order, and the later layers keep that order
	// where it matters: sort breaks ties by it, as Splunk's stable sort
	// keeps the order stats produced, and head takes the first groups.
	b.order = nil
	for _, f := range cmd.By {
		b.order = append(b.order, orderKey{Name: f, Raw: true})
	}
	return nil
}

var percRe = regexp.MustCompile(`^(exact|upper)?(perc|p)(\d+(?:\.\d+)?)$`)

// agg compiles one aggregation and returns its SQL, kind and output name.
func (b *Builder) agg(a spl.Agg) (string, Kind, string, error) { return b.aggOver(a, "") }

// aggOver is agg as a window aggregate: over, such as "OVER w", follows
// every aggregate function call, so composite ones (range, rate) work over
// the window too. An empty over is a plain aggregate.
func (b *Builder) aggOver(a spl.Agg, over string) (string, Kind, string, error) {
	w := func(call string) string {
		if over == "" {
			return b.shardAgg(call)
		}
		return call + " " + over
	}
	name := a.DefaultName()
	fn := a.Func
	switch fn {
	case "c":
		fn = "count"
	case "distinct_count":
		fn = "dc"
	case "mean":
		fn = "avg"
	}

	// Resolve the argument. Bare count has none.
	var arg string
	var kind Kind
	switch {
	case a.Expr != nil:
		var err error
		arg, kind, err = b.evalExpr(a.Expr)
		if err != nil {
			return "", 0, "", err
		}
	case a.Field != "":
		var ok bool
		arg, kind, ok = b.ref(a.Field)
		if !ok {
			arg, kind = "NULL", KString
		}
		if a.Field == "_time" && kind == KTime {
			switch fn {
			case "min", "max", "earliest", "latest", "first", "last", "values", "list", "range", "avg", "median", "sum":
				// Splunk reports _time aggregates as epoch seconds.
				arg, kind = numOf(arg, kind), KNumber
			}
		}
	case fn != "count":
		return "", 0, "", fmt.Errorf("%s needs a field", a.Func)
	}
	timeExpr, _, hasTime := b.ref("_time")

	str := func() string { return strOf(arg, kind) }
	numArg := func() string { return numOf(arg, kind) }
	plain := func() (string, Kind) {
		if kind == KDynamic {
			return str(), KString
		}
		return arg, kind
	}
	ordered := func(fnName string) (string, Kind, error) {
		v, k := plain()
		if !hasTime {
			if fnName == "argMax" {
				return w("any(" + v + ")"), k, nil
			}
			return w("anyLast(" + v + ")"), k, nil
		}
		return w(fnName + "(" + v + ", " + timeExpr + ")"), k, nil
	}

	switch fn {
	case "count":
		switch {
		case a.Expr != nil && kind == KBool:
			return w("countIf(" + arg + ")"), KNumber, name, nil
		case kind == KDynamic:
			// count() of a JSON subcolumn counts every row, present or
			// not; only the events that have the field should count.
			return w("countIf(" + arg + " IS NOT NULL)"), KNumber, name, nil
		case a.Expr != nil || a.Field != "":
			return w("count(" + arg + ")"), KNumber, name, nil
		}
		return w("count()"), KNumber, name, nil
	case "dc", "estdc":
		return w("uniqExact(" + str() + ")"), KNumber, name, nil
	case "sum", "avg", "min", "max":
		if (fn == "min" || fn == "max") && kind == KString {
			// As the in-process form (exec's agg.extreme): when every value
			// is a number they compare as numbers, which an eval'd value
			// held as text needs (max of "926724096" and "1011232768" is
			// the second); otherwise as text.
			n := numOf(arg, kind)
			return "if(" + w("countIf("+arg+" IS NOT NULL AND "+n+" IS NULL)") + " = 0, toString(" + w(fn+"("+n+")") + "), " + w(fn+"("+arg+")") + ")", KString, name, nil
		}
		if (fn == "min" || fn == "max") && kind == KTime {
			// fn is min or max here.
			// nosemgrep: logline-sql-raw-text
			return w(fn + "(" + arg + ")"), kind, name, nil
		}
		// fn is sum, avg, min or max here (the case above).
		// nosemgrep: logline-sql-raw-text
		return w(fn + "(" + numArg() + ")"), KNumber, name, nil
	case "sumsq":
		return w("sum(" + numArg() + " * " + numArg() + ")"), KNumber, name, nil
	case "median":
		return w("quantileExact(0.5)(" + numArg() + ")"), KNumber, name, nil
	case "stdev":
		return w("stddevSamp(" + numArg() + ")"), KNumber, name, nil
	case "stdevp":
		return w("stddevPop(" + numArg() + ")"), KNumber, name, nil
	case "var":
		return w("varSamp(" + numArg() + ")"), KNumber, name, nil
	case "varp":
		return w("varPop(" + numArg() + ")"), KNumber, name, nil
	case "range":
		return w("max("+numArg()+")") + " - " + w("min("+numArg()+")"), KNumber, name, nil
	case "mode":
		return "arrayElement(" + w("topK(1)("+str()+")") + ", 1)", KString, name, nil
	case "first", "latest":
		expr, k, err := ordered("argMax")
		return expr, k, name, err
	case "last", "earliest":
		expr, k, err := ordered("argMin")
		return expr, k, name, err
	case "values":
		return "arraySort(" + w("groupUniqArray("+str()+")") + ")", KArray, name, nil
	case "list":
		// Splunk's list keeps the first 100 values (list_maxsize).
		return w("groupArray(100)(" + str() + ")"), KArray, name, nil
	case "rate":
		// (latest - earliest) / (latest_time - earliest_time), over the
		// events that have the field; null when those times are equal.
		if !hasTime {
			return "", 0, "", fmt.Errorf("rate needs the _time field")
		}
		v := numArg()
		has := v + " IS NOT NULL"
		t := numOf(timeExpr, KTime)
		return fmt.Sprintf("(%s - %s) / nullIf(%s - %s, 0)",
			w(fmt.Sprintf("argMaxIf(%s, %s, %s)", v, timeExpr, has)), w(fmt.Sprintf("argMinIf(%s, %s, %s)", v, timeExpr, has)),
			w(fmt.Sprintf("maxIf(%s, %s)", t, has)), w(fmt.Sprintf("minIf(%s, %s)", t, has))), KNumber, name, nil
	}
	if m := percRe.FindStringSubmatch(fn); m != nil {
		p, err := strconv.ParseFloat(m[3], 64)
		if err != nil || p < 0 || p > 100 {
			return "", 0, "", fmt.Errorf("bad percentile in %s", a.Func)
		}
		level, err := num(p / 100)
		if err != nil {
			return "", 0, "", fmt.Errorf("bad percentile in %s", a.Func)
		}
		return w("quantileExact(" + level + ")(" + numArg() + ")"), KNumber, name, nil
	}
	return "", 0, "", fmt.Errorf("the aggregation function %s is not supported yet", a.Func)
}
