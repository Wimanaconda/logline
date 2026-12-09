// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// The third round of commands (#276; docs/COMPATIBILITY.md). The ones that
// stand for another command (regex, strcat, nomv, rangemap, addinfo,
// convert, foreach) compile as that command; the reporting commands that
// read the finished results (addtotals, addcoltotals, timewrap) run in
// the engine.

// pushEveryday compiles one of the third round's commands; handled is
// false for any other command.
func (b *Builder) pushEveryday(cmd spl.Command) (handled bool, err error) {
	switch c := cmd.(type) {
	case *spl.TailCmd:
		return true, b.tail(c)
	case *spl.ReverseCmd:
		return true, b.reverse()
	case *spl.RegexCmd:
		return true, b.where(c.Where())
	case *spl.StrcatCmd:
		return true, b.evalAll(c.Eval())
	case *spl.NomvCmd:
		return true, b.evalAll(c.Eval())
	case *spl.RangemapCmd:
		return true, b.evalAll(c.Eval())
	case *spl.AddinfoCmd:
		return true, b.evalAll(c.Eval(b.earliest, b.latest, b.opts.Now))
	case *spl.ConvertCmd:
		have, err := b.fieldNames(c.Patterns(), c.HasWildcards())
		if err != nil {
			return true, fmt.Errorf("convert: %w", err)
		}
		return true, b.evalAll(c.Eval(have))
	case *spl.ForeachCmd:
		have, err := b.fieldNames(c.Fields, c.HasWildcards())
		if err != nil {
			return true, fmt.Errorf("foreach: %w", err)
		}
		e, err := c.Eval(have)
		if err != nil {
			return true, err
		}
		return true, b.evalAll(e)
	case *spl.MakemvCmd:
		return true, b.makemv(c)
	case *spl.DeltaCmd:
		return true, b.delta(c)
	case *spl.AccumCmd:
		return true, b.accum(c)
	case *spl.MakeresultsCmd, *spl.EventcountCmd:
		return true, fmt.Errorf("%s is only allowed as the first command", cmd.Name())
	case *spl.AddtotalsCmd, *spl.AddcoltotalsCmd, *spl.TimewrapCmd:
		return true, b.stayInProcess(cmd, cmd.Name(), cmd.Name()+" runs in the engine")
	}
	return false, nil
}

// evalAll compiles the eval a command stands for; one with no
// assignments (a wildcard that matched nothing) changes nothing.
func (b *Builder) evalAll(e *spl.EvalCmd) error {
	if len(e.Assigns) == 0 {
		b.in = ""
		return nil
	}
	return b.eval(e)
}

// fieldNames lists the fields a command's patterns may reach: the
// columns the compiler knows, and with wildcards on events the
// search-time field paths they match, which a probe reads
// (wildcardPaths).
func (b *Builder) fieldNames(patterns []string, wildcards bool) ([]string, error) {
	names := b.schema.Names()
	if !wildcards {
		return names, nil
	}
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
	}
	for _, pat := range patterns {
		if !strings.Contains(pat, "*") {
			continue
		}
		paths, err := b.wildcardPaths(pat)
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			if !have[p] {
				have[p] = true
				names = append(names, p)
			}
		}
	}
	return names, nil
}

// arrayPath reads a search-time field named the way spath names what is
// in an array (a{} for the array's values, a{}.b for the b of each
// object in it, a{}.b{}.c deeper) as the multivalue field of those
// values, through ClickHouse's subcolumns of arrays of JSON objects
// (`fields`.`a`[].`b`). ok is false for a name without {}.
func arrayPath(prefix, path string) (string, bool) {
	if !strings.Contains(path, "{}") {
		return "", false
	}
	segs := strings.Split(path, "{}")
	if segs[0] == "" {
		return "", false
	}
	expr := prefix + "`fields`." + q(segs[0])
	depth := 0
	for i, seg := range segs[1:] {
		if seg == "" && i == len(segs)-2 {
			break // a trailing {}: the array itself
		}
		if !strings.HasPrefix(seg, ".") || len(seg) < 2 {
			return "", false // {} must be followed by .key
		}
		expr += "[]." + q(seg[1:])
		depth++
	}
	for ; depth > 1; depth-- {
		expr = "arrayFlatten(" + expr + ")"
	}
	return jsonValues("ifNull(toJSONString(" + expr + "), '')"), true
}

// reverse numbers the rows in their order and turns that order around;
// the number stays the order of the rows after it.
func (b *Builder) reverse() error {
	b.gatherFirst()
	pos := b.rowNumber("reverse")
	b.order = []orderKey{{Name: pos, Desc: true, Hidden: true}}
	b.commit(b.wrap("*", "ORDER BY "+b.orderSQL()), b.schema.clone())
	return nil
}

// tail is reverse with a limit: the last N rows, last first.
func (b *Builder) tail(cmd *spl.TailCmd) error {
	b.gatherFirst()
	pos := b.rowNumber("tail")
	b.order = []orderKey{{Name: pos, Desc: true, Hidden: true}}
	b.commit(b.wrap("*", "ORDER BY "+b.orderSQL(), fmt.Sprintf("LIMIT %d", cmd.N)), b.schema.clone())
	return nil
}

// makemv splits a field's text into a multivalue field: at each
// delimiter, or into the tokenizer's matches (its first group when it
// has one, as extractAll gives). A missing field becomes an empty
// multivalue, as a rex with max_match does; a multivalue one is left
// alone.
func (b *Builder) makemv(cmd *spl.MakemvCmd) error {
	expr, kind, ok := b.ref(cmd.Field)
	if !ok || kind == KArray {
		b.in = ""
		return nil
	}
	v := strKeepNull(expr, kind)
	s := "ifNull(" + v + ", '')"
	arr := "splitByString(" + lit(cmd.Delim) + ", " + s + ")"
	if cmd.Tokenizer != "" {
		arr = "extractAll(" + s + ", " + lit(cmd.Tokenizer) + ")"
	}
	if !cmd.AllowEmpty {
		arr = "arrayFilter(__v -> __v != '', " + arr + ")"
	}
	value := "if(" + v + " IS NULL, [], " + arr + ")"
	b.setColumn(cmd.Field, value, KArray)
	return nil
}

// setColumn commits a layer that sets the column name to value, in
// place of the one there was.
func (b *Builder) setColumn(name, value string, kind Kind, clauses ...string) {
	sel := "*, " + value + " AS " + q(name)
	if _, exists := b.schema.Lookup(name); exists {
		sel = "* REPLACE (" + value + " AS " + q(name) + ")"
	}
	schema := b.schema.clone()
	schema.set(name, kind)
	b.commit(b.wrap(sel, clauses...), schema)
}

// numbered numbers the rows in their order (rowNumber) and returns the
// field's number expression over the next layer and the window that
// keeps to the rows where it is one, in order. A missing field is null.
func (b *Builder) numbered(prefix, field string) (num, window string) {
	b.gatherFirst()
	pos := b.rowNumber(prefix)
	expr, kind, ok := b.ref(field)
	if !ok {
		return "CAST(NULL AS Nullable(Float64))", ""
	}
	num = "toNullable(toFloat64(" + numOf(expr, kind) + "))"
	return num, "PARTITION BY isNull(" + num + ") ORDER BY " + b.column(pos)
}

// delta compiles `delta`: the difference between the field and its value
// p results before, counting only the results where it is a number;
// nothing where there is no such result or the field is not a number.
func (b *Builder) delta(cmd *spl.DeltaCmd) error {
	num, window := b.numbered("delta", cmd.Field)
	value := "CAST(NULL AS Nullable(Float64))"
	if window != "" {
		prev := fmt.Sprintf("lagInFrame(%s, %d, NULL) OVER (%s ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)", num, cmd.P, window)
		value = "(" + num + " - " + prev + ")"
	}
	b.setColumn(cmd.Output(), value, KNumber, "ORDER BY "+b.orderSQL())
	return nil
}

// accum compiles `accum`: the running total of the field over the
// results where it is a number. Without AS the total replaces the field
// there, and a value that is not a number stays as it was.
func (b *Builder) accum(cmd *spl.AccumCmd) error {
	expr, kind, ok := b.ref(cmd.Field)
	num, window := b.numbered("accum", cmd.Field)
	if window == "" {
		if cmd.As != "" {
			b.setColumn(cmd.As, "CAST(NULL AS Nullable(Float64))", KNumber, "ORDER BY "+b.orderSQL())
		} else {
			b.commit(b.wrap("*", "ORDER BY "+b.orderSQL()), b.schema.clone())
		}
		return nil
	}
	total := "sum(" + num + ") OVER (" + window + " ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)"
	value, outKind := "if(isNull("+num+"), NULL, "+total+")", KNumber
	if cmd.As == "" && ok && kind != KNumber && kind != KBool {
		// The field keeps a value that is not a number, so it is text.
		expr, kind, _ = b.ref(cmd.Field)
		value, outKind = "if(isNull("+num+"), "+strKeepNull(expr, kind)+", toString("+total+"))", KString
	}
	b.setColumn(cmd.Output(), value, outKind, "ORDER BY "+b.orderSQL())
	return nil
}

// dedupWindow compiles dedup with keepevents, keepempty or consecutive.
// The rows are numbered in their order (the sortby order when there is
// one); a row without one of the fields is never a duplicate, and the
// others are ranked within their values, or with consecutive within
// their run of the same values (the rows without a field not breaking
// a run). A row ranked past the count is a duplicate: left out, or with
// keepevents kept with the fields emptied. The rows without a field are
// kept with keepempty or keepevents.
func (b *Builder) dedupWindow(cmd *spl.DedupCmd) error {
	b.gatherFirst()
	pos := b.rowNumber("dedup")
	var keys, present []string
	for _, f := range cmd.Fields {
		expr, kind, ok := b.ref(f)
		if !ok {
			present = append(present, "0")
			continue
		}
		present = append(present, expr+" IS NOT NULL")
		if kind == KDynamic {
			expr = strOf(expr, kind)
		}
		keys = append(keys, expr)
	}
	empty := fmt.Sprintf("__dedup_empty%d", b.n)
	sel := "*, toUInt8(not(" + strings.Join(present, " AND ") + ")) AS " + q(empty)
	if len(keys) == 0 {
		keys = []string{"0"}
	}
	key := fmt.Sprintf("__dedup_key%d", b.n)
	sel += ", tuple(" + strings.Join(keys, ", ") + ") AS " + q(key)
	b.commit(b.wrap(sel), b.schema.clone())
	b.hidden = append(b.hidden, empty, key)
	b.begin()
	group := b.column(empty) + ", " + b.column(key)
	if cmd.Consecutive {
		start := fmt.Sprintf("__dedup_start%d", b.n)
		k := b.column(key)
		b.commit(b.wrap("*, toUInt8(lagInFrame("+k+", 1, "+k+") OVER (PARTITION BY "+b.column(empty)+" ORDER BY "+b.column(pos)+
			" ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) != "+k+") AS "+q(start)), b.schema.clone())
		b.hidden = append(b.hidden, start)
		b.begin()
		run := fmt.Sprintf("__dedup_run%d", b.n)
		b.commit(b.wrap("*, sum("+b.column(start)+") OVER (PARTITION BY "+b.column(empty)+" ORDER BY "+b.column(pos)+
			" ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS "+q(run)), b.schema.clone())
		b.hidden = append(b.hidden, run)
		b.begin()
		group = b.column(empty) + ", " + b.column(run)
	}
	rank := fmt.Sprintf("__dedup_rank%d", b.n)
	b.commit(b.wrap("*, row_number() OVER (PARTITION BY "+group+" ORDER BY "+b.column(pos)+") AS "+q(rank)), b.schema.clone())
	b.hidden = append(b.hidden, rank)
	b.begin()
	dup := fmt.Sprintf("(%s = 0 AND %s > %d)", b.column(empty), b.column(rank), cmd.Count)
	if !cmd.KeepEvents {
		keep := "NOT " + dup
		if !cmd.KeepEmpty {
			keep = b.column(empty) + " = 0 AND " + keep
		}
		b.commit(b.wrap("*", "WHERE "+keep, "ORDER BY "+b.orderSQL()), b.schema.clone())
		return nil
	}
	schema := b.schema.clone()
	var replace, added []string
	for _, f := range cmd.Fields {
		expr, kind, ok := b.ref(f)
		if !ok {
			continue
		}
		outKind := kind
		value := expr
		switch kind {
		case KDynamic:
			value, outKind = b.keepValue(expr, kind, "")
		case KArray:
			value = "if(" + dup + ", [], " + expr + ")"
		}
		if kind != KArray {
			value = "if(" + dup + ", NULL, " + value + ")"
		}
		item := value + " AS " + q(f)
		if _, exists := b.schema.Lookup(f); exists {
			replace = append(replace, item)
		} else {
			added = append(added, item)
		}
		schema.set(f, outKind)
	}
	b.commit(b.wrap(selectList(replace, added), "ORDER BY "+b.orderSQL()), schema)
	return nil
}

// chartBins buckets chart's row field into at most bins buckets, for
// chart bins=N without span=: on _time the smallest span of timechart's
// list that cuts the search's range into that many, on a number the
// smallest power of ten that cuts the values' range into that many
// (read over every row with a window).
func (b *Builder) chartBins(field string, bins int) error {
	expr, kind, ok := b.ref(field)
	if !ok {
		return nil
	}
	if kind == KTime {
		sp := binsSpan(b.latest.Sub(b.earliest), bins)
		if err := b.bin(&spl.BinCmd{Field: field, Span: sp.text()}); err != nil {
			return err
		}
		b.begin()
		return nil
	}
	b.gatherFirst()
	n := numOf(expr, kind)
	lo, hi := fmt.Sprintf("__bins_lo%d", b.n), fmt.Sprintf("__bins_hi%d", b.n)
	b.commit(b.wrap("*, min("+n+") OVER () AS "+q(lo)+", max("+n+") OVER () AS "+q(hi)), b.schema.clone())
	b.hidden = append(b.hidden, lo, hi)
	b.begin()
	expr, kind, _ = b.ref(field)
	n = numOf(expr, kind)
	l, h := b.column(lo), b.column(hi)
	size := fmt.Sprintf("pow(10, arrayFirst(__k -> floor(%s / pow(10, __k)) - floor(%s / pow(10, __k)) + 1 <= %d, arrayMap(__i -> toInt64(__i) - 12, range(40))))", h, l, bins)
	b.setColumn(field, "floor("+n+" / "+size+") * "+size, KNumber)
	b.begin()
	return nil
}

// binsSpan is the smallest span of timechart's automatic list that cuts
// rng into at most bins buckets, the longest when none does.
func binsSpan(rng time.Duration, bins int) span {
	cands := autoSpans()
	for _, c := range cands {
		if int(rng/c.Dur) <= bins {
			return c
		}
	}
	return cands[len(cands)-1]
}

// text writes a span as bin reads it.
func (s span) text() string {
	unit := map[string]string{"SECOND": "s", "MINUTE": "m", "HOUR": "h", "DAY": "d", "WEEK": "w", "MONTH": "mon", "QUARTER": "q", "YEAR": "y"}[s.Unit]
	return fmt.Sprintf("%d%s", s.N, unit)
}

// BaseMakeresults starts the query with makeresults' rows: count of
// them, each with the search's time (to the second) as _time, and with
// annotate the default fields, empty.
func (b *Builder) BaseMakeresults(cmd *spl.MakeresultsCmd) error {
	b.earliest, b.latest = b.opts.Earliest, b.opts.Latest
	b.in = ""
	schema := &Schema{}
	cols := []string{ts(b.opts.Now.Truncate(time.Second)) + " AS `_time`"}
	schema.set("_time", KTime)
	if cmd.Annotate {
		for _, f := range []string{"_raw", "host", "source", "sourcetype"} {
			cols = append(cols, "CAST(NULL AS Nullable(String)) AS "+q(f))
			schema.set(f, KString)
		}
	}
	b.sql = fmt.Sprintf("SELECT %s\nFROM (SELECT arrayJoin(range(%d)) AS `__row`)", strings.Join(cols, ", "), cmd.Count)
	b.schema = schema
	b.events = false
	b.n = 1
	b.shards, b.gather, b.states = false, false, nil
	return nil
}

// BaseEventcount starts the query from every event of the indexes
// eventcount names, whatever its time; the planner counts them with
// stats.
func (b *Builder) BaseEventcount(cmd *spl.EventcountCmd) error {
	if b.opts.Now.IsZero() {
		return errors.New("eventcount needs the search's clock")
	}
	b.earliest, b.latest = time.Unix(0, 0).UTC(), b.opts.Now
	return b.baseEvents(cmd.Search(), nil)
}
