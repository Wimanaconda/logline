// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// chart compiles `chart`. Without a column field it is stats by the row
// field. With one, SQL aggregates per (row, column) pair, ordered by row
// then column, and the in-process pivot turns the column values into
// columns, as for timechart: the column values are only known once the
// query has run. Results without the row field are dropped, as in stats;
// results without the column field count under nullstr with usenull=true
// (Splunk's default), and are dropped otherwise. Cells no result filled
// stay null, as in Splunk; timechart fills 0. span= buckets the row field
// first, as bin does; a where clause keeps the columns whose cells pass
// it, in place of limit.
func (b *Builder) chart(cmd *spl.ChartCmd) error {
	if cmd.Span != "" {
		if err := b.bin(&spl.BinCmd{Field: cmd.Over, Span: cmd.Span}); err != nil {
			return fmt.Errorf("chart: %w", err)
		}
		b.begin()
	} else if cmd.Bins > 0 {
		if err := b.chartBins(cmd.Over, cmd.Bins); err != nil {
			return fmt.Errorf("chart: %w", err)
		}
	}
	if cmd.By == "" {
		var by []string
		if cmd.Over != "" {
			by = []string{cmd.Over}
		}
		return b.stats(&spl.StatsCmd{Aggs: cmd.Aggs, By: by})
	}
	b.dropHidden()
	out := &Schema{}
	var sel, where []string
	// Read from a summary (summary.go), the row and the column come from
	// the summary's columns of the same names, which hold the values its
	// stats grouped by: the column is rendered from them as below.
	reads := b.opts.Summary != nil && !b.sumDone && !b.opts.Summary.Build
	sumRow, sumCol := summaryAlias+"."+q(cmd.Over), summaryAlias+"."+q(cmd.By)

	rowExpr, rowKind, ok := b.ref(cmd.Over)
	switch {
	case !ok:
		// Splunk returns nothing when the row field never exists.
		rowExpr, rowKind = "NULL", KString
		where = append(where, "0")
		if reads {
			b.summaryFail("the row field %s does not exist", cmd.Over)
		}
	default:
		where = append(where, rowExpr+" IS NOT NULL")
		if rowKind == KDynamic {
			rowExpr, rowKind = strOf(rowExpr, rowKind), KString
		}
	}
	sel = append(sel, rowExpr+" AS "+q(cmd.Over))
	out.Fields = append(out.Fields, Field{Name: cmd.Over, Kind: rowKind})

	colExpr, colKind, ok := b.ref(cmd.By)
	// The summary's column holds the value as stats keeps it: text for a
	// field of the events' fields.
	sumKind := colKind
	if sumKind == KDynamic {
		sumKind = KString
	}
	switch {
	case !ok && cmd.UseNull:
		colExpr = lit(cmd.NullStr)
		sumCol = colExpr
		if reads {
			b.summaryFail("the column field %s does not exist", cmd.By)
		}
	case !ok:
		colExpr = "NULL"
		where = append(where, "0")
		if reads {
			b.summaryFail("the column field %s does not exist", cmd.By)
		}
	case cmd.UseNull:
		colExpr = "if(" + colExpr + " IS NULL, " + lit(cmd.NullStr) + ", " + strOf(colExpr, colKind) + ")"
		sumCol = "if(" + sumCol + " IS NULL, " + lit(cmd.NullStr) + ", " + strOf(sumCol, sumKind) + ")"
	default:
		where = append(where, colExpr+" IS NOT NULL")
		colExpr = strOf(colExpr, colKind)
		sumCol = strOf(sumCol, sumKind)
	}
	sel = append(sel, colExpr+" AS "+q(cmd.By))
	out.Fields = append(out.Fields, Field{Name: cmd.By, Kind: KString})

	var values, aggs []string
	for _, a := range cmd.Aggs {
		expr, kind, name, err := b.agg(a)
		if err != nil {
			return fmt.Errorf("chart: %w", err)
		}
		if _, dup := out.Lookup(name); dup {
			return fmt.Errorf("chart: the output field %s is produced twice; use AS to name one of them", name)
		}
		aggs = append(aggs, expr+" AS "+q(name))
		out.Fields = append(out.Fields, Field{Name: name, Kind: kind})
		values = append(values, name)
	}
	group := []string{q(cmd.Over), q(cmd.By)}
	sumKeys := []string{sumRow + " AS " + q(cmd.Over), sumCol + " AS " + q(cmd.By)}
	layer, err := b.summaryLayer("chart", sel, group, sumKeys, aggs, "WHERE "+strings.Join(where, " AND "), "ORDER BY "+strings.Join(group, ", "))
	if err != nil {
		return err
	}
	b.commit(layer, out)
	pivot := &Pivot{RowField: cmd.Over, SeriesField: cmd.By, Values: values,
		Limit: cmd.Limit, Bottom: cmd.Bottom, UseOther: cmd.UseOther, OtherStr: cmd.OtherStr}
	if w := cmd.Where; w != nil {
		pivot.Where = &SeriesWhere{Agg: w.Agg, Top: w.Top, Bottom: w.Bottom, NotIn: w.NotIn, Op: w.Op, Value: w.Value}
	}
	b.post = append(b.post, pivot)
	b.inProcess = "a chart pivot"
	b.events = false
	b.order = nil
	return nil
}
