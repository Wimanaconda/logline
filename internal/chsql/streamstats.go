// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// streamstats compiles `streamstats` to window aggregates in result order.
// The rows are numbered in their current order (newest first for events,
// which is the order Splunk streams them in) into a hidden column that
// also keeps the output in that order; each aggregation runs over a frame
// of the rows up to this one in its group:
//
//   - every row so far: ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW,
//     or AND 1 PRECEDING with current=false;
//   - window=N: the last N rows of the group (ROWS), or with BY fields and
//     global=true (Splunk's default) the rows of the group among the last N
//     rows of any group, which is a RANGE over the row number.
//
// A row whose frame is empty (the first one with current=false) gets no
// values, nor does a row without a BY field.
//
// The resets (reset_on_change, reset_before, reset_after) number the runs
// between resets into a hidden column that joins the partition, so each
// run is a window of its own. time_window=<span> makes the frame a RANGE
// over the row's time: the rows within that much time before it in the
// stream's time order (newest first for events, as Splunk streams them,
// or the order a sort put them in).
func (b *Builder) streamstats(cmd *spl.StreamstatsCmd) error {
	b.gatherFirst()
	timeDesc := true
	if len(b.order) > 0 && b.order[0].Name == "_time" && !b.order[0].Desc {
		timeDesc = false
	}
	pos := b.rowNumber("streamstats")
	w := b.byWindow(cmd.By)
	if cmd.ResetOnChange || cmd.ResetBefore != nil || cmd.ResetAfter != nil {
		run, err := b.streamstatsRuns(cmd, pos, w)
		if err != nil {
			return err
		}
		w = b.byWindow(cmd.By) // over the new layers
		w.partition = append([]string{b.column(run)}, w.partition...)
	}
	frameEnd := "CURRENT ROW"
	if !cmd.Current {
		frameEnd = "1 PRECEDING"
	}
	unit, frameStart := "ROWS", "UNBOUNDED PRECEDING"
	orderBy := b.column(pos)
	if cmd.TimeWindow != "" {
		sp, err := parseSpan(cmd.TimeWindow)
		if err != nil {
			return fmt.Errorf("streamstats time_window: %w", err)
		}
		if sp.Dur == 0 {
			return fmt.Errorf("streamstats time_window: %s is a calendar span; use seconds, minutes, hours, days or weeks", cmd.TimeWindow)
		}
		if !cmd.Current {
			return fmt.Errorf("streamstats time_window with current=false is not supported yet")
		}
		expr, kind, ok := b.ref("_time")
		if !ok || kind != KTime {
			return fmt.Errorf("streamstats time_window needs the _time field")
		}
		orderBy = "toUnixTimestamp64Milli(" + expr + ")"
		if timeDesc {
			orderBy += " DESC"
		}
		unit, frameStart = "RANGE", fmt.Sprintf("%d PRECEDING", sp.Dur.Milliseconds())
	}
	if cmd.Window > 0 {
		n := cmd.Window - 1 // with the current row, N rows back to this
		if !cmd.Current {
			n = cmd.Window
		}
		frameStart = fmt.Sprintf("%d PRECEDING", n)
		if n == 0 {
			frameStart = "CURRENT ROW"
		}
		if cmd.Global && len(w.partition) > 0 {
			unit = "RANGE"
		}
	}
	spec := "ORDER BY " + orderBy + " " + unit + " BETWEEN " + frameStart + " AND " + frameEnd
	if len(w.partition) > 0 {
		spec = "PARTITION BY " + strings.Join(w.partition, ", ") + " " + spec
	}
	none := w.none
	if !cmd.Current {
		empty := "count() OVER w = 0"
		if none == "" {
			none = empty
		} else {
			none += " OR " + empty
		}
	}
	replace, added, schema, err := b.windowAggs("streamstats", cmd.Aggs, "OVER w", none, cmd.AllNum)
	if err != nil {
		return err
	}
	b.commit(b.wrap(selectList(replace, added), "WINDOW w AS ("+spec+")", "ORDER BY "+b.orderSQL()), schema)
	return nil
}

// streamstatsRuns numbers the runs between resets into a hidden column
// and returns its name. Two layers: the first marks each row that starts
// a run (its BY values differ from the previous row's, or reset_before
// holds) and each row that ends one (reset_after holds); the second counts
// the marks up to each row, the ending ones from the row before, so a
// run's rows share a number.
func (b *Builder) streamstatsRuns(cmd *spl.StreamstatsCmd, pos string, w window) (string, error) {
	var starts, ends []string
	if cmd.ResetOnChange {
		key := "tuple(" + strings.Join(w.partition, ", ") + ")"
		starts = append(starts, "lagInFrame("+key+", 1, "+key+") OVER (ORDER BY "+b.column(pos)+" ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) != "+key)
	}
	if cmd.ResetBefore != nil {
		expr, kind, err := b.evalExpr(cmd.ResetBefore)
		if err != nil {
			return "", fmt.Errorf("streamstats reset_before: %w", err)
		}
		starts = append(starts, boolOf(expr, kind))
	}
	if cmd.ResetAfter != nil {
		expr, kind, err := b.evalExpr(cmd.ResetAfter)
		if err != nil {
			return "", fmt.Errorf("streamstats reset_after: %w", err)
		}
		ends = append(ends, boolOf(expr, kind))
	}
	start, end := fmt.Sprintf("__streamstats_start%d", b.n), fmt.Sprintf("__streamstats_end%d", b.n)
	sel := "*, " + orZero(starts) + " AS " + q(start) + ", " + orZero(ends) + " AS " + q(end)
	b.commit(b.wrap(sel), b.schema.clone())
	b.hidden = append(b.hidden, start, end)
	b.begin()
	run := fmt.Sprintf("__streamstats_run%d", b.n)
	order := "ORDER BY " + b.column(pos)
	// The first row's frame of earlier rows is empty, which sums to null.
	sel = "*, sum(" + b.column(start) + ") OVER (" + order + " ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)" +
		" + coalesce(sum(" + b.column(end) + ") OVER (" + order + " ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0) AS " + q(run)
	b.commit(b.wrap(sel), b.schema.clone())
	b.hidden = append(b.hidden, run)
	b.begin()
	return run, nil
}

// orZero is a UInt8 mark that is 1 when any of the conditions holds, or
// 0 when there are none.
func orZero(marks []string) string {
	if len(marks) == 0 {
		return "0"
	}
	return "toUInt8(" + strings.Join(marks, " OR ") + ")"
}
