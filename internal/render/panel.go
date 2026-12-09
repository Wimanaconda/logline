// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/dashboard"
)

// Result is a panel's search result as the engine answered it.
type Result struct {
	Columns []string
	Rows    []map[string]any
	Events  bool
	Limited bool
}

// PanelResult is one panel and what its search gave: a result, or the
// error the panel shows instead.
type PanelResult struct {
	Panel  dashboard.Panel
	Result *Result
	Err    string
}

// Box is a rectangle on the canvas.
type Box struct{ X, Y, W, H float64 }

// Options are what drawing needs besides the result.
type Options struct {
	// Loc is the zone times are shown in; nil is UTC.
	Loc *time.Location
	// World is the map's countries (GeoJSON), for map panels.
	World *World
}

func (o Options) loc() *time.Location {
	if o.Loc == nil {
		return time.UTC
	}
	return o.Loc
}

// DrawPanel draws one panel in b: its frame and title, then its result.
func DrawPanel(c Canvas, b Box, pr PanelResult, o Options) {
	p := pr.Panel
	c.Rect(b.X, b.Y, b.W, b.H, colPanel, colBorder, 0.8)
	title := p.Title
	if title == "" {
		title = p.Type
	}
	meta := ""
	if pr.Result != nil {
		unit := "rows"
		if pr.Result.Events {
			unit = "events"
		}
		if len(pr.Result.Rows) == 1 {
			unit = strings.TrimSuffix(unit, "s")
		}
		meta = fmtNum(float64(len(pr.Result.Rows)), 0, unit)
		if pr.Result.Limited {
			meta += " (capped)"
		}
	}
	mw := textWidth(meta, 7, Sans)
	c.Text(b.X+8, b.Y+14, fit(title, b.W-24-mw, 9, SansBold), 9, colText, Start, SansBold)
	c.Text(b.X+b.W-8, b.Y+14, meta, 7, colMuted, End, Sans)
	c.Path([]Pt{{b.X, b.Y + 21}, {b.X + b.W, b.Y + 21}}, false, "", colBorder, 0.6)
	in := Box{b.X + 8, b.Y + 27, b.W - 16, b.H - 33}
	switch {
	case pr.Err != "":
		note(c, in, pr.Err, colBad)
		return
	case pr.Result == nil || len(pr.Result.Rows) == 0:
		note(c, in, "No results in this time range.", colMuted)
		return
	}
	d := drawer{c: c, b: in, r: pr.Result, opt: p.Options, o: o}
	defer func() {
		// A result the drawing does not expect shows as a note, not a
		// failed report.
		if e := recover(); e != nil {
			c.Rect(in.X, in.Y, in.W, in.H, colPanel, "", 0)
			note(c, in, fmt.Sprintf("cannot draw: %v", e), colBad)
		}
	}()
	switch p.Type {
	case "table":
		d.table()
	case "single":
		d.single()
	case "gauge":
		d.gauge()
	case "pie":
		d.pie()
	case "bar":
		d.bars()
	case "scatter":
		d.scatter()
	case "heatmap":
		d.heatmap()
	case "map":
		d.mapPanel()
	case "events":
		d.events()
	default:
		d.lines(p.Type == "area")
	}
}

func note(c Canvas, b Box, s string, color string) {
	c.Text(b.X+b.W/2, b.Y+b.H/2, fit(s, b.W-8, 8, Sans), 8, color, Middle, Sans)
}

type drawer struct {
	c   Canvas
	b   Box
	r   *Result
	opt map[string]any
	o   Options
}

// ---- the result's shape ------------------------------------------------------------

func (d drawer) str(key string) string {
	s, _ := d.opt[key].(string)
	return strings.TrimSpace(s)
}

func (d drawer) flag(key string, def bool) bool {
	if v, ok := d.opt[key].(bool); ok {
		return v
	}
	return def
}

func (d drawer) number(key string) (float64, bool) {
	switch v := d.opt[key].(type) {
	case float64:
		return v, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return f, err == nil
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	}
	return 0, false
}

func (d drawer) decimals() int {
	if v, ok := d.number("decimals"); ok {
		return int(v)
	}
	return -1
}

func (d drawer) val(v float64) string { return fmtNum(v, d.decimals(), d.str("unit")) }

func (d drawer) has(col string) bool {
	for _, c := range d.r.Columns {
		if c == col {
			return true
		}
	}
	return false
}

// pick is the column the option names, when the result has it, else def.
func (d drawer) pick(key, def string) string {
	if v := d.str(key); v != "" && d.has(v) {
		return v
	}
	return def
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case int32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case uint32:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}

func toTime(v any) (time.Time, bool) {
	switch x := v.(type) {
	case time.Time:
		return x, true
	case string:
		for _, l := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.000", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(l, x); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

func (d drawer) text(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		if t, ok := toTime(x); ok && len(x) >= 19 {
			return t.In(d.o.loc()).Format("2006-01-02 15:04:05")
		}
		return x
	case time.Time:
		return x.In(d.o.loc()).Format("2006-01-02 15:04:05")
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = d.text(e)
		}
		return strings.Join(parts, ", ")
	}
	if f, ok := toFloat(v); ok {
		return fmtNum(f, -1, "")
	}
	b, _ := json.Marshal(v) // best effort: a value JSON cannot hold shows as empty
	return string(b)
}

// numeric is the columns whose every value is a number or null.
func (d drawer) numeric() map[string]bool {
	out := map[string]bool{}
	for _, c := range d.r.Columns {
		ok := len(d.r.Rows) > 0
		for _, r := range d.r.Rows {
			if r[c] == nil {
				continue
			}
			if _, n := toFloat(r[c]); !n {
				ok = false
				break
			}
		}
		if ok {
			out[c] = true
		}
	}
	return out
}

// shape is the category column (a time series's _time, else the first
// text column), the series (the numeric columns, or the named ones), and
// whether it is a time series, as the browser's panels read a result.
func (d drawer) shape() (x string, series []string, timed bool) {
	num := d.numeric()
	cols := d.r.Columns
	timed = len(cols) > 0 && cols[0] == "_time"
	if timed {
		for _, r := range d.r.Rows {
			if _, ok := toTime(r["_time"]); !ok {
				timed = false
				break
			}
		}
	}
	if timed {
		x = "_time"
	} else {
		for _, c := range cols {
			if !num[c] {
				x = c
				break
			}
		}
		if x == "" && len(cols) > 1 {
			x = cols[0]
		}
	}
	x = d.pick("x", x)
	if raw, ok := d.opt["series"].([]any); ok {
		for _, s := range raw {
			if name, _ := s.(string); name != "" && d.has(name) {
				series = append(series, name)
			}
		}
	}
	if len(series) == 0 {
		for _, c := range cols {
			if num[c] && c != x {
				series = append(series, c)
			}
		}
	}
	if len(series) == 0 {
		for _, c := range cols {
			if c != x {
				series = append(series, c)
				break
			}
		}
	}
	return x, series, timed && x == "_time"
}

// ---- axes ----------------------------------------------------------------------------

type plot struct {
	Box
	lo, hi float64
}

func (p plot) y(v float64) float64 { return p.Y + p.H - (v-p.lo)/(p.hi-p.lo)*p.H }

// valueAxis draws horizontal grid lines and labels for lo..hi on the
// left of b and returns the area left for the plot.
func (d drawer) valueAxis(b Box, lo, hi float64) plot {
	lo, hi, step := niceScale(lo, hi, 4)
	labels := []string{}
	lw := 0.0
	for v := lo; v <= hi+step/2; v += step {
		s := compact(v)
		labels = append(labels, s)
		lw = math.Max(lw, textWidth(s, 7, Sans))
	}
	p := plot{Box{b.X + lw + 6, b.Y + 4, b.W - lw - 6, b.H - 4}, lo, hi}
	for i, s := range labels {
		v := lo + float64(i)*step
		y := p.y(v)
		d.c.Path([]Pt{{p.X, y}, {p.X + p.W, y}}, false, "", colGrid, 0.6)
		d.c.Text(p.X-4, y+2.5, s, 7, colMuted, End, Sans)
	}
	return p
}

func (d drawer) legend(names []string, b *Box) {
	if len(names) < 2 || !d.flag("legend", true) {
		return
	}
	x := b.X + b.W
	for i := len(names) - 1; i >= 0; i-- {
		label := fit(names[i], 90, 7, Sans)
		w := textWidth(label, 7, Sans) + 12
		if x-w < b.X {
			break
		}
		x -= w
		d.c.Rect(x, b.Y+1, 6, 6, seriesColor(i), "", 0)
		d.c.Text(x+9, b.Y+7, label, 7, colMuted, Start, Sans)
	}
	b.Y += 12
	b.H -= 12
}

func (d drawer) values(col string) []float64 {
	out := make([]float64, len(d.r.Rows))
	for i, r := range d.r.Rows {
		f, ok := toFloat(r[col])
		if !ok {
			f = math.NaN()
		}
		out[i] = f
	}
	return out
}

func extent(series ...[]float64) (float64, float64) {
	lo, hi := math.Inf(1), math.Inf(-1)
	for _, s := range series {
		for _, v := range s {
			if !math.IsNaN(v) {
				lo, hi = math.Min(lo, v), math.Max(hi, v)
			}
		}
	}
	if math.IsInf(lo, 1) {
		return 0, 1
	}
	return lo, hi
}

// ---- line, area, bar ---------------------------------------------------------------

func (d drawer) lines(area bool) {
	x, series, timed := d.shape()
	b := d.b
	d.legend(series, &b)
	data := make([][]float64, len(series))
	for i, s := range series {
		data[i] = d.values(s)
	}
	stacked := d.flag("stacked", false)
	if stacked {
		for i := 1; i < len(data); i++ {
			for j := range data[i] {
				if !math.IsNaN(data[i-1][j]) {
					data[i][j] = nz(data[i][j]) + data[i-1][j]
				}
			}
		}
	}
	lo, hi := extent(data...)
	if d.flag("zero", true) {
		lo = math.Min(lo, 0)
	}
	b.H -= 12 // the x labels
	p := d.valueAxis(b, lo, hi)
	n := len(d.r.Rows)
	xs := make([]float64, n)
	if timed {
		t0, _ := toTime(d.r.Rows[0]["_time"])
		t1, _ := toTime(d.r.Rows[n-1]["_time"])
		span := t1.Sub(t0).Seconds()
		for i, r := range d.r.Rows {
			t, _ := toTime(r["_time"])
			if span > 0 {
				xs[i] = p.X + t.Sub(t0).Seconds()/span*p.W
			} else {
				xs[i] = p.X + p.W/2
			}
		}
		d.timeLabels(p, t0, t1)
	} else {
		for i := range xs {
			xs[i] = p.X + (float64(i)+0.5)/float64(n)*p.W
		}
		d.categoryLabels(p, x, xs)
	}
	for i := len(series) - 1; i >= 0; i-- {
		color := seriesColor(i)
		var run []Pt
		flush := func() {
			if len(run) == 0 {
				return
			}
			if area {
				base := p.y(math.Max(p.lo, 0))
				poly := append([]Pt{{run[0].X, base}}, run...)
				poly = append(poly, Pt{run[len(run)-1].X, base})
				d.c.Path(poly, true, mix(color, colPanel, 0.25), "", 0)
			}
			if len(run) == 1 {
				d.c.Circle(run[0].X, run[0].Y, 1.6, color, "")
			} else {
				d.c.Path(run, false, "", color, 1.4)
			}
			run = nil
		}
		for j, v := range data[i] {
			if math.IsNaN(v) {
				flush()
				continue
			}
			run = append(run, Pt{xs[j], p.y(v)})
		}
		flush()
	}
}

func nz(v float64) float64 {
	if math.IsNaN(v) {
		return 0
	}
	return v
}

func (d drawer) timeLabels(p plot, t0, t1 time.Time) {
	layout := "15:04"
	if t1.Sub(t0) >= 48*time.Hour {
		layout = "01-02"
	} else if t1.Sub(t0) >= 20*time.Hour {
		layout = "01-02 15:04"
	}
	loc := d.o.loc()
	for _, f := range []float64{0, 0.5, 1} {
		t := t0.Add(time.Duration(f * float64(t1.Sub(t0))))
		anchor := Middle
		if f == 0 {
			anchor = Start
		} else if f == 1 {
			anchor = End
		}
		d.c.Text(p.X+f*p.W, p.Y+p.H+10, t.In(loc).Format(layout), 7, colMuted, anchor, Sans)
	}
}

func (d drawer) categoryLabels(p plot, x string, xs []float64) {
	if x == "" || len(xs) == 0 {
		return
	}
	slot := p.W / float64(len(xs))
	every := int(math.Ceil(40 / math.Max(slot, 1)))
	for i, r := range d.r.Rows {
		if i%every != 0 {
			continue
		}
		d.c.Text(xs[i], p.Y+p.H+10, fit(d.text(r[x]), slot*float64(every)-2, 7, Sans), 7, colMuted, Middle, Sans)
	}
}

func (d drawer) bars() {
	x, series, _ := d.shape()
	b := d.b
	d.legend(series, &b)
	rows := d.r.Rows
	if len(rows) > 40 {
		rows = rows[:40]
	}
	data := make([][]float64, len(series))
	for i, s := range series {
		data[i] = d.values(s)[:len(rows)]
	}
	stacked := d.flag("stacked", false)
	lo, hi := 0.0, 1.0
	if stacked {
		for j := range rows {
			sum := 0.0
			for i := range data {
				sum += nz(data[i][j])
			}
			hi = math.Max(hi, sum)
		}
	} else {
		lo, hi = extent(data...)
		lo = math.Min(lo, 0)
	}
	if d.flag("horizontal", false) {
		d.hbars(b, x, rows, data, lo, hi, stacked)
		return
	}
	b.H -= 12
	p := d.valueAxis(b, lo, hi)
	slot := p.W / float64(len(rows))
	xs := make([]float64, len(rows))
	for j := range rows {
		xs[j] = p.X + (float64(j)+0.5)*slot
		base := 0.0
		bw := slot * 0.7
		if !stacked {
			bw /= float64(len(series))
		}
		for i := range series {
			v := nz(data[i][j])
			x0 := p.X + float64(j)*slot + slot*0.15
			if !stacked {
				x0 += float64(i) * bw
			}
			top, bottom := p.y(base+v), p.y(base)
			if stacked {
				base += v
			}
			d.c.Rect(x0, math.Min(top, bottom), bw, math.Abs(bottom-top), seriesColor(i), "", 0)
		}
	}
	d.categoryLabels(p, x, xs)
}

func (d drawer) hbars(b Box, x string, rows []map[string]any, data [][]float64, lo, hi float64, stacked bool) {
	lw := 0.0
	for _, r := range rows {
		lw = math.Max(lw, textWidth(fit(d.text(r[x]), 110, 7, Sans), 7, Sans))
	}
	lo, hi, _ = niceScale(lo, hi, 4)
	area := Box{b.X + lw + 6, b.Y, b.W - lw - 6, b.H}
	slot := area.H / float64(len(rows))
	xOf := func(v float64) float64 { return area.X + (v-lo)/(hi-lo)*area.W }
	for j, r := range rows {
		y := area.Y + float64(j)*slot
		d.c.Text(area.X-4, y+slot/2+2.5, fit(d.text(r[x]), 110, 7, Sans), 7, colMuted, End, Sans)
		base := 0.0
		bh := slot * 0.7
		if !stacked {
			bh /= float64(len(data))
		}
		for i := range data {
			v := nz(data[i][j])
			y0 := y + slot*0.15
			if !stacked {
				y0 += float64(i) * bh
			}
			x0, x1 := xOf(base), xOf(base+v)
			if stacked {
				base += v
			}
			d.c.Rect(math.Min(x0, x1), y0, math.Abs(x1-x0), bh, seriesColor(i), "", 0)
			if d.flag("labels", false) && !stacked {
				d.c.Text(math.Max(x0, x1)+3, y0+bh/2+2.5, d.val(v), 6.5, colMuted, Start, Sans)
			}
		}
	}
}

// ---- pie ------------------------------------------------------------------------------

func (d drawer) pie() {
	x, series, _ := d.shape()
	val := series[0]
	type slice struct {
		name string
		v    float64
	}
	var all []slice
	for _, r := range d.r.Rows {
		f, _ := toFloat(r[val])
		all = append(all, slice{d.text(r[x]), math.Max(0, f)})
	}
	limit := 10
	if n, ok := d.number("limit"); ok && n > 0 {
		limit = int(n)
	}
	if len(all) > limit {
		rest := 0.0
		for _, s := range all[limit:] {
			rest += s.v
		}
		all = append(all[:limit], slice{"other", rest})
	}
	total := 0.0
	for _, s := range all {
		total += s.v
	}
	b := d.b
	lw := math.Min(b.W*0.45, 150)
	r := math.Min(b.W-lw-12, b.H) / 2 * 0.92
	cx, cy := b.X+r+4, b.Y+b.H/2
	a := -math.Pi / 2
	for i, s := range all {
		if total <= 0 || s.v <= 0 {
			continue
		}
		sweep := s.v / total * 2 * math.Pi
		pts := []Pt{{cx, cy}}
		steps := int(math.Max(2, sweep/(math.Pi/36)))
		for k := 0; k <= steps; k++ {
			t := a + sweep*float64(k)/float64(steps)
			pts = append(pts, Pt{cx + r*math.Cos(t), cy + r*math.Sin(t)})
		}
		d.c.Path(pts, true, seriesColor(i), colPanel, 0.8)
		a += sweep
	}
	if d.flag("donut", true) {
		d.c.Circle(cx, cy, r*0.58, colPanel, "")
		d.c.Text(cx, cy+4, d.val(total), math.Min(14, r*0.3), colText, Middle, SansBold)
	}
	ly := b.Y + math.Max(0, (b.H-float64(len(all))*12)/2)
	for i, s := range all {
		if ly+10 > b.Y+b.H {
			break
		}
		lx := b.X + b.W - lw
		d.c.Rect(lx, ly+1, 7, 7, seriesColor(i), "", 0)
		pct := ""
		if total > 0 {
			pct = fmt.Sprintf(" %.1f%%", s.v/total*100)
		}
		d.c.Text(lx+11, ly+8, fit(s.name, lw-50, 7.5, Sans), 7.5, colText, Start, Sans)
		d.c.Text(b.X+b.W, ly+8, pct, 7.5, colMuted, End, Sans)
		ly += 12
	}
}

// ---- table, single, gauge, events ----------------------------------------------------

func (d drawer) table() {
	b := d.b
	cols := d.r.Columns
	num := d.numeric()
	limit := 200
	if n, ok := d.number("rows"); ok && n > 0 {
		limit = int(n)
	}
	// Widths by content, at least the header's, shared out over the box.
	want := make([]float64, len(cols))
	sum := 0.0
	for i, c := range cols {
		w := textWidth(c, 7.5, SansBold)
		for _, r := range d.r.Rows[:min(len(d.r.Rows), 30)] {
			w = math.Max(w, textWidth(d.text(r[c]), 7.5, Sans))
		}
		want[i] = math.Min(w, 220) + 10
		sum += want[i]
	}
	scale := b.W / math.Max(sum, 1)
	xs := make([]float64, len(cols)+1)
	xs[0] = b.X
	for i := range cols {
		xs[i+1] = xs[i] + want[i]*scale
	}
	row := func(y float64, cells []string, font Font, color string) {
		for i, s := range cells {
			w := xs[i+1] - xs[i] - 6
			if num[cols[i]] {
				d.c.Text(xs[i+1]-4, y, fit(s, w, 7.5, font), 7.5, color, End, font)
			} else {
				d.c.Text(xs[i]+2, y, fit(s, w, 7.5, font), 7.5, color, Start, font)
			}
		}
	}
	row(b.Y+8, cols, SansBold, colText)
	d.c.Path([]Pt{{b.X, b.Y + 12}, {b.X + b.W, b.Y + 12}}, false, "", colBorder, 0.6)
	y := b.Y + 23
	shown := 0
	for _, r := range d.r.Rows {
		if shown >= limit || y > b.Y+b.H-12 {
			break
		}
		cells := make([]string, len(cols))
		for i, c := range cols {
			cells[i] = d.text(r[c])
		}
		row(y, cells, Sans, colText)
		y += 11
		shown++
	}
	if shown < len(d.r.Rows) {
		d.c.Text(b.X, b.Y+b.H-1, fmt.Sprintf("First %s of %s rows.", fmtNum(float64(shown), 0, ""), fmtNum(float64(len(d.r.Rows)), 0, "")), 7, colMuted, Start, Sans)
	}
}

// pickValue is the number a single value or gauge shows: the chosen
// field, or the first numeric column, of the first row, or of the newest
// complete bucket of a time series.
func (d drawer) pickValue() (string, float64, bool) {
	_, series, timed := d.shape()
	num := d.numeric()
	field := d.pick("value", "")
	if field == "" {
		for _, s := range series {
			if num[s] {
				field = s
				break
			}
		}
	}
	if field == "" {
		return "", 0, false
	}
	rows := d.r.Rows
	row := rows[0]
	if timed {
		var have []map[string]any
		for _, r := range rows {
			if r[field] != nil {
				have = append(have, r)
			}
		}
		if len(have) == 0 {
			return field, 0, false
		}
		i := len(have) - 1
		if d.flag("complete", true) && len(have) > 2 {
			i--
		}
		row = have[i]
	}
	v, ok := toFloat(row[field])
	return field, v, ok
}

func (d drawer) thresholdColor(v float64) string {
	warn, hasWarn := d.number("warn")
	bad, hasBad := d.number("bad")
	inv := d.flag("invert", false)
	switch {
	case hasBad && ((!inv && v >= bad) || (inv && v <= bad)):
		return colBad
	case hasWarn && ((!inv && v >= warn) || (inv && v <= warn)):
		return colWarn
	case hasWarn || hasBad:
		return colOK
	}
	return colAccent
}

func (d drawer) single() {
	field, v, ok := d.pickValue()
	b := d.b
	label := d.str("label")
	if label == "" {
		label = field
	}
	size := math.Min(b.H*0.42, 34)
	if !ok {
		d.c.Text(b.X+b.W/2, b.Y+b.H/2, "—", size, colMuted, Middle, SansBold)
		return
	}
	text := fmtNum(v, d.decimals(), "")
	if u := d.str("unit"); u != "" {
		text += " " + u
	}
	d.c.Text(b.X+b.W/2, b.Y+b.H/2+size*0.3, fit(text, b.W, size, SansBold), size, d.thresholdColor(v), Middle, SansBold)
	d.c.Text(b.X+b.W/2, b.Y+b.H/2+size*0.3+12, fit(label, b.W, 8, Sans), 8, colMuted, Middle, Sans)
}

func (d drawer) gauge() {
	field, v, ok := d.pickValue()
	b := d.b
	lo, hi := 0.0, 100.0
	if x, has := d.number("min"); has {
		lo = x
	}
	if x, has := d.number("max"); has {
		hi = x
	} else if ok && v > hi {
		hi = math.Ceil(v * 1.2)
	}
	if hi <= lo {
		hi = lo + 1
	}
	r := math.Min(b.W/2, b.H*0.62) * 0.85
	cx, cy := b.X+b.W/2, b.Y+b.H*0.62
	arc := func(from, to float64) []Pt {
		var pts []Pt
		for k := 0; k <= 40; k++ {
			t := from + (to-from)*float64(k)/40
			pts = append(pts, Pt{cx + r*math.Cos(t), cy + r*math.Sin(t)})
		}
		return pts
	}
	start, end := math.Pi*5/6, math.Pi*13/6 // 210 degrees of sweep, open at the bottom
	width := math.Max(6, r*0.16)
	d.c.Path(arc(start, end), false, "", colGrid, width)
	frac := 0.0
	if ok {
		frac = math.Max(0, math.Min(1, (v-lo)/(hi-lo)))
	}
	color := d.thresholdColor(v)
	if frac > 0 {
		d.c.Path(arc(start, start+(end-start)*frac), false, "", color, width)
	}
	text := "—"
	if ok {
		text = d.val(v)
	}
	d.c.Text(cx, cy+4, fit(text, r*1.6, math.Min(r*0.32, 20), SansBold), math.Min(r*0.32, 20), color, Middle, SansBold)
	label := d.str("label")
	if label == "" {
		label = field
	}
	d.c.Text(cx, cy+r*0.45+8, fit(label, b.W, 7.5, Sans), 7.5, colMuted, Middle, Sans)
	d.c.Text(cx+r*math.Cos(start), cy+r*math.Sin(start)+12, compact(lo), 7, colMuted, Middle, Sans)
	d.c.Text(cx+r*math.Cos(end), cy+r*math.Sin(end)+12, compact(hi), 7, colMuted, Middle, Sans)
}

func (d drawer) events() {
	b := d.b
	rows := append([]map[string]any(nil), d.r.Rows...)
	sort.SliceStable(rows, func(i, j int) bool {
		ti, _ := toTime(rows[i]["_time"])
		tj, _ := toTime(rows[j]["_time"])
		return ti.After(tj)
	})
	limit := 50
	if n, ok := d.number("rows"); ok && n > 0 {
		limit = int(n)
	}
	var fields []string
	for _, f := range strings.Split(d.str("fields"), ",") {
		if f = strings.TrimSpace(f); f != "" {
			fields = append(fields, f)
		}
	}
	tw := textWidth("2006-01-02 15:04:05", 7, Sans) + 8
	y := b.Y + 8
	shown := 0
	for _, r := range rows {
		step := 11.0
		if len(fields) > 0 {
			step = 20
		}
		if shown >= limit || y+step-8 > b.Y+b.H {
			break
		}
		if t, ok := toTime(r["_time"]); ok {
			d.c.Text(b.X, y, t.In(d.o.loc()).Format("2006-01-02 15:04:05"), 7, colMuted, Start, Sans)
		}
		raw, _ := r["_raw"].(string)
		if raw == "" {
			var parts []string
			for _, c := range d.r.Columns {
				if c != "_time" {
					parts = append(parts, c+"="+d.text(r[c]))
				}
			}
			raw = strings.Join(parts, " ")
		}
		raw = strings.Join(strings.Fields(raw), " ")
		d.c.Text(b.X+tw, y, fit(raw, b.W-tw, 7, Mono), 7, colText, Start, Mono)
		if len(fields) > 0 {
			var kv []string
			for _, f := range fields {
				if r[f] != nil {
					kv = append(kv, f+"="+d.text(r[f]))
				}
			}
			d.c.Text(b.X+tw, y+9, fit(strings.Join(kv, "  "), b.W-tw, 6.5, Sans), 6.5, colMuted, Start, Sans)
		}
		y += step
		shown++
	}
	if shown < len(rows) {
		d.c.Text(b.X, b.Y+b.H-1, fmt.Sprintf("Newest %s of %s events.", fmtNum(float64(shown), 0, ""), fmtNum(float64(len(rows)), 0, "")), 7, colMuted, Start, Sans)
	}
}

// ---- scatter, heatmap --------------------------------------------------------------------

func (d drawer) scatter() {
	num := d.numeric()
	var nums, texts []string
	for _, c := range d.r.Columns {
		if num[c] {
			nums = append(nums, c)
		} else if c != "_time" {
			texts = append(texts, c)
		}
	}
	if len(nums) < 2 && (d.str("x") == "" || d.str("y") == "") {
		panic("a scatter needs two numeric columns")
	}
	x := d.pick("x", nums[0])
	y := ""
	for _, c := range nums {
		if c != x {
			y = c
			break
		}
	}
	y = d.pick("y", y)
	group := ""
	if len(texts) > 0 {
		group = texts[0]
	}
	group = d.pick("group", group)
	size := d.pick("size", "")
	b := d.b
	groups := []string{}
	index := map[string]int{}
	for _, r := range d.r.Rows {
		g := y
		if group != "" {
			g = d.text(r[group])
		}
		if _, ok := index[g]; !ok {
			index[g] = len(groups)
			groups = append(groups, g)
		}
	}
	d.legend(groups, &b)
	xs, ys := d.values(x), d.values(y)
	xlo, xhi := extent(xs)
	ylo, yhi := extent(ys)
	if d.flag("zero", true) {
		xlo, ylo = math.Min(xlo, 0), math.Min(ylo, 0)
	}
	b.H -= 12
	p := d.valueAxis(b, ylo, yhi)
	xlo, xhi, _ = niceScale(xlo, xhi, 4)
	xOf := func(v float64) float64 { return p.X + (v-xlo)/(xhi-xlo)*p.W }
	for _, v := range []float64{xlo, (xlo + xhi) / 2, xhi} {
		d.c.Text(xOf(v), p.Y+p.H+10, compact(v), 7, colMuted, Middle, Sans)
	}
	smax := 1.0
	var sizes []float64
	if size != "" {
		sizes = d.values(size)
		_, smax = extent(sizes)
		smax = math.Max(smax, 1)
	}
	for i, r := range d.r.Rows {
		if math.IsNaN(xs[i]) || math.IsNaN(ys[i]) {
			continue
		}
		g := y
		if group != "" {
			g = d.text(r[group])
		}
		rad := 2.6
		if sizes != nil {
			rad = 2 + 9*math.Sqrt(math.Max(0, nz(sizes[i]))/smax)
		}
		d.c.Circle(xOf(xs[i]), p.y(ys[i]), rad, mix(seriesColor(index[g]), colPanel, 0.8), colPanel)
	}
}

func (d drawer) heatmap() {
	num := d.numeric()
	var nums, texts []string
	for _, c := range d.r.Columns {
		if num[c] {
			nums = append(nums, c)
		} else {
			texts = append(texts, c)
		}
	}
	var xs, ys []string
	type cell struct {
		x, y int
		v    float64
	}
	var cells []cell
	if len(texts) >= 2 && len(nums) >= 1 {
		xn := d.pick("x", texts[0])
		yn := texts[1]
		if yn == xn {
			yn = texts[0]
		}
		yn = d.pick("y", yn)
		vn := d.pick("value", nums[0])
		xi, yi := map[string]int{}, map[string]int{}
		for _, r := range d.r.Rows {
			a, c := d.text(r[xn]), d.text(r[yn])
			if _, ok := xi[a]; !ok {
				xi[a] = len(xs)
				xs = append(xs, a)
			}
			if _, ok := yi[c]; !ok {
				yi[c] = len(ys)
				ys = append(ys, c)
			}
			f, _ := toFloat(r[vn])
			cells = append(cells, cell{xi[a], yi[c], f})
		}
	} else {
		xn := d.pick("x", d.r.Columns[0])
		for _, c := range nums {
			if c != xn {
				ys = append(ys, c)
			}
		}
		for i, r := range d.r.Rows {
			xs = append(xs, d.text(r[xn]))
			for j, c := range ys {
				f, _ := toFloat(r[c])
				cells = append(cells, cell{i, j, f})
			}
		}
	}
	if len(xs) == 0 || len(ys) == 0 {
		panic("a heatmap needs two categories and a number")
	}
	hi := 1.0
	for _, c := range cells {
		hi = math.Max(hi, c.v)
	}
	b := d.b
	lw := 0.0
	for _, y := range ys {
		lw = math.Max(lw, textWidth(fit(y, 100, 7, Sans), 7, Sans))
	}
	area := Box{b.X + lw + 6, b.Y, b.W - lw - 6, b.H - 12}
	cw, ch := area.W/float64(len(xs)), area.H/float64(len(ys))
	for _, c := range cells {
		x0, y0 := area.X+float64(c.x)*cw, area.Y+float64(c.y)*ch
		d.c.Rect(x0, y0, cw, ch, ramp(c.v/hi), colPanel, 0.6)
		if d.flag("labels", false) && cw > 26 && ch > 10 {
			d.c.Text(x0+cw/2, y0+ch/2+2.5, fit(compact(c.v), cw-2, 6.5, Sans), 6.5, colText, Middle, Sans)
		}
	}
	for j, y := range ys {
		d.c.Text(area.X-4, area.Y+(float64(j)+0.5)*ch+2.5, fit(y, 100, 7, Sans), 7, colMuted, End, Sans)
	}
	every := int(math.Ceil(40 / math.Max(cw, 1)))
	for i, x := range xs {
		if i%every == 0 {
			d.c.Text(area.X+(float64(i)+0.5)*cw, area.Y+area.H+10, fit(x, cw*float64(every)-2, 7, Sans), 7, colMuted, Middle, Sans)
		}
	}
}
