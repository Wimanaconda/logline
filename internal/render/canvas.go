// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package render draws dashboards where no browser runs: a scheduled
// report mailed as PDF, an embedded panel served as SVG (docs/DASHBOARDS.md,
// "Reports" and "Embedding a panel"; D132-11). Each panel is drawn from
// its search result onto a small vector canvas with two writers, SVG and
// PDF, in the light palette. It is a plain drawing of the result, not a
// copy of the browser's ECharts drawing.
package render

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Pt is a point in canvas units: pixels for SVG, points for PDF, with y
// growing downwards on both (the PDF writer flips it).
type Pt struct{ X, Y float64 }

// Anchor is where a text's x lies: its start, middle or end.
type Anchor int

const (
	Start Anchor = iota
	Middle
	End
)

// Font is the face a text is set in: the 14 standard PDF fonts need no
// embedding, and SVG asks for the same families.
type Font int

const (
	Sans Font = iota
	SansBold
	Mono
)

// Canvas is what a panel draws on. Colors are "#rrggbb"; "" is none.
type Canvas interface {
	Rect(x, y, w, h float64, fill, stroke string, strokeW float64)
	// Path draws the points joined: closed and filled, or open and
	// stroked.
	Path(pts []Pt, closed bool, fill, stroke string, strokeW float64)
	Circle(x, y, r float64, fill, stroke string)
	// Text sets s with its baseline at y.
	Text(x, y float64, s string, size float64, color string, anchor Anchor, font Font)
}

// The light palette, as app.css has it.
const (
	colText   = "#1b1f24"
	colMuted  = "#5f6873"
	colBorder = "#d9dde3"
	colPanel  = "#ffffff"
	colBg     = "#f6f7f9"
	colAccent = "#2563eb"
	colOK     = "#16a34a"
	colWarn   = "#d97706"
	colBad    = "#dc2626"
	colGrid   = "#eceef2"
)

var palette = []string{"#2563eb", "#16a34a", "#d97706", "#dc2626", "#7c3aed", "#0891b2", "#db2777", "#65a30d", "#ea580c", "#4f46e5"}

func seriesColor(i int) string { return palette[i%len(palette)] }

// mix is a between b (t=0) and a (t=1): the solid stand-in for a color
// with transparency over white, which neither writer then needs.
func mix(a, b string, t float64) string {
	pa, pb := parseHex(a), parseHex(b)
	var out [3]int
	for i := range out {
		out[i] = int(math.Round(float64(pa[i])*t + float64(pb[i])*(1-t)))
	}
	return fmt.Sprintf("#%02x%02x%02x", out[0], out[1], out[2])
}

func parseHex(c string) [3]int {
	c = strings.TrimPrefix(c, "#")
	if len(c) != 6 {
		return [3]int{0, 0, 0}
	}
	n, err := strconv.ParseUint(c, 16, 32)
	if err != nil {
		return [3]int{0, 0, 0}
	}
	return [3]int{int(n >> 16 & 255), int(n >> 8 & 255), int(n & 255)}
}

// ramp is the color for t in [0, 1] on a scale from pale accent through
// accent and amber to red, as the heatmap and the map shade.
func ramp(t float64) string {
	t = math.Max(0, math.Min(1, t))
	stops := []string{mix(colAccent, colPanel, 0.12), colAccent, colWarn, colBad}
	f := t * float64(len(stops)-1)
	i := int(math.Floor(f))
	if i >= len(stops)-1 {
		return stops[len(stops)-1]
	}
	return mix(stops[i+1], stops[i], f-float64(i))
}

// helvetica holds Helvetica's advance widths for ASCII 32 to 126, in
// thousandths of the size, from the standard font metrics; other runes
// take 556.
var helvetica = [95]int{
	278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
	556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
	1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
	667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
	333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
	556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
}

// textWidth is s's width at size in font, as the PDF writer sets it; SVG
// viewers use a near font, so the same measure places and cuts text.
func textWidth(s string, size float64, font Font) float64 {
	if font == Mono {
		return float64(utf8.RuneCountInString(s)) * 0.6 * size
	}
	w := 0
	for _, r := range s {
		if r >= 32 && r <= 126 {
			w += helvetica[r-32]
		} else {
			w += 556
		}
	}
	f := float64(w) / 1000 * size
	if font == SansBold {
		f *= 1.06
	}
	return f
}

// fit cuts s to at most width at size, with an ellipsis when cut.
func fit(s string, width, size float64, font Font) string {
	if textWidth(s, size, font) <= width {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && textWidth(string(r)+"…", size, font) > width {
		r = r[:len(r)-1]
	}
	if len(r) == 0 {
		return ""
	}
	return string(r) + "…"
}

// fmtNum formats a number with thousands separators: decimals as given,
// or none for a whole number and up to two otherwise; unit after it.
func fmtNum(v float64, decimals int, unit string) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "—"
	}
	if decimals < 0 {
		if v == math.Trunc(v) {
			decimals = 0
		} else {
			decimals = 2
		}
	}
	s := strconv.FormatFloat(math.Abs(v), 'f', decimals, 64)
	intPart, frac, _ := strings.Cut(s, ".")
	var b strings.Builder
	if v < 0 {
		b.WriteByte('-')
	}
	for i, c := range intPart {
		if i > 0 && (len(intPart)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if frac = strings.TrimRight(frac, "0"); frac != "" {
		b.WriteString("." + frac)
	}
	if unit != "" {
		b.WriteString(" " + unit)
	}
	return b.String()
}

// compact formats an axis label: 1.2k, 34M.
func compact(v float64) string {
	a := math.Abs(v)
	switch {
	case a >= 1e9:
		return trimNum(v/1e9) + "G"
	case a >= 1e6:
		return trimNum(v/1e6) + "M"
	case a >= 1e4:
		return trimNum(v/1e3) + "k"
	}
	return fmtNum(v, -1, "")
}

func trimNum(v float64) string {
	s := strconv.FormatFloat(v, 'f', 1, 64)
	return strings.TrimSuffix(s, ".0")
}

// niceScale is an axis from lo to hi in a few round steps.
func niceScale(lo, hi float64, ticks int) (float64, float64, float64) {
	if hi <= lo {
		hi = lo + 1
	}
	span := hi - lo
	step := math.Pow(10, math.Floor(math.Log10(span/float64(ticks))))
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if span/(step*m) <= float64(ticks) {
			step *= m
			break
		}
	}
	return math.Floor(lo/step) * step, math.Ceil(hi/step) * step, step
}
