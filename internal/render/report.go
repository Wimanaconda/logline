// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"fmt"
	"math"
	"sort"

	"github.com/Wimanaconda/logline/internal/dashboard"
)

// Report is a dashboard drawn whole: its title, a line saying the range,
// the zone and when it ran, and its panels with their results.
type Report struct {
	Title    string
	Subtitle string
	Panels   []PanelResult
}

// grid is how the dashboard's 12-column grid lands on a page.
type grid struct {
	margin, header, rowH, gap float64
	width                     float64
}

func (g grid) colW() float64 { return (g.width - 2*g.margin) / dashboard.Columns }

func (g grid) box(l dashboard.Layout, top float64, startRow, rows int) Box {
	h := math.Min(float64(l.H), float64(rows))
	return Box{
		X: g.margin + float64(l.X)*g.colW() + g.gap/2,
		Y: top + float64(l.Y-startRow)*g.rowH + g.gap/2,
		W: float64(l.W)*g.colW() - g.gap,
		H: h*g.rowH - g.gap,
	}
}

func ordered(panels []PanelResult) []PanelResult {
	out := append([]PanelResult(nil), panels...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Panel.Layout, out[j].Panel.Layout
		if a.Y != b.Y {
			return a.Y < b.Y
		}
		return a.X < b.X
	})
	return out
}

func header(c Canvas, g grid, rep Report) {
	c.Text(g.margin, g.margin+12, fit(rep.Title, g.width-2*g.margin, 14, SansBold), 14, colText, Start, SansBold)
	c.Text(g.margin, g.margin+26, fit(rep.Subtitle, g.width-2*g.margin, 8.5, Sans), 8.5, colMuted, Start, Sans)
}

// DashboardPDF lays the dashboard out on A4 landscape pages as its grid
// has it, starting a new page where the next row of panels would not fit;
// a panel taller than a page is cut to one.
func DashboardPDF(rep Report, o Options) []byte {
	g := grid{margin: 28, header: 40, rowH: 34, gap: 6, width: A4Long}
	doc := NewPDF(A4Long, A4Short)
	avail := int((A4Short - 2*g.margin - g.header - 12) / g.rowH)
	type page struct {
		start  int
		panels []PanelResult
	}
	var pages []page
	for _, pr := range ordered(rep.Panels) {
		l := pr.Panel.Layout
		if len(pages) == 0 || (l.Y+l.H-pages[len(pages)-1].start > avail && len(pages[len(pages)-1].panels) > 0 && l.Y > pages[len(pages)-1].start) {
			pages = append(pages, page{start: l.Y})
		}
		pages[len(pages)-1].panels = append(pages[len(pages)-1].panels, pr)
	}
	if len(pages) == 0 {
		pages = []page{{}}
	}
	for i, pg := range pages {
		doc.AddPage()
		top := g.margin
		if i == 0 {
			header(doc, g, rep)
			top += g.header
		} else {
			doc.Text(g.margin, g.margin, fit(rep.Title, g.width/2, 8, Sans), 8, colMuted, Start, Sans)
			top += 8
		}
		for _, pr := range pg.panels {
			rows := avail - (pr.Panel.Layout.Y - pg.start)
			DrawPanel(doc, g.box(pr.Panel.Layout, top, pg.start, rows), pr, o)
		}
		doc.Text(A4Long-g.margin, A4Short-12, fmt.Sprintf("Page %d of %d", i+1, len(pages)), 7, colMuted, End, Sans)
	}
	return doc.Bytes()
}

// DashboardSVG draws the dashboard as one image, 1200 pixels wide.
func DashboardSVG(rep Report, o Options) []byte {
	g := grid{margin: 16, header: 44, rowH: 56, gap: 8, width: 1200}
	rows := 0
	for _, pr := range rep.Panels {
		rows = max(rows, pr.Panel.Layout.Y+pr.Panel.Layout.H)
	}
	s := NewSVG(g.width, 2*g.margin+g.header+float64(rows)*g.rowH)
	header(s, g, rep)
	for _, pr := range rep.Panels {
		DrawPanel(s, g.box(pr.Panel.Layout, g.margin+g.header, 0, pr.Panel.Layout.H), pr, o)
	}
	return s.Bytes()
}

// PanelSVG draws one panel alone, width pixels wide, its height from the
// panel's place on the grid (between 200 and 800 pixels).
func PanelSVG(pr PanelResult, o Options, width float64) []byte {
	l := pr.Panel.Layout
	h := width * float64(max(l.H, 1)) * 60 / (float64(max(l.W, 1)) * 100)
	h = math.Max(200, math.Min(800, h))
	s := NewSVG(width, h)
	DrawPanel(s, Box{4, 4, width - 8, h - 8}, pr, o)
	return s.Bytes()
}
