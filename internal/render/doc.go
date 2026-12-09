// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"strings"
)

// Doc is a flowing text document on A4 pages: headings, paragraphs
// wrapped to the width, label and value rows, tables and timeline
// entries, a new page when one is full. It is what a case's PDF export
// is written with (docs/INBOX.md, "Exporting a case").
type Doc struct {
	pdf    *PDF
	y      float64
	footer string
	page   int
}

// The page's geometry, in points.
const (
	docMargin = 48.0
	docWidth  = A4Short - 2*docMargin
	docBottom = A4Long - 56.0
)

// NewDoc starts a document whose pages carry footer at their foot with
// the page number.
func NewDoc(footer string) *Doc {
	d := &Doc{pdf: NewPDF(A4Short, A4Long), footer: footer}
	d.newPage()
	return d
}

func (d *Doc) newPage() {
	if d.page > 0 {
		d.foot()
	}
	d.pdf.AddPage()
	d.page++
	d.y = docMargin
}

func (d *Doc) foot() {
	d.pdf.Path([]Pt{{docMargin, A4Long - 40}, {A4Short - docMargin, A4Long - 40}}, false, "", colBorder, 0.5)
	d.pdf.Text(docMargin, A4Long-28, fit(d.footer, docWidth-60, 8, Sans), 8, colMuted, Start, Sans)
	d.pdf.Text(A4Short-docMargin, A4Long-28, "Page "+itoa(d.page), 8, colMuted, End, Sans)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// room starts a new page unless h points fit on this one.
func (d *Doc) room(h float64) {
	if d.y+h > docBottom {
		d.newPage()
	}
}

// Wrap breaks s into lines at most width wide at size in font,
// keeping its own line breaks.
func Wrap(s string, width, size float64, font Font) []string {
	var out []string
	for _, para := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		line := ""
		for _, w := range words {
			for textWidth(w, size, font) > width {
				// A word longer than the line is cut where it must be.
				r := []rune(w)
				n := len(r)
				for n > 1 && textWidth(string(r[:n]), size, font) > width {
					n--
				}
				if line != "" {
					out = append(out, line)
					line = ""
				}
				out = append(out, string(r[:n]))
				w = string(r[n:])
			}
			if line == "" {
				line = w
			} else if textWidth(line+" "+w, size, font) <= width {
				line += " " + w
			} else {
				out = append(out, line)
				line = w
			}
		}
		out = append(out, line)
	}
	return out
}

// Title sets the document's title with a line under it.
func (d *Doc) Title(s, sub string) {
	for _, l := range Wrap(s, docWidth, 20, SansBold) {
		d.room(26)
		d.y += 22
		d.pdf.Text(docMargin, d.y, l, 20, colText, Start, SansBold)
	}
	if sub != "" {
		d.y += 16
		d.pdf.Text(docMargin, d.y, fit(sub, docWidth, 10, Sans), 10, colMuted, Start, Sans)
	}
	d.y += 10
	d.pdf.Path([]Pt{{docMargin, d.y}, {A4Short - docMargin, d.y}}, false, "", colBorder, 1)
	d.y += 8
}

// Heading starts a section.
func (d *Doc) Heading(s string) {
	d.room(40)
	d.y += 22
	d.pdf.Text(docMargin, d.y, fit(s, docWidth, 13, SansBold), 13, colText, Start, SansBold)
	d.y += 6
}

// Para sets text wrapped to the width.
func (d *Doc) Para(s string, size float64, color string, font Font) {
	if color == "" {
		color = colText
	}
	lead := size * 1.4
	for _, l := range Wrap(s, docWidth, size, font) {
		d.room(lead)
		d.y += lead
		d.pdf.Text(docMargin, d.y, l, size, color, Start, font)
	}
}

// Fields sets label and value rows, the labels in a column.
func (d *Doc) Fields(rows [][2]string) {
	const lw = 110.0
	for _, r := range rows {
		lines := Wrap(r[1], docWidth-lw, 10, Sans)
		d.room(14 * float64(len(lines)))
		for i, l := range lines {
			d.y += 14
			if i == 0 {
				d.pdf.Text(docMargin, d.y, fit(r[0], lw-8, 10, Sans), 10, colMuted, Start, Sans)
			}
			d.pdf.Text(docMargin+lw, d.y, l, 10, colText, Start, Sans)
		}
	}
}

// Table sets a table with a header row; widths are the columns' shares
// of the width.
func (d *Doc) Table(head []string, widths []float64, rows [][]string) {
	total := 0.0
	for _, w := range widths {
		total += w
	}
	xs := make([]float64, len(widths))
	ws := make([]float64, len(widths))
	x := docMargin
	for i, w := range widths {
		xs[i], ws[i] = x, w/total*docWidth
		x += ws[i]
	}
	drawHead := func() {
		d.room(22)
		d.y += 6
		d.pdf.Rect(docMargin, d.y, docWidth, 18, colBg, "", 0)
		for i, h := range head {
			d.pdf.Text(xs[i]+4, d.y+12.5, fit(h, ws[i]-8, 8.5, SansBold), 8.5, colMuted, Start, SansBold)
		}
		d.y += 18
	}
	drawHead()
	for _, r := range rows {
		if d.y+16 > docBottom {
			d.newPage()
			drawHead()
		}
		for i := range head {
			v := ""
			if i < len(r) {
				v = r[i]
			}
			d.pdf.Text(xs[i]+4, d.y+11.5, fit(v, ws[i]-8, 9, Sans), 9, colText, Start, Sans)
		}
		d.y += 16
		d.pdf.Path([]Pt{{docMargin, d.y}, {A4Short - docMargin, d.y}}, false, "", colGrid, 0.5)
	}
}

// Entry sets one timeline entry: when and who in the margin's column,
// what in bold, and its text under it.
func (d *Doc) Entry(when, what, text string, mono bool) {
	const lw = 110.0
	font := Sans
	if mono {
		font = Mono
	}
	lines := Wrap(text, docWidth-lw, 9.5, font)
	if text == "" {
		lines = nil
	}
	d.room(30)
	d.y += 16
	d.pdf.Circle(docMargin+3, d.y-3.5, 2.5, colAccent, "")
	d.pdf.Text(docMargin+12, d.y, fit(when, lw-14, 8.5, Sans), 8.5, colMuted, Start, Sans)
	d.pdf.Text(docMargin+lw, d.y, fit(what, docWidth-lw, 10, SansBold), 10, colText, Start, SansBold)
	for _, l := range lines {
		d.room(13)
		d.y += 13
		d.pdf.Text(docMargin+lw, d.y, l, 9.5, colText, Start, font)
	}
	d.y += 4
}

// Space adds room.
func (d *Doc) Space(h float64) { d.y += h }

// Bytes finishes the document.
func (d *Doc) Bytes() []byte {
	d.foot()
	return d.pdf.Bytes()
}
