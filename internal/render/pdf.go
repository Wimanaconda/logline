// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"strings"
)

// PDF is a document of pages, each a canvas. Text is set in the standard
// Helvetica, Helvetica-Bold and Courier faces with WinAnsi encoding, so
// nothing is embedded; a character those cannot show becomes "?".
type PDF struct {
	W, H  float64 // the page size in points
	pages []*bytes.Buffer
	cur   *bytes.Buffer
}

// Page sizes in points.
const (
	A4Long  = 842.0
	A4Short = 595.0
)

// NewPDF starts a document whose pages are w by h points.
func NewPDF(w, h float64) *PDF { return &PDF{W: w, H: h} }

// AddPage starts a new page; drawing goes to it.
func (p *PDF) AddPage() {
	p.cur = &bytes.Buffer{}
	p.pages = append(p.pages, p.cur)
	p.Rect(0, 0, p.W, p.H, colPanel, "", 0)
}

func pdfColor(c string) string {
	rgb := parseHex(c)
	return fmt.Sprintf("%s %s %s", num(float64(rgb[0])/255), num(float64(rgb[1])/255), num(float64(rgb[2])/255))
}

// y flips a canvas y to PDF's, whose origin is the bottom left.
func (p *PDF) y(v float64) float64 { return p.H - v }

func (p *PDF) paint(fill, stroke string, sw float64, closed bool) {
	switch {
	case fill != "" && stroke != "" && sw > 0:
		fmt.Fprintf(p.cur, "%s rg %s RG %s w B\n", pdfColor(fill), pdfColor(stroke), num(sw))
	case fill != "":
		fmt.Fprintf(p.cur, "%s rg f\n", pdfColor(fill))
	case stroke != "" && sw > 0:
		fmt.Fprintf(p.cur, "%s RG %s w 1 J 1 j S\n", pdfColor(stroke), num(sw))
	default:
		p.cur.WriteString("n\n")
	}
}

func (p *PDF) Rect(x, y, w, h float64, fill, stroke string, sw float64) {
	fmt.Fprintf(p.cur, "%s %s %s %s re ", num(x), num(p.y(y+h)), num(w), num(h))
	p.paint(fill, stroke, sw, true)
}

func (p *PDF) Path(pts []Pt, closed bool, fill, stroke string, sw float64) {
	if len(pts) < 2 {
		return
	}
	for i, pt := range pts {
		op := "l"
		if i == 0 {
			op = "m"
		}
		fmt.Fprintf(p.cur, "%s %s %s ", num(pt.X), num(p.y(pt.Y)), op)
	}
	if closed {
		p.cur.WriteString("h ")
	} else {
		fill = ""
	}
	p.paint(fill, stroke, sw, closed)
}

// Circle is four Bézier arcs.
func (p *PDF) Circle(x, y, r float64, fill, stroke string) {
	k := 0.5523 * r
	yy := p.y(y)
	fmt.Fprintf(p.cur, "%s %s m ", num(x+r), num(yy))
	fmt.Fprintf(p.cur, "%s %s %s %s %s %s c ", num(x+r), num(yy+k), num(x+k), num(yy+r), num(x), num(yy+r))
	fmt.Fprintf(p.cur, "%s %s %s %s %s %s c ", num(x-k), num(yy+r), num(x-r), num(yy+k), num(x-r), num(yy))
	fmt.Fprintf(p.cur, "%s %s %s %s %s %s c ", num(x-r), num(yy-k), num(x-k), num(yy-r), num(x), num(yy-r))
	fmt.Fprintf(p.cur, "%s %s %s %s %s %s c h ", num(x+k), num(yy-r), num(x+r), num(yy-k), num(x+r), num(yy))
	sw := 0.0
	if stroke != "" {
		sw = 0.8
	}
	p.paint(fill, stroke, sw, true)
}

func (p *PDF) Text(x, y float64, s string, size float64, color string, anchor Anchor, font Font) {
	if s == "" {
		return
	}
	w := textWidth(s, size, font)
	switch anchor {
	case Middle:
		x -= w / 2
	case End:
		x -= w
	}
	face := "F1"
	switch font {
	case SansBold:
		face = "F2"
	case Mono:
		face = "F3"
	}
	fmt.Fprintf(p.cur, "BT /%s %s Tf %s rg %s %s Td (%s) Tj ET\n", face, num(size), pdfColor(color), num(x), num(p.y(y)), pdfString(s))
}

// winAnsi maps the runes WinAnsi places in 0x80 to 0x9F.
var winAnsi = map[rune]byte{'€': 0x80, '‚': 0x82, 'ƒ': 0x83, '„': 0x84, '…': 0x85, '†': 0x86, '‡': 0x87, 'ˆ': 0x88, '‰': 0x89, 'Š': 0x8a, '‹': 0x8b, 'Œ': 0x8c,
	'Ž': 0x8e, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '•': 0x95, '–': 0x96, '—': 0x97, '˜': 0x98, '™': 0x99, 'š': 0x9a, '›': 0x9b, 'œ': 0x9c, 'ž': 0x9e, 'Ÿ': 0x9f}

// pdfString is s in WinAnsi, escaped for a literal string.
func pdfString(s string) string {
	var b strings.Builder
	for _, r := range s {
		var c byte
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			c = byte(r)
		case r >= 0x20 && r < 0x7f:
			c = byte(r)
		case r >= 0xa0 && r <= 0xff:
			c = byte(r)
		case winAnsi[r] != 0:
			c = winAnsi[r]
		case r == '\t':
			c = ' '
		default:
			c = '?'
		}
		if c >= 0x80 {
			fmt.Fprintf(&b, "\\%03o", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// Bytes writes the document: catalog, pages, three fonts, and each page
// with its content compressed.
func (p *PDF) Bytes() []byte {
	var out bytes.Buffer
	var offsets []int
	obj := func(body string) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", len(offsets), body)
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	n := len(p.pages)
	// Objects: 1 catalog, 2 pages, 3-5 fonts, then a page and its
	// content per page.
	kids := make([]string, n)
	for i := range kids {
		kids[i] = fmt.Sprintf("%d 0 R", 6+2*i)
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n))
	for _, f := range []string{"Helvetica", "Helvetica-Bold", "Courier"} {
		obj("<< /Type /Font /Subtype /Type1 /BaseFont /" + f + " /Encoding /WinAnsiEncoding >>")
	}
	for i, page := range p.pages {
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %s %s] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>", num(p.W), num(p.H), 7+2*i))
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		_, _ = zw.Write(page.Bytes()) // cannot fail: writing to memory
		_ = zw.Close()                // cannot fail: writing to memory
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d /Filter /FlateDecode >>\nstream\n", len(offsets), z.Len())
		out.Write(z.Bytes())
		out.WriteString("\nendstream\nendobj\n")
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return out.Bytes()
}
