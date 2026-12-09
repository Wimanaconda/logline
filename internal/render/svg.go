// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"fmt"
	"strings"
)

// SVG is a canvas that writes an SVG document. It uses presentation
// attributes only, no style element, so a strict content security policy
// shows it.
type SVG struct {
	W, H float64
	b    strings.Builder
}

// NewSVG starts an SVG of w by h pixels on the page background.
func NewSVG(w, h float64) *SVG {
	s := &SVG{W: w, H: h}
	fmt.Fprintf(&s.b, `<svg xmlns="http://www.w3.org/2000/svg" width="%s" height="%s" viewBox="0 0 %s %s" font-family="Helvetica, Arial, sans-serif">`, num(w), num(h), num(w), num(h))
	s.Rect(0, 0, w, h, colBg, "", 0)
	return s
}

// Bytes ends the document.
func (s *SVG) Bytes() []byte { return []byte(s.b.String() + "</svg>\n") }

func num(v float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", v), "0"), ".")
}

func paint(fill, stroke string, sw float64) string {
	if fill == "" {
		fill = "none"
	}
	out := ` fill="` + fill + `"`
	if stroke != "" && sw > 0 {
		out += ` stroke="` + stroke + `" stroke-width="` + num(sw) + `" stroke-linejoin="round" stroke-linecap="round"`
	}
	return out
}

func (s *SVG) Rect(x, y, w, h float64, fill, stroke string, sw float64) {
	fmt.Fprintf(&s.b, `<rect x="%s" y="%s" width="%s" height="%s"%s/>`, num(x), num(y), num(w), num(h), paint(fill, stroke, sw))
}

func (s *SVG) Path(pts []Pt, closed bool, fill, stroke string, sw float64) {
	if len(pts) < 2 {
		return
	}
	var d strings.Builder
	for i, p := range pts {
		if i == 0 {
			d.WriteString("M")
		} else {
			d.WriteString("L")
		}
		d.WriteString(num(p.X) + " " + num(p.Y))
	}
	if closed {
		d.WriteString("Z")
	} else {
		fill = ""
	}
	fmt.Fprintf(&s.b, `<path d="%s"%s/>`, d.String(), paint(fill, stroke, sw))
}

func (s *SVG) Circle(x, y, r float64, fill, stroke string) {
	sw := 0.0
	if stroke != "" {
		sw = 1
	}
	fmt.Fprintf(&s.b, `<circle cx="%s" cy="%s" r="%s"%s/>`, num(x), num(y), num(r), paint(fill, stroke, sw))
}

func (s *SVG) Text(x, y float64, t string, size float64, color string, anchor Anchor, font Font) {
	if t == "" {
		return
	}
	a := ""
	switch anchor {
	case Middle:
		a = ` text-anchor="middle"`
	case End:
		a = ` text-anchor="end"`
	}
	f := ""
	switch font {
	case SansBold:
		f = ` font-weight="600"`
	case Mono:
		f = ` font-family="Menlo, Consolas, monospace"`
	}
	fmt.Fprintf(&s.b, `<text x="%s" y="%s" font-size="%s" fill="%s"%s%s>%s</text>`, num(x), num(y), num(size), color, a, f, escapeXML(t))
}

func escapeXML(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '&':
			b.WriteString("&amp;")
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '"':
			b.WriteString("&quot;")
		case r < 0x20 && r != '\t':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
