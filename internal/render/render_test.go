// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package render

import (
	"bytes"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/dashboard"
)

// sampleReport has one panel of every type, with results shaped as the
// engine answers them.
func sampleReport(t *testing.T) (Report, Options) {
	t.Helper()
	geo, err := os.ReadFile("../server/ui/vendor/world-110m.json")
	if err != nil {
		t.Fatal(err)
	}
	world, err := LoadWorld(geo)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	var series []map[string]any
	for i := 0; i < 24; i++ {
		series = append(series, map[string]any{"_time": t0.Add(time.Duration(i) * time.Hour), "web": int64(100 + i*7%40), "app": float64(60+i*13%30) + 0.5})
	}
	panel := func(id, typ string, x, y, w, h int, opts map[string]any) dashboard.Panel {
		return dashboard.Panel{ID: id, Title: strings.ToUpper(typ[:1]) + typ[1:] + " (Grüße, «quotes» & <tags>)", Type: typ, Layout: dashboard.Layout{X: x, Y: y, W: w, H: h}, Options: opts}
	}
	status := &Result{Columns: []string{"status", "count"}, Rows: []map[string]any{{"status": "200", "count": int64(812)}, {"status": "404", "count": int64(97)}, {"status": "500", "count": int64(12)}}}
	rep := Report{Title: "Web traffic", Subtitle: "Last 24 hours, Europe/Berlin, generated 2026-11-11 08:00", Panels: []PanelResult{
		{Panel: panel("l", "line", 0, 0, 6, 4, nil), Result: &Result{Columns: []string{"_time", "web", "app"}, Rows: series}},
		{Panel: panel("a", "area", 6, 0, 6, 4, map[string]any{"stacked": true}), Result: &Result{Columns: []string{"_time", "web", "app"}, Rows: series}},
		{Panel: panel("b", "bar", 0, 4, 4, 4, nil), Result: status},
		{Panel: panel("hb", "bar", 4, 4, 4, 4, map[string]any{"horizontal": true, "labels": true}), Result: status},
		{Panel: panel("p", "pie", 8, 4, 4, 4, nil), Result: status},
		{Panel: panel("t", "table", 0, 8, 6, 4, map[string]any{"rows": 2.0}), Result: status},
		{Panel: panel("s", "single", 6, 8, 3, 2, map[string]any{"unit": "ms", "warn": 100.0, "bad": 500.0}), Result: &Result{Columns: []string{"p95"}, Rows: []map[string]any{{"p95": 182.4}}}},
		{Panel: panel("g", "gauge", 9, 8, 3, 2, map[string]any{"unit": "%", "warn": 80.0, "bad": 90.0}), Result: &Result{Columns: []string{"used"}, Rows: []map[string]any{{"used": 87.5}}}},
		{Panel: panel("sc", "scatter", 6, 10, 6, 4, map[string]any{"size": "n"}), Result: &Result{Columns: []string{"service", "cpu", "mem", "n"}, Rows: []map[string]any{
			{"service": "engine", "cpu": 2.5, "mem": 300.0, "n": int64(40)}, {"service": "vector", "cpu": 7.0, "mem": 120.0, "n": int64(10)}}}},
		{Panel: panel("h", "heatmap", 0, 12, 6, 4, map[string]any{"labels": true}), Result: &Result{Columns: []string{"source", "host", "count"}, Rows: []map[string]any{
			{"source": "disk", "host": "a", "count": int64(5)}, {"source": "disk", "host": "b", "count": int64(50)}, {"source": "net", "host": "a", "count": int64(20)}}}},
		{Panel: panel("mc", "map", 6, 14, 6, 4, nil), Result: &Result{Columns: []string{"country", "count"}, Rows: []map[string]any{
			{"country": "Germany", "count": int64(30)}, {"country": "USA", "count": int64(80)}, {"country": "Atlantis", "count": int64(3)}}}},
		{Panel: panel("mp", "map", 0, 16, 6, 4, nil), Result: &Result{Columns: []string{"host", "lat", "lon", "count"}, Rows: []map[string]any{
			{"host": "a", "lat": 52.5, "lon": 13.4, "count": int64(5)}, {"host": "b", "lat": -23.5, "lon": -46.6, "count": int64(9)}}}},
		{Panel: panel("e", "events", 0, 20, 12, 4, map[string]any{"fields": "host"}), Result: &Result{Events: true, Limited: true, Columns: []string{"_time", "_raw", "host"}, Rows: []map[string]any{
			{"_time": "2026-11-10T08:00:00Z", "_raw": "GET /index.html 200 (ok) \\ done", "host": "web1"}, {"_time": "2026-11-10T09:00:00Z", "_raw": "POST /login 401", "host": "web2"}}}},
		{Panel: panel("x", "table", 6, 18, 6, 2, nil), Err: "index=web | stats: the search failed"},
		{Panel: panel("n", "single", 0, 24, 3, 2, nil), Result: &Result{Columns: []string{"count"}}},
	}}
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		berlin = time.UTC
	}
	return rep, Options{Loc: berlin, World: world}
}

// TestDashboardPDF: the document is well formed (each xref offset points
// at its object, the page count matches) and breaks onto a second page.
func TestDashboardPDF(t *testing.T) {
	rep, o := sampleReport(t)
	pdf := DashboardPDF(rep, o)
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatalf("not a PDF: %q", pdf[:20])
	}
	m := regexp.MustCompile(`startxref\n(\d+)\n`).FindSubmatch(pdf)
	if m == nil {
		t.Fatal("no startxref")
	}
	at, _ := strconv.Atoi(string(m[1]))
	if !bytes.HasPrefix(pdf[at:], []byte("xref\n")) {
		t.Fatalf("startxref %d does not point at the xref", at)
	}
	lines := strings.Split(string(pdf[at:]), "\n")
	n, _ := strconv.Atoi(strings.Fields(lines[1])[1])
	for i := 1; i < n; i++ {
		off, _ := strconv.Atoi(strings.Fields(lines[2+i])[0])
		if want := strconv.Itoa(i) + " 0 obj"; !bytes.HasPrefix(pdf[off:], []byte(want)) {
			t.Errorf("object %d: offset %d has %q", i, off, pdf[off:off+12])
		}
	}
	pages := regexp.MustCompile(`/Count (\d+)`).FindSubmatch(pdf)
	if pages == nil || string(pages[1]) < "2" {
		t.Errorf("pages: %s", pages)
	}
	if dir := os.Getenv("LOGLINE_RENDER_OUT"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "report.pdf"), pdf, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDashboardSVG: the image is well-formed XML with the title escaped,
// and a panel alone is too.
func TestDashboardSVG(t *testing.T) {
	rep, o := sampleReport(t)
	for name, svg := range map[string][]byte{"report.svg": DashboardSVG(rep, o), "panel.svg": PanelSVG(rep.Panels[0], o, 800)} {
		dec := xml.NewDecoder(bytes.NewReader(svg))
		for {
			_, err := dec.Token()
			if err != nil {
				if err.Error() != "EOF" {
					t.Fatalf("%s: %v", name, err)
				}
				break
			}
		}
		if dir := os.Getenv("LOGLINE_RENDER_OUT"); dir != "" {
			if err := os.WriteFile(filepath.Join(dir, name), svg, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if svg := string(DashboardSVG(rep, o)); !strings.Contains(svg, "&amp; &lt;tags&gt;") || !strings.Contains(svg, "Not on the map: Atlantis") || !strings.Contains(svg, "the search failed") {
		t.Error("the SVG lacks the escaped title, the unknown country or the panel error")
	}
}

func TestPDFString(t *testing.T) {
	if got := pdfString(`a(b)\c – ü €`); got != `a\(b\)\\c \226 \374 \200` {
		t.Errorf("pdfString = %s", got)
	}
	if got := fmtNum(1234567.891, -1, "ms"); got != "1,234,567.89 ms" {
		t.Errorf("fmtNum = %s", got)
	}
	if got := fmtNum(-1500, 0, ""); got != "-1,500" {
		t.Errorf("fmtNum = %s", got)
	}
}
