// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// TestIndexReferencesServe checks that every script and stylesheet the
// page names is served, and that the top bar's Content menu keeps the
// ids app.js lights and hides (nav-dashboards, nav-saved,
// nav-detections) inside it.
func TestIndexReferencesServe(t *testing.T) {
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "[\"version()\"]\n[\"String\"]\n[\"26.1\"]\n")
	})
	resp, err := http.Get(env.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body) // best effort: an empty body fails the checks below
	resp.Body.Close()
	page := string(body)

	menu := page[strings.Index(page, `id="content-menu"`):]
	menu = menu[:strings.Index(menu, "</span>\n")]
	for _, id := range []string{`id="nav-content"`, `aria-expanded="false"`, `id="nav-dashboards"`, `id="nav-saved"`, `id="nav-detections"`} {
		if !strings.Contains(menu, id) {
			t.Errorf("the Content menu lacks %s", id)
		}
	}
	for _, gone := range []string{`<a href="#dashboards" id="nav-dashboards">`, `<a href="#saved" id="nav-saved">`} {
		if strings.Contains(page, gone) {
			t.Errorf("the top bar still has the old link %s", gone)
		}
	}

	refs := regexp.MustCompile(`(?:src|href)="(/static/[^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(refs) < 20 {
		t.Fatalf("only %d static references found", len(refs))
	}
	seen := map[string]bool{}
	for _, m := range refs {
		p := m[1]
		// A script or stylesheet loaded twice runs or applies twice; an
		// image (the logo in the tab and the bar) may be named again.
		if seen[p] && (strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".css")) {
			t.Errorf("%s is named twice", p)
		}
		seen[p] = true
		r, err := http.Get(env.srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	for _, p := range []string{"/static/contentmenu.js", "/static/contentmenu.css"} {
		if !seen[p] {
			t.Errorf("index.html does not load %s", p)
		}
	}
}
