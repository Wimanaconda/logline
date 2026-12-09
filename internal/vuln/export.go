// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/render"
)

// Export is what an export is made of.
type Export struct {
	Host    string
	Version string
	By      string
	At      time.Time
	Check   Check
	Summary Summary
	Views   []View
	Runs    []Run
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04")
}

func score(v View) string {
	if v.Score > 0 {
		return fmt.Sprintf("%.1f", v.Score)
	}
	return ""
}

// CSV writes the findings, one row each.
func CSV(x Export) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	head := []string{"advisory", "cve", "aliases", "severity", "cvss", "vector", "kev", "epss", "part", "component", "installed", "fixed", "reach", "status",
		"decision", "owner", "expires", "recheck", "reason", "patch", "first_seen", "last_seen", "resolved", "summary", "link"}
	_ = w.Write(head) // cannot fail: a bytes.Buffer
	for _, v := range x.Views {
		var kind, owner, exp, re, reason string
		if d := v.Decision; d != nil {
			kind, owner, exp, re, reason = d.Kind, d.Owner, day(d.Expires), day(d.Recheck), d.Reason
		}
		epss := ""
		if v.EPSS > 0 {
			epss = fmt.Sprintf("%.4f", v.EPSS)
		}
		row := []string{v.Advisory, v.CVE, strings.Join(v.Aliases, " "), v.Severity, score(v), v.Vector, fmt.Sprint(v.KEV), epss, v.Component.Part,
			v.Component.Display(), v.Component.Version, v.Fixed, v.Reach, v.Status, kind, owner, exp, re, reason, v.Patch.Text,
			ts(v.FirstSeen), ts(v.LastSeen), ts(v.ResolvedAt), v.Summary, v.Link}
		_ = w.Write(row) // cannot fail: a bytes.Buffer
	}
	w.Flush()
	return b.Bytes()
}

// PDF writes the report: the state of the checking, the summary, the
// findings with their decisions, the register of accepted risks and
// the recent runs.
func PDF(x Export) []byte {
	d := render.NewDoc(fmt.Sprintf("Platform vulnerabilities, Logline %s on %s  ·  exported by %s, %s UTC", x.Version, x.Host, x.By, ts(x.At)))
	s := x.Summary
	d.Title("Platform vulnerabilities", fmt.Sprintf("Logline %s on %s, %s", x.Version, x.Host, x.Check.Text))
	d.Fields([][2]string{
		{"Needing attention", fmt.Sprintf("%d: %d critical, %d high, %d medium, %d low, %d unrated", s.Unaddr, s.Open["critical"], s.Open["high"], s.Open["medium"], s.Open["low"], s.Open["unknown"])},
		{"Decided", fmt.Sprintf("%d accepted risks, %d mitigated, %d due for a re-check", s.Accepted, s.Mitigated, s.Recheck)},
		{"Fixed", fmt.Sprintf("%d no longer found", s.Fixed)},
		{"Checked", ts(x.Check.At) + " UTC, " + x.Check.Source},
	})
	d.Heading("Findings")
	if len(x.Views) == 0 {
		d.Para("No finding matches.", 10, "#5f6873", render.Sans)
	} else {
		var rows [][]string
		for _, v := range x.Views {
			rows = append(rows, []string{v.Advisory, v.Severity + " " + score(v), v.Component.Display(), strings.TrimPrefix(v.Component.Version, "v"), v.Fixed, v.Status, v.Reach})
		}
		d.Table([]string{"Advisory", "Severity", "Component", "Installed", "Fixed in", "Status", "Code"}, []float64{1.5, 0.9, 2.2, 1.1, 1.1, 0.9, 0.9}, rows)
	}
	var acc [][]string
	for _, v := range x.Views {
		if dec := v.Decision; dec != nil && v.Status != StatusFixed {
			when := day(dec.Expires)
			if dec.Kind == "mitigate" {
				when = day(dec.Recheck)
			}
			acc = append(acc, []string{v.Advisory, dec.Kind, dec.Owner, when, dec.Reason})
		}
	}
	if len(acc) > 0 {
		d.Heading("Accepted risks and mitigations")
		d.Table([]string{"Advisory", "Decision", "Owner", "Until / re-check", "Why, or what was done"}, []float64{1.4, 0.8, 1, 1.1, 4}, acc)
	}
	d.Heading("What each finding means")
	for _, v := range x.Views {
		if v.Status == StatusFixed {
			continue
		}
		d.Entry(v.Severity, v.Advisory+"  ·  "+v.Component.Display(), v.Plain, false)
	}
	if len(x.Runs) > 0 {
		d.Heading("Recent checks")
		var rows [][]string
		for i, r := range x.Runs {
			if i >= 20 {
				break
			}
			out := "ok"
			if !r.OK {
				out = "failed: " + r.Error
			}
			rows = append(rows, []string{ts(r.At), r.Via, r.Source, fmt.Sprint(len(r.New)), fmt.Sprint(len(r.Resolved)), out})
		}
		d.Table([]string{"When (UTC)", "How", "Against", "New", "Fixed", "Outcome"}, []float64{1.2, 0.8, 2.2, 0.5, 0.5, 2.6}, rows)
	}
	return d.Bytes()
}
