// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Release is what is known of the newest Logline release, for the
// Patch action: whether it is newer than this host's, and the
// components its published SBOM lists (nil when it has none or it was
// not read).
type Release struct {
	Running    string      `json:"running"`
	Latest     string      `json:"latest,omitempty"`
	Newer      bool        `json:"newer"`
	SBOM       bool        `json:"sbom"`
	Components []Component `json:"-"`
	Error      string      `json:"error,omitempty"`
}

// Patch says how a finding is fixed here.
type Patch struct {
	// Kind is upgrade (a newer Logline release carries the fix),
	// release (a newer release exists; whether it carries the fix is
	// not known), package (the distribution's package), wait (no
	// Logline release carries it yet), none (no fixed version is
	// published).
	Kind    string `json:"kind"`
	Text    string `json:"text"`
	Version string `json:"version,omitempty"`
	Command string `json:"command,omitempty"`
}

// PatchFor works out a finding's patch.
func PatchFor(f Finding, rel *Release) Patch {
	c := f.Component
	if c.Part == PartOS {
		pkg := c.Package
		if pkg == "" {
			pkg = c.Name
		}
		cmd := "sudo apt-get update && sudo apt-get install --only-upgrade " + pkg
		if f.Fixed == "" {
			return Patch{Kind: "none", Text: "The distribution has published no fixed version yet. Its package updates bring the fix when it does.", Command: cmd}
		}
		return Patch{Kind: "package", Text: fmt.Sprintf("Fixed in %s %s from the distribution: update the package on each host.", pkg, f.Fixed), Command: cmd}
	}
	what := map[string]string{PartClickHouse: "ClickHouse", PartVector: "Vector"}[c.Part]
	if what == "" {
		what = c.Display()
	}
	if f.Fixed == "" && c.Ecosystem != "GIT" {
		return Patch{Kind: "none", Text: "The advisory names no fixed version yet."}
	}
	fixedText := ""
	if f.Fixed != "" {
		fixedText = fmt.Sprintf(" (fixed upstream in %s)", f.Fixed)
	}
	if rel != nil && rel.Newer && rel.Latest != "" {
		if rel.Components != nil {
			for _, rc := range rel.Components {
				if rc.Ecosystem != c.Ecosystem || !samePackage(rc.Name, c.Name) {
					continue
				}
				if f.Fixed != "" && Compare(c.Ecosystem, rc.Version, f.Fixed) >= 0 || f.Fixed == "" && rc.Version != c.Version {
					return Patch{Kind: "upgrade", Version: rel.Latest, Text: fmt.Sprintf("Logline %s carries %s %s, which has the fix. Upgrade from the Upgrade page.", rel.Latest, what, rc.Version), Command: "sudo logline upgrade"}
				}
				return Patch{Kind: "wait", Version: rel.Latest, Text: fmt.Sprintf("Logline %s, the newest release, still carries %s %s%s. The fix comes in a later release.", rel.Latest, what, rc.Version, fixedText)}
			}
			return Patch{Kind: "upgrade", Version: rel.Latest, Text: fmt.Sprintf("Logline %s no longer carries %s. Upgrade from the Upgrade page.", rel.Latest, what), Command: "sudo logline upgrade"}
		}
		return Patch{Kind: "release", Version: rel.Latest, Text: fmt.Sprintf("Logline %s is out%s; its SBOM was not read, so whether it carries the fix is not known. Its notes say.", rel.Latest, fixedText)}
	}
	if c.Part == PartClickHouse || c.Part == PartVector {
		return Patch{Kind: "wait", Text: fmt.Sprintf("%s is pinned by the Logline release%s; the fix arrives with a Logline release that pins a fixed version.", what, fixedText)}
	}
	return Patch{Kind: "wait", Text: fmt.Sprintf("No Logline release carries the fix yet%s. It ships in the next release that does.", fixedText)}
}

// View is a finding as the page and the API show it.
type View struct {
	Finding
	Status   string    `json:"status"`
	Decision *Decision `json:"decision,omitempty"`
	Plain    string    `json:"plain"`
	Patch    Patch     `json:"patch"`
	// Returned is set on an open finding whose accepted risk expired.
	Returned bool `json:"returned,omitempty"`
}

// StatusOf is a finding's status under its decision.
func StatusOf(f Finding, d *Decision, now time.Time) (string, bool) {
	if !f.ResolvedAt.IsZero() {
		return StatusFixed, false
	}
	if d == nil {
		return StatusOpen, false
	}
	switch d.Kind {
	case "accept":
		if now.Before(d.Expires) {
			return StatusAccepted, false
		}
		return StatusOpen, true
	case "mitigate":
		if d.Recheck.IsZero() || now.Before(d.Recheck) {
			return StatusMitigated, false
		}
		return StatusRecheck, false
	}
	return StatusOpen, false
}

// Unaddressed says a status needs someone: open, or a mitigation due
// for its re-check.
func Unaddressed(status string) bool { return status == StatusOpen || status == StatusRecheck }

var partWords = map[string]string{
	PartEngine: "the engine", PartUI: "the web interface", PartAgent: "the collection agents",
	PartClickHouse: "ClickHouse", PartVector: "Vector", PartOS: "the host's operating system",
}

// Plain is the finding in plain words: what is affected, how bad, what
// the binary says of the code, and what to do.
func Plain(f Finding, p Patch) string {
	c := f.Component
	var b strings.Builder
	where := partWords[c.Part]
	if c.Part == PartEngine && contains(c.UsedBy, "engine") && len(c.UsedBy) > 1 {
		where = "the engine and the collection agents"
	}
	name := c.Display()
	if c.Part == PartClickHouse {
		name = "ClickHouse"
	} else if c.Part == PartVector {
		name = "Vector"
	}
	fmt.Fprintf(&b, "%s %s, part of %s, is affected by %s", name, strings.TrimPrefix(c.Version, "v"), where, f.Advisory)
	if f.CVE != "" && f.CVE != f.Advisory {
		fmt.Fprintf(&b, " (%s)", f.CVE)
	}
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, ": %s", strings.TrimSuffix(lowerFirst(s), "."))
	}
	b.WriteString(". ")
	switch {
	case f.Score > 0:
		fmt.Fprintf(&b, "It is rated %s, %.1f out of 10 on %s. ", f.Severity, f.Score, f.ScoreSource)
	case f.Severity != "unknown":
		fmt.Fprintf(&b, "It is rated %s by %s. ", f.Severity, f.ScoreSource)
	default:
		b.WriteString("No database rates its severity. ")
	}
	if f.KEV {
		b.WriteString("CISA lists it as exploited in the wild, so treat it first. ")
	}
	if f.EPSS > 0 {
		fmt.Fprintf(&b, "FIRST puts the chance of exploitation in the next 30 days at %.1f%%. ", f.EPSS*100)
	}
	switch f.Reach {
	case "called":
		fmt.Fprintf(&b, "Logline's code calls the vulnerable code (%s): the call graph recorded when this release was built reaches it, so treat it as exploitable. ", strings.Join(firstN(f.Symbols, 3), ", "))
	case "not-called":
		b.WriteString("Nothing in Logline's code calls the vulnerable functions: the call graph recorded when this release was built does not reach them, though the module still ships until it is upgraded. ")
	case "linked":
		fmt.Fprintf(&b, "The vulnerable code (%s) is in the binary, so it can be reached. ", strings.Join(firstN(f.Symbols, 3), ", "))
	case "package":
		fmt.Fprintf(&b, "The package with the vulnerable code (%s) is in the binary; its vulnerable functions were not found by name, which can mean the compiler inlined them, so treat the code as reachable. ", strings.Join(firstN(f.Symbols, 3), ", "))
	case "not-linked":
		b.WriteString("None of the vulnerable functions is in the binary, so Logline most likely never runs that code; it still ships the module until it is upgraded. ")
	}
	b.WriteString(p.Text)
	return strings.TrimSpace(b.String())
}

func lowerFirst(s string) string {
	if len(s) > 1 && s[0] >= 'A' && s[0] <= 'Z' && !(s[1] >= 'A' && s[1] <= 'Z') {
		return strings.ToLower(s[:1]) + s[1:]
	}
	return s
}

func firstN(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Views makes the views of a report's findings.
func Views(rep Report, decisions map[string]Decision, rel *Release, now time.Time) []View {
	out := make([]View, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		v := View{Finding: f}
		if d, ok := decisions[f.Key]; ok {
			d := d
			v.Decision = &d
		}
		v.Status, v.Returned = StatusOf(f, v.Decision, now)
		v.Patch = PatchFor(f, rel)
		v.Plain = Plain(f, v.Patch)
		out = append(out, v)
	}
	return out
}

// Summary is the risk summary: counts by severity of what needs
// someone, the oldest of it, and the register of accepted risks.
type Summary struct {
	Open       map[string]int `json:"open"`
	Unaddr     int            `json:"unaddressed"`
	Accepted   int            `json:"accepted"`
	Mitigated  int            `json:"mitigated"`
	Recheck    int            `json:"recheck"`
	Fixed      int            `json:"fixed"`
	Linked     int            `json:"linked"`
	KEV        int            `json:"kev"`
	Patchable  int            `json:"patchable"`
	ByPart     map[string]int `json:"by_part"`
	Oldest     *View          `json:"oldest,omitempty"`
	NextExpiry *Decision      `json:"next_expiry,omitempty"`
}

// Summarize counts the views.
func Summarize(views []View) Summary {
	s := Summary{Open: map[string]int{}, ByPart: map[string]int{}}
	for _, sev := range Severities {
		s.Open[sev] = 0
	}
	for i := range views {
		v := &views[i]
		switch v.Status {
		case StatusFixed:
			s.Fixed++
			continue
		case StatusAccepted:
			s.Accepted++
			if s.NextExpiry == nil || v.Decision.Expires.Before(s.NextExpiry.Expires) {
				s.NextExpiry = v.Decision
			}
		case StatusMitigated:
			s.Mitigated++
		case StatusRecheck:
			s.Recheck++
		}
		if Unaddressed(v.Status) {
			s.Open[v.Severity]++
			s.Unaddr++
			s.ByPart[v.Component.Part]++
			if CanRun(v.Reach) {
				s.Linked++
			}
			if v.KEV {
				s.KEV++
			}
			if v.Patch.Kind == "upgrade" || v.Patch.Kind == "package" {
				s.Patchable++
			}
			if s.Oldest == nil || v.FirstSeen.Before(s.Oldest.FirstSeen) {
				s.Oldest = v
			}
		}
	}
	return s
}

// Check is the state of the checking, in the words the page leads with:
// never checked, failed, stale, current, offline.
type Check struct {
	State    string    `json:"state"` // never, failed, stale, current
	Text     string    `json:"text"`
	At       time.Time `json:"at,omitzero"`
	AsOf     time.Time `json:"as_of,omitzero"`
	Source   string    `json:"source,omitempty"`
	LastTry  time.Time `json:"last_try,omitzero"`
	Error    string    `json:"error,omitempty"`
	Next     time.Time `json:"next,omitzero"`
	Offline  bool      `json:"offline,omitempty"`
	Warnings []string  `json:"warnings,omitempty"`
}

// CheckState says how current the findings are. A host never checked,
// or whose checks fail, is "not checked", never "no vulnerabilities".
func CheckState(rep Report, hist []Run, set Settings, now time.Time) Check {
	c := Check{At: rep.CheckedAt, AsOf: rep.AsOf, Source: rep.Source, Offline: set.Offline, Warnings: rep.Warnings}
	if len(hist) > 0 {
		c.LastTry = hist[0].At
		if !hist[0].OK {
			c.Error = hist[0].Error
		}
		if set.EveryHours > 0 && !set.Offline {
			c.Next = hist[0].At.Add(time.Duration(set.EveryHours) * time.Hour)
		}
	} else if set.EveryHours > 0 && !set.Offline && !set.UpdatedAt.IsZero() {
		c.Next = now
	}
	asOf := rep.CheckedAt
	if !rep.AsOf.IsZero() {
		asOf = rep.AsOf
	}
	stale := time.Duration(set.StaleDays) * 24 * time.Hour
	switch {
	case rep.CheckedAt.IsZero() && c.Error != "":
		c.State, c.Text = "failed", "Not checked: the last check failed, so nothing is known about this platform's vulnerabilities."
	case rep.CheckedAt.IsZero():
		c.State, c.Text = "never", "Not checked yet: nothing is known about this platform's vulnerabilities until a check runs or an advisory file is uploaded."
	case c.Error != "":
		c.State, c.Text = "failed", fmt.Sprintf("The last check failed; the findings below are from %s and may be out of date.", day(asOf))
	case now.Sub(asOf) > stale:
		c.State, c.Text = "stale", fmt.Sprintf("The advisories are from %s, more than %d days ago; newer advisories are not counted.", day(asOf), set.StaleDays)
	default:
		c.State, c.Text = "current", "Checked "+day(rep.CheckedAt)
		if rep.Source == "upload" {
			c.Text = fmt.Sprintf("Checked against an uploaded file with advisories as of %s", day(asOf))
		}
	}
	return c
}

// Filter picks views for the page and the exports.
type Filter struct {
	Q        string
	Severity []string
	Status   []string
	Part     []string
	Reach    string
	KEV      bool
}

// Apply filters and sorts the views: most severe first, then the
// oldest.
func (f Filter) Apply(views []View) []View {
	var out []View
	in := func(list []string, v string) bool { return len(list) == 0 || contains(list, v) }
	q := strings.ToLower(strings.TrimSpace(f.Q))
	for _, v := range views {
		if !in(f.Severity, v.Severity) || !in(f.Status, v.Status) || !in(f.Part, v.Component.Part) {
			continue
		}
		if f.Reach == "can-run" && !CanRun(v.Reach) || f.Reach != "" && f.Reach != "can-run" && v.Reach != f.Reach || f.KEV && !v.KEV {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(strings.Join(append([]string{v.Advisory, v.CVE, v.Summary, v.Component.Name, v.Component.Display(), v.Component.Version}, v.Aliases...), " ")), q) {
			continue
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity); a != b {
			return a < b
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].FirstSeen.Before(out[j].FirstSeen)
	})
	return out
}
