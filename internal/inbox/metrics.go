// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package inbox

import (
	"math"
	"sort"
	"time"
)

// Metrics is how the inbox is doing over a window of days.
type Metrics struct {
	Days  int       `json:"days"`
	Since time.Time `json:"since"`

	Open           int            `json:"open"`
	OpenBySeverity map[string]int `json:"open_by_severity"`
	ByStatus       map[string]int `json:"by_status"`
	Unassigned     int            `json:"unassigned"`
	Unacknowledged int            `json:"unacknowledged"`
	Snoozed        int            `json:"snoozed"`

	Created        int `json:"created"`
	Closed         int `json:"closed"`
	FalsePositives int `json:"false_positives"`
	Benign         int `json:"benign"`
	Firings        int `json:"firings"`

	// Acknowledge and Resolve are the times from an item opening to a
	// person's first action on it, and to its close.
	Acknowledge Durations `json:"acknowledge"`
	Resolve     Durations `json:"resolve"`

	Series     []Day        `json:"series"`
	TopRules   []RuleStat   `json:"top_rules"`
	NoisyRules []RuleStat   `json:"noisy_rules"`
	Assignees  []PersonStat `json:"assignees"`
	OldestOpen []Item       `json:"oldest_open"`
	Cases      CaseStat     `json:"cases"`
}

// Durations are a set of durations in seconds: how many, the median,
// the mean and the 90th percentile.
type Durations struct {
	N      int     `json:"n"`
	Median float64 `json:"median_s"`
	Mean   float64 `json:"mean_s"`
	P90    float64 `json:"p90_s"`
}

func durations(v []float64) Durations {
	if len(v) == 0 {
		return Durations{}
	}
	sort.Float64s(v)
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	q := func(p float64) float64 {
		i := int(math.Ceil(p*float64(len(v)))) - 1
		return v[max(0, min(i, len(v)-1))]
	}
	med := v[len(v)/2]
	if len(v)%2 == 0 {
		med = (v[len(v)/2-1] + v[len(v)/2]) / 2
	}
	return Durations{N: len(v), Median: math.Round(med), Mean: math.Round(sum / float64(len(v))), P90: math.Round(q(0.9))}
}

// Day is one day of the window: items opened, closed, and firings.
type Day struct {
	Day     string `json:"day"`
	Created int    `json:"created"`
	Closed  int    `json:"closed"`
	Firings int    `json:"firings"`
}

// RuleStat is one rule over the window.
type RuleStat struct {
	Rule      string `json:"rule"`
	Title     string `json:"title"`
	Source    string `json:"source"`
	Detection string `json:"detection,omitempty"`
	Severity  string `json:"severity"`
	Items     int    `json:"items"`
	Firings   int    `json:"firings"`
	Open      int    `json:"open"`
	Closed    int    `json:"closed"`
	// Noise is the closed items that were false positives or benign;
	// NoiseRate their share of the closed ones.
	Noise     int     `json:"noise"`
	NoiseRate float64 `json:"noise_rate"`
}

// PersonStat is one assignee's load.
type PersonStat struct {
	Name    string  `json:"name"`
	Open    int     `json:"open"`
	Closed  int     `json:"closed"`
	Resolve float64 `json:"resolve_median_s"`
}

// CaseStat counts the cases.
type CaseStat struct {
	Open       int `json:"open"`
	InProgress int `json:"in_progress"`
	Closed     int `json:"closed_in_window"`
	Opened     int `json:"opened_in_window"`
}

// Compute works the metrics out over the last days days at now.
func Compute(items []Item, cases []Case, days int, now time.Time) Metrics {
	if days < 1 {
		days = 30
	}
	now = now.UTC()
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -(days - 1))
	m := Metrics{Days: days, Since: start, OpenBySeverity: map[string]int{}, ByStatus: map[string]int{}}
	for _, s := range Severities {
		m.OpenBySeverity[s] = 0
	}
	for _, s := range Statuses {
		m.ByStatus[s] = 0
	}
	idx := map[string]int{}
	for i := 0; i < days; i++ {
		d := start.AddDate(0, 0, i).Format("2006-01-02")
		idx[d] = i
		m.Series = append(m.Series, Day{Day: d})
	}
	dayOf := func(t time.Time) (int, bool) {
		i, ok := idx[t.UTC().Format("2006-01-02")]
		return i, ok
	}
	rules := map[string]*RuleStat{}
	people := map[string]*PersonStat{}
	ttr := map[string][]float64{}
	var ack, res []float64
	person := func(n string) *PersonStat {
		p := people[n]
		if p == nil {
			p = &PersonStat{Name: n}
			people[n] = p
		}
		return p
	}
	var open []Item
	for _, it := range items {
		m.ByStatus[it.Status]++
		r := rules[it.Rule]
		if r == nil {
			r = &RuleStat{Rule: it.Rule, Title: it.RuleTitle, Source: it.Source, Detection: it.Detection, Severity: it.Severity}
			rules[it.Rule] = r
		}
		if SeverityRank(it.Severity) > SeverityRank(r.Severity) {
			r.Severity = it.Severity
		}
		if it.Open() {
			m.Open++
			m.OpenBySeverity[it.Severity]++
			r.Open++
			open = append(open, it)
			if it.Assignee == "" {
				m.Unassigned++
			} else {
				person(it.Assignee).Open++
			}
			if it.AckAt.IsZero() {
				m.Unacknowledged++
			}
			if it.SnoozedAt(now) {
				m.Snoozed++
			}
		}
		if !it.CreatedAt.Before(start) {
			m.Created++
			r.Items++
			if i, ok := dayOf(it.CreatedAt); ok {
				m.Series[i].Created++
			}
			if !it.AckAt.IsZero() {
				ack = append(ack, it.AckAt.Sub(it.CreatedAt).Seconds())
			}
		}
		for _, h := range it.Hits {
			if !h.At.Before(start) {
				m.Firings++
				r.Firings++
				if i, ok := dayOf(h.At); ok {
					m.Series[i].Firings++
				}
			}
		}
		if !it.Open() && !it.ResolvedAt.IsZero() && !it.ResolvedAt.Before(start) {
			m.Closed++
			r.Closed++
			d := it.ResolvedAt.Sub(it.CreatedAt).Seconds()
			res = append(res, d)
			switch it.Status {
			case StatusFalsePositive:
				m.FalsePositives++
				r.Noise++
			case StatusBenign:
				m.Benign++
				r.Noise++
			}
			if i, ok := dayOf(it.ResolvedAt); ok {
				m.Series[i].Closed++
			}
			who := it.ResolvedBy
			if who == "" {
				who = it.Assignee
			}
			if who != "" {
				person(who).Closed++
				ttr[who] = append(ttr[who], d)
			}
		}
	}
	m.Acknowledge, m.Resolve = durations(ack), durations(res)
	var all []RuleStat
	for _, r := range rules {
		if r.Closed > 0 {
			r.NoiseRate = math.Round(float64(r.Noise)/float64(r.Closed)*1000) / 1000
		}
		if r.Items > 0 || r.Firings > 0 || r.Open > 0 {
			all = append(all, *r)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Items != all[j].Items {
			return all[i].Items > all[j].Items
		}
		if all[i].Firings != all[j].Firings {
			return all[i].Firings > all[j].Firings
		}
		return all[i].Rule < all[j].Rule
	})
	m.TopRules = append([]RuleStat{}, all[:min(10, len(all))]...)
	// Noisy: many firings, and closed as nothing more often than not.
	noisy := append([]RuleStat{}, all...)
	score := func(r RuleStat) float64 { return float64(r.Firings) * (0.25 + r.NoiseRate) }
	sort.Slice(noisy, func(i, j int) bool {
		if a, b := score(noisy[i]), score(noisy[j]); a != b {
			return a > b
		}
		return noisy[i].Rule < noisy[j].Rule
	})
	m.NoisyRules = []RuleStat{}
	for _, r := range noisy {
		if len(m.NoisyRules) == 10 {
			break
		}
		if r.Firings >= 2 && (r.NoiseRate >= 0.5 || r.Firings >= 10) {
			m.NoisyRules = append(m.NoisyRules, r)
		}
	}
	m.Assignees = []PersonStat{}
	for n, p := range people {
		p.Resolve = durations(ttr[n]).Median
		m.Assignees = append(m.Assignees, *p)
	}
	sort.Slice(m.Assignees, func(i, j int) bool {
		if m.Assignees[i].Open != m.Assignees[j].Open {
			return m.Assignees[i].Open > m.Assignees[j].Open
		}
		return m.Assignees[i].Name < m.Assignees[j].Name
	})
	sort.Slice(open, func(i, j int) bool { return open[i].CreatedAt.Before(open[j].CreatedAt) })
	m.OldestOpen = []Item{}
	for _, it := range open[:min(5, len(open))] {
		m.OldestOpen = append(m.OldestOpen, it.Summary())
	}
	for _, c := range cases {
		switch c.Status {
		case CaseOpen:
			m.Cases.Open++
		case CaseInProgress:
			m.Cases.InProgress++
		}
		if c.Closed() && !c.ClosedAt.Before(start) {
			m.Cases.Closed++
		}
		if !c.CreatedAt.Before(start) {
			m.Cases.Opened++
		}
	}
	return m
}
