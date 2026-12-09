// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/state"
)

// The documents in the state store.
const (
	SettingsDoc   = "vulns/settings.json"
	ReportDoc     = "vulns/report.json"
	DecisionsDoc  = "vulns/decisions.json"
	HistoryDoc    = "vulns/history.json"
	LogDoc        = "vulns/log.json"
	AdvisoriesDoc = "vulns/advisories.json"
	KEVDoc        = "vulns/kev.json"
)

// Settings say when and how the platform is checked and who hears of
// what is found.
type Settings struct {
	// EveryHours is the schedule; 0 checks only on demand.
	EveryHours int `json:"every_hours"`
	// Offline makes no outbound call at all: the host is checked only
	// against files an administrator uploads.
	Offline bool   `json:"offline,omitempty"`
	OSV     string `json:"osv_url,omitempty"`
	// KEV and EPSS turn on the exploitability sources.
	KEV     bool   `json:"kev,omitempty"`
	KEVURL  string `json:"kev_url,omitempty"`
	EPSS    bool   `json:"epss,omitempty"`
	EPSSURL string `json:"epss_url,omitempty"`
	// Inbox files new findings at or above AlertMin, and every new one
	// on CISA's catalog, as alert inbox items; Destination, when set,
	// also posts them to that chat or paging destination.
	Inbox       bool   `json:"inbox"`
	AlertMin    string `json:"alert_min"`
	Destination string `json:"destination,omitempty"`
	// StaleDays is how old a check may be before the page says so.
	StaleDays int       `json:"stale_days"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// DefaultSettings are a host's until an administrator saves others:
// daily, online, inbox items for new critical and high findings.
func DefaultSettings() Settings {
	return Settings{EveryHours: 24, Inbox: true, AlertMin: "high", StaleDays: 7}
}

func (s *Settings) check() error {
	if s.EveryHours < 0 || s.EveryHours > 24*30 {
		return invalid("the schedule is 0 (on demand) to 720 hours")
	}
	if s.AlertMin == "" {
		s.AlertMin = "high"
	}
	if s.AlertMin != "none" && SeverityRank(s.AlertMin) >= len(Severities)-1 {
		return invalid("alert_min is critical, high, medium, low or none")
	}
	if s.StaleDays <= 0 {
		s.StaleDays = 7
	}
	if s.StaleDays > 365 {
		return invalid("stale_days is at most 365")
	}
	for _, u := range []string{s.OSV, s.KEVURL, s.EPSSURL} {
		if u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return invalid("%q is not an http or https URL", u)
		}
	}
	return nil
}

// Finding is one advisory that covers one component.
type Finding struct {
	Key       string    `json:"key"`
	Advisory  string    `json:"advisory"`
	Aliases   []string  `json:"aliases,omitempty"`
	CVE       string    `json:"cve,omitempty"`
	Summary   string    `json:"summary,omitempty"`
	Details   string    `json:"details,omitempty"`
	Component Component `json:"component"`
	// Fixed is the first version past the installed one with the fix;
	// "" when the advisory names none.
	Fixed       string      `json:"fixed,omitempty"`
	Severity    string      `json:"severity"`
	Score       float64     `json:"score,omitempty"`
	Vector      string      `json:"vector,omitempty"`
	ScoreSource string      `json:"score_source,omitempty"`
	Published   time.Time   `json:"published,omitzero"`
	Modified    time.Time   `json:"modified,omitzero"`
	Link        string      `json:"link"`
	References  []Reference `json:"references,omitempty"`
	// Reach is called (the call graph recorded at build time reaches a
	// vulnerable symbol from a binary's main), not-called (it reaches
	// none, in any binary that runs the component), linked (a vulnerable
	// symbol is in a binary's function table, which has no call graph),
	// package (the package is, not the symbols), not-linked (nothing of
	// it is in any), or unknown.
	Reach   string   `json:"reach"`
	Symbols []string `json:"symbols,omitempty"`
	// Exactness says how the match was made: osv (OSV.dev's answer) or
	// local (the ranges read here from an uploaded file).
	Matched        string    `json:"matched"`
	KEV            bool      `json:"kev,omitempty"`
	EPSS           float64   `json:"epss,omitempty"`
	EPSSPercentile float64   `json:"epss_percentile,omitempty"`
	EPSSDate       string    `json:"epss_date,omitempty"` // the scores' day, from an uploaded file
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	ResolvedAt     time.Time `json:"resolved_at,omitzero"`
	Inbox          int64     `json:"inbox,omitempty"`
}

// Report is the last good check: the components it saw and what it
// found, with the findings no longer found kept a while as fixed.
type Report struct {
	CheckedAt  time.Time   `json:"checked_at,omitzero"`
	AsOf       time.Time   `json:"as_of,omitzero"`
	Source     string      `json:"source,omitempty"`
	Components []Component `json:"components,omitempty"`
	Findings   []Finding   `json:"findings,omitempty"`
	Warnings   []string    `json:"warnings,omitempty"`
}

// Run is one check or import, for the history.
type Run struct {
	ID         string         `json:"id"`
	At         time.Time      `json:"at"`
	Via        string         `json:"via"` // schedule, manual, upload, cli
	By         string         `json:"by,omitempty"`
	Source     string         `json:"source"`
	OK         bool           `json:"ok"`
	Error      string         `json:"error,omitempty"`
	MS         int64          `json:"ms"`
	Components int            `json:"components"`
	Checked    int            `json:"checked"`
	Advisories int            `json:"advisories"`
	Counts     map[string]int `json:"counts,omitempty"`
	New        []string       `json:"new,omitempty"`
	Resolved   []string       `json:"resolved,omitempty"`
	AsOf       time.Time      `json:"as_of,omitzero"`
	Warnings   []string       `json:"warnings,omitempty"`
}

// Decision is what was decided about a finding: its risk accepted until
// a date, or a mitigation recorded.
type Decision struct {
	Key       string `json:"key"`
	Kind      string `json:"kind"` // accept, mitigate
	Advisory  string `json:"advisory"`
	Component string `json:"component"`
	// Reason is the justification of an accepted risk, or what was done
	// to mitigate.
	Reason  string    `json:"reason"`
	Owner   string    `json:"owner"`
	Expires time.Time `json:"expires,omitzero"`
	Recheck time.Time `json:"recheck,omitzero"`
	By      string    `json:"by"`
	At      time.Time `json:"at"`
	// Noted is set once the expiry or the re-check date was audited.
	Noted bool `json:"noted,omitempty"`
}

// LogEntry is a line of a finding's timeline.
type LogEntry struct {
	At     time.Time `json:"at"`
	Key    string    `json:"key"`
	Action string    `json:"action"` // found, accept, mitigate, reopen, expired, recheck, fixed, returned, inbox
	By     string    `json:"by,omitempty"`
	Text   string    `json:"text,omitempty"`
}

// Progress is a check as the page follows it.
type Progress struct {
	State    string    `json:"state"` // running, done, failed
	Phase    string    `json:"phase"`
	Done     int       `json:"done"`
	Total    int       `json:"total"`
	Via      string    `json:"via"`
	By       string    `json:"by,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	Error    string    `json:"error,omitempty"`
	Run      string    `json:"run,omitempty"`
}

// Manager keeps the platform's findings. One per engine; on a cluster
// the documents are the tenant's and the leader runs the schedule.
type Manager struct {
	State  state.Store
	Logger *slog.Logger
	// HTTP is the client OSV and the other sources are asked with.
	HTTP *http.Client
	// Agent is the User-Agent sent: "logline/<version>".
	Agent string
	// Components lists what the platform runs now, with warnings about
	// what could not be read.
	Components func(ctx context.Context) ([]Component, []string)
	// Funcs reads the function tables of the binaries, by user (engine,
	// agent linux/amd64); nil or a missing user is unknown.
	Funcs func() map[string]Funcs
	// Calls reads the functions each binary's code can call, from the
	// call graph cmd/mkreach recorded when the release was built, by
	// user; a user without one falls back to its function table (#349).
	Calls func() map[string]Funcs
	// Found hears about each run's new findings (the server files inbox
	// items and posts to a destination).
	Found func(ctx context.Context, run Run, fresh []Finding)
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu       sync.Mutex
	progress *Progress
	writeMu  sync.Mutex
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now().UTC().Truncate(time.Second)
	}
	return time.Now().UTC().Truncate(time.Second)
}

func (m *Manager) logger() *slog.Logger {
	if m.Logger == nil {
		return slog.Default()
	}
	return m.Logger
}

// Settings reads the settings, the defaults when none are saved.
func (m *Manager) Settings() (Settings, error) {
	s := DefaultSettings()
	_, err := state.ReadJSON(m.State, SettingsDoc, &s)
	return s, err
}

// SetSettings saves the settings.
func (m *Manager) SetSettings(s Settings, by string) (Settings, error) {
	if err := s.check(); err != nil {
		return s, err
	}
	s.UpdatedAt, s.UpdatedBy = m.now(), by
	return s, state.Put(m.State, SettingsDoc, s)
}

// Report reads the last good check.
func (m *Manager) Report() (Report, error) {
	var r Report
	_, err := state.ReadJSON(m.State, ReportDoc, &r)
	return r, err
}

// History is the runs, newest first.
func (m *Manager) History() ([]Run, error) {
	var h []Run
	_, err := state.ReadJSON(m.State, HistoryDoc, &h)
	return h, err
}

// Log is the timeline entries, newest first.
func (m *Manager) Log() ([]LogEntry, error) {
	var l []LogEntry
	_, err := state.ReadJSON(m.State, LogDoc, &l)
	return l, err
}

// Decisions reads the decisions by finding.
func (m *Manager) Decisions() (map[string]Decision, error) {
	var list []Decision
	if _, err := state.ReadJSON(m.State, DecisionsDoc, &list); err != nil {
		return nil, err
	}
	out := map[string]Decision{}
	for _, d := range list {
		out[d.Key] = d
	}
	return out, nil
}

func (m *Manager) log(entries ...LogEntry) {
	if len(entries) == 0 {
		return
	}
	var l []LogEntry
	err := state.UpdateJSON(m.State, LogDoc, &l, func() error {
		l = append(slices.Clone(entries), l...)
		if len(l) > 2000 {
			l = l[:2000]
		}
		return nil
	})
	if err != nil {
		m.logger().Warn("vulnerabilities: the timeline was not written", "err", err.Error())
	}
}

// Progress is the check this engine runs or last ran.
func (m *Manager) Progress() *Progress {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.progress == nil {
		return nil
	}
	p := *m.progress
	return &p
}

func (m *Manager) setPhase(phase string, done, total int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.progress != nil {
		m.progress.Phase, m.progress.Done, m.progress.Total = phase, done, total
	}
}

func (m *Manager) begin(via, by string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.progress != nil && m.progress.State == "running" {
		return ErrBusy
	}
	m.progress = &Progress{State: "running", Phase: "components", Via: via, By: by, Started: time.Now().UTC()}
	return nil
}

func (m *Manager) end(run Run, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.progress == nil {
		return
	}
	m.progress.Finished, m.progress.Run = time.Now().UTC(), run.ID
	if err != nil {
		m.progress.State, m.progress.Error = "failed", err.Error()
	} else {
		m.progress.State, m.progress.Phase = "done", "done"
	}
}

// Start runs a check in the background; ErrBusy when one runs.
func (m *Manager) Start(via, by string, done func(Run, error)) error {
	if err := m.begin(via, by); err != nil {
		return err
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		run, err := m.check(ctx, via, by)
		m.end(run, err)
		if done != nil {
			done(run, err)
		}
	}()
	return nil
}

// Check runs a check and waits for it (the command line).
func (m *Manager) Check(ctx context.Context, via, by string) (Run, error) {
	if err := m.begin(via, by); err != nil {
		return Run{}, err
	}
	run, err := m.check(ctx, via, by)
	m.end(run, err)
	return run, err
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b) // cannot fail: crypto/rand reads the system source
	return hex.EncodeToString(b)
}

func (m *Manager) components(ctx context.Context) ([]Component, []string) {
	if m.Components == nil {
		return nil, []string{"no component source is set"}
	}
	c, w := m.Components(ctx)
	return Merge(c), w
}

func checkable(comps []Component) []Component {
	var out []Component
	for _, c := range comps {
		if c.Ecosystem != "" && c.Version != "" {
			out = append(out, c)
		}
	}
	return out
}

// check asks OSV which advisories cover each component, fetches those
// not cached at their current version, and records the findings.
func (m *Manager) check(ctx context.Context, via, by string) (Run, error) {
	start := time.Now()
	run := Run{ID: newID(), At: m.now(), Via: via, By: by}
	set, err := m.Settings()
	if err != nil {
		return m.failed(run, start, err)
	}
	base := set.OSV
	if base == "" {
		base = DefaultOSV
	}
	run.Source = base
	if set.Offline {
		return m.failed(run, start, errors.New("the host is set to offline: nothing is asked of OSV.dev; upload an advisory file instead"))
	}
	comps, warn := m.components(ctx)
	run.Components, run.Warnings = len(comps), warn
	ask := checkable(comps)
	run.Checked = len(ask)
	m.setPhase("querying", 0, len(ask))
	cl := Client{Base: base, HTTP: m.HTTP, Agent: m.Agent}
	hits, err := cl.QueryBatch(ctx, ask)
	if err != nil {
		return m.failed(run, start, fmt.Errorf("OSV.dev did not answer, so the platform is not checked: %w", err))
	}
	cache := map[string]OSV{}
	if _, err := state.ReadJSON(m.State, AdvisoriesDoc, &cache); err != nil {
		m.logger().Warn("vulnerabilities: the advisory cache does not read; fetching every advisory", "err", err.Error())
		cache = map[string]OSV{}
	}
	said := map[string]map[string]bool{}
	var need []string
	wanted := map[string]bool{}
	for i, c := range ask {
		said[c.Ref()] = map[string]bool{}
		for _, h := range hits[i] {
			said[c.Ref()][h.ID] = true
			wanted[h.ID] = true
			if o, ok := cache[h.ID]; (!ok || o.Modified.Before(h.Modified)) && !slices.Contains(need, h.ID) {
				need = append(need, h.ID)
			}
		}
	}
	m.setPhase("fetching", 0, len(need))
	got, err := cl.GetAll(ctx, need, func(done int) { m.setPhase("fetching", done, len(need)) })
	if err != nil {
		return m.failed(run, start, fmt.Errorf("OSV.dev did not give every advisory: %w", err))
	}
	for id, o := range got {
		cache[id] = o
	}
	// An advisory that rates nothing (the Go database's) takes its
	// rating from its GitHub alias, fetched once.
	var aliases []string
	for id := range wanted {
		o := cache[id]
		if o.rate(nil).severity != "unknown" || len(o.Affected) > 0 && o.rate(&o.Affected[0]).severity != "unknown" {
			continue
		}
		for _, a := range o.Aliases {
			if strings.HasPrefix(a, "GHSA-") {
				if _, ok := cache[a]; !ok && !slices.Contains(aliases, a) && len(aliases) < 200 {
					aliases = append(aliases, a)
				}
				wanted[a] = true
			}
		}
	}
	if len(aliases) > 0 {
		m.setPhase("ratings", 0, len(aliases))
		more, err := cl.GetAll(ctx, aliases, func(done int) { m.setPhase("ratings", done, len(aliases)) })
		if err != nil {
			run.Warnings = append(run.Warnings, "some ratings were not fetched: "+err.Error())
		}
		for id, o := range more {
			cache[id] = o
		}
	}
	for id := range cache {
		if !wanted[id] {
			delete(cache, id)
		}
	}
	for id, o := range cache {
		cache[id] = trim(o, ask)
	}
	if err := state.Put(m.State, AdvisoriesDoc, cache); err != nil {
		run.Warnings = append(run.Warnings, "the advisory cache was not kept: "+err.Error())
	}
	m.setPhase("exploitability", 0, 0)
	kev, epss, w := m.exploitability(ctx, set, cache)
	run.Warnings = append(run.Warnings, w...)
	m.setPhase("matching", 0, 0)
	findings := m.match(comps, cache, said, kev, epss)
	run.Advisories = len(wanted)
	return m.record(ctx, run, start, comps, findings, "osv", time.Time{}, run.Warnings)
}

func (m *Manager) failed(run Run, start time.Time, err error) (Run, error) {
	run.OK, run.Error, run.MS = false, err.Error(), time.Since(start).Milliseconds()
	m.addRun(run)
	return run, err
}

func (m *Manager) addRun(run Run) {
	var h []Run
	err := state.UpdateJSON(m.State, HistoryDoc, &h, func() error {
		h = append([]Run{run}, h...)
		if len(h) > MaxHistory {
			h = h[:MaxHistory]
		}
		return nil
	})
	if err != nil {
		m.logger().Warn("vulnerabilities: the run was not recorded", "err", err.Error())
	}
}

// exploitability reads CISA's catalog and FIRST's scores when they are
// on: online, fetched now (the catalog kept for offline use); offline,
// the catalog last uploaded.
func (m *Manager) exploitability(ctx context.Context, set Settings, advs map[string]OSV) (map[string]bool, map[string]EPSS, []string) {
	var warn []string
	kev := map[string]bool{}
	var doc struct {
		At  time.Time `json:"at"`
		IDs []string  `json:"ids"`
	}
	_, _ = state.ReadJSON(m.State, KEVDoc, &doc) // best effort: no catalog is no flag
	hc := m.HTTP
	if hc == nil {
		hc = egress.Client(egress.PurposeVulns, 60*time.Second)
	}
	if set.KEV && !set.Offline {
		ids, err := FetchKEV(ctx, hc, m.Agent, set.KEVURL)
		if err != nil {
			warn = append(warn, "CISA's catalog was not read: "+err.Error())
		} else {
			doc.At, doc.IDs = m.now(), ids
			if err := state.Put(m.State, KEVDoc, doc); err != nil {
				warn = append(warn, "CISA's catalog was not kept: "+err.Error())
			}
		}
	}
	if set.KEV || set.Offline {
		for _, id := range doc.IDs {
			kev[id] = true
		}
	}
	var epss map[string]EPSS
	if set.EPSS && !set.Offline {
		var cves []string
		for _, o := range advs {
			if c := o.cve(); c != "" && !slices.Contains(cves, c) {
				cves = append(cves, c)
			}
		}
		sort.Strings(cves)
		var err error
		epss, err = FetchEPSS(ctx, hc, m.Agent, set.EPSSURL, cves)
		if err != nil {
			warn = append(warn, "FIRST's EPSS scores were not read: "+err.Error())
		}
	}
	// Scores not asked for now (offline, or EPSS off) are the ones last
	// uploaded, if any (#349).
	if len(epss) == 0 {
		epss = m.storedEPSS()
	}
	return kev, epss, warn
}

// trim keeps of an advisory what the findings need: the affected
// entries for the components and the versions lists cut to theirs.
func trim(o OSV, comps []Component) OSV {
	var aff []Affected
	for _, a := range o.Affected {
		for _, c := range comps {
			if sameEco(a.Package.Ecosystem, c.Ecosystem) && samePackage(a.Package.Name, c.Name) {
				a.Versions = keepVersions(a.Versions, comps)
				aff = append(aff, a)
				break
			}
		}
	}
	if len(aff) > 0 || strings.HasPrefix(o.ID, "GHSA-") {
		o.Affected = aff
	}
	if len(o.Details) > maxDetails {
		o.Details = o.Details[:maxDetails] + "..."
	}
	if len(o.References) > 12 {
		o.References = o.References[:12]
	}
	return o
}

func keepVersions(vs []string, comps []Component) []string {
	var out []string
	for _, v := range vs {
		for _, c := range comps {
			if v == c.Version || v == queryVersion(c.Ecosystem, c.Version) {
				out = append(out, v)
				break
			}
		}
	}
	return out
}

func sameEco(a, b string) bool { return a == b }

func samePackage(a, b string) bool {
	norm := func(s string) string { return strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(s), "/"), ".git") }
	return a == b || strings.HasPrefix(a, "https://") && norm(a) == norm(b)
}

// match makes the findings: for each component, each advisory OSV said
// covers it (online), or each advisory whose ranges cover its version
// (an uploaded file).
func (m *Manager) match(comps []Component, advs map[string]OSV, said map[string]map[string]bool, kev map[string]bool, epss map[string]EPSS) []Finding {
	var funcs, calls map[string]Funcs
	if m.Funcs != nil {
		funcs = m.Funcs()
	}
	if m.Calls != nil {
		calls = m.Calls()
	}
	byPkg := map[string][]string{}
	for id, o := range advs {
		for _, a := range o.Affected {
			k := a.Package.Ecosystem + "|" + strings.ToLower(a.Package.Name)
			if !slices.Contains(byPkg[k], id) {
				byPkg[k] = append(byPkg[k], id)
			}
		}
	}
	var out []Finding
	seen := map[string]bool{}
	for _, c := range comps {
		if c.Ecosystem == "" {
			continue
		}
		var ids []string
		if said != nil {
			for id := range said[c.Ref()] {
				ids = append(ids, id)
			}
		} else {
			ids = byPkg[c.Ecosystem+"|"+strings.ToLower(c.Name)]
		}
		sort.Strings(ids)
		for _, id := range ids {
			o, ok := advs[id]
			if !ok || !o.Withdrawn.IsZero() {
				continue
			}
			var aff *Affected
			hit, fixed, known := false, "", false
			for i := range o.Affected {
				a := o.Affected[i]
				if !sameEco(a.Package.Ecosystem, c.Ecosystem) || !samePackage(a.Package.Name, c.Name) {
					continue
				}
				h, f, k := a.affects(c.Version)
				if h || aff == nil {
					aff = &o.Affected[i]
				}
				hit, known = hit || h, known || k
				if f != "" && (fixed == "" || Compare(c.Ecosystem, f, fixed) < 0) {
					fixed = f
				}
			}
			matched := "osv"
			if said == nil {
				if !hit {
					continue
				}
				matched = "local"
			}
			_ = known
			f := Finding{Advisory: o.ID, Aliases: o.Aliases, CVE: o.cve(), Summary: o.Summary, Details: o.Details, Component: c, Fixed: fixed,
				Published: o.Published, Modified: o.Modified, Link: "https://osv.dev/vulnerability/" + o.ID, Matched: matched}
			f.Key = o.ID + "|" + c.Ecosystem + "/" + c.Name
			if seen[f.Key] {
				continue
			}
			seen[f.Key] = true
			r := o.rate(aff)
			if r.severity == "unknown" {
				for _, al := range o.Aliases {
					if ao, ok := advs[al]; ok {
						if ar := ao.rate(nil); ar.severity != "unknown" {
							r = ar
							if r.source == "advisory database" {
								r.source = al
							}
							break
						}
					}
				}
			}
			f.Severity, f.Score, f.Vector, f.ScoreSource = r.severity, r.score, r.vector, r.source
			for _, ref := range o.References {
				if len(f.References) >= 8 {
					break
				}
				f.References = append(f.References, ref)
			}
			f.Reach, f.Symbols = reach(c, aff, funcs, calls)
			if f.CVE != "" {
				f.KEV = kev[f.CVE]
				if e, ok := epss[f.CVE]; ok {
					f.EPSS, f.EPSSPercentile, f.EPSSDate = e.Score, e.Percentile, e.Date
				}
			}
			out = append(out, f)
		}
	}
	return dedupe(out)
}

// advisoryRank orders the databases one finding is kept from when
// several advisories are aliases of each other: the Go database's (it
// names the symbols), a distribution's, a CVE, anything else, then the
// GitHub database's.
func advisoryRank(id string) int {
	switch {
	case strings.HasPrefix(id, "GO-"):
		return 0
	case strings.HasPrefix(id, "UBUNTU-"), strings.HasPrefix(id, "DEBIAN-"), strings.HasPrefix(id, "DSA-"), strings.HasPrefix(id, "USN-"):
		return 1
	case strings.HasPrefix(id, "CVE-"):
		return 2
	case strings.HasPrefix(id, "GHSA-"):
		return 4
	}
	return 3
}

// dedupe keeps one finding per vulnerability and component when the
// databases list it under aliases, taking the best rating among them.
func dedupe(list []Finding) []Finding {
	drop := map[int]bool{}
	for i := range list {
		for j := range list {
			if i == j || drop[j] || list[i].Component.Ref() != list[j].Component.Ref() {
				continue
			}
			f, g := &list[i], &list[j]
			if !slices.Contains(g.Aliases, f.Advisory) && !slices.Contains(f.Aliases, g.Advisory) {
				continue
			}
			ri, rj := advisoryRank(f.Advisory), advisoryRank(g.Advisory)
			if ri < rj || ri == rj && f.Advisory < g.Advisory {
				continue // f is kept; g goes when its turn comes
			}
			drop[i] = true
			if g.Score == 0 && (f.Score > 0 || g.Severity == "unknown" && f.Severity != "unknown") {
				g.Severity, g.Score, g.Vector, g.ScoreSource = f.Severity, f.Score, f.Vector, f.ScoreSource
				if g.ScoreSource == "advisory database" {
					g.ScoreSource = f.Advisory
				}
			}
			if g.Fixed == "" {
				g.Fixed = f.Fixed
			}
			if g.CVE == "" {
				g.CVE = f.CVE
			}
			if !slices.Contains(g.Aliases, f.Advisory) {
				g.Aliases = append(g.Aliases, f.Advisory)
			}
			break
		}
	}
	var out []Finding
	for i, f := range list {
		if !drop[i] {
			out = append(out, f)
		}
	}
	return out
}

// reach tells whether the vulnerable code can run. Only Go advisories
// name symbols. A binary with a call graph recorded at build time
// (calls) answers whether its code calls a vulnerable symbol, or, for
// an advisory that names none, any function of the package: "called".
// Otherwise its function table answers whether the code is linked in:
// a symbol found is "linked"; a package with none of the advisory's
// symbols but other functions in the binary is "package", since a
// function the compiler inlined into every caller has no entry of its
// own. "not-called" and "not-linked" are said only when every binary
// that runs the component was read and none reaches or holds it,
// "not-called" when a call graph said so for at least one.
func reach(c Component, aff *Affected, funcs, calls map[string]Funcs) (string, []string) {
	if c.Ecosystem != "Go" || aff == nil {
		return "unknown", nil
	}
	imps := aff.imports()
	if len(imps) == 0 {
		return "unknown", nil
	}
	var called, found, pkgs []string
	all, graphed := true, false
	add := func(list *[]string, s string) {
		if !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, u := range c.UsedBy {
		if g := calls[u]; g != nil {
			graphed = true
			for _, imp := range imps {
				syms, hit := g.Present(imp.Path, imp.Symbols)
				switch {
				case hit && len(imp.Symbols) == 0:
					add(&called, imp.Path)
				case hit:
					for _, s := range syms {
						add(&called, s)
					}
				}
			}
			continue
		}
		f, ok := funcs[u]
		if !ok || f == nil {
			all = false
			continue
		}
		for _, imp := range imps {
			syms, hit := f.Present(imp.Path, imp.Symbols)
			if hit && len(imp.Symbols) > 0 {
				for _, s := range syms {
					if !slices.Contains(found, s) {
						found = append(found, s)
					}
				}
				continue
			}
			if _, pkg := f.Present(imp.Path, nil); pkg && !slices.Contains(pkgs, imp.Path) {
				pkgs = append(pkgs, imp.Path)
			}
		}
	}
	switch {
	case len(called) > 0:
		if len(called) > 10 {
			called = called[:10]
		}
		return "called", called
	case len(found) > 0:
		if len(found) > 10 {
			found = found[:10]
		}
		return "linked", found
	case len(pkgs) > 0:
		return "package", pkgs
	case all && len(c.UsedBy) > 0 && graphed:
		return "not-called", nil
	case all && len(c.UsedBy) > 0:
		return "not-linked", nil
	}
	return "unknown", nil
}

// CanRun says whether a finding's code can run: called, or in a binary
// with no call graph to say otherwise.
func CanRun(reach string) bool {
	return reach == "called" || reach == "linked" || reach == "package"
}

// record merges the findings with the last report: new ones are new,
// the ones no longer found are fixed, the rest keep their first sight.
func (m *Manager) record(ctx context.Context, run Run, start time.Time, comps []Component, findings []Finding, source string, asOf time.Time, warn []string) (Run, error) {
	m.writeMu.Lock()
	now := m.now()
	var fresh []Finding
	var logs []LogEntry
	var rep Report
	err := state.UpdateJSON(m.State, ReportDoc, &rep, func() error {
		prev := map[string]Finding{}
		for _, f := range rep.Findings {
			prev[f.Key] = f
		}
		cur := map[string]bool{}
		fresh, logs = nil, nil
		run.New, run.Resolved = nil, nil
		var out []Finding
		for _, f := range findings {
			cur[f.Key] = true
			f.LastSeen = now
			if p, ok := prev[f.Key]; ok {
				f.FirstSeen, f.Inbox = p.FirstSeen, p.Inbox
				if !p.ResolvedAt.IsZero() {
					logs = append(logs, LogEntry{At: now, Key: f.Key, Action: "returned", Text: "found again at " + f.Component.Version})
					fresh = append(fresh, f)
					run.New = append(run.New, f.Key)
				}
			} else {
				f.FirstSeen = now
				fresh = append(fresh, f)
				run.New = append(run.New, f.Key)
				logs = append(logs, LogEntry{At: now, Key: f.Key, Action: "found", Text: f.Component.Display() + " " + f.Component.Version})
			}
			out = append(out, f)
		}
		for _, p := range rep.Findings {
			if cur[p.Key] {
				continue
			}
			if p.ResolvedAt.IsZero() {
				p.ResolvedAt = now
				run.Resolved = append(run.Resolved, p.Key)
				logs = append(logs, LogEntry{At: now, Key: p.Key, Action: "fixed", Text: "no longer found"})
			}
			if now.Sub(p.ResolvedAt) < resolvedKeep {
				out = append(out, p)
			}
		}
		sort.SliceStable(out, func(i, j int) bool {
			if a, b := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity); a != b {
				return a < b
			}
			return out[i].Key < out[j].Key
		})
		rep = Report{CheckedAt: now, AsOf: asOf, Source: source, Components: comps, Findings: out, Warnings: warn}
		return nil
	})
	m.writeMu.Unlock()
	if err != nil {
		return m.failed(run, start, err)
	}
	run.OK, run.MS, run.AsOf = true, time.Since(start).Milliseconds(), asOf
	run.Counts = map[string]int{}
	for _, f := range rep.Findings {
		if f.ResolvedAt.IsZero() {
			run.Counts[f.Severity]++
		}
	}
	m.addRun(run)
	m.log(logs...)
	if len(fresh) > 0 && m.Found != nil {
		m.Found(ctx, run, fresh)
	}
	return run, nil
}

// SetInbox remembers the inbox item a finding went to.
func (m *Manager) SetInbox(key string, item int64, by string) error {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	var rep Report
	err := state.UpdateJSON(m.State, ReportDoc, &rep, func() error {
		for i := range rep.Findings {
			if rep.Findings[i].Key == key {
				if rep.Findings[i].Inbox == item {
					return state.ErrUnchanged
				}
				rep.Findings[i].Inbox = item
				return nil
			}
		}
		return ErrNotFound
	})
	if err == nil {
		m.log(LogEntry{At: m.now(), Key: key, Action: "inbox", By: by, Text: fmt.Sprintf("#%d", item)})
	}
	return err
}

// Import checks the platform against an uploaded file: OSV records (an
// export or a list), a result file from `logline vulns fetch`, CISA's
// catalog, which only refreshes the KEV flags, or FIRST's EPSS CSV,
// which only refreshes the scores.
func (m *Manager) Import(ctx context.Context, p Parsed, name, via, by string) (Run, error) {
	if err := m.begin(via, by); err != nil {
		return Run{}, err
	}
	run, err := m.importParsed(ctx, p, name, via, by)
	m.end(run, err)
	return run, err
}

func (m *Manager) importParsed(ctx context.Context, p Parsed, name, via, by string) (Run, error) {
	start := time.Now()
	run := Run{ID: newID(), At: m.now(), Via: via, By: by, Source: "upload: " + name}
	if p.Kind == "kev" {
		doc := map[string]any{"at": p.AsOf, "ids": p.KEV}
		if p.AsOf.IsZero() {
			doc["at"] = m.now()
		}
		if err := state.Put(m.State, KEVDoc, doc); err != nil {
			return m.failed(run, start, err)
		}
	}
	comps, warn := m.components(ctx)
	run.Components, run.Warnings = len(comps), warn
	run.Checked = len(checkable(comps))
	advs := map[string]OSV{}
	if p.Kind == "kev" || p.Kind == "epss" {
		// The catalog or the scores alone: the last advisories, matched
		// again with them.
		if _, err := state.ReadJSON(m.State, AdvisoriesDoc, &advs); err != nil {
			return m.failed(run, start, err)
		}
		rep, err := m.Report()
		if err != nil {
			return m.failed(run, start, err)
		}
		if rep.CheckedAt.IsZero() {
			what := "CISA's catalog is stored"
			if p.Kind == "epss" {
				what = "the EPSS file was read"
			}
			return m.failed(run, start, invalid("%s, but the platform has not been checked yet; upload OSV records or a result file first", what))
		}
		if p.Kind == "epss" {
			n, err := m.keepEPSS(p, name, advs)
			if err != nil {
				return m.failed(run, start, err)
			}
			run.Source = fmt.Sprintf("%s (EPSS scores of %s from %s: %d of the advisories' CVEs scored)", rep.Source, p.AsOf.Format("2006-01-02"), name, n)
		} else {
			run.Source = rep.Source + " (KEV flags from " + name + ")"
		}
		p.AsOf = rep.AsOf
	} else {
		for _, o := range p.Advisories {
			advs[o.ID] = trim(o, comps)
		}
		if p.Kind == "result" && len(p.KEV) > 0 {
			if err := state.Put(m.State, KEVDoc, map[string]any{"at": p.AsOf, "ids": p.KEV}); err != nil {
				run.Warnings = append(run.Warnings, "the result's KEV flags were not kept: "+err.Error())
			}
		}
		if err := state.Put(m.State, AdvisoriesDoc, advs); err != nil {
			run.Warnings = append(run.Warnings, "the advisories were not kept: "+err.Error())
		}
	}
	set, _ := m.Settings() // best effort: the defaults when unreadable
	set.Offline = true     // an upload asks nothing of the network
	kev, epss, _ := m.exploitability(ctx, set, advs)
	findings := m.match(comps, advs, nil, kev, epss)
	run.Advisories = len(advs)
	return m.record(ctx, run, start, comps, findings, "upload", p.AsOf, run.Warnings)
}

// Keep says whether an uploaded record names a component here, so a
// large export is read without being kept.
func Keep(comps []Component) func(OSV) bool {
	want := map[string]bool{}
	for _, c := range comps {
		if c.Ecosystem != "" {
			want[c.Ecosystem+"|"+strings.ToLower(c.Name)] = true
		}
	}
	return func(o OSV) bool {
		if strings.HasPrefix(o.ID, "GHSA-") && len(o.Affected) == 0 {
			return false
		}
		for _, a := range o.Affected {
			if want[a.Package.Ecosystem+"|"+strings.ToLower(a.Package.Name)] {
				return true
			}
		}
		return false
	}
}

// ComponentsNow lists what the platform runs, merged.
func (m *Manager) ComponentsNow(ctx context.Context) ([]Component, []string) {
	return m.components(ctx)
}

// ---- decisions ------------------------------------------------------------------------

// Decide records a decision on a current finding.
func (m *Manager) Decide(d Decision, by string) (Decision, error) {
	now := m.now()
	if err := CheckDecision(&d, now); err != nil {
		return d, err
	}
	rep, err := m.Report()
	if err != nil {
		return d, err
	}
	var f *Finding
	for i := range rep.Findings {
		if rep.Findings[i].Key == d.Key && rep.Findings[i].ResolvedAt.IsZero() {
			f = &rep.Findings[i]
		}
	}
	if f == nil {
		return d, ErrNotFound
	}
	d.Advisory, d.Component = f.Advisory, f.Component.Display()+" "+f.Component.Version
	d.By, d.At, d.Noted = by, now, false
	var list []Decision
	err = state.UpdateJSON(m.State, DecisionsDoc, &list, func() error {
		list = slices.DeleteFunc(list, func(x Decision) bool { return x.Key == d.Key })
		list = append(list, d)
		sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
		return nil
	})
	if err != nil {
		return d, err
	}
	text := d.Reason
	if d.Kind == "accept" {
		text = fmt.Sprintf("until %s, owner %s: %s", day(d.Expires), d.Owner, d.Reason)
	} else if !d.Recheck.IsZero() {
		text = fmt.Sprintf("re-check %s, owner %s: %s", day(d.Recheck), d.Owner, d.Reason)
	} else {
		text = fmt.Sprintf("owner %s: %s", d.Owner, d.Reason)
	}
	m.log(LogEntry{At: now, Key: d.Key, Action: d.Kind, By: by, Text: text})
	return d, nil
}

// CheckDecision checks a decision's fields as Decide does, trimming
// them, without recording anything (the page's preview).
func CheckDecision(d *Decision, now time.Time) error {
	d.Reason = strings.TrimSpace(d.Reason)
	d.Owner = strings.TrimSpace(d.Owner)
	switch d.Kind {
	case "accept":
		if len(d.Reason) < 10 {
			return invalid("say why the risk is accepted, in a sentence or more")
		}
		if d.Expires.IsZero() {
			return invalid("an accepted risk needs an expiry date")
		}
		if !d.Expires.After(now) {
			return invalid("the expiry is in the past")
		}
		if d.Expires.Sub(now) > MaxAcceptDays*24*time.Hour {
			return invalid("a risk is accepted for at most %d days; accept it again then", MaxAcceptDays)
		}
		d.Recheck = time.Time{}
	case "mitigate":
		if len(d.Reason) < 10 {
			return invalid("say what was done to mitigate it, in a sentence or more")
		}
		if !d.Recheck.IsZero() && !d.Recheck.After(now) {
			return invalid("the re-check date is in the past")
		}
		d.Expires = time.Time{}
	default:
		return invalid("a decision is accept or mitigate")
	}
	if d.Owner == "" {
		return invalid("name the owner of the decision")
	}
	if len(d.Reason) > MaxReason {
		return invalid("the text is longer than %d characters", MaxReason)
	}
	return nil
}

// Reopen removes a finding's decision.
func (m *Manager) Reopen(key, by string) (Decision, error) {
	var gone Decision
	var list []Decision
	err := state.UpdateJSON(m.State, DecisionsDoc, &list, func() error {
		i := slices.IndexFunc(list, func(x Decision) bool { return x.Key == key })
		if i < 0 {
			return ErrNotFound
		}
		gone = list[i]
		list = slices.Delete(list, i, i+1)
		return nil
	})
	if err == nil {
		m.log(LogEntry{At: m.now(), Key: key, Action: "reopen", By: by, Text: "the " + map[string]string{"accept": "accepted risk", "mitigate": "mitigation"}[gone.Kind] + " was withdrawn"})
	}
	return gone, err
}

// Sweep marks the accepted risks that expired and the mitigations whose
// re-check date came, once each, and answers them for the audit.
func (m *Manager) Sweep() ([]Decision, error) {
	now := m.now()
	var due []Decision
	var list []Decision
	err := state.UpdateJSON(m.State, DecisionsDoc, &list, func() error {
		due = nil
		for i := range list {
			d := &list[i]
			if d.Noted {
				continue
			}
			if d.Kind == "accept" && !d.Expires.After(now) || d.Kind == "mitigate" && !d.Recheck.IsZero() && !d.Recheck.After(now) {
				d.Noted = true
				due = append(due, *d)
			}
		}
		if len(due) == 0 {
			return state.ErrUnchanged
		}
		return nil
	})
	var logs []LogEntry
	for _, d := range due {
		a := "expired"
		if d.Kind == "mitigate" {
			a = "recheck"
		}
		logs = append(logs, LogEntry{At: now, Key: d.Key, Action: a, Text: "owner " + d.Owner})
	}
	m.log(logs...)
	return due, err
}

// Run checks on the schedule and sweeps the decisions, on the leader.
func (m *Manager) Run(ctx context.Context, leads func() bool, done func(Run, error), expired func([]Decision)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if leads != nil && !leads() {
			continue
		}
		if due, err := m.Sweep(); err != nil {
			m.logger().Warn("vulnerabilities: the decisions were not swept", "err", err.Error())
		} else if len(due) > 0 && expired != nil {
			expired(due)
		}
		set, err := m.Settings()
		if err != nil || set.EveryHours == 0 || set.Offline {
			continue
		}
		h, _ := m.History() // best effort: no history reads as never checked
		if len(h) == 0 && set.UpdatedAt.IsZero() {
			// Nothing leaves the host until an administrator has asked
			// once, by Check now, an upload or saving the settings
			// (D316-3).
			continue
		}
		if len(h) > 0 && m.now().Sub(h[0].At) < time.Duration(set.EveryHours)*time.Hour {
			continue
		}
		if err := m.Start("schedule", "", done); err != nil && !errors.Is(err, ErrBusy) {
			m.logger().Warn("vulnerabilities: the scheduled check did not start", "err", err.Error())
		}
	}
}
