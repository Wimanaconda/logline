// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// The fleet view of the agents (docs/AGENT.md, "The fleet"; D310-1): the
// agents a page at a time, filtered, searched and sorted by the engine,
// with the counts by status, version, group and system; an agent's own
// page; its history; and saved filters. Nothing loads every agent into
// the browser.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/deploy"
)

// fleetStatus is what the fleet keeps of an agent's last check-in, read
// once when it arrives (or from its status event after a restart).
type fleetStatus struct {
	EventsSent   int64                 `json:"events_sent"`
	BytesSent    int64                 `json:"bytes_sent"`
	EPS          float64               `json:"events_per_s"` // since the check-in before; -1 unknown
	BPS          float64               `json:"bytes_per_s"`
	CPU          float64               `json:"cpu_percent"`
	MemoryMB     float64               `json:"memory_mb"`
	Inputs       int                   `json:"inputs"`
	InputsFailed int                   `json:"inputs_failed"`
	Throttled    bool                  `json:"throttled,omitempty"`
	Paused       string                `json:"paused,omitempty"`
	ConfigError  string                `json:"config_error,omitempty"`
	RolledBack   string                `json:"config_rolled_back,omitempty"`
	Collection   string                `json:"collection,omitempty"`
	UpgradeState string                `json:"upgrade_state,omitempty"`
	Reported     string                `json:"config_reported,omitempty"` // the configuration hash the agent runs
	Version      string                `json:"version,omitempty"`
	Rates        map[string][2]float64 `json:"rates,omitempty"` // input -> events/s, bytes/s
	inputBytes   map[string][2]int64
}

// summarize reads a check-in into its fleet summary, with rates against
// the one before.
func summarize(req agent.CheckinRequest, prev *agentSeen, now time.Time) fleetStatus {
	st := req.Status
	f := fleetStatus{EventsSent: st.EventsSent, BytesSent: st.BytesSent, EPS: -1, BPS: -1, CPU: st.CPUPercent, MemoryMB: st.MemoryMB, Inputs: len(st.Inputs),
		Throttled: st.Throttled, Paused: clip(st.Paused, 200), ConfigError: clip(st.ConfigError, 500), RolledBack: st.ConfigRolledBack, Collection: st.Collection,
		UpgradeState: clip(st.UpgradeState, 300), Reported: req.ConfigHash, Version: req.Facts.Version, inputBytes: map[string][2]int64{}}
	for _, in := range st.Inputs {
		if in.State == "failed" || in.Error != "" {
			f.InputsFailed++
		}
		f.inputBytes[in.ID] = [2]int64{in.Events, in.Bytes}
	}
	if prev != nil && !prev.At.IsZero() && prev.Sum.inputBytes != nil {
		dt := now.Sub(prev.At).Seconds()
		if dt >= 1 && st.EventsSent >= prev.Sum.EventsSent && st.BytesSent >= prev.Sum.BytesSent {
			f.EPS = round1(float64(st.EventsSent-prev.Sum.EventsSent) / dt)
			f.BPS = round1(float64(st.BytesSent-prev.Sum.BytesSent) / dt)
			f.Rates = map[string][2]float64{}
			for id, cur := range f.inputBytes {
				if p, ok := prev.Sum.inputBytes[id]; ok && cur[0] >= p[0] && cur[1] >= p[1] {
					f.Rates[id] = [2]float64{round1(float64(cur[0]-p[0]) / dt), round1(float64(cur[1]-p[1]) / dt)}
				}
			}
		}
	}
	return f
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// summarizeEvent reads a status event (deploy.StatusEvent) into its
// fleet summary: an agent seen before this engine started.
func summarizeEvent(raw json.RawMessage) fleetStatus {
	var ev struct {
		EventsSent   int64   `json:"events_sent"`
		BytesSent    int64   `json:"bytes_sent"`
		CPU          float64 `json:"cpu_percent"`
		MemoryMB     float64 `json:"memory_mb"`
		Inputs       []any   `json:"inputs"`
		InputsFailed int     `json:"inputs_failed"`
		Throttled    bool    `json:"throttled"`
		Paused       string  `json:"paused"`
		ConfigError  string  `json:"config_error"`
		RolledBack   string  `json:"config_rolled_back"`
		Collection   string  `json:"collection"`
		UpgradeState string  `json:"upgrade_state"`
		Reported     string  `json:"config_reported"`
		Version      string  `json:"version"`
	}
	json.Unmarshal(raw, &ev) // best effort: an event that does not read is an agent with no figures
	return fleetStatus{EventsSent: ev.EventsSent, BytesSent: ev.BytesSent, EPS: -1, BPS: -1, CPU: ev.CPU, MemoryMB: ev.MemoryMB, Inputs: len(ev.Inputs),
		InputsFailed: ev.InputsFailed, Throttled: ev.Throttled, Paused: ev.Paused, ConfigError: ev.ConfigError, RolledBack: ev.RolledBack,
		Collection: ev.Collection, UpgradeState: ev.UpgradeState, Reported: ev.Reported, Version: ev.Version}
}

// The statuses of the fleet view, in the order a sort by status takes.
var fleetStatuses = []string{"error", "silent", "degraded", "stopped", "new", "ok", "revoked", "decommissioned"}

// fleetRow is one agent in the fleet view.
type fleetRow struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Host         string     `json:"host"`
	OS           string     `json:"os"`
	Arch         string     `json:"arch"`
	OSVersion    string     `json:"os_version,omitempty"`
	Version      string     `json:"version"`
	Addresses    []string   `json:"addresses"`
	Groups       []string   `json:"groups"`
	Tags         []string   `json:"tags"`
	Moved        string     `json:"moved,omitempty"`
	Pin          string     `json:"pin,omitempty"`
	Upgrade      string     `json:"upgrade,omitempty"`
	Status       string     `json:"status"`
	StatusText   string     `json:"status_text"`
	LastSeen     *time.Time `json:"last_seen,omitempty"`
	Enrolled     time.Time  `json:"enrolled"`
	CheckinS     int        `json:"checkin_s"`
	EventsSent   int64      `json:"events_sent"`
	EPS          float64    `json:"events_per_s"`
	CPU          float64    `json:"cpu_percent"`
	MemoryMB     float64    `json:"memory_mb"`
	Inputs       int        `json:"inputs"`
	InputsFailed int        `json:"inputs_failed"`
	Cert         string     `json:"cert"` // ok, expiring, expired, revoked, none, off
	CertExpires  *time.Time `json:"cert_expires,omitempty"`
	Actions      bool       `json:"actions"`           // the agent takes actions (1.3 or later)
	Pending      int        `json:"pending,omitempty"` // actions waiting for it
	LastAction   string     `json:"last_action,omitempty"`
	// Proxy is the route the agent reports to the engine ("system
	// (WinHTTP), through proxy:8080"); ProxyFallback is set while it falls
	// back from its group's setting, with ProxyError saying why.
	Proxy         string `json:"proxy,omitempty"`
	ProxyFallback bool   `json:"proxy_fallback,omitempty"`
	ProxyError    string `json:"proxy_error,omitempty"`
	proxyVia      string
	caps          []string
	sum           fleetStatus
	statusRank    int
}

// fleetRows are every agent as the fleet view shows it.
func (s *Server) fleetRows(ctx context.Context) ([]fleetRow, error) {
	agents, err := s.cfg.Deploy.Agents()
	if err != nil {
		return nil, err
	}
	groups, err := s.cfg.Deploy.Groups()
	if err != nil {
		return nil, err
	}
	set, err := s.cfg.Deploy.Settings()
	if err != nil {
		return nil, err
	}
	seen := s.lastCheckins(ctx)
	now := time.Now()
	rows := make([]fleetRow, 0, len(agents))
	for i := range agents {
		a := &agents[i]
		row := fleetRow{ID: a.ID, Name: a.Name, Host: a.Facts.Hostname, OS: a.Facts.OS, Arch: a.Facts.Arch, OSVersion: a.Facts.OSVersion, Version: a.Facts.Version,
			Addresses: nonNilStrings(a.Facts.Addresses), Groups: []string{}, Tags: nonNilStrings(a.Tags), Moved: a.Group, Pin: a.Pin, Upgrade: a.Upgrade,
			Enrolled: a.Enrolled, Actions: a.Facts.Has(agent.CapActions), Pending: len(a.Actions), caps: a.Facts.Capabilities, EPS: -1}
		if a.LastAction != nil {
			row.LastAction = a.LastAction.Kind
		}
		if px := a.Facts.Proxy; px.Using.Mode != "" {
			row.Proxy, row.proxyVia = px.Using.Describe(), px.Using.Via
			row.ProxyFallback, row.ProxyError = px.Falling(), px.Error
		}
		checkin := 0
		if a.Group != "" {
			for _, g := range groups {
				if g.Name == a.Group {
					row.Groups, checkin = append(row.Groups, g.Name), g.Settings.CheckinSeconds
				}
			}
		}
		for _, g := range groups {
			if g.Name != a.Group && g.AppliesTo(a) {
				if len(row.Groups) == 0 {
					checkin = g.Settings.CheckinSeconds
				}
				row.Groups = append(row.Groups, g.Name)
			}
		}
		if checkin <= 0 {
			checkin = agent.DefaultCheckinSeconds
		}
		row.CheckinS = checkin
		sn, ok := seen[a.ID]
		if ok && !sn.At.IsZero() {
			t := sn.At
			row.LastSeen = &t
			row.sum = sn.Sum
			row.EventsSent, row.EPS, row.CPU, row.MemoryMB = sn.Sum.EventsSent, sn.Sum.EPS, sn.Sum.CPU, sn.Sum.MemoryMB
			row.Inputs, row.InputsFailed = sn.Sum.Inputs, sn.Sum.InputsFailed
		}
		row.Status, row.StatusText = fleetHealth(a, row.LastSeen, row.sum, checkin, now)
		row.statusRank = slices.Index(fleetStatuses, row.Status)
		switch {
		case set.ClientCerts == deploy.CertsOff:
			row.Cert = "off"
		case a.CertRevoked:
			row.Cert = "revoked"
		case a.Cert == nil:
			row.Cert = "none"
		default:
			e := a.Cert.Expires
			row.CertExpires = &e
			switch {
			case now.After(e):
				row.Cert = "expired"
			case e.Sub(now) < deploy.RotateBefore:
				row.Cert = "expiring"
			default:
				row.Cert = "ok"
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// fleetHealth is an agent's status and the words for it.
func fleetHealth(a *deploy.Agent, last *time.Time, sum fleetStatus, checkinS int, now time.Time) (string, string) {
	switch {
	case !a.Decommissioned.IsZero():
		return "decommissioned", "decommissioned " + a.Decommissioned.UTC().Format("2006-01-02")
	case a.Revoked:
		return "revoked", "revoked: refused at its check-ins"
	case last == nil:
		return "new", "not seen yet"
	case now.Sub(*last) > silentAfter(checkinS):
		return "silent", "silent"
	case sum.Collection == "stopped" || a.Collection == "stopped":
		if sum.Collection != "stopped" {
			return "stopped", "stopping: asked to stop reading"
		}
		return "stopped", "reading stopped by an operator"
	case sum.RolledBack != "":
		return "error", "went back from a configuration: " + sum.ConfigError
	case sum.ConfigError != "":
		return "error", "configuration refused: " + sum.ConfigError
	case sum.Paused != "":
		return "error", sum.Paused
	case sum.InputsFailed > 0:
		return "degraded", fmt.Sprintf("%d input%s failing", sum.InputsFailed, map[bool]string{true: "", false: "s"}[sum.InputsFailed == 1])
	case a.Facts.Proxy.Falling():
		// It reaches the engine, through the last proxy setting that did
		// rather than its group's (D-PX-19).
		return "degraded", "proxy falling back: " + a.Facts.Proxy.Error
	case sum.Throttled:
		return "degraded", "held to its budget"
	}
	return "ok", "ok"
}

// fleetQuery is the fleet view's filter.
type fleetQuery struct {
	Q                                      string
	Status, OS, Version, Group, Tag, Proxy []string
	Sort                                   string
	Desc                                   bool
	terms                                  []fleetTerm
}

type fleetTerm struct {
	key, val string
	not      bool
}

func listParam(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// parseFleetQuery reads the filter from a request's or a saved filter's
// parameters. The search box takes words, which match the name, the
// host, the id, an address, a tag, a group or the version, and key:value
// terms (name:web-*, host:, os:, version: with < or >, group:, tag:,
// status:, addr:, id:, cap:, seen:<1h or seen:>1d), each negated by a
// leading '-'.
func parseFleetQuery(get func(string) string) (fleetQuery, error) {
	q := fleetQuery{Q: strings.TrimSpace(get("q")), Status: listParam(get("status")), OS: listParam(get("os")), Version: listParam(get("version")),
		Group: listParam(get("group")), Tag: listParam(get("tag")), Proxy: listParam(get("proxy")), Sort: get("sort"), Desc: get("dir") == "desc"}
	for _, v := range q.Proxy {
		if !slices.Contains(proxyFilters, v) {
			return q, fmt.Errorf("proxy is %s, not %s", strings.Join(proxyFilters, ", "), v)
		}
	}
	if len(q.Q) > 1000 {
		return q, errors.New("the search is at most 1000 characters")
	}
	for _, w := range strings.Fields(q.Q) {
		t := fleetTerm{}
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			t.not, w = true, w[1:]
		}
		if k, v, ok := strings.Cut(w, ":"); ok && v != "" {
			switch k = strings.ToLower(k); k {
			case "name", "host", "os", "version", "group", "tag", "status", "addr", "id", "cap", "seen", "proxy":
				t.key, t.val = k, v
			default:
				return q, fmt.Errorf("%s: is not a term; the terms are name:, host:, os:, version:, group:, tag:, status:, addr:, id:, cap:, proxy: and seen:", k)
			}
			if k == "seen" {
				if _, _, err := seenTerm(v); err != nil {
					return q, err
				}
			}
			if k == "name" || k == "host" {
				if _, err := path.Match(strings.ToLower(v), "x"); err != nil {
					return q, fmt.Errorf("%s:%s is not a glob", k, v)
				}
			}
		} else {
			t.val = strings.ToLower(w)
		}
		q.terms = append(q.terms, t)
	}
	switch q.Sort {
	case "", "name", "host", "os", "version", "status", "last_seen", "events", "eps", "cpu", "memory", "enrolled", "group":
	default:
		return q, fmt.Errorf("sort is name, host, os, version, status, last_seen, events, eps, cpu, memory, enrolled or group")
	}
	return q, nil
}

// seenTerm reads seen:<1h (seen within) or seen:>1d (not seen for).
func seenTerm(v string) (within bool, d time.Duration, err error) {
	op, rest := v[:1], v[1:]
	if op != "<" && op != ">" {
		return false, 0, errors.New("seen: takes <DURATION (seen within) or >DURATION (not seen for), as seen:<1h or seen:>7d")
	}
	if n, ok := strings.CutSuffix(rest, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil {
			return false, 0, errors.New("seen: takes a duration as 30m, 2h or 7d")
		}
		return op == "<", time.Duration(days) * 24 * time.Hour, nil
	}
	d, err = time.ParseDuration(rest)
	if err != nil {
		return false, 0, errors.New("seen: takes a duration as 30m, 2h or 7d")
	}
	return op == "<", d, nil
}

func globMatch(pattern, s string) bool {
	ok, _ := path.Match(strings.ToLower(pattern), strings.ToLower(s)) // cannot fail: checked by parseFleetQuery
	return ok
}

func versionMatch(v, row string) bool {
	switch {
	case strings.HasPrefix(v, "<"):
		return row != "" && agent.Older(row, v[1:])
	case strings.HasPrefix(v, ">"):
		return row != "" && agent.Older(v[1:], row)
	}
	return row == v || strings.HasPrefix(row, v+".") || strings.HasPrefix(row, v+"-")
}

func anyEqualFold(list []string, v string) bool {
	return slices.ContainsFunc(list, func(x string) bool { return strings.EqualFold(x, v) })
}

// match says whether a row passes the filter.
func (q *fleetQuery) match(r *fleetRow, now time.Time) bool {
	if len(q.Status) > 0 && !slices.Contains(q.Status, r.Status) {
		return false
	}
	if len(q.OS) > 0 && !slices.Contains(q.OS, r.OS) {
		return false
	}
	if len(q.Version) > 0 && !slices.ContainsFunc(q.Version, func(v string) bool { return versionMatch(v, r.Version) }) {
		return false
	}
	if len(q.Group) > 0 && !slices.ContainsFunc(q.Group, func(g string) bool { return slices.Contains(r.Groups, g) || (g == "none" && len(r.Groups) == 0) }) {
		return false
	}
	for _, t := range q.Tag {
		if !slices.Contains(r.Tags, t) {
			return false
		}
	}
	if len(q.Proxy) > 0 && !slices.ContainsFunc(q.Proxy, func(v string) bool { return proxyMatch(v, r) }) {
		return false
	}
	for _, t := range q.terms {
		if t.term(r, now) == t.not {
			return false
		}
	}
	return true
}

func (t fleetTerm) term(r *fleetRow, now time.Time) bool {
	v := t.val
	switch t.key {
	case "":
		hay := []string{r.Name, r.Host, r.ID, r.Version, r.OSVersion}
		hay = append(append(append(hay, r.Addresses...), r.Tags...), r.Groups...)
		return slices.ContainsFunc(hay, func(h string) bool { return strings.Contains(strings.ToLower(h), v) })
	case "name":
		return globMatch(v, r.Name)
	case "host":
		return globMatch(v, r.Host)
	case "os":
		return strings.EqualFold(r.OS, v) || (strings.EqualFold(v, "macos") && r.OS == "darwin")
	case "version":
		return versionMatch(v, r.Version)
	case "group":
		return anyEqualFold(r.Groups, v) || (v == "none" && len(r.Groups) == 0)
	case "tag":
		return anyEqualFold(r.Tags, v)
	case "status":
		return strings.EqualFold(r.Status, v)
	case "addr":
		return slices.ContainsFunc(r.Addresses, func(a string) bool { return strings.HasPrefix(a, v) })
	case "id":
		return strings.HasPrefix(r.ID, strings.ToLower(v))
	case "cap":
		return anyEqualFold(r.caps, v)
	case "proxy":
		return proxyMatch(strings.ToLower(v), r)
	case "seen":
		within, d, _ := seenTerm(v) // cannot fail: checked by parseFleetQuery
		if r.LastSeen == nil {
			return !within
		}
		if within {
			return now.Sub(*r.LastSeen) <= d
		}
		return now.Sub(*r.LastSeen) > d
	}
	return false
}

// proxyFilters are the proxy filter's values; the proxy: term also takes
// a mode (proxy:system).
var proxyFilters = []string{"fallback", "proxied", "direct"}

// proxyMatch says whether a row's proxy is what v asks: falling back,
// through a proxy, direct, or a mode.
func proxyMatch(v string, r *fleetRow) bool {
	switch v {
	case "fallback":
		return r.ProxyFallback
	case "proxied":
		return r.proxyVia != ""
	case "direct":
		return r.Proxy != "" && r.proxyVia == ""
	}
	mode, _, _ := strings.Cut(r.Proxy, " ")
	return r.Proxy != "" && strings.EqualFold(strings.TrimSuffix(mode, ","), v)
}

// sortRows sorts the rows as the filter asks, by name within a tie.
func (q *fleetQuery) sortRows(rows []fleetRow) {
	cmp := func(a, b *fleetRow) int {
		switch q.Sort {
		case "host":
			return strings.Compare(strings.ToLower(a.Host), strings.ToLower(b.Host))
		case "os":
			return strings.Compare(a.OS+a.OSVersion, b.OS+b.OSVersion)
		case "version":
			switch {
			case a.Version == b.Version:
				return 0
			case agent.Older(a.Version, b.Version):
				return -1
			}
			return 1
		case "status":
			return a.statusRank - b.statusRank
		case "last_seen":
			at, bt := time.Time{}, time.Time{}
			if a.LastSeen != nil {
				at = *a.LastSeen
			}
			if b.LastSeen != nil {
				bt = *b.LastSeen
			}
			return at.Compare(bt)
		case "events":
			return cmpNum(a.EventsSent, b.EventsSent)
		case "eps":
			return cmpNum(a.EPS, b.EPS)
		case "cpu":
			return cmpNum(a.CPU, b.CPU)
		case "memory":
			return cmpNum(a.MemoryMB, b.MemoryMB)
		case "enrolled":
			return a.Enrolled.Compare(b.Enrolled)
		case "group":
			return strings.Compare(strings.Join(a.Groups, ","), strings.Join(b.Groups, ","))
		}
		return 0
	}
	slices.SortStableFunc(rows, func(a, b fleetRow) int {
		c := cmp(&a, &b)
		if q.Desc {
			c = -c
		}
		if c != 0 {
			return c
		}
		return strings.Compare(a.Name+a.ID, b.Name+b.ID)
	})
}

func cmpNum[T int64 | float64](a, b T) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// selectFleet is every row that passes a filter, sorted.
func (s *Server) selectFleet(ctx context.Context, q fleetQuery) (all, matching []fleetRow, err error) {
	all, err = s.fleetRows(ctx)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	for i := range all {
		if q.match(&all[i], now) {
			matching = append(matching, all[i])
		}
	}
	q.sortRows(matching)
	return all, matching, nil
}

// handleFleet is the fleet view (GET /api/agent-fleet): a page of the
// agents that pass the filter, how many do, and the whole fleet's counts.
func (s *Server) handleFleet(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	start := time.Now()
	qv := r.URL.Query()
	q, err := parseFleetQuery(qv.Get)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	offset, _ := strconv.Atoi(qv.Get("offset")) // best effort: a bad number is the first page
	limit, _ := strconv.Atoi(qv.Get("limit"))   // best effort: likewise the default
	if limit <= 0 {
		limit = 50
	}
	limit = min(limit, 500)
	offset = max(offset, 0)
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	all, matching, err := s.selectFleet(ctx, q)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	counts := map[string]map[string]int{"status": {}, "version": {}, "group": {}, "os": {}, "proxy": {}}
	for _, row := range all {
		counts["status"][row.Status]++
		for _, v := range proxyFilters {
			if proxyMatch(v, &row) {
				counts["proxy"][v]++
			}
		}
		v := row.Version
		if v == "" {
			v = "unknown"
		}
		counts["version"][v]++
		counts["os"][row.OS]++
		if len(row.Groups) == 0 {
			counts["group"]["none"]++
		}
		for _, g := range row.Groups {
			counts["group"][g]++
		}
	}
	page := []fleetRow{}
	if offset < len(matching) {
		page = matching[offset:min(offset+limit, len(matching))]
	}
	out := map[string]any{"total": len(matching), "fleet": len(all), "offset": offset, "limit": limit, "agents": page, "counts": counts,
		"statuses": fleetStatuses, "took_ms": time.Since(start).Milliseconds(), "builds": s.agentBuildList()}
	if qv.Get("ids") == "1" {
		ids := make([]string, 0, len(matching))
		for _, row := range matching {
			ids = append(ids, row.ID)
		}
		out["ids"] = ids
	}
	writeJSON(w, http.StatusOK, out)
}

// jobEnv is what the registry needs to plan a job.
func (s *Server) jobEnv() deploy.JobEnv {
	env := deploy.JobEnv{Build: func(goos, arch string) (string, bool) {
		b, ok := s.cfg.AgentBuilds.Find(goos, arch)
		return b.Version, ok
	}}
	if set, err := s.cfg.Deploy.Settings(); err == nil {
		env.CertsOff = set.ClientCerts == deploy.CertsOff
	}
	return env
}

// handleAgentDetail is an agent's page (GET /api/agents/{id}): its
// health, versions, the configuration it should run and where it comes
// from, its inputs with their throughput, what is wrong, its
// certificate, what it can be asked and what waits for it.
func (s *Server) handleAgentDetail(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	id := r.PathValue("id")
	a, err := s.cfg.Deploy.Agent(id)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	rows, err := s.fleetRows(ctx)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	var row fleetRow
	for _, x := range rows {
		if x.ID == id {
			row = x
		}
	}
	cfg, ex, err := s.cfg.Deploy.Explain(&a)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	hash := cfg.Hash()
	seen := s.lastCheckins(ctx)[id]
	var status map[string]any
	if json.Valid(seen.Status) {
		json.Unmarshal(seen.Status, &status) // cannot fail: checked
	}
	// The inputs as the agent last reported them, with their rates.
	type inputView struct {
		ID      string  `json:"id"`
		State   string  `json:"state"`
		Error   string  `json:"error,omitempty"`
		Note    string  `json:"note,omitempty"`
		Events  int64   `json:"events"`
		Lag     int64   `json:"lag_bytes,omitempty"`
		Dropped int64   `json:"dropped,omitempty"`
		EPS     float64 `json:"events_per_s"`
		BPS     float64 `json:"bytes_per_s"`
		Type    string  `json:"type,omitempty"`
		Source  string  `json:"from,omitempty"` // the group or configuration it comes from
	}
	var inputs []inputView
	if ins, ok := status["inputs"].([]any); ok {
		for _, x := range ins {
			m, _ := x.(map[string]any)
			iv := inputView{EPS: -1, BPS: -1}
			iv.ID, _ = m["id"].(string)
			iv.State, _ = m["state"].(string)
			iv.Error, _ = m["error"].(string)
			iv.Note, _ = m["note"].(string)
			if f, ok := m["events"].(float64); ok {
				iv.Events = int64(f)
			}
			if f, ok := m["lag_bytes"].(float64); ok {
				iv.Lag = int64(f)
			}
			if f, ok := m["dropped"].(float64); ok {
				iv.Dropped = int64(f)
			}
			if rt, ok := seen.Sum.Rates[iv.ID]; ok {
				iv.EPS, iv.BPS = rt[0], rt[1]
			}
			for _, in := range cfg.Inputs {
				if in.ID == iv.ID {
					iv.Type = in.Type
				}
			}
			iv.Source, _, _ = strings.Cut(iv.ID, "/")
			inputs = append(inputs, iv)
		}
	}
	// What is wrong now, in words.
	var problems []string
	add := func(format string, v ...any) { problems = append(problems, fmt.Sprintf(format, v...)) }
	sum := seen.Sum
	if sum.RolledBack != "" {
		add("It went back from the configuration %s: %s", short(sum.RolledBack), sum.ConfigError)
	} else if sum.ConfigError != "" {
		add("It refused its configuration: %s", sum.ConfigError)
	}
	if sum.Paused != "" {
		add("Reading is paused: %s", sum.Paused)
	}
	for _, in := range inputs {
		if in.State == "failed" || in.Error != "" {
			add("Input %s fails: %s", in.ID, firstNonEmpty(in.Error, in.Note))
		}
	}
	if e, _ := status["last_send_error"].(string); e != "" {
		add("Its last send failed: %s", e)
	}
	if u := sum.UpgradeState; strings.Contains(u, "failed") || strings.Contains(u, "undone") || strings.Contains(u, "not taken") || strings.Contains(u, "refused") {
		add("Upgrade: %s", u)
	}
	if row.Status == "silent" {
		add("It has not checked in since %s.", row.LastSeen.UTC().Format(time.RFC3339))
	}
	for _, x := range ex.Configs {
		if x.Missing {
			add("The configuration %s has no version %d any more; the group runs nothing of it.", x.Name, x.Version)
		}
	}
	// What each action would do.
	env := s.jobEnv()
	supports := map[string]map[string]string{}
	for _, k := range deploy.JobKinds {
		args := map[string]string{}
		switch k {
		case deploy.JobMove:
			args["group"] = "\x00" // a placeholder: any group
		case deploy.JobTag, deploy.JobUntag:
			args["tags"] = "x"
		}
		p := deploy.Plan(k, args, a, env)
		supports[k] = map[string]string{"state": p.State, "message": p.Message}
	}
	b, hasBuild := s.cfg.AgentBuilds.Find(a.Facts.OS, a.Facts.Arch)
	var build any
	if hasBuild {
		build = map[string]any{"version": b.Version, "newer": a.Facts.Version != "" && agent.Older(a.Facts.Version, b.Version), "signed": b.Signature != ""}
	}
	reported := sum.Reported
	writeJSON(w, http.StatusOK, map[string]any{
		"agent": row, "facts": a.Facts, "key": a.Key, "status": status, "inputs": nonNilAny(inputs), "problems": nonNilStrings(problems),
		"config": map[string]any{"rendered": cfg, "hash": hash, "reported": reported, "current": reported == "" || reported == hash,
			"groups": ex.Groups, "configs": ex.Configs, "rolled_back": sum.RolledBack, "error": sum.ConfigError},
		"supports": supports, "pending": nonNilAny(a.Actions), "last_action": a.LastAction, "build": build,
		"cert": a.Cert, "cert_revoked": a.CertRevoked, "require_cert": cfg.Settings.RequireCert, "upgrade_state": sum.UpgradeState,
		"collection": a.Collection, "revoked": a.Revoked, "decommissioned": a.Decommissioned, "moved": a.Group, "pin": a.Pin,
	})
}

func short(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func nonNilAny[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// handleAgentHistory is an agent's history (GET /api/agents/{id}/history):
// the jobs that asked it something and what the engine saw happen to it,
// newest first, a page at a time.
func (s *Server) handleAgentHistory(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	h, err := s.cfg.Deploy.History(r.PathValue("id"))
	if err != nil {
		writeDeployError(w, err)
		return
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset")) // best effort: the first page
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))   // best effort: the default
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset = max(0, min(offset, len(h)))
	writeJSON(w, http.StatusOK, map[string]any{"total": len(h), "offset": offset, "entries": h[offset:min(offset+limit, len(h))]})
}

// handleAgentFilters lists the saved filters (GET /api/agent-filters).
func (s *Server) handleAgentFilters(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	f, err := s.cfg.Deploy.Filters()
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"filters": f})
}

// handlePutAgentFilter saves a filter (PUT /api/agent-filters/{name}).
func (s *Server) handlePutAgentFilter(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		Params map[string]string `json:"params"`
	}
	if !decodeUpTo(w, r, &req, 16<<10) {
		return
	}
	if _, err := parseFleetQuery(func(k string) string { return req.Params[k] }); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	p, _ := principalFrom(r.Context())
	name := r.PathValue("name")
	f, err := s.cfg.Deploy.SaveFilter(name, req.Params, p.User.Name)
	s.audit(r, "agent.filter.save", name, err, map[string]any{"params": req.Params})
	if err != nil {
		writeDeployError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"filter": f})
}

// handleDeleteAgentFilter removes a saved filter.
func (s *Server) handleDeleteAgentFilter(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	name := r.PathValue("name")
	err := s.cfg.Deploy.DeleteFilter(name)
	s.audit(r, "agent.filter.delete", name, err, nil)
	if err != nil {
		writeDeployError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
