// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/textdiff"
	"github.com/Wimanaconda/logline/internal/vector"
)

// The firewall's side of Vector's inputs (docs/FIREWALL.md, "Vector's
// inputs"): the rules go to Vector with an apply, so the API says which
// are pending, Vector's own counters say what it refused, and the
// preview judges the addresses recorded on the inputs' events.

// runningVector is the configuration Vector runs on this node, "" when
// none is written yet.
func (s *Server) runningVector() (string, error) {
	b, err := os.ReadFile(filepath.Join(s.cfg.Vector.OutDir, "vector.yaml"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

// vectorFirewall is the state of the rules of Vector's inputs on this
// node: pending, the scopes of the inputs whose rules in the store
// differ from the rules Vector runs (an apply puts them in force,
// D-FW-16); with before (the rules before a change), whether the apply
// would also change something else that was saved and not applied.
// nil when this engine writes no Vector configuration.
func (s *Server) vectorFirewall(before map[string]firewall.Scope) map[string]any {
	if s.cfg.Store == nil || s.cfg.Vector == nil {
		return nil
	}
	rendered, diff, secrets, err := s.vectorPlan()
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	running, err := s.runningVector()
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	pending := pendingRules(rendered.Firewall, ingest.FirewallOf(running))
	out := map[string]any{"pending": textdiff.Changed(diff) || secrets, "pending_scopes": pending}
	if before != nil {
		// Rendered with the rules as they were: whatever still differs
		// from what runs was saved before this change.
		opts := s.vectorRender()
		opts.Firewall = before
		if prev, err := s.renderWith(opts); err == nil {
			out["other_changes_pending"] = prev.YAML != running || secrets
		}
	}
	return out
}

// renderWith renders the store's inputs and sourcetypes with opts as
// they are (opts.Firewall included).
func (s *Server) renderWith(opts ingest.RenderOptions) (*ingest.Rendered, error) {
	inputs, err := s.cfg.Store.Inputs()
	if err != nil {
		return nil, err
	}
	sts, err := s.cfg.Store.Sourcetypes()
	if err != nil {
		return nil, err
	}
	return ingest.Render(inputs, sts, s.cfg.Vector.Password, opts)
}

// pendingRules are the scopes of the inputs whose rules differ between
// two configurations' firewall lines, sorted.
func pendingRules(rendered, running map[string]string) []string {
	out := []string{}
	for id, d := range rendered {
		if running[id] != d {
			out = append(out, firewall.InputPrefix+id)
		}
	}
	for id := range running {
		if _, ok := rendered[id]; !ok {
			out = append(out, firewall.InputPrefix+id)
		}
	}
	sort.Strings(out)
	return out
}

// vectorRefusals are what Vector refused for each input that runs with
// rules, by scope, since Vector started: the datagrams a UDP input's
// firewall stage dropped (its discarded events), the requests an http
// input's authorization refused (its 401 errors) and the connections a
// TCP input refused (its receive errors, which also count connections
// that failed to read for another reason). uptime is how long Vector
// has run, in seconds.
func (s *Server) vectorRefusals(ctx context.Context) (counts map[string]int64, uptime float64, err error) {
	if s.cfg.Vector == nil {
		return nil, 0, nil
	}
	running, err := s.runningVector()
	if err != nil {
		return nil, 0, err
	}
	ids := ingest.FirewallOf(running)
	if len(ids) == 0 {
		return map[string]int64{}, 0, nil
	}
	ms, err := vector.Scrape(ctx, s.cfg.Vector.metricsAddress())
	if err != nil {
		return nil, 0, err
	}
	return refusalsFrom(ms, ids)
}

// refusalsFrom reads the refusals out of Vector's metrics for the
// inputs ids names.
func refusalsFrom(ms []vector.Metric, ids map[string]string) (map[string]int64, float64, error) {
	scopeOf := map[string]string{}
	for id := range ids {
		scopeOf[ingest.InputComponent(id)] = firewall.InputPrefix + id
		scopeOf[ingest.FirewallComponent(id)] = firewall.InputPrefix + id
	}
	counts := map[string]int64{}
	var uptime float64
	for _, m := range ms {
		if m.Name == "vector_uptime_seconds" {
			uptime = m.Value
			continue
		}
		c := m.Labels["component_id"]
		scope, ok := scopeOf[c]
		if !ok {
			continue
		}
		switch {
		case m.Name == "vector_component_discarded_events_total" && strings.HasPrefix(c, "fw_"):
			counts[scope] += int64(m.Value)
		case m.Name == "vector_component_errors_total" && strings.HasPrefix(c, "in_"):
			switch m.Labels["error_code"] {
			case "http_response_401", "socket_receive":
				counts[scope] += int64(m.Value)
			}
		}
	}
	return counts, uptime, nil
}

// vectorPreviewRows are the addresses recorded as the host of each
// Vector input's events of the last day, with their counts, for the
// preview: Vector's listeners record no peers of their own. The hosts
// are as recorded on the events, so a syslog header's hostname or
// host_from dns stands in place of the address and is left out.
func (s *Server) vectorPreviewRows(ctx context.Context, scopes []string) (map[string][]firewall.MergedPeer, error) {
	if s.cfg.Store == nil || s.cfg.SearchClient == nil {
		return nil, nil
	}
	inputs, err := s.cfg.Store.Inputs()
	if err != nil {
		return nil, err
	}
	var conds []string
	var ids []string
	for _, in := range inputs {
		if !in.Enabled || !firewall.VectorType(string(in.Type)) || !slices.Contains(scopes, firewall.InputPrefix+in.ID) {
			continue
		}
		cond, _ := attribution(in)
		conds = append(conds, cond, sqlLit(in.ID))
		ids = append(ids, in.ID)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, dataSourcesTimeout)
	defer cancel()
	q := fmt.Sprintf("SELECT multiIf(%s, '') AS i, `host`, count(), max(`_time`) FROM %s WHERE `_time` >= now() - INTERVAL 1 DAY AND (isIPv4String(`host`) OR isIPv6String(`host`)) GROUP BY i, `host` HAVING i != '' ORDER BY count() DESC LIMIT %d BY i",
		strings.Join(conds, ", "), s.eventsRead(), firewall.MaxPeersWritten)
	res, err := s.cfg.SearchClient.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	// An IPv4 sender on a dual-stack listener is recorded mapped
	// (::ffff:10.0.0.5): one row per address unmapped.
	acc := map[string]map[string]*firewall.MergedPeer{}
	for _, row := range res.Rows {
		a, err := netip.ParseAddr(asString(row, 1))
		if err != nil || a.Zone() != "" {
			continue
		}
		scope := firewall.InputPrefix + asString(row, 0)
		if acc[scope] == nil {
			acc[scope] = map[string]*firewall.MergedPeer{}
		}
		addr := a.Unmap().String()
		p := acc[scope][addr]
		if p == nil {
			p = &firewall.MergedPeer{Peer: firewall.Peer{Address: addr}, Nodes: []string{}}
			acc[scope][addr] = p
		}
		p.Count += asInt(row, 2)
		if t := asTime(row, 3); t != nil && t.After(p.Last) {
			p.Last = *t
		}
	}
	out := map[string][]firewall.MergedPeer{}
	for scope, m := range acc {
		list := make([]firewall.MergedPeer, 0, len(m))
		for _, p := range m {
			list = append(list, *p)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].Address < list[j].Address
		})
		out[scope] = list
	}
	return out, nil
}

// vectorScopesOf are the scopes of the enabled Vector inputs a preview
// of scopes touches: each one named, and every one when all is.
func (s *Server) vectorScopesOf(scopes map[string]firewall.Scope) []string {
	if s.cfg.Store == nil {
		return nil
	}
	inputs, err := s.cfg.Store.Inputs()
	if err != nil {
		return nil
	}
	_, all := scopes[firewall.ScopeAll]
	var out []string
	for _, in := range inputs {
		name := firewall.InputPrefix + in.ID
		if _, named := scopes[name]; in.Enabled && firewall.VectorType(string(in.Type)) && (all || named) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// vectorCounts is GET /api/firewall's view of Vector's refusals.
func (s *Server) vectorCounts(ctx context.Context) map[string]any {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	counts, uptime, err := s.vectorRefusals(ctx)
	if err != nil {
		return map[string]any{"error": "Vector's counters cannot be read: " + err.Error()}
	}
	out := map[string]any{"refused": counts}
	if uptime > 0 {
		out["since"] = time.Now().Add(-time.Duration(uptime * float64(time.Second))).UTC().Truncate(time.Second)
	}
	return out
}
