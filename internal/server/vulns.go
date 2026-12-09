// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vuln"
	"github.com/Wimanaconda/logline/internal/vuln/calls"
)

// ---- the Vulnerabilities page (docs/VULNERABILITIES.md) ------------------------------
// Logline's own components checked against OSV.dev, and the decisions
// on what is found. Reading and deciding both need settings.write
// (D316-2): which of the platform's weaknesses are open is not for
// every account that can see the Health page.

// The release files a release's SBOM is published as.
const (
	ReleaseSBOM     = "logline-sbom.cdx.json"
	ReleaseSBOMSPDX = "logline-sbom.spdx.json"
	releaseSBOMDoc  = "vulns/release-sbom.json"
	// VulnRule is the inbox rule platform findings are filed under.
	VulnRule = "platform-vulnerabilities"
	// SourcePlatform is their inbox source.
	SourcePlatform = "platform"
)

// VendorReadme is the vendored UI libraries' table, for the SBOM the
// command line prints.
func VendorReadme() []byte {
	b, _ := ui.ReadFile("ui/vendor/README.md") // cannot fail: embedded with the binary
	return b
}

// vulnBinaries holds what was read once from the engine's own binary
// and the agents it carries: their modules and their functions.
type vulnBinaries struct {
	once  sync.Once
	comps []vuln.Component
	funcs map[string]vuln.Funcs
	calls map[string]vuln.Funcs // from the call graph recorded at build time (#349)
	warn  []string
}

func (s *Server) registerVulnRoutes() {
	if s.cfg.Vulns == nil {
		return
	}
	m := s.cfg.Vulns
	if m.Components == nil {
		m.Components = s.vulnComponents
	}
	if m.Funcs == nil {
		m.Funcs = func() map[string]vuln.Funcs { return s.vulnBins().funcs }
	}
	if m.Calls == nil {
		m.Calls = func() map[string]vuln.Funcs { return s.vulnBins().calls }
	}
	if m.Found == nil {
		m.Found = s.vulnFound
	}
	if m.Agent == "" {
		m.Agent = "logline/" + s.cfg.Version
	}
	if m.Logger == nil {
		m.Logger = s.cfg.Logger
	}
	cap := needs(auth.CapSettingsWrite)
	s.mux.HandleFunc("GET /api/vulns", s.require(cap, s.handleVulns))
	s.mux.HandleFunc("GET /api/vulns/components", s.require(cap, s.handleVulnComponents))
	s.mux.HandleFunc("GET /api/vulns/sbom", s.require(cap, s.handleVulnSBOM))
	s.mux.HandleFunc("POST /api/vulns/check", s.require(cap, s.handleVulnCheck))
	s.mux.HandleFunc("GET /api/vulns/progress", s.require(cap, s.handleVulnProgress))
	s.mux.HandleFunc("POST /api/vulns/upload", s.require(cap, s.handleVulnUpload))
	s.mux.HandleFunc("GET /api/vulns/finding", s.require(cap, s.handleVulnFinding))
	s.mux.HandleFunc("POST /api/vulns/decision", s.require(cap, s.handleVulnDecision))
	s.mux.HandleFunc("POST /api/vulns/reopen", s.require(cap, s.handleVulnReopen))
	s.mux.HandleFunc("POST /api/vulns/inbox", s.require(cap, s.handleVulnInbox))
	s.mux.HandleFunc("GET /api/vulns/history", s.require(cap, s.handleVulnHistory))
	s.mux.HandleFunc("GET /api/vulns/export", s.require(cap, s.handleVulnExport))
	s.mux.HandleFunc("GET /api/vulns/settings", s.require(cap, s.handleVulnSettings))
	s.mux.HandleFunc("PUT /api/vulns/settings", s.require(cap, s.handlePutVulnSettings))
}

func vulnError(w http.ResponseWriter, err error) {
	var ve *vuln.ValidationError
	switch {
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": ve.Msg, "kind": "invalid"})
	case errors.Is(err, vuln.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, vuln.ErrBusy):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "busy"})
	default:
		writeError(w, http.StatusBadGateway, err.Error())
	}
}

// ---- what the platform runs --------------------------------------------------------

func (s *Server) vulnBins() *vulnBinaries {
	b := &s.vbins
	b.once.Do(func() { b.read(s.cfg.Version, s.cfg.AgentBuilds) })
	return b
}

// readCalls reads the call graph recorded for user when the release was
// built. A build without records says nothing (the function tables
// answer, as before); a record that does not read, or was made for
// another version, is a warning.
func (b *vulnBinaries) readCalls(user, version string) {
	set, err := calls.Read(user, version)
	switch {
	case errors.Is(err, calls.ErrNotRecorded):
	case err != nil:
		b.warn = append(b.warn, err.Error()+"; the function table answers instead")
	default:
		b.calls[user] = vuln.Funcs(set)
	}
}

// read reads the engine's own binary and the agents it carries.
func (b *vulnBinaries) read(version string, builds *agentbuilds.Set) {
	b.funcs = map[string]vuln.Funcs{}
	b.calls = map[string]vuln.Funcs{}
	b.readCalls("engine", version)
	if bi, ok := debug.ReadBuildInfo(); ok {
		b.comps = append(b.comps, vuln.FromBuildInfo(bi, "logline", version, "engine")...)
	} else {
		b.warn = append(b.warn, "the engine binary carries no build information")
	}
	if exe, err := os.Executable(); err == nil {
		if f, err := os.Open(exe); err == nil { // #nosec G304 -- this program's own file, for its sum
			if fn, err := vuln.ReadFuncs(f); err == nil {
				b.funcs["engine"] = fn
			} else {
				b.warn = append(b.warn, "the engine's function table does not read, so whether its vulnerable code is linked is not known: "+err.Error())
			}
			f.Close()
		}
	}
	if builds == nil {
		return
	}
	for _, ab := range builds.List() {
		used := "agent " + ab.OS + "/" + ab.Arch
		rc, err := builds.Open(ab)
		if err != nil {
			b.warn = append(b.warn, used+": "+err.Error())
			continue
		}
		data, err := readAgent(rc)
		rc.Close()
		if err != nil {
			b.warn = append(b.warn, used+": "+err.Error())
			continue
		}
		bi, err := buildinfo.Read(bytes.NewReader(data))
		if err != nil {
			b.warn = append(b.warn, used+": no build information: "+err.Error())
			continue
		}
		b.comps = append(b.comps, vuln.FromBuildInfo(bi, "logline-agent "+ab.OS+"/"+ab.Arch, ab.Version, used)...)
		if fn, err := vuln.ReadFuncs(bytes.NewReader(data)); err == nil {
			b.funcs[used] = fn
		}
		b.readCalls(used, ab.Version)
	}
}

// PlatformComponents is what the command line checks: this binary, the
// agents it carries, the UI it serves, ClickHouse through client (nil
// for the pinned version), Vector and the packages under root.
func PlatformComponents(ctx context.Context, version string, builds *agentbuilds.Set, client *ch.Client, root string) ([]vuln.Component, []string, map[string]vuln.Funcs) {
	var b vulnBinaries
	b.read(version, builds)
	var nodes []geoip.Node
	if client != nil {
		nodes = []geoip.Node{{Name: "local", Client: client}}
	}
	comps, warn := hostComponents(ctx, nodes, root)
	return append(b.comps, comps...), append(b.warn, warn...), b.funcs
}

// readAgent reads an agent's program; the set's reader gives it
// uncompressed and checked against the manifest.
func readAgent(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, 512<<20))
}

// vulnComponents lists what the platform runs: the engine's and the
// agents' modules, the vendored UI libraries, ClickHouse as every data
// node answers, Vector as installed, and the distribution's packages.
func (s *Server) vulnComponents(ctx context.Context) ([]vuln.Component, []string) {
	b := s.vulnBins()
	comps := append([]vuln.Component(nil), b.comps...)
	warn := append([]string(nil), b.warn...)
	hc, hw := hostComponents(ctx, s.geoipNodes(), s.cfg.Root)
	return append(comps, hc...), append(warn, hw...)
}

// hostComponents lists the UI's libraries, ClickHouse as each node
// answers, Vector as installed and the distribution's packages.
func hostComponents(ctx context.Context, nodes []geoip.Node, root string) ([]vuln.Component, []string) {
	var warn []string
	comps := vuln.FromVendorTable(VendorReadme())
	byVersion := map[string][]string{}
	for _, n := range nodes {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		v, err := n.Client.Ping(c)
		cancel()
		if err != nil {
			warn = append(warn, fmt.Sprintf("ClickHouse on %s did not say its version: %v", n.Name, err))
			continue
		}
		byVersion[v] = append(byVersion[v], "clickhouse "+n.Name)
	}
	if len(byVersion) == 0 {
		comps = append(comps, vuln.ClickHouse(install.ClickHouseVersion, "pinned by this release; no server answered", nil))
	}
	versions := make([]string, 0, len(byVersion))
	for v := range byVersion {
		versions = append(versions, v)
	}
	sort.Strings(versions)
	for _, v := range versions {
		comps = append(comps, vuln.ClickHouse(v, "the server's own answer", byVersion[v]))
	}
	if root == "" {
		root = "/"
	}
	p := install.Paths{Root: root}
	var have map[string]string
	if data, err := os.ReadFile(p.Versions()); err == nil && json.Unmarshal(data, &have) == nil && have["vector"] != "" {
		comps = append(comps, vuln.Vector(have["vector"], "versions.json"))
	} else {
		comps = append(comps, vuln.Vector(install.VectorVersion, "pinned by this release"))
	}
	osc, err := vuln.FromDpkg(root, vuln.OSPackages)
	if err != nil {
		warn = append(warn, "the distribution's packages do not read: "+err.Error())
	}
	return append(comps, osc...), warn
}

// ---- the newest release, for Patch ------------------------------------------------------

// vulnRelease says what the newest release is and, when it publishes
// an SBOM, which components it carries. fetch downloads that SBOM when
// it is not kept yet (after a check); the page only reads what is kept.
func (s *Server) vulnRelease(ctx context.Context, fetch bool) *vuln.Release {
	rel := &vuln.Release{Running: s.cfg.Version}
	if set, err := s.cfg.Vulns.Settings(); err == nil && set.Offline {
		return rel
	}
	var m *release.Manifest
	var lerr string
	if fetch {
		m, lerr, _ = s.latestRelease(ctx, false)
	} else {
		// The page never waits on the release server: it shows what the
		// Upgrade page or the last check learned.
		s.latestMu.Lock()
		m, lerr = s.latest, s.latestErr
		s.latestMu.Unlock()
	}
	if m == nil {
		rel.Error = lerr
		return rel
	}
	rel.Latest, rel.Newer = m.Version, release.Less(s.cfg.Version, m.Version)
	f, ok := m.File(ReleaseSBOM)
	rel.SBOM = ok
	if !rel.Newer || !ok {
		return rel
	}
	var kept struct {
		Version    string           `json:"version"`
		Components []vuln.Component `json:"components"`
	}
	if _, err := state.ReadJSON(s.cfg.Vulns.State, releaseSBOMDoc, &kept); err == nil && kept.Version == m.Version {
		rel.Components = kept.Components
		return rel
	}
	if !fetch {
		return rel
	}
	var buf bytes.Buffer
	if _, err := s.releaseClient().Download(ctx, m.Version, ReleaseSBOM, &buf, nil); err != nil {
		rel.Error = "the release's SBOM did not download: " + err.Error()
		return rel
	}
	sum := sha256.Sum256(buf.Bytes())
	if hex.EncodeToString(sum[:]) != strings.ToLower(f.SHA256) {
		rel.Error = "the release's SBOM does not match its signed sum"
		return rel
	}
	_, _, comps, err := vuln.ParseCycloneDX(buf.Bytes())
	if err != nil {
		rel.Error = err.Error()
		return rel
	}
	kept.Version, kept.Components = m.Version, comps
	if err := state.Put(s.cfg.Vulns.State, releaseSBOMDoc, kept); err != nil {
		s.cfg.Logger.Warn("vulnerabilities: the release's SBOM was not kept", "err", err.Error())
	}
	rel.Components = comps
	return rel
}

// vulnDone follows a check that ended: the newest release's SBOM is
// read, so Patch knows what it carries.
func (s *Server) vulnDone(run vuln.Run, err error) {
	if err != nil {
		s.cfg.Logger.Warn("vulnerabilities: a check failed", "err", err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s.vulnRelease(ctx, true)
	if run.Via == "schedule" {
		s.auditAs(actor{user: saved.SystemOwner, via: "schedule"}, "vuln.check", run.ID, err, map[string]any{"new": len(run.New), "fixed": len(run.Resolved)})
	}
}

// vulnExpired audits the accepted risks that expired and the
// mitigations due for a re-check, once each.
func (s *Server) vulnExpired(ds []vuln.Decision) {
	for _, d := range ds {
		ev := "vuln.accept.expired"
		if d.Kind == "mitigate" {
			ev = "vuln.mitigate.recheck"
		}
		s.auditAs(actor{user: saved.SystemOwner, via: "schedule"}, ev, d.Key, nil, map[string]any{"owner": d.Owner, "advisory": d.Advisory})
	}
}

// RunVulns checks on the schedule and sweeps the decisions, on the
// leader.
func (s *Server) RunVulns(ctx context.Context) {
	if s.cfg.Vulns == nil {
		return
	}
	s.cfg.Vulns.Run(ctx, s.cfg.Leader, s.vulnDone, s.vulnExpired)
}

// ---- telling people -------------------------------------------------------------------------

// vulnFound files the new findings at or above the settings' severity,
// and every new one on CISA's catalog, as inbox items, and posts them
// to the settings' destination.
func (s *Server) vulnFound(ctx context.Context, run vuln.Run, fresh []vuln.Finding) {
	set, err := s.cfg.Vulns.Settings()
	if err != nil {
		s.cfg.Logger.Warn("vulnerabilities: the settings do not read; nobody is told of the new findings", "err", err.Error())
		return
	}
	var tell []vuln.Finding
	for _, f := range fresh {
		if vuln.AtLeast(f.Severity, set.AlertMin) || f.KEV {
			tell = append(tell, f)
		}
	}
	if len(tell) == 0 {
		return
	}
	if set.Inbox && s.cfg.Inbox != nil {
		for _, f := range tell {
			if id, err := s.vulnToInbox(f, run.At); err != nil {
				s.cfg.Logger.Error("vulnerabilities: a finding was not filed in the inbox", "finding", f.Key, "err", err.Error())
			} else if err := s.cfg.Vulns.SetInbox(f.Key, id, saved.SystemOwner); err != nil && !errors.Is(err, state.ErrUnchanged) {
				s.cfg.Logger.Warn("vulnerabilities: the inbox item was not noted on the finding", "err", err.Error())
			}
		}
	}
	if set.Destination != "" && s.notifier != nil && s.cfg.Destinations != nil {
		d, err := s.cfg.Destinations.Get(set.Destination)
		if err != nil {
			s.cfg.Logger.Warn("vulnerabilities: the destination does not read", "destination", set.Destination, "err", err.Error())
			return
		}
		s.notifier.Deliver(ctx, d, s.vulnMessage(tell, run), "logline-vulns-"+run.ID, "")
	}
}

func inboxSeverity(sev string) string {
	if sev == "unknown" {
		return "medium"
	}
	return sev
}

func vulnRow(f vuln.Finding) map[string]any {
	row := map[string]any{"advisory": f.Advisory, "component": f.Component.Display(), "installed": f.Component.Version, "fixed": f.Fixed,
		"severity": f.Severity, "part": f.Component.Part, "reach": f.Reach}
	if f.Score > 0 {
		row["cvss"] = f.Score
	}
	if f.CVE != "" {
		row["cve"] = f.CVE
	}
	if f.KEV {
		row["kev"] = "yes"
	}
	return row
}

// vulnToInbox files one finding as an inbox item, grouped by advisory
// and component so a repeat goes to the same item.
func (s *Server) vulnToInbox(f vuln.Finding, at time.Time) (int64, error) {
	set, _ := s.cfg.Inbox.Settings() // best effort: the defaults when unreadable
	host, _ := os.Hostname()         // best effort: "" for a host without a name
	msg := fmt.Sprintf("%s in %s %s", f.Advisory, f.Component.Display(), f.Component.Version)
	if f.Summary != "" {
		msg += ": " + f.Summary
	}
	link := ""
	if base := strings.TrimRight(s.alertBaseURL(), "/"); base != "" {
		link = base + "/#vulns/finding/" + url.PathEscape(f.Key)
	}
	rec, err := s.cfg.Inbox.Record(inbox.Firing{Source: SourcePlatform, Rule: VulnRule, RuleTitle: "Platform vulnerability", Severity: inboxSeverity(f.Severity),
		Message: msg, At: at, Via: "schedule", Host: host, Link: link, Indexes: nil,
		Columns: []string{"advisory", "component", "installed", "fixed", "severity", "cvss", "cve", "kev", "part", "reach"},
		Rows:    []map[string]any{vulnRow(f)}, Count: 1, GroupBy: []string{"advisory", "component"}, MaxOpen: set.MaxOpen})
	if err != nil {
		return 0, err
	}
	if len(rec.Items) == 0 {
		return 0, errors.New("the inbox filed no item")
	}
	return rec.Items[0].ID, nil
}

func (s *Server) vulnMessage(list []vuln.Finding, run vuln.Run) destinations.Message {
	top := "low"
	for _, f := range list {
		if vuln.SeverityRank(f.Severity) < vuln.SeverityRank(top) {
			top = f.Severity
		}
	}
	host, _ := os.Hostname() // best effort: "" for a host without a name
	title := fmt.Sprintf("%d new platform %s on %s", len(list), map[bool]string{true: "vulnerability", false: "vulnerabilities"}[len(list) == 1], host)
	var lines []string
	rows := make([]map[string]any, 0, len(list))
	for i, f := range list {
		if i < 10 {
			lines = append(lines, fmt.Sprintf("%s (%s) in %s %s, fixed in %s", f.Advisory, f.Severity, f.Component.Display(), f.Component.Version, orNone(f.Fixed)))
		}
		rows = append(rows, vulnRow(f))
	}
	page := ""
	if base := strings.TrimRight(s.alertBaseURL(), "/"); base != "" {
		page = base + "/#vulns"
	}
	return destinations.Message{Kind: destinations.KindFiring, Alert: VulnRule, Title: title, Severity: inboxSeverity(top), Text: strings.Join(lines, "\n"),
		Description: "Logline checked its own components against OSV.dev and found these.", Count: len(list), At: run.At, Host: host, Page: page,
		Columns: []string{"advisory", "component", "installed", "fixed", "severity", "cvss"}, Rows: rows}
}

func orNone(s string) string {
	if s == "" {
		return "no release yet"
	}
	return s
}

// ---- handlers ------------------------------------------------------------------------------

func (s *Server) vulnState(ctx context.Context) (vuln.Report, []vuln.View, vuln.Check, vuln.Settings, *vuln.Release, error) {
	m := s.cfg.Vulns
	rep, err := m.Report()
	if err != nil {
		return rep, nil, vuln.Check{}, vuln.Settings{}, nil, err
	}
	dec, err := m.Decisions()
	if err != nil {
		return rep, nil, vuln.Check{}, vuln.Settings{}, nil, err
	}
	set, err := m.Settings()
	if err != nil {
		return rep, nil, vuln.Check{}, vuln.Settings{}, nil, err
	}
	hist, err := m.History()
	if err != nil {
		return rep, nil, vuln.Check{}, vuln.Settings{}, nil, err
	}
	now := time.Now().UTC()
	rel := s.vulnRelease(ctx, false)
	return rep, vuln.Views(rep, dec, rel, now), vuln.CheckState(rep, hist, set, now), set, rel, nil
}

func (s *Server) handleVulns(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	rep, views, chk, set, rel, err := s.vulnState(ctx)
	if err != nil {
		vulnError(w, err)
		return
	}
	p, _ := principalFrom(r.Context())
	parts := map[string]int{}
	checked := 0
	comps := rep.Components
	if len(comps) == 0 {
		// Never checked: what a check would ask about, so the page can
		// say how much is not known yet.
		comps, _ = s.cfg.Vulns.ComponentsNow(ctx)
	}
	for _, c := range comps {
		parts[c.Part]++
		if c.Ecosystem != "" {
			checked++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"check": chk, "settings": set, "summary": vuln.Summarize(views), "findings": views, "progress": s.cfg.Vulns.Progress(),
		"components": len(comps), "checked_components": checked, "parts": parts, "release": rel, "version": s.cfg.Version,
		"can_upgrade": p.can(auth.CapUpgradesRun), "can_inbox": p.can(auth.CapInboxRead) && s.cfg.Inbox != nil, "inbox": s.cfg.Inbox != nil,
	})
}

func (s *Server) handleVulnComponents(w http.ResponseWriter, r *http.Request) {
	comps, warn := s.cfg.Vulns.ComponentsNow(r.Context())
	if comps == nil {
		comps = []vuln.Component{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"components": comps, "warnings": warn, "version": s.cfg.Version,
		"call_graph": len(s.vulnBins().calls) > 0, "nodes": s.vulnNodes(r.Context())})
}

// vulnNode is one cluster node's versions on the Components tab (#349):
// the engine and agent components listed are this engine's, so in the
// middle of an upgrade the page says which node runs what.
type vulnNode struct {
	Name       string    `json:"name"`
	Roles      []string  `json:"roles"`
	This       bool      `json:"this,omitempty"`
	Engine     string    `json:"engine,omitempty"`
	Agents     bool      `json:"agents"` // an engine carries the agent builds of its version
	ClickHouse string    `json:"clickhouse,omitempty"`
	Vector     string    `json:"vector,omitempty"`
	Seen       time.Time `json:"seen,omitzero"`
	Stale      bool      `json:"stale,omitempty"`
}

// vulnNodes is every node's recorded versions on a cluster, nil on a
// single host.
func (s *Server) vulnNodes(ctx context.Context) []vulnNode {
	if s.cfg.ClusterState == nil {
		return nil
	}
	loc, ok, err := install.LoadCluster(s.paths())
	if err != nil || !ok {
		return nil
	}
	vs := install.ClusterVersions(ctx, s.cfg.Client, s.cfg.ClusterState)
	now := time.Now().UTC()
	out := make([]vulnNode, 0, len(loc.Nodes))
	for _, n := range loc.Nodes {
		roles := make([]string, len(n.Roles))
		for i, r := range n.Roles {
			roles[i] = string(r)
		}
		node := vulnNode{Name: n.Name, Roles: roles, This: n.Name == loc.This, Agents: n.Has(cluster.RoleEngine)}
		if v, ok := vs[n.Name]; ok {
			node.Engine, node.ClickHouse, node.Vector, node.Seen, node.Stale = v.Engine, v.ClickHouse, v.Vector, v.Seen, v.Stale(now)
		}
		out = append(out, node)
	}
	return out
}

func (s *Server) handleVulnSBOM(w http.ResponseWriter, r *http.Request) {
	comps, _ := s.cfg.Vulns.ComponentsNow(r.Context())
	sb := vuln.SBOM{Name: "logline", Version: s.cfg.Version, Created: time.Now().UTC(), Components: comps}
	format := r.URL.Query().Get("format")
	var data []byte
	var err error
	name := "logline-" + s.cfg.Version + "-sbom"
	switch format {
	case "", "cyclonedx":
		data, err = sb.CycloneDX()
		name += ".cdx.json"
		w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
	case "spdx":
		data, err = sb.SPDX()
		name += ".spdx.json"
		w.Header().Set("Content-Type", "application/spdx+json")
	default:
		writeError(w, http.StatusBadRequest, "format is cyclonedx or spdx")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data) // best effort: the client went away
}

func (s *Server) handleVulnCheck(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	err := s.cfg.Vulns.Start("manual", p.User.Name, s.vulnDone)
	s.audit(r, "vuln.check", "", err, nil)
	if err != nil {
		vulnError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"progress": s.cfg.Vulns.Progress()})
}

func (s *Server) handleVulnProgress(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"progress": s.cfg.Vulns.Progress()})
}

// handleVulnUpload takes an advisory file as the request's body
// (?name= says what it was called): an OSV export or records, a result
// file, or CISA's catalog.
func (s *Server) handleVulnUpload(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	name := filepath.Base(strings.TrimSpace(r.URL.Query().Get("name")))
	if name == "" || name == "." || name == "/" {
		name = "upload"
	}
	tmp, err := os.CreateTemp("", "logline-vulns-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	extendUpload(w)
	n, err := io.Copy(tmp, http.MaxBytesReader(w, r.Body, vuln.MaxImport))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": fmt.Sprintf("the file did not arrive whole (at most %d MiB): %v", vuln.MaxImport>>20, err), "kind": "invalid"})
		return
	}
	comps, _ := s.cfg.Vulns.ComponentsNow(r.Context())
	parsed, err := vuln.ParseFile(name, tmp, n, vuln.Keep(comps))
	if err != nil {
		s.audit(r, "vuln.upload", name, err, nil)
		vulnError(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	run, err := s.cfg.Vulns.Import(ctx, parsed, name, "upload", p.User.Name)
	s.audit(r, "vuln.upload", name, err, map[string]any{"kind": parsed.Kind, "records": parsed.Files, "kept": len(parsed.Advisories)})
	if err != nil {
		vulnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "kind": parsed.Kind, "records": parsed.Files, "kept": len(parsed.Advisories), "as_of": parsed.AsOf})
}

func (s *Server) findView(ctx context.Context, key string) (vuln.View, error) {
	_, views, _, _, _, err := s.vulnState(ctx)
	if err != nil {
		return vuln.View{}, err
	}
	for _, v := range views {
		if v.Key == key {
			return v, nil
		}
	}
	return vuln.View{}, vuln.ErrNotFound
}

func (s *Server) handleVulnFinding(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("key")
	v, err := s.findView(r.Context(), key)
	if err != nil {
		vulnError(w, err)
		return
	}
	log, err := s.cfg.Vulns.Log()
	if err != nil {
		vulnError(w, err)
		return
	}
	var mine []vuln.LogEntry
	for _, e := range log {
		if e.Key == key {
			mine = append(mine, e)
		}
	}
	if mine == nil {
		mine = []vuln.LogEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": v, "timeline": mine})
}

type vulnDecisionReq struct {
	Key     string `json:"key"`
	Kind    string `json:"kind"`
	Reason  string `json:"reason"`
	Owner   string `json:"owner"`
	Expires string `json:"expires"` // YYYY-MM-DD, the end of that day UTC
	Recheck string `json:"recheck"`
	Preview bool   `json:"preview"`
}

func endOfDay(s string) (time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, &vuln.ValidationError{Msg: fmt.Sprintf("%q is not a date (YYYY-MM-DD)", s)}
	}
	return t.Add(24*time.Hour - time.Second).UTC(), nil
}

// handleVulnDecision records an accepted risk or a mitigation; with
// preview it says what would be recorded and changes nothing.
func (s *Server) handleVulnDecision(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	var req vulnDecisionReq
	if !decode(w, r, &req) {
		return
	}
	exp, err := endOfDay(req.Expires)
	if err != nil {
		vulnError(w, err)
		return
	}
	re, err := endOfDay(req.Recheck)
	if err != nil {
		vulnError(w, err)
		return
	}
	if req.Owner != "" && s.cfg.Auth != nil {
		if _, err := s.cfg.Auth.User(strings.TrimSpace(req.Owner)); err != nil {
			vulnError(w, &vuln.ValidationError{Msg: fmt.Sprintf("no account %q: the owner is an account here", req.Owner)})
			return
		}
	}
	d := vuln.Decision{Key: req.Key, Kind: req.Kind, Reason: req.Reason, Owner: req.Owner, Expires: exp, Recheck: re}
	v, err := s.findView(r.Context(), req.Key)
	if err != nil {
		vulnError(w, err)
		return
	}
	if v.Status == vuln.StatusFixed {
		vulnError(w, vuln.ErrNotFound)
		return
	}
	if req.Preview {
		if err := vuln.CheckDecision(&d, time.Now().UTC()); err != nil {
			vulnError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"preview": previewText(d, v), "finding": v})
		return
	}
	out, err := s.cfg.Vulns.Decide(d, p.User.Name)
	s.audit(r, "vuln."+req.Kind, req.Key, err, map[string]any{"owner": out.Owner, "expires": dateOf(out.Expires), "recheck": dateOf(out.Recheck), "advisory": v.Advisory})
	if err != nil {
		vulnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"decision": out})
}

func dateOf(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02")
}

func previewText(d vuln.Decision, v vuln.View) []string {
	what := fmt.Sprintf("%s in %s %s", v.Advisory, v.Component.Display(), v.Component.Version)
	out := []string{}
	if d.Kind == "accept" {
		days := int(d.Expires.Truncate(24*time.Hour).Sub(time.Now().UTC().Truncate(24*time.Hour)).Hours() / 24)
		out = append(out, fmt.Sprintf("The risk of %s is accepted until %s (%d days), owned by %s.", what, dateOf(d.Expires), days, d.Owner),
			"It leaves the open count and the alerts until then, and comes back by itself when the date passes.",
			"doctor and the Health page keep warning about it while it is accepted.")
	} else {
		out = append(out, fmt.Sprintf("%s is recorded as mitigated, owned by %s.", what, d.Owner))
		if !d.Recheck.IsZero() {
			out = append(out, fmt.Sprintf("On %s it is due for a re-check and counts as open again until someone looks.", dateOf(d.Recheck)))
		}
	}
	out = append(out, "The decision goes to the audit log and the configuration history.")
	return out
}

func (s *Server) handleVulnReopen(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	var req struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &req) {
		return
	}
	d, err := s.cfg.Vulns.Reopen(req.Key, p.User.Name)
	s.audit(r, "vuln.reopen", req.Key, err, map[string]any{"was": d.Kind})
	if err != nil {
		vulnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reopened": d})
}

func (s *Server) handleVulnInbox(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	if s.cfg.Inbox == nil {
		writeError(w, http.StatusNotFound, "the alert inbox is not set up on this engine")
		return
	}
	var req struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &req) {
		return
	}
	v, err := s.findView(r.Context(), req.Key)
	if err != nil {
		vulnError(w, err)
		return
	}
	id, err := s.vulnToInbox(v.Finding, time.Now().UTC())
	if err == nil {
		err = s.cfg.Vulns.SetInbox(v.Key, id, p.User.Name)
		if errors.Is(err, state.ErrUnchanged) {
			err = nil
		}
	}
	s.audit(r, "vuln.inbox", req.Key, err, map[string]any{"item": id})
	if err != nil {
		vulnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"item": id})
}

func (s *Server) handleVulnHistory(w http.ResponseWriter, r *http.Request) {
	hist, err := s.cfg.Vulns.History()
	if err != nil {
		vulnError(w, err)
		return
	}
	log, err := s.cfg.Vulns.Log()
	if err != nil {
		vulnError(w, err)
		return
	}
	if hist == nil {
		hist = []vuln.Run{}
	}
	if len(log) > 300 {
		log = log[:300]
	}
	if log == nil {
		log = []vuln.LogEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": hist, "log": log})
}

func vulnFilter(q url.Values) vuln.Filter {
	split := func(k string) []string {
		var out []string
		for _, v := range q[k] {
			for _, x := range strings.Split(v, ",") {
				if x = strings.TrimSpace(x); x != "" {
					out = append(out, x)
				}
			}
		}
		return out
	}
	kev, _ := strconv.ParseBool(q.Get("kev")) // best effort: anything else is false
	return vuln.Filter{Q: q.Get("q"), Severity: split("severity"), Status: split("status"), Part: split("part"), Reach: q.Get("reach"), KEV: kev}
}

func (s *Server) handleVulnExport(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	_, views, chk, _, _, err := s.vulnState(ctx)
	if err != nil {
		vulnError(w, err)
		return
	}
	views = vulnFilter(r.URL.Query()).Apply(views)
	hist, _ := s.cfg.Vulns.History() // best effort: the export leaves the runs out
	host, _ := os.Hostname()         // best effort: "" for a host without a name
	x := vuln.Export{Host: host, Version: s.cfg.Version, By: p.User.Name, At: time.Now().UTC(), Check: chk, Summary: vuln.Summarize(views), Views: views, Runs: hist}
	format := r.URL.Query().Get("format")
	stamp := time.Now().UTC().Format("20060102-1504")
	var data []byte
	switch format {
	case "", "csv":
		format = "csv"
		data = vuln.CSV(x)
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	case "pdf":
		data = vuln.PDF(x)
		w.Header().Set("Content-Type", "application/pdf")
	default:
		writeError(w, http.StatusBadRequest, "format is csv or pdf")
		return
	}
	s.audit(r, "vuln.export", format, nil, map[string]any{"findings": len(views)})
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="logline-vulnerabilities-%s.%s"`, stamp, format))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data) // best effort: the client went away
}

func (s *Server) handleVulnSettings(w http.ResponseWriter, r *http.Request) {
	set, err := s.cfg.Vulns.Settings()
	if err != nil {
		vulnError(w, err)
		return
	}
	var dests []map[string]string
	if s.cfg.Destinations != nil {
		if list, err := s.cfg.Destinations.List(); err == nil {
			for _, d := range list {
				dests = append(dests, map[string]string{"id": d.ID, "name": d.Name, "type": d.Type})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": set, "destinations": dests, "defaults": map[string]string{"osv": vuln.DefaultOSV, "kev": vuln.DefaultKEV, "epss": vuln.DefaultEPSS}})
}

func (s *Server) handlePutVulnSettings(w http.ResponseWriter, r *http.Request) {
	p, _ := principalFrom(r.Context())
	var set vuln.Settings
	if !decode(w, r, &set) {
		return
	}
	if set.Destination != "" {
		if s.cfg.Destinations == nil {
			vulnError(w, &vuln.ValidationError{Msg: "chat destinations need a data directory"})
			return
		}
		if _, err := s.cfg.Destinations.Get(set.Destination); err != nil {
			vulnError(w, &vuln.ValidationError{Msg: fmt.Sprintf("no destination %q under Settings, Chat and paging", set.Destination)})
			return
		}
	}
	out, err := s.cfg.Vulns.SetSettings(set, p.User.Name)
	s.audit(r, "vuln.settings", "", err, map[string]any{"every_hours": out.EveryHours, "offline": out.Offline, "kev": out.KEV, "epss": out.EPSS, "alert_min": out.AlertMin})
	if err != nil {
		vulnError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": out})
}
