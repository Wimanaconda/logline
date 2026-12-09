// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// The firewall on the main listener and its API (docs/FIREWALL.md):
// every request is held to the ui or agents scope after the trusted
// proxies resolved its client (D-FW-7: /healthz aside), a refusal is a
// 403 that says why, and /api/firewall reads and changes the rules
// with the safeguards against locking the administrator out: the
// self-check, the trial and monitor first.

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/install"
)

// registerFirewallRoutes adds /api/firewall (settings.write, D-FW-4).
func (s *Server) registerFirewallRoutes() {
	settings := needs(auth.CapSettingsWrite)
	s.mux.HandleFunc("GET /api/firewall", s.require(settings, s.handleFirewall))
	s.mux.HandleFunc("PUT /api/firewall", s.require(settings, s.handlePutFirewall))
	s.mux.HandleFunc("POST /api/firewall/confirm", s.require(settings, s.handleConfirmFirewall))
	s.mux.HandleFunc("POST /api/firewall/preview", s.require(settings, s.handlePreviewFirewall))
	s.mux.HandleFunc("POST /api/firewall/check", s.require(settings, s.handleCheckFirewall))
	s.mux.HandleFunc("GET /api/firewall/peers", s.require(settings, s.handleFirewallPeers))
}

// firewallScope is the scope a request on the main listener is held
// to: the agent API's, everything else the UI's; "" for /healthz,
// which no rule refuses (D-FW-7).
func firewallScope(path string) string {
	switch {
	case path == "/healthz":
		return ""
	case path == agent.PathPrefix || strings.HasPrefix(path, agent.PathPrefix+"/"):
		return firewall.ScopeAgents
	}
	return firewall.ScopeUI
}

// forwardedHeader says a request carries a forwarding header, believed
// or not.
func forwardedHeader(r *http.Request) bool {
	return len(r.Header.Values("X-Forwarded-For")) > 0 || r.Header.Get("X-Real-IP") != ""
}

// firewallRefused holds a request to its scope and answers a refusal;
// true means the request was answered.
func (s *Server) firewallRefused(w http.ResponseWriter, r *http.Request) bool {
	g := s.cfg.Firewall
	if g == nil {
		return false
	}
	scope := firewallScope(r.URL.Path)
	if scope == "" {
		return false
	}
	client := firewall.AddrOf(r.RemoteAddr)
	v := g.Check(scope, client, forwardedHeader(r))
	if v.Action != firewall.Refuse {
		return false
	}
	writeRefusal(w, r, client)
	return true
}

// The refusal page: self-contained, with its one style allowed by hash
// so the security headers need no exception beyond it.
const (
	refusalStyle = `body{font:16px/1.5 system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}main{max-width:36em;margin:15vh auto;padding:0 1.5em}h1{font-size:1.4em;margin:0 0 .5em}@media (prefers-color-scheme:dark){body{background:#14171c;color:#e4e7ec}}`
	refusalPage  = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Not allowed</title><style>` + refusalStyle + `</style></head><body><main><h1>Not allowed</h1><p>This address, %s, may not open this Logline instance. Its administrator sets who may under Settings, Firewall.</p></main></body></html>`
)

var refusalCSP = func() string {
	sum := sha256.Sum256([]byte(refusalStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; frame-ancestors 'none'"
}()

// writeRefusal is the 403: JSON for the API and the agent API, and for
// a client that asks for JSON; a page for a browser.
func writeRefusal(w http.ResponseWriter, r *http.Request, client netip.Addr) {
	addr := client.String()
	if !client.IsValid() {
		addr = "(unknown)"
	}
	accept := r.Header.Get("Accept")
	if strings.HasPrefix(r.URL.Path, "/api/") || (strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html")) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "this address, " + addr + ", may not open this Logline instance; its administrator sets who may under Settings, Firewall",
			"kind":    "firewall",
			"address": addr,
		})
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", refusalCSP)
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, refusalPage, html.EscapeString(addr)) // best effort: a client that went away gets nothing
}

// listenerTLS is the main listener's TLS configuration: the agents'
// handshake (AgentTLS) and, with a firewall, the TLS minimum of the ui
// scope read at every handshake (it holds for the agents too, who share
// the listener), so a change needs no restart.
func (s *Server) listenerTLS(base *tls.Config) *tls.Config {
	lax := AgentTLS(base)
	g := s.cfg.Firewall
	if g == nil {
		return lax
	}
	strict := base.Clone()
	strict.MinVersion = tls.VersionTLS13
	strict = AgentTLS(strict)
	out := lax.Clone()
	out.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		c := lax
		if g.TLSMin(firewall.ScopeUI) == firewall.TLS13 {
			c = strict
		}
		if c.GetConfigForClient != nil {
			if x, err := c.GetConfigForClient(h); x != nil || err != nil {
				return x, err
			}
		}
		return c, nil
	}
	return out
}

// firewallBrief is /api/health's firewall part, for a banner on every
// page: the rules off on this node, a trial running, no rules or the
// cached ones. nil when there is nothing to say.
func (s *Server) firewallBrief() map[string]any {
	g := s.cfg.Firewall
	if g == nil {
		return nil
	}
	out := map[string]any{}
	st := g.Status()
	if st.Off {
		out["off"] = true
		out["off_reason"] = firewall.EnvVar + "=off is set on " + st.Node + "; the rules are counted and nothing is refused there"
	}
	if st.CacheInUse {
		out["cache_in_use"] = true
	}
	if !st.Loaded && st.Error != "" {
		out["no_rules"] = st.Error
	}
	doc, _ := g.Document()
	now := time.Now()
	if doc.TrialAt(now) == firewall.TrialRunning {
		// remaining_s lets every page's banner count down by the engine's
		// clock, whatever the browser's says.
		out["trial"] = map[string]any{"until": doc.Trial.Until, "by": doc.Trial.By, "remaining_s": int(doc.Trial.Until.Sub(now).Seconds() + 0.5)}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// firewallInput is what the Health page's firewall checks read: the
// store's rules, this engine's live view, every node's peers and the
// main listener.
func (s *Server) firewallInput() install.FirewallInput {
	g := s.cfg.Firewall
	st := g.Status()
	in := install.FirewallInput{Status: &st, Off: g.Off(), Addr: s.listenAddr, TLS: s.listenTLS, Now: time.Now()}
	in.Doc, _, in.DocErr = firewall.Read(s.cfg.State)
	if in.Doc == nil {
		in.Doc, _ = g.Document()
	}
	if files, err := s.peersFiles(); err == nil {
		in.Peers = files
	}
	in.Vector = s.vectorFirewallHealth()
	return in
}

// vectorFirewallHealth is the Health checks' view of the rules of Vector's
// inputs on this node; nil when this engine writes no Vector
// configuration.
func (s *Server) vectorFirewallHealth() *install.VectorFirewall {
	if s.cfg.Store == nil || s.cfg.Vector == nil {
		return nil
	}
	v := &install.VectorFirewall{Node: s.cfg.Firewall.Node()}
	rendered, _, _, err := s.vectorPlan()
	if err != nil {
		v.Error = err.Error()
		return v
	}
	running, err := s.runningVector()
	if err != nil {
		v.Error = err.Error()
		return v
	}
	ran := ingest.FirewallOf(running)
	v.Pending = pendingRules(rendered.Firewall, ran)
	v.Running = ingest.FirewallDigest(ran)
	if a, _, ok, err := s.cfg.Store.Applied(); err == nil && ok {
		v.Record, v.RecordAt = a.FirewallRules, a.At
	}
	return v
}

// callerAddrs are the addresses a change is checked against: the
// client as the engine resolved it, and the peer when the client came
// through a trusted proxy.
func callerAddrs(r *http.Request) (client netip.Addr, proxy netip.Addr) {
	client = firewall.AddrOf(r.RemoteAddr)
	if f := forwardedFrom(r); f.proxy != "" {
		proxy = firewall.AddrOf(f.proxy)
	}
	return client, proxy
}

func (s *Server) firewallOff(w http.ResponseWriter) bool {
	if s.cfg.Firewall == nil || s.cfg.State == nil {
		writeError(w, http.StatusNotFound, "the firewall is not set up on this engine (it needs the state store)")
		return true
	}
	return false
}

// scopeInfo is one scope the rules may have, for the page.
type scopeInfo struct {
	Scope string `json:"scope"`
	// Type is the input's type for an input scope.
	Type string `json:"type,omitempty"`
	// EnforcedBy is where the rules hold: the engine's own listener, or
	// Vector's configuration (#402).
	EnforcedBy string `json:"enforced_by"`
	Port       int    `json:"port,omitempty"`
	// Protocol is a syslog input's, udp or tcp: the page offers a
	// connection limit only on a listener that takes connections.
	Protocol string `json:"protocol,omitempty"`
	TLS      bool   `json:"tls,omitempty"`
	Enabled  bool   `json:"enabled"`
	// Pending says a Vector input's saved rules differ from the rules
	// this node's Vector runs: they wait for an apply (D-FW-16).
	Pending bool `json:"pending,omitempty"`
}

// firewallScopes are the scopes the rules may name: all, ui, agents
// and every input with a listener.
func (s *Server) firewallScopes() []scopeInfo {
	out := []scopeInfo{
		{Scope: firewall.ScopeAll, EnforcedBy: "engine", Enabled: true},
		{Scope: firewall.ScopeUI, EnforcedBy: "engine", Enabled: true},
		{Scope: firewall.ScopeAgents, EnforcedBy: "engine", Enabled: true},
	}
	if s.cfg.Store == nil {
		return out
	}
	inputs, err := s.cfg.Store.Inputs()
	if err != nil {
		return out
	}
	for _, in := range inputs {
		if !hasListener(in.Type) {
			continue
		}
		by := "vector"
		if in.Type == ingest.InputHEC {
			by = "engine"
		}
		out = append(out, scopeInfo{Scope: firewall.InputPrefix + in.ID, Type: string(in.Type), EnforcedBy: by, Port: in.Port, Protocol: in.Protocol, TLS: in.TLS, Enabled: in.Enabled})
	}
	return out
}

func hasListener(t ingest.InputType) bool {
	switch t {
	case ingest.InputSyslog, ingest.InputTCP, ingest.InputUDP, ingest.InputHEC, ingest.InputHTTP:
		return true
	}
	return false
}

// checkInputScopes refuses a scope for an input without a listener and
// warns about one for an input that does not exist (yet).
func (s *Server) checkInputScopes(scopes map[string]firewall.Scope) (warnings []string, err error) {
	if s.cfg.Store == nil {
		return nil, nil
	}
	inputs, rerr := s.cfg.Store.Inputs()
	if rerr != nil {
		return nil, nil
	}
	byID := map[string]ingest.Input{}
	for _, in := range inputs {
		byID[in.ID] = in
	}
	for _, name := range slices.Sorted(maps.Keys(scopes)) {
		id, ok := firewall.IsInput(name)
		if !ok {
			continue
		}
		in, found := byID[id]
		if !found {
			warnings = append(warnings, "scope "+name+": there is no input "+id+"; its rules apply once an input of that id exists")
			continue
		}
		if !hasListener(in.Type) {
			return nil, fmt.Errorf("scope %s: a %s input has no listener, so no rules apply to it", name, in.Type)
		}
		if !firewall.VectorType(string(in.Type)) {
			continue
		}
		// Vector's listener: addresses and networks only, and the limits
		// it has (D-FW-17).
		sc := scopes[name]
		if err := firewall.CheckVectorScope(name, sc, string(in.Type), in.Protocol); err != nil {
			return nil, err
		}
		if firewall.VectorUDP(string(in.Type), in.Protocol) && (in.Decoding == "json" || in.Decoding == "ndjson") && len(sc.Allow)+len(sc.Deny) > 0 {
			warnings = append(warnings, "scope "+name+": the input decodes JSON, and a sender's own host field takes the place of its address before the rules see it; decode as text for rules that judge the address (UDP rules are a filter, not authentication, D-FW-20)")
		}
	}
	all := scopes[firewall.ScopeAll]
	for _, list := range []struct {
		name    string
		entries []firewall.Entry
	}{{"deny", all.Deny}, {"allow", all.Allow}} {
		for _, e := range list.entries {
			if m, kind, _, err := firewall.ParseEntry(e.Match); err == nil && (kind == firewall.KindName || (kind == firewall.KindSet && m != firewall.SetPrivate)) {
				warnings = append(warnings, "all: "+m+" holds on the engine's listeners only; Vector's inputs take the addresses and networks of all's "+list.name+" list (D-FW-17)")
			}
		}
	}
	return warnings, nil
}

// trialView is a document's trial as the page shows it.
func trialView(d *firewall.Document, now time.Time) map[string]any {
	out := map[string]any{"state": "none"}
	switch d.TrialAt(now) {
	case firewall.TrialRunning:
		out["state"] = "running"
		out["remaining_s"] = int(d.Trial.Until.Sub(now).Seconds() + 0.5)
	case firewall.TrialExpired:
		out["state"] = "expired"
	default:
		return out
	}
	out["until"], out["by"] = d.Trial.Until, d.Trial.By
	return out
}

// handleFirewall is GET /api/firewall.
func (s *Server) handleFirewall(w http.ResponseWriter, r *http.Request) {
	if s.firewallOff(w) {
		return
	}
	g := s.cfg.Firewall
	doc, _, err := firewall.Read(s.cfg.State)
	if err != nil {
		doc, _ = g.Document() // the store does not answer: the rules in force here
	}
	client, proxy := callerAddrs(r)
	caller := map[string]any{"address": client.String()}
	if proxy.IsValid() {
		caller["proxy"] = proxy.String()
	}
	proxies := []string{}
	if s.cfg.SSO != nil {
		proxies = s.cfg.SSO.TrustedProxies()
	}
	st := g.Status()
	out := map[string]any{
		"document":        doc,
		"caller":          caller,
		"trusted_proxies": proxies,
		"names":           st.Names,
		"trial":           trialView(doc, time.Now()),
		"counts":          g.LastHour(),
		"status":          st,
		"scopes":          s.firewallScopes(),
	}
	if err != nil {
		out["store_error"] = err.Error()
	}
	// Vector's inputs: the rules waiting for an apply, and what Vector
	// refused since it started.
	if vf := s.vectorFirewall(nil); vf != nil {
		vf["counts"] = s.vectorCounts(r.Context())
		out["vector"] = vf
		// Each pending input's scope says so too, for the page.
		if pending, ok := vf["pending_scopes"].([]string); ok {
			scopes := out["scopes"].([]scopeInfo)
			for i := range scopes {
				scopes[i].Pending = slices.Contains(pending, scopes[i].Scope)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// firewallBody is what PUT and the preview take: the scopes, and for
// PUT the version read. Only narrows a preview's answer to some scopes
// (the page asks for the ones a change touches, and for one scope while
// an entry is added); every scope is still judged by the whole of
// Scopes.
type firewallBody struct {
	Version *int                      `json:"version"`
	Scopes  map[string]firewall.Scope `json:"scopes"`
	Only    []string                  `json:"only,omitempty"`
}

// handlePutFirewall is PUT /api/firewall.
func (s *Server) handlePutFirewall(w http.ResponseWriter, r *http.Request) {
	if s.firewallOff(w) {
		return
	}
	var req firewallBody
	if !decode(w, r, &req) {
		return
	}
	if req.Version == nil {
		writeError(w, http.StatusBadRequest, "version is required: the version of the rules the change was made to (GET /api/firewall)")
		return
	}
	p, _ := principalFrom(r.Context())
	before, next, warnings, err := s.saveFirewall(r, firewall.Change{Version: *req.Version, Scopes: req.Scopes, By: p.User.Name})
	if err != nil {
		var sb *selfBlockError
		switch {
		case errors.Is(err, firewall.ErrStale):
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "stale"})
		case errors.As(err, &sb):
			s.audit(r, "firewall.update", "firewall.json", err, map[string]any{"self_block": sb.addr.String()})
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "self_block", "address": sb.addr.String(), "verdict": sb.v})
		case errors.Is(err, errFirewallStore):
			writeError(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeError(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	details := map[string]any{"changes": scopeChanges(before.Scopes, next.Scopes), "version": next.Version}
	if next.Trial != nil {
		details["trial_until"] = next.Trial.Until
	}
	s.audit(r, "firewall.update", strings.Join(firewall.Changed(before.Scopes, next.Scopes), ","), nil, details)
	resp := map[string]any{"document": next, "trial": trialView(next, time.Now()), "warnings": nonNil(warnings)}
	// The rules of Vector's inputs wait for an apply (D-FW-16): which
	// are pending now, and whether the apply would take other saved
	// changes with them.
	if vf := s.vectorFirewall(before.Scopes); vf != nil {
		resp["vector"] = vf
	}
	writeJSON(w, http.StatusOK, resp)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// scopeChanges are the scopes a change touched, before and after, for
// the audit line.
func scopeChanges(before, after map[string]firewall.Scope) map[string]any {
	out := map[string]any{}
	for _, name := range firewall.Changed(before, after) {
		out[name] = map[string]any{"before": before[name], "after": after[name]}
	}
	return out
}

var errFirewallStore = errors.New("the firewall rules cannot be read from the store now; try again")

type selfBlockError struct {
	addr  netip.Addr
	proxy bool
	v     firewall.Verdict
}

func (e *selfBlockError) Error() string {
	who := "your own address " + e.addr.String()
	if e.proxy {
		who = "the address your requests come through, " + e.addr.String() + " (a trusted proxy)"
	}
	// A deny entry is judged before any allow list, so only taking it
	// out helps; a miss on ui's allow list is fixed by adding to it.
	if e.v.Entry != nil && strings.HasPrefix(e.v.Reason, "on the deny list") {
		return "this change would block " + who + " (matched by " + e.v.Entry.Match + " on the deny list of " + e.v.Scope + "); take " + e.v.Entry.Match + " out of the deny list of " + e.v.Scope + ", or make the change from the host with `logline firewall`"
	}
	return "this change would block " + who + " (" + e.v.Reason + "); add it to the ui allow list, or make the change from the host with `logline firewall`"
}

// saveFirewall writes a change through the safeguards: validated,
// names resolved, checked against the caller's own addresses (a change
// that would refuse them is refused, safeguard 2), a trial when it
// tightens ui or all, and put in force here at once. It returns the
// rules before and after, and warnings for the page.
func (s *Server) saveFirewall(r *http.Request, c firewall.Change) (before, next *firewall.Document, warnings []string, err error) {
	g := s.cfg.Firewall
	warnings, err = s.checkInputScopes(c.Scopes)
	if err != nil {
		return nil, nil, nil, err
	}
	cur, ver, err := firewall.Read(s.cfg.State)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w (%v)", errFirewallStore, err)
	}
	now := time.Now()
	next, err = firewall.Prepare(cur, c, now)
	if err != nil {
		return nil, nil, nil, err
	}
	g.ResolveNames(r.Context(), next)
	sets := g.Sets()
	client, proxy := callerAddrs(r)
	if a, v, ok := firewall.SelfBlock(next.Scopes, sets, []netip.Addr{client}); !ok {
		return nil, nil, nil, &selfBlockError{addr: a, v: v}
	}
	if proxy.IsValid() {
		if a, v, ok := firewall.SelfBlock(next.Scopes, sets, []netip.Addr{proxy}); !ok {
			return nil, nil, nil, &selfBlockError{addr: a, proxy: true, v: v}
		}
	}
	for a, v := range firewall.Watch(next.Scopes, sets, []netip.Addr{client, proxy}) {
		warnings = append(warnings, fmt.Sprintf("in monitor, %s: enforced, these rules would refuse your address %s (%s)", v.Scope, a, v.Reason))
	}
	for _, name := range next.Names() {
		if ns, ok := sets.Names[name]; !ok || len(ns) == 0 {
			warnings = append(warnings, "the DNS name "+name+" does not resolve now; it matches nothing until it does")
		}
	}
	sort.Strings(warnings)
	nver, err := firewall.Write(s.cfg.State, next, ver)
	if err != nil {
		return nil, nil, nil, err
	}
	g.Apply(next, nver)
	before, _ = cur.Settled(now)
	return before, next, warnings, nil
}

// handleConfirmFirewall is POST /api/firewall/confirm: the request that
// came through the new rules ends their trial (D-FW-13).
func (s *Server) handleConfirmFirewall(w http.ResponseWriter, r *http.Request) {
	if s.firewallOff(w) {
		return
	}
	cur, ver, err := firewall.Read(s.cfg.State)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("%v (%v)", errFirewallStore, err))
		return
	}
	p, _ := principalFrom(r.Context())
	now := time.Now()
	next, err := firewall.Confirm(cur, p.User.Name, now)
	if err != nil {
		kind := "no_trial"
		if cur.TrialAt(now) == firewall.TrialExpired {
			kind = "trial_ended"
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": kind})
		return
	}
	nver, err := firewall.Write(s.cfg.State, next, ver)
	if errors.Is(err, firewall.ErrStale) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "kind": "stale"})
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	s.cfg.Firewall.Apply(next, nver)
	s.audit(r, "firewall.confirm", strings.Join(firewall.Changed(cur.Trial.Previous, next.Scopes), ","), nil, map[string]any{"trial_until": cur.Trial.Until, "trial_by": cur.Trial.By})
	writeJSON(w, http.StatusOK, map[string]any{"document": next, "trial": trialView(next, now)})
}

// peersFiles are every node's peers, this node's fresh from memory.
func (s *Server) peersFiles() ([]firewall.PeersFile, error) {
	g := s.cfg.Firewall
	files, err := firewall.ReadPeers(s.cfg.State)
	if err != nil {
		return nil, err
	}
	own := g.PeersFile()
	files = slices.DeleteFunc(files, func(f firewall.PeersFile) bool { return f.Node == own.Node })
	files = append(files, own)
	sort.Slice(files, func(i, j int) bool { return files[i].Node < files[j].Node })
	return files, nil
}

// previewRow is one address in a preview.
type previewRow struct {
	Address     string           `json:"address"`
	Count       int64            `json:"count"`
	Nodes       []string         `json:"nodes"`
	Last        time.Time        `json:"last"`
	Verdict     firewall.Verdict `json:"verdict"`
	Now         firewall.Action  `json:"now"`
	Forwarded   bool             `json:"forwarded,omitempty"`
	WouldChange bool             `json:"would_change,omitempty"`
}

// previewLimit bounds each list of a preview's scope.
const previewLimit = 500

// handlePreviewFirewall is POST /api/firewall/preview: the peers of the
// last day, every node's, judged by proposed rules as they would be
// enforced: per scope, whom they would refuse and allow, with counts.
func (s *Server) handlePreviewFirewall(w http.ResponseWriter, r *http.Request) {
	if s.firewallOff(w) {
		return
	}
	var req firewallBody
	if !decode(w, r, &req) {
		return
	}
	doc := &firewall.Document{Scopes: req.Scopes}
	if err := doc.Normalize(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	only := map[string]bool{}
	for _, name := range req.Only {
		if err := firewall.ValidScope(name); err != nil {
			writeError(w, http.StatusBadRequest, "only: "+err.Error())
			return
		}
		only[name] = true
	}
	g := s.cfg.Firewall
	g.ResolveNames(r.Context(), doc)
	proposed := firewall.Enforced(firewall.CompileScopes(doc.Scopes, g.Sets()))
	current := g.Scopes()
	files, err := s.peersFiles()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "the peers cannot be read: "+err.Error())
		return
	}
	now := time.Now()
	merged := firewall.MergePeers(files, "", firewall.PeersWindow, now)
	type scopeOut struct {
		Mode            firewall.Mode `json:"mode"`
		Refused         []previewRow  `json:"refused"`
		Allowed         []previewRow  `json:"allowed"`
		RefusedCount    int           `json:"refused_count"`
		AllowedCount    int           `json:"allowed_count"`
		RefusedRequests int64         `json:"refused_requests"`
		AllowedRequests int64         `json:"allowed_requests"`
		// From is "events" for a Vector input: its rows are the hosts
		// recorded on its events, not peers the engine saw, and Note says
		// what that means.
		From string `json:"from,omitempty"`
		Note string `json:"note,omitempty"`
	}
	// Vector's listeners record no peers: their rows are the addresses
	// recorded as the host of each input's events of the last day.
	var vectorErr string
	fromEvents := map[string]bool{}
	if vscopes := s.vectorScopesOf(doc.Scopes); len(vscopes) > 0 {
		rows, err := s.vectorPreviewRows(r.Context(), vscopes)
		if err != nil {
			vectorErr = "the events of Vector's inputs cannot be read: " + err.Error()
		}
		for _, scope := range vscopes {
			merged[scope] = rows[scope]
			fromEvents[scope] = true
		}
	}
	out := map[string]*scopeOut{}
	for scope, peers := range merged {
		if len(only) > 0 && !only[scope] {
			continue
		}
		so := &scopeOut{Mode: doc.Scopes[scope].ModeOf(), Refused: []previewRow{}, Allowed: []previewRow{}}
		if fromEvents[scope] {
			so.From = "events"
			so.Note = "as recorded on the events of the last day: a syslog header's hostname or host_from dns stands in place of the sender's address, and those events are not here"
		}
		out[scope] = so
		for _, p := range peers {
			a := firewall.AddrOf(p.Address)
			v := firewall.Evaluate(proposed, scope, a)
			nowAct := firewall.Evaluate(current, scope, a).Action
			row := previewRow{Address: p.Address, Count: p.Count, Nodes: p.Nodes, Last: p.Last, Verdict: v, Now: nowAct, Forwarded: p.Forwarded}
			if v.Action == firewall.Refuse {
				row.WouldChange = nowAct != firewall.Refuse
				so.RefusedCount++
				so.RefusedRequests += p.Count
				if len(so.Refused) < previewLimit {
					so.Refused = append(so.Refused, row)
				}
				continue
			}
			row.WouldChange = nowAct == firewall.Refuse
			so.AllowedCount++
			so.AllowedRequests += p.Count
			if len(so.Allowed) < previewLimit {
				so.Allowed = append(so.Allowed, row)
			}
		}
	}
	nodes := make([]map[string]any, 0, len(files))
	for _, f := range files {
		nodes = append(nodes, map[string]any{"node": f.Node, "written": f.Written})
	}
	resp := map[string]any{"scopes": out, "nodes": nodes, "window_h": int(firewall.PeersWindow.Hours())}
	if vectorErr != "" {
		resp["vector_error"] = vectorErr
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleCheckFirewall is POST /api/firewall/check: the verdict on an
// address for a scope, and the entry that decided it.
func (s *Server) handleCheckFirewall(w http.ResponseWriter, r *http.Request) {
	if s.firewallOff(w) {
		return
	}
	var req struct {
		Address string `json:"address"`
		Scope   string `json:"scope"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Scope == "" {
		req.Scope = firewall.ScopeUI
	}
	if err := firewall.ValidScope(req.Scope); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a, err := netip.ParseAddr(strings.TrimSpace(req.Address))
	if err != nil || a.Zone() != "" {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not an address", req.Address))
		return
	}
	a = a.Unmap()
	g := s.cfg.Firewall
	scopes := g.Scopes()
	_, atAccept := firewall.RefuseAtAccept(scopes, req.Scope, a)
	if req.Scope == firewall.ScopeUI || req.Scope == firewall.ScopeAgents {
		_, atAccept = firewall.RefuseAtAccept(scopes, "", a)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"address":          a.String(),
		"scope":            req.Scope,
		"verdict":          firewall.Evaluate(scopes, req.Scope, a),
		"if_enforced":      firewall.Evaluate(firewall.Enforced(scopes), req.Scope, a),
		"closed_at_accept": atAccept && !g.TrustedProxy(a),
		"trusted_proxy":    g.TrustedProxy(a),
		"node":             g.Node(),
	})
}

// handleFirewallPeers is GET /api/firewall/peers?scope=: the addresses
// every node saw in the last day.
func (s *Server) handleFirewallPeers(w http.ResponseWriter, r *http.Request) {
	if s.firewallOff(w) {
		return
	}
	scope := r.URL.Query().Get("scope")
	if scope != "" {
		if err := firewall.ValidScope(scope); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	files, err := s.peersFiles()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "the peers cannot be read: "+err.Error())
		return
	}
	nodes := make([]map[string]any, 0, len(files))
	for _, f := range files {
		n := map[string]any{"node": f.Node, "written": f.Written}
		if f.Status != nil {
			n["status"] = f.Status
		}
		nodes = append(nodes, n)
	}
	writeJSON(w, http.StatusOK, map[string]any{"scopes": firewall.MergePeers(files, scope, firewall.PeersWindow, time.Now()), "nodes": nodes, "window_h": int(firewall.PeersWindow.Hours())})
}

// restoreFirewall is the configuration restore's way to write
// firewall.json from the Configuration page: the same self-check and
// trial as a change (a restore that tightens ui or all runs as one).
func (s *Server) restoreFirewall(r *http.Request) func(data []byte) error {
	if s.cfg.Firewall == nil || s.cfg.State == nil {
		return nil
	}
	return func(data []byte) error {
		doc, err := firewall.Parse(data)
		if err != nil {
			return err
		}
		p, _ := principalFrom(r.Context())
		before, next, _, err := s.saveFirewall(r, firewall.Change{Version: -1, Scopes: doc.Scopes, By: p.User.Name})
		if err != nil {
			return err
		}
		details := map[string]any{"changes": scopeChanges(before.Scopes, next.Scopes), "version": next.Version, "via_restore": true}
		if next.Trial != nil {
			details["trial_until"] = next.Trial.Until
		}
		// The restore's own commit records the change; this line says what
		// happened to the rules, as a change from the page would.
		s.cfg.Audit.Log(auth.AuditEvent{Event: "firewall.update", Actor: p.User.Name, Via: actorOf(r).via, IP: actorOf(r).ip, Target: strings.Join(firewall.Changed(before.Scopes, next.Scopes), ","), OK: true, Details: details, RequestID: RequestID(r.Context())})
		return nil
	}
}
