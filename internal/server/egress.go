// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/support"
	"github.com/Wimanaconda/logline/internal/vuln"
)

// The Outbound and proxy page (docs/OUTBOUND.md): the setting, the
// test, and the destinations the configuration names.

func (s *Server) registerEgressRoutes() {
	settings := needs(auth.CapSettingsWrite)
	s.mux.HandleFunc("GET /api/egress", s.require(settings, s.handleEgress))
	s.mux.HandleFunc("PUT /api/egress", s.require(settings, s.handlePutEgress))
	s.mux.HandleFunc("POST /api/egress/test", s.require(settings, s.handleEgressTest))
	s.mux.HandleFunc("GET /api/egress/destinations", s.require(settings, s.handleEgressDestinations))
	// Applying it to ClickHouse restarts ClickHouse: services.control.
	s.mux.HandleFunc("POST /api/egress/clickhouse", s.require(needs(auth.CapServicesControl), s.handleEgressClickHouse))
}

// egressManager is the process's manager, or a test's.
func (s *Server) egressManager() *egress.Manager {
	if s.cfg.EgressManager != nil {
		return s.cfg.EgressManager
	}
	return egress.Default
}

func (s *Server) egressOn(w http.ResponseWriter) bool {
	if s.cfg.Egress == nil {
		writeError(w, http.StatusNotFound, "no state store: the outbound setting is not available")
		return false
	}
	return true
}

// egressEnv is the engine's own proxy variables, credentials removed,
// for the environment mode's explanation.
func egressEnv() map[string]string {
	out := map[string]string{}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		if v := os.Getenv(k); v != "" {
			out[k] = egress.Redact(v)
		}
	}
	return out
}

func (s *Server) egressAnswer(set egress.Settings, version string) map[string]any {
	m := s.egressManager()
	out := map[string]any{"egress": egress.ViewOf(set, version, time.Now()), "modes": egress.Modes, "allow_modes": egress.AllowModes, "environment": egressEnv(), "blocked": m.Blocks(),
		"private_modes": egress.PrivateModes, "policy_blocked": m.PolicyBlocks()}
	if err := m.LoadError(); err != nil {
		out["load_error"] = egress.Redact(err.Error())
	}
	// ClickHouse's own calls (the cold tier's bucket) on this node: shown
	// when they apply, when files were written before, or when ClickHouse
	// cannot follow part of the setting.
	if st := install.ClickHouseEgressState(s.paths(), set, os.Getenv); st.Applies || !st.Current || len(st.Notes) > 0 && len(st.Endpoints) > 0 || st.Error != "" {
		out["clickhouse"] = st
	}
	return out
}

// handleEgressClickHouse applies the setting to ClickHouse on this
// node through the root helper, which renders the files from the
// engine's copy of the setting and restarts ClickHouse when they
// changed.
func (s *Server) handleEgressClickHouse(w http.ResponseWriter, r *http.Request) {
	if !s.egressOn(w) {
		return
	}
	// The copy root reads is written at each read of the setting
	// (egress.CacheFile): read it now so the apply uses what this page
	// shows.
	set, _, err := s.cfg.Egress.Load()
	if err != nil && !errors.Is(err, egress.ErrPassword) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.egressManager().Refresh()
	ctx, cancel := context.WithTimeout(r.Context(), install.ClickHouseEgressTimeout+10*time.Second)
	defer cancel()
	msg, err := s.helper().ApplyClickHouseEgress(ctx)
	s.audit(r, "egress.clickhouse_apply", "", err, map[string]any{"result": msg})
	if errors.Is(err, install.ErrNoHelper) {
		writeError(w, http.StatusServiceUnavailable, "the root helper is not running here; on the host run: sudo logline egress clickhouse apply")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": msg, "clickhouse": install.ClickHouseEgressState(s.paths(), set, os.Getenv)})
}

func (s *Server) handleEgress(w http.ResponseWriter, r *http.Request) {
	if !s.egressOn(w) {
		return
	}
	set, v, err := s.cfg.Egress.Load()
	if err != nil && !errors.Is(err, egress.ErrPassword) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.egressAnswer(set, v))
}

// egressPut is the PUT body: the whole setting with the version read.
// Password omitted keeps the stored one; "" clears it.
type egressPut struct {
	Mode     string   `json:"mode"`
	URL      string   `json:"url"`
	Username string   `json:"username"`
	Password *string  `json:"password"`
	NoProxy  []string `json:"no_proxy"`
	CABundle string   `json:"ca_bundle"`
	Version  *string  `json:"version"`
	// Allow omitted keeps the stored allow-list; its empty mode keeps
	// the stored one, or starts a first list in monitor.
	Allow *egress.Allow `json:"allow"`
	// ConfirmBlocked names the configured destinations an enforced list
	// blocks, exactly as the 409 would_block answer lists them (D-PX-14).
	ConfirmBlocked []string `json:"confirm_blocked"`
	// Policy omitted keeps the stored address policy (#416).
	Policy *egress.Policy `json:"policy"`
}

// wouldBlock is one host an enforced allow-list would block among the
// destinations the configuration names.
type wouldBlock struct {
	Host     string   `json:"host"`
	Features []string `json:"features"`
}

// wouldBlockOf lists the configured destinations a lists blocks: every
// destination but ClickHouse's own (the engine does not check it), by
// host, with the features that use it.
func (s *Server) wouldBlockOf(a egress.Allow) []wouldBlock {
	m := s.egressManager()
	var out []wouldBlock
	idx := map[string]int{}
	for _, d := range s.egressDestinations() {
		if d.Through != "" || m.Allows(a, d.Host) {
			continue
		}
		host := strings.ToLower(hostOf(d.Host))
		i, ok := idx[host]
		if !ok {
			i = len(out)
			idx[host] = i
			out = append(out, wouldBlock{Host: host})
		}
		f := d.Feature
		if d.Name != "" {
			f += ": " + d.Name
		}
		if !slices.Contains(out[i].Features, f) {
			out[i].Features = append(out[i].Features, f)
		}
	}
	return out
}

// hostOf is the host of host:port, or s.
func hostOf(s string) string {
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

// sameHosts says confirm names exactly the hosts of wb.
func sameHosts(confirm []string, wb []wouldBlock) bool {
	want := map[string]bool{}
	for _, b := range wb {
		want[b.Host] = true
	}
	got := map[string]bool{}
	for _, c := range confirm {
		got[strings.ToLower(strings.TrimSpace(c))] = true
	}
	if len(got) != len(want) {
		return false
	}
	for h := range want {
		if !got[h] {
			return false
		}
	}
	return true
}

// egressTestURL is what a save tests (D-PX-12) and the Test button
// reaches when given no URL: the release manifest the update check asks
// for, on logline.cloud unless the engine is pointed elsewhere.
func (s *Server) egressTestURL() string {
	rs := s.cfg.ReleaseServer
	if rs == "" {
		rs = release.Server()
	}
	return strings.TrimRight(rs, "/") + "/latest"
}

// handlePutEgress saves the setting, then tests the release server
// through it and answers both; a failing test does not undo the save
// (D-PX-12).
func (s *Server) handlePutEgress(w http.ResponseWriter, r *http.Request) {
	if !s.egressOn(w) {
		return
	}
	var req egressPut
	if !decode(w, r, &req) {
		return
	}
	if req.Version == nil {
		writeError(w, http.StatusBadRequest, "the version read (from GET /api/egress) is required")
		return
	}
	before, _, _ := s.cfg.Egress.Load() // best effort: the audit's before; a read failure leaves it empty
	p, _ := principalFrom(r.Context())
	in := egress.Settings{Proxy: egress.Proxy{Mode: req.Mode, URL: req.URL, Username: req.Username, NoProxy: req.NoProxy}, CABundle: req.CABundle}
	var allow *egress.Allow
	if req.Allow != nil {
		// The list as it would be stored, so the check below judges what
		// the save makes.
		a := egress.ResolveAllow(before.Allow, *req.Allow)
		if err := a.Validate(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		allow = &a
		// No silent breakage (D-PX-14): an enforced list that blocks a
		// destination the configuration names is saved only when the
		// request names exactly those hosts.
		if a.Mode == egress.AllowEnforce {
			if wb := s.wouldBlockOf(a); len(wb) > 0 && !sameHosts(req.ConfirmBlocked, wb) {
				hosts := make([]string, 0, len(wb))
				for _, b := range wb {
					hosts = append(hosts, b.Host)
				}
				s.audit(r, "egress.update", "", errors.New("would block configured destinations"), map[string]any{"would_block": hosts})
				writeJSON(w, http.StatusConflict, map[string]any{
					"error":        fmt.Sprintf("enforcing this allow-list blocks %d configured destinations (%s); add them to the list, or send confirm_blocked naming them to save it anyway", len(wb), strings.Join(hosts, ", ")),
					"kind":         "would_block",
					"destinations": wb,
				})
				return
			}
		}
	}
	saved, v, err := s.cfg.Egress.Set(egress.Change{Settings: in, Password: req.Password, Allow: allow, Policy: req.Policy, Version: *req.Version}, p.User.Name)
	details := map[string]any{"before": egress.Public(before), "password_changed": req.Password != nil}
	if len(req.ConfirmBlocked) > 0 {
		details["confirm_blocked"] = req.ConfirmBlocked
	}
	if err == nil {
		details["after"] = egress.Public(saved)
	}
	s.audit(r, "egress.update", "", err, details)
	if errors.Is(err, state.ErrConflict) {
		writeError(w, http.StatusConflict, "the setting changed since it was read; reload the page")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, egress.Redact(err.Error()))
		return
	}
	s.egressManager().Refresh()
	ctx, cancel := context.WithTimeout(r.Context(), egress.TestTimeout+2*time.Second)
	defer cancel()
	res := s.egressManager().TestSettings(ctx, saved, s.egressTestURL())
	out := s.egressAnswer(saved, v)
	out["test"] = res
	writeJSON(w, http.StatusOK, out)
}

// handleEgressTest reaches a URL through the setting in force, step by
// step, sending nothing secret.
func (s *Server) handleEgressTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		req.URL = s.egressTestURL()
	}
	ctx, cancel := context.WithTimeout(r.Context(), egress.TestTimeout+2*time.Second)
	defer cancel()
	res := s.egressManager().Test(ctx, req.URL)
	if u, err := url.Parse(res.URL); err == nil && u.Host != "" {
		var terr error
		if !res.OK {
			terr = errors.New(res.Error)
		}
		s.egressManager().Record(egress.PurposeTest, u, res.Route.Via, res.Status, terr)
	}
	var aerr error
	if !res.OK {
		aerr = errors.New(res.Error)
	}
	s.audit(r, "egress.test", res.URL, aerr, map[string]any{"via": res.Route.Via, "status": res.Status, "issuer": res.Issuer})
	writeJSON(w, http.StatusOK, res)
}

// egressDest is one outbound destination the configuration names.
type egressDest struct {
	Feature string `json:"feature"`
	Name    string `json:"name,omitempty"`
	Purpose string `json:"purpose,omitempty"`
	// URL is the scheme, host and port only: a path can hold a secret.
	URL   string          `json:"url,omitempty"`
	Host  string          `json:"host"`
	Route egress.Route    `json:"route"`
	Last  *egress.Outcome `json:"last,omitempty"`
	// Allowed says the allow-list in force names the host (or it is
	// always direct), its mode aside; Blocked and WouldBlock are the
	// calls to it the list refused, or would have, in the last day.
	Allowed    bool  `json:"allowed"`
	Blocked    int64 `json:"blocked,omitempty"`
	WouldBlock int64 `json:"would_block,omitempty"`
	// Through is "clickhouse" for a call ClickHouse makes itself (the
	// cold tier), which the engine's allow-list does not check.
	Through string `json:"through,omitempty"`
	// Internal says the destination itself is marked as an internal
	// service (a chat or paging destination, a connector's app installed
	// with its internal endpoints acknowledged).
	Internal bool `json:"internal,omitempty"`
	// Policy is the outbound address policy's answer for it (#416):
	// allowed, refused, monitor or unresolved, the rule and why.
	Policy *egress.Verdict `json:"policy,omitempty"`
}

// originOf is a URL's scheme://host[:port], "" when it is not one.
func originOf(raw string) (string, *url.URL) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", nil
	}
	o := &url.URL{Scheme: u.Scheme, Host: u.Host}
	return o.String(), o
}

// handleEgressDestinations lists every outbound destination the
// configuration names, how each would go and its last outcome.
func (s *Server) handleEgressDestinations(w http.ResponseWriter, r *http.Request) {
	m := s.egressManager()
	out := s.egressDestinations()
	var wg sync.WaitGroup
	for i := range out {
		d := &out[i]
		d.Allowed = m.AllowedNow(d.Host)
		b := m.BlocksFor(d.Host)
		d.Blocked, d.WouldBlock = b.Blocked, b.WouldBlock
		if d.Through != "" {
			continue // ClickHouse's own call: the engine's policy does not judge it
		}
		// The address policy's answer, each name looked up at once (each
		// lookup bounded by the policy's own wait).
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := m.Judge(r.Context(), d.Purpose, d.Host, d.Internal)
			d.Policy = &v
		}()
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"destinations": out, "outcomes": m.Outcomes(), "blocked": m.Blocks(), "allow_mode": allowModeOf(m.Settings().Allow),
		"policy_blocked": m.PolicyBlocks(), "private_mode": m.Settings().Policy.PrivateMode()})
}

func allowModeOf(a egress.Allow) string {
	if a.Mode == "" {
		return egress.AllowOff
	}
	return a.Mode
}

// egressDestinations is every outbound destination the configuration
// names, how each would go and its last outcome.
func (s *Server) egressDestinations() []egressDest {
	m := s.egressManager()
	var out []egressDest
	seen := map[string]bool{}
	add := func(feature, name, purpose, raw string) {
		origin, u := originOf(raw)
		if u == nil {
			return
		}
		key := feature + "\x00" + name + "\x00" + origin
		if seen[key] {
			return
		}
		seen[key] = true
		d := egressDest{Feature: feature, Name: name, Purpose: purpose, URL: origin, Host: egress.HostKey(u), Route: m.RouteOf(origin)}
		if o, ok := m.Last(purpose, d.Host); ok {
			d.Last = &o
		} else if o, ok := m.Last(egress.PurposeTest, d.Host); ok {
			d.Last = &o
		}
		out = append(out, d)
	}
	notHTTP := func(feature, name, purpose, host string) {
		if host == "" {
			return
		}
		out = append(out, egressDest{Feature: feature, Name: name, Purpose: purpose, Host: host, Route: egress.Route{Via: "direct", Reason: "not HTTP"}})
	}
	rs := s.cfg.ReleaseServer
	if rs == "" {
		rs = release.Server()
	}
	if s.cfg.UpdateCheck != "off" {
		add("Upgrade", "update check and release fetch", egress.PurposeRelease, rs)
	}
	add("Support", "support cases", egress.PurposeSupport, support.Sender{URL: s.cfg.SupportServer}.Server())
	add("Apps", "the app library", egress.PurposeApps, s.appLibrary())
	if s.cfg.Vulns != nil {
		if set, err := s.cfg.Vulns.Settings(); err == nil && !set.Offline {
			osv := set.OSV
			if osv == "" {
				osv = vuln.DefaultOSV
			}
			add("Vulnerabilities", "OSV", egress.PurposeVulns, osv)
			if set.KEV {
				k := set.KEVURL
				if k == "" {
					k = vuln.DefaultKEV
				}
				add("Vulnerabilities", "KEV", egress.PurposeVulns, k)
			}
			if set.EPSS {
				e := set.EPSSURL
				if e == "" {
					e = vuln.DefaultEPSS
				}
				add("Vulnerabilities", "EPSS", egress.PurposeVulns, e)
			}
		}
	}
	if s.cfg.Intel != nil {
		if feeds, err := s.cfg.Intel.Feeds(); err == nil {
			for _, f := range feeds {
				if f.Enabled && f.URL != "" {
					add("Threat intelligence", f.Name, egress.PurposeIntel, f.URL)
				}
			}
		}
	}
	if s.cfg.Destinations != nil {
		if ds, err := s.cfg.Destinations.List(); err == nil {
			for _, d := range ds {
				if d.Disabled {
					continue
				}
				before := len(out)
				switch {
				case d.Type == destinations.TypePagerDuty:
					add("Chat and paging", d.Name, egress.PurposeDestinations, d.PagerDutyURL())
				case d.Type == destinations.TypeSlack && d.Mode == destinations.SlackBot:
					add("Chat and paging", d.Name, egress.PurposeDestinations, d.SlackAPI())
				default:
					add("Chat and paging", d.Name, egress.PurposeDestinations, d.URL)
				}
				if len(out) > before {
					out[len(out)-1].Internal = d.Internal
				}
			}
		}
	}
	if s.cfg.Saved != nil {
		if all, err := s.cfg.Saved.List(); err == nil {
			for _, sv := range all {
				if sv.Alert == nil {
					continue
				}
				for _, a := range sv.Alert.Actions {
					if a.Type == saved.ActionWebhook && a.URL != "" {
						add("Alert webhooks", sv.Title, egress.PurposeWebhook, a.URL)
					}
				}
			}
		}
	}
	if s.cfg.SSO != nil {
		for _, p := range s.cfg.SSO.Providers() {
			if !p.Enabled {
				continue
			}
			switch p.Kind {
			case sso.KindOIDC:
				add("Single sign-on", p.Name, egress.PurposeSSO, p.Issuer)
				if p.GraphGroups {
					add("Single sign-on", p.Name+" (Microsoft Graph)", egress.PurposeSSO, sso.DefaultGraphURL)
				}
			case sso.KindSAML:
				add("Single sign-on", p.Name, egress.PurposeSSO, p.IdPMetadataURL)
				add("Single sign-on", p.Name+" (artifact resolution)", egress.PurposeSSO, p.IdPArtifactURL)
			case sso.KindLDAP:
				if u, err := url.Parse(p.URL); err == nil {
					notHTTP("Single sign-on", p.Name+" (LDAP)", egress.PurposeLDAP, u.Host)
				}
			}
		}
	}
	if s.cfg.Apps != nil {
		if apps, err := s.cfg.Apps.List(); err == nil {
			for _, a := range apps {
				for _, h := range a.Hosts {
					before := len(out)
					add("Connectors", a.Title, egress.PurposeConnectors, "https://"+h)
					if len(out) > before {
						out[len(out)-1].Internal = a.Source.InternalEndpoints
					}
				}
			}
		}
	}
	if s.cfg.Lookups != nil {
		if ls, err := s.cfg.Lookups.List(); err == nil {
			for _, l := range ls {
				if l.Kind == lookup.KindURL && l.Source != nil {
					add("URL lookups", l.Name, egress.PurposeLookups, l.Source.URL)
				}
			}
		}
	}
	if s.cfg.ACMEDirectory != "" {
		add("ACME", "certificate authority", egress.PurposeACME, s.cfg.ACMEDirectory)
	}
	s.backupDestination(add, notHTTP)
	if s.cfg.Mail != nil {
		if v := s.cfg.Mail.View(); v.Configured {
			notHTTP("Email", "SMTP", egress.PurposeMail, v.Host+":"+strconv.Itoa(v.Port))
		}
	}
	if s.cfg.ConfGit != nil {
		if rs := s.cfg.ConfGit.Remote(); rs.URL != "" {
			notHTTP("Configuration history", "push mirror (SSH)", egress.PurposeConfGit, sshHost(rs.URL))
		}
	}
	// The cold tier's bucket is ClickHouse's call, not the engine's: it
	// follows the setting through ClickHouse's own configuration, and
	// the Test runs from the engine with the same setting.
	if st, err := install.LoadStorage(s.paths()); err == nil {
		for _, t := range st.Tiers {
			// A retired tier still holds parts until they have moved back.
			if t.Kind != install.TierS3 || t.S3 == nil {
				continue
			}
			before := len(out)
			add("Cold tier", "tier "+t.Name+", through ClickHouse", egress.PurposeTest, t.Endpoint())
			if len(out) > before {
				out[len(out)-1].Through = "clickhouse"
			}
		}
	}
	if out == nil {
		out = []egressDest{}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Feature < out[j].Feature })
	return out
}

// sshHost is the host of a git remote: ssh://user@host:port/path or
// user@host:path.
func sshHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	if _, rest, ok := strings.Cut(raw, "@"); ok {
		h, _, _ := strings.Cut(rest, ":")
		return h
	}
	return ""
}

// backupDestination adds the backup target when the engine can read it
// (the file is root's on an installed host; the backup itself runs as
// root and follows the same setting).
func (s *Server) backupDestination(add func(feature, name, purpose, raw string), notHTTP func(feature, name, purpose, host string)) {
	b, err := os.ReadFile(s.paths().BackupTargetFile())
	if err != nil {
		return
	}
	var t struct {
		Type     string `json:"type"`
		Endpoint string `json:"endpoint"`
		Region   string `json:"region"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
	}
	if json.Unmarshal(b, &t) != nil {
		return
	}
	switch t.Type {
	case "", "s3":
		ep := t.Endpoint
		if ep == "" {
			region := t.Region
			if region == "" {
				region = "us-east-1"
			}
			ep = "https://s3." + region + ".amazonaws.com"
		}
		add("Backups", "S3 backup target", egress.PurposeBackup, ep)
	case "sftp":
		port := t.Port
		if port == 0 {
			port = 22
		}
		notHTTP("Backups", "SFTP backup target", egress.PurposeSFTP, t.Host+":"+strconv.Itoa(port))
	}
}
