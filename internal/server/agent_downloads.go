// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/deploy"
)

// agentFile is the agent.json a download carries; the agent reads it as
// agentd.Local (the test checks the two agree).
type agentFile struct {
	Servers   []string `json:"servers"`
	CA        string   `json:"ca,omitempty"`
	PublicTLS bool     `json:"public_tls,omitempty"`
	EnrollKey string   `json:"enroll_key"`
	Tags      []string `json:"tags,omitempty"`
}

// agentTrust is the engine's CA and whether agents trust the system's
// roots too (agentbuilds.Trust); a test engine without TLS has neither.
func (s *Server) agentTrust() (string, bool) {
	if s.cfg.AgentTrust == nil {
		return "", true
	}
	return s.cfg.AgentTrust()
}

// agentDownloadServers are the URLs a download's agents start with: the
// public URL when one is set (the address hosts outside know), else the
// address the page was reached at, then the cluster's other engines.
//
// A loopback address (the page opened on the engine's own host, or
// through a tunnel) is left out when there is another: an agent on
// another host would only be refused there first.
func (s *Server) agentDownloadServers(r *http.Request) []string {
	all := s.agentServers(r)
	if s.cfg.SSO != nil {
		if u := strings.TrimRight(s.cfg.SSO.PublicURL(), "/"); strings.HasPrefix(u, "https://") {
			out := []string{u}
			for _, x := range all {
				if x != u && !strings.HasPrefix(x, "https://"+r.Host) {
					out = append(out, x)
				}
			}
			all = out
		}
	}
	var out []string
	for _, x := range all {
		if !loopbackURL(x) {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return all
	}
	return out
}

func loopbackURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	h := p.Hostname()
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// cleanServers checks the URLs an operator typed: https, a host, no path
// beyond "/", at most sixteen.
func cleanServers(in []string) ([]string, error) {
	var out []string
	for _, raw := range in {
		raw = strings.TrimRight(strings.TrimSpace(raw), "/")
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
			return nil, fmt.Errorf("%q: an engine address is https://host or https://host:port", raw)
		}
		out = append(out, "https://"+u.Host)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one engine address")
	}
	if len(out) > 16 {
		return nil, errors.New("at most sixteen engine addresses")
	}
	return out, nil
}

// handleAgentDownload makes an enrollment key and answers a package for a
// platform: the agent, agent.json with the engine's addresses, its CA and
// the key, an install script and a README (docs/AGENT.md, "Downloading
// an agent"). The key is in the package and nowhere else; the page shows
// its name.
func (s *Server) handleAgentDownload(w http.ResponseWriter, r *http.Request) {
	if !s.deployOn(w) {
		return
	}
	var req struct {
		OS      string   `json:"os"`
		Arch    string   `json:"arch"`
		Servers []string `json:"servers"`
		Tags    []string `json:"tags"`
		Days    int      `json:"days"`
		MaxUses int      `json:"max_uses"`
		Key     string   `json:"key"` // the key's name; made up when empty
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error(), "kind": "invalid"})
		return
	}
	b, ok := s.cfg.AgentBuilds.Find(req.OS, req.Arch)
	if !ok {
		why := "this engine carries no agent builds (a release build does; LOGLINE_AGENT_DIR names a directory of them)"
		if s.cfg.AgentBuilds.Source() != "" {
			why = fmt.Sprintf("there is no agent build for %s/%s in %s", req.OS, req.Arch, s.cfg.AgentBuilds.Source())
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": why, "kind": "not_found"})
		return
	}
	servers := req.Servers
	if len(servers) == 0 {
		servers = s.agentDownloadServers(r)
	}
	servers, err := cleanServers(servers)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	// The build is checked whole before the key is made or a byte sent.
	if err := s.cfg.AgentBuilds.Verify(b); err != nil {
		s.cfg.Logger.Error("agent build does not check", "os", b.OS, "arch", b.Arch, "err", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "the agent build for " + b.OS + "/" + b.Arch + " does not match its manifest; the engine's log has more", "kind": "internal"})
		return
	}
	name := req.Key
	if name == "" {
		name = fmt.Sprintf("download-%s-%s-%s", b.OS, b.Arch, time.Now().UTC().Format("20060102-150405"))
	}
	days := req.Days
	if days == 0 {
		days = int(deploy.KeyLifeDefault / (24 * time.Hour))
	}
	p, _ := principalFrom(r.Context())
	k, value, err := s.cfg.Deploy.CreateKey(name, req.Tags, time.Duration(days)*24*time.Hour, req.MaxUses, p.User.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "kind": "invalid"})
		return
	}
	ca, public := s.agentTrust()
	file, err := json.MarshalIndent(agentFile{Servers: servers, CA: ca, PublicTLS: public, EnrollKey: value, Tags: k.Tags}, "", "  ")
	if err != nil { // cannot happen: strings only
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "kind": "internal"})
		return
	}
	prog, err := s.cfg.AgentBuilds.Open(b)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "kind": "internal"})
		return
	}
	defer prog.Close() // best effort: read to the end below
	s.audit(r, "agent.download", k.Name, nil, map[string]any{"os": b.OS, "arch": b.Arch, "version": b.Version, "servers": servers, "tags": k.Tags, "expires": k.Expires, "max_uses": k.MaxUses})
	ctype := "application/gzip"
	if b.OS == "windows" {
		ctype = "application/zip"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+agentbuilds.PackageName(b)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Logline-Agent-Key", k.Name)
	if err := agentbuilds.WritePackage(w, b, prog, append(file, '\n'), servers[0]); err != nil {
		// The status is sent; the archive ends short, which the browser
		// and tar both report.
		s.cfg.Logger.Error("agent download cut short", "os", b.OS, "arch", b.Arch, "key", k.Name, "err", err.Error())
	}
}
