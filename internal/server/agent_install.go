// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// The one-line install (docs/AGENT.md, "Enrollment keys"; D278-6): a key
// made on the Agents page comes with a command that downloads the
// package for the host's platform from the engine, with the key as its
// credential, and runs its install script. The key is checked, not used
// up: only enrolling counts.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/deploy"
)

// platformAlias reads what `uname -s` and `uname -m` print as the
// engine's platform names.
func platformAlias(goos, arch string) (string, string) {
	switch strings.ToLower(goos) {
	case "linux":
		goos = "linux"
	case "darwin", "macos":
		goos = "darwin"
	case "windows":
		goos = "windows"
	}
	switch strings.ToLower(arch) {
	case "x86_64", "x64", "amd64":
		arch = "amd64"
	case "aarch64", "arm64":
		arch = "arm64"
	}
	return goos, arch
}

// enrollLimited counts a try against an address's ten a minute, for the
// endpoints a key opens: enrolling and the one-line install's package.
func (s *Server) enrollLimited(r *http.Request) bool {
	st := s.agents()
	ip := clientIP(r)
	now := time.Now()
	st.mu.Lock()
	defer st.mu.Unlock()
	recent := st.enrolls[ip][:0]
	for _, t := range st.enrolls[ip] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	st.enrolls[ip] = append(recent, now)
	if len(st.enrolls) > 10000 {
		st.enrolls = map[string][]time.Time{}
	}
	return len(recent) >= 10
}

// installKey checks the enrollment key a one-line install's request
// carries (Authorization: Bearer lle_...), under the limit of ten tries a
// minute from an address, and answers its value and record; false when
// it answered the request itself.
func (s *Server) installKey(w http.ResponseWriter, r *http.Request) (string, deploy.Key, bool) {
	if s.cfg.Deploy == nil {
		agentError(w, http.StatusNotFound, "", "this engine has no deployment server")
		return "", deploy.Key{}, false
	}
	if s.enrollLimited(r) {
		agentError(w, http.StatusTooManyRequests, "busy", "too many tries from this address; wait a minute")
		return "", deploy.Key{}, false
	}
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	value = strings.TrimSpace(value)
	if !ok || !strings.HasPrefix(value, "lle_") {
		agentError(w, http.StatusUnauthorized, "invalid", "the package needs an enrollment key: Authorization: Bearer lle_...")
		return "", deploy.Key{}, false
	}
	k, err := s.cfg.Deploy.CheckKey(value)
	if err != nil {
		if errors.Is(err, deploy.ErrBadKey) {
			s.auditAs(actor{user: "key", via: "agent", ip: clientIP(r), reqID: RequestID(r.Context())}, "agent.download", "", err, map[string]any{"one_line": true})
			agentError(w, http.StatusForbidden, "invalid", err.Error())
			return "", deploy.Key{}, false
		}
		agentError(w, http.StatusServiceUnavailable, "busy", "the keys cannot be read now")
		return "", deploy.Key{}, false
	}
	return value, k, true
}

// handleAgentPackage answers a package for a platform to an enrollment
// key (GET /api/agent/v1/package/{os}/{arch}, Authorization: Bearer
// lle_...): the agent, agent.json with this engine's addresses, its CA
// and that key, and the install script.
func (s *Server) handleAgentPackage(w http.ResponseWriter, r *http.Request) {
	value, k, ok := s.installKey(w, r)
	if !ok {
		return
	}
	goos, arch := platformAlias(r.PathValue("os"), r.PathValue("arch"))
	b, ok := s.cfg.AgentBuilds.Find(goos, arch)
	if !ok {
		agentError(w, http.StatusNotFound, "invalid", fmt.Sprintf("this engine has no agent build for %s/%s", goos, arch))
		return
	}
	if err := s.cfg.AgentBuilds.Verify(b); err != nil {
		s.cfg.Logger.Error("agent build does not check", "os", b.OS, "arch", b.Arch, "err", err.Error())
		agentError(w, http.StatusServiceUnavailable, "busy", "the build does not match its manifest")
		return
	}
	servers, err := cleanServers(s.agentDownloadServers(r))
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "busy", "no engine address for agent.json: "+err.Error())
		return
	}
	ca, public := s.agentTrust()
	file, err := json.MarshalIndent(agentFile{Servers: servers, CA: ca, PublicTLS: public, EnrollKey: value, Tags: k.Tags}, "", "  ")
	if err != nil { // cannot happen: strings only
		agentError(w, http.StatusInternalServerError, "", err.Error())
		return
	}
	prog, err := s.cfg.AgentBuilds.Open(b)
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "busy", err.Error())
		return
	}
	defer prog.Close() // best effort: read to the end below
	s.auditAs(actor{user: "key:" + k.Name, via: "agent", ip: clientIP(r), reqID: RequestID(r.Context())}, "agent.download", k.Name, nil,
		map[string]any{"os": b.OS, "arch": b.Arch, "version": b.Version, "servers": servers, "one_line": true})
	ctype := "application/gzip"
	if b.OS == "windows" {
		ctype = "application/zip"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+agentbuilds.PackageName(b)+`"`)
	w.Header().Set("Cache-Control", "no-store")
	if err := agentbuilds.WritePackage(w, b, prog, append(file, '\n'), servers[0]); err != nil {
		s.cfg.Logger.Error("agent package cut short", "os", b.OS, "arch", b.Arch, "key", k.Name, "err", err.Error())
	}
}

// installCommand is the one-line install for Linux and macOS hosts with a
// key's value: curl fetches the package for the host's platform and its
// install script runs. When the engine's certificate is its own, curl
// pins the certificate's public key (-k skips the CA check the pin takes
// the place of); a public certificate needs neither.
func (s *Server) installCommand(r *http.Request, value string) string {
	servers := s.agentDownloadServers(r)
	if len(servers) == 0 || s.cfg.AgentBuilds.Source() == "" && len(s.cfg.AgentBuilds.List()) == 0 {
		return ""
	}
	base := strings.TrimRight(servers[0], "/")
	tls := ""
	if _, public := s.agentTrust(); !public && s.cfg.AgentPin != nil {
		pin := s.cfg.AgentPin()
		if pin == "" {
			return ""
		}
		tls = "-k --pinnedpubkey '" + pin + "' "
	}
	return "curl -fsSL " + tls + "-H 'Authorization: Bearer " + value + "' \"" + base + agent.PathPrefix + "/package/$(uname -s)/$(uname -m)\" | tar xz && sudo sh ./logline-agent-*/install.sh"
}

// installViaProxy is the Linux and macOS one-line install through a
// proxy: curl goes through it (-x) and install.sh writes it into
// agent.json (--proxy; sudo drops the shell's proxy variables), at
// agentbuilds.ProxyPlaceholder, where the Agents page puts the URL
// quoted for the shell. "" when there is no line.
func installViaProxy(line string) string {
	rest, ok := strings.CutPrefix(line, "curl -fsSL ")
	if !ok {
		return ""
	}
	return "curl -fsSL -x " + agentbuilds.ProxyPlaceholder + " " + rest + " --proxy " + agentbuilds.ProxyPlaceholder
}

// installCommandWindowsViaProxy is the Windows one-line install through
// an HTTP proxy, with agentbuilds.ProxyPlaceholder for its URL; "" as
// installCommandWindows.
func (s *Server) installCommandWindowsViaProxy(r *http.Request, value string) string {
	wi, _, err := s.windowsInstall(r, value)
	if err != nil {
		return ""
	}
	line, err := wi.CommandViaProxy()
	if err != nil {
		return ""
	}
	return line
}

// windowsInstall is what the Windows one-line install and its script are
// made with for a key's value and the address the request came to: the
// first engine address, the pin (none for a public certificate), and the
// Windows build. An error says why there is none.
func (s *Server) windowsInstall(r *http.Request, value string) (agentbuilds.WindowsInstall, agentbuilds.Build, error) {
	b, ok := s.cfg.AgentBuilds.Find("windows", "amd64")
	if !ok {
		return agentbuilds.WindowsInstall{}, b, errors.New("this engine has no agent build for windows/amd64")
	}
	servers, err := cleanServers(s.agentDownloadServers(r))
	if err != nil {
		return agentbuilds.WindowsInstall{}, b, fmt.Errorf("no engine address: %w", err)
	}
	pin := ""
	if _, public := s.agentTrust(); !public {
		if s.cfg.AgentPin != nil {
			pin = s.cfg.AgentPin()
		}
		if pin == "" {
			return agentbuilds.WindowsInstall{}, b, errors.New("the engine's certificate cannot be pinned")
		}
	}
	return agentbuilds.WindowsInstall{Engine: servers[0], Key: value, Pin: pin, Version: b.Version, SHA256: b.SHA256,
		ScriptPath: agent.PathPrefix + "/install.ps1", PackagePath: agent.PathPrefix + "/package/windows/amd64"}, b, nil
}

// installCommandWindows is the one-line install for Windows hosts with a
// key's value, for an elevated PowerShell; "" when the engine has no
// Windows build or its certificate cannot be pinned.
func (s *Server) installCommandWindows(r *http.Request, value string) string {
	wi, _, err := s.windowsInstall(r, value)
	if err != nil {
		return ""
	}
	line, err := wi.Command()
	if err != nil {
		s.cfg.Logger.Warn("no Windows one-line install", "err", err.Error())
		return ""
	}
	return line
}

// handleAgentInstallScript answers the Windows one-line install's script
// to an enrollment key (GET /api/agent/v1/install.ps1, Authorization:
// Bearer lle_...): it holds the key, this engine's address and pin, and
// the Windows build's version and SHA-256. Like the package, it does not
// use the key up.
func (s *Server) handleAgentInstallScript(w http.ResponseWriter, r *http.Request) {
	value, _, ok := s.installKey(w, r)
	if !ok {
		return
	}
	wi, b, err := s.windowsInstall(r, value)
	if err != nil {
		agentError(w, http.StatusNotFound, "invalid", err.Error())
		return
	}
	if err := s.cfg.AgentBuilds.Verify(b); err != nil {
		s.cfg.Logger.Error("agent build does not check", "os", b.OS, "arch", b.Arch, "err", err.Error())
		agentError(w, http.StatusServiceUnavailable, "busy", "the build does not match its manifest")
		return
	}
	script, err := wi.Script()
	if err != nil {
		agentError(w, http.StatusServiceUnavailable, "busy", "no install script: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, script) // #nosec G705 -- a PowerShell script served as text/plain with nosniff, never HTML; best effort: a client gone away
}
