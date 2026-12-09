// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agent

// How an agent reaches the engine through a proxy (docs/AGENT.md,
// "Through a proxy"): the setting a group sends and agent.json holds, and
// what the agent reports it uses.

import (
	"fmt"
	"net/url"
	"strings"
)

// The proxy modes.
const (
	// ProxyInherit, a group's default, leaves the agent's own setting
	// (agent.json) in force.
	ProxyInherit = "inherit"
	// ProxyEnvironment follows HTTPS_PROXY and NO_PROXY in the agent's
	// service's environment: an agent's default, and what agents did
	// before the setting existed.
	ProxyEnvironment = "environment"
	// ProxySystem is the machine's proxy as a service sees it: WinHTTP's
	// on Windows, the system configuration's on macOS, the service's
	// environment or /etc/environment on Linux.
	ProxySystem = "system"
	// ProxyManual is the setting's URL.
	ProxyManual = "manual"
	// ProxyNone goes direct.
	ProxyNone = "none"
)

// CapProxy is the capability of an agent that takes a group's proxy
// (Settings.Proxy); the engine leaves the setting out of the
// configuration of an agent without it, so an older agent's
// configuration hash stays the engine's.
const CapProxy = "proxy"

// Proxy is how an agent reaches the engine: a group's setting
// (Settings.Proxy), or the agent's own in agent.json.
type Proxy struct {
	Mode string `json:"mode"`
	// URL is the proxy for manual: http://, https:// or socks5://
	// host:port. Only agent.json's may carry a user and password; a
	// group's never does (D-PX-17).
	URL string `json:"url,omitempty"`
}

// ProxySchemes are the schemes a proxy URL may have.
var ProxySchemes = []string{"http", "https", "socks5"}

// Check says what is wrong with a setting. group is true for a group's,
// which may be inherit and never carries credentials; agent.json's may.
func (p Proxy) Check(group bool) error {
	switch p.Mode {
	case ProxyInherit:
		if !group {
			return fmt.Errorf("proxy mode is environment, system, manual or none")
		}
	case ProxyEnvironment, ProxySystem, ProxyNone:
	case ProxyManual:
		if p.URL == "" {
			return fmt.Errorf("a manual proxy needs its URL (http://proxy:8080)")
		}
	default:
		if group {
			return fmt.Errorf("proxy mode is inherit, environment, system, manual or none, not %q", p.Mode)
		}
		return fmt.Errorf("proxy mode is environment, system, manual or none, not %q", p.Mode)
	}
	if p.URL == "" {
		return nil
	}
	if p.Mode != ProxyManual {
		return fmt.Errorf("a proxy URL goes with the manual mode only")
	}
	u, err := ParseProxyURL(p.URL)
	if err != nil {
		return err
	}
	if group && u.User != nil {
		return fmt.Errorf("a group's proxy URL carries no user or password: the engine never sends credentials to agents; set them on the host (logline-agent proxy set, or the installer's --proxy), or have the proxy allow the hosts by address")
	}
	return nil
}

// ParseProxyURL reads a proxy's URL: a scheme of ProxySchemes, a host and
// a port, and nothing after them.
func ParseProxyURL(s string) (*url.URL, error) {
	if len(s) > 2048 || strings.ContainsAny(s, " \t\r\n\x00") {
		return nil, fmt.Errorf("the proxy URL is one line of at most 2048 characters")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("the proxy URL does not read: %s", redactErr(err, s))
	}
	ok := false
	for _, sc := range ProxySchemes {
		ok = ok || u.Scheme == sc
	}
	switch {
	case !ok:
		return nil, fmt.Errorf("the proxy URL starts with http://, https:// or socks5://")
	case u.Hostname() == "":
		return nil, fmt.Errorf("the proxy URL has no host")
	case u.Port() == "":
		return nil, fmt.Errorf("the proxy URL names its port (http://proxy:8080)")
	case (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		return nil, fmt.Errorf("the proxy URL is scheme://host:port, with nothing after the port")
	}
	return u, nil
}

// redactErr is a URL parse error without the URL, which may hold a
// password.
func redactErr(err error, s string) string {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err.Error()
	}
	return strings.ReplaceAll(err.Error(), s, "(the URL)")
}

// Redacted is the URL with its password, if any, shown as xxxxx: what a
// log line or a page may show of it.
func (p Proxy) Redacted() string {
	if p.URL == "" {
		return ""
	}
	u, err := url.Parse(p.URL)
	if err != nil {
		return "(a URL that does not read)"
	}
	return u.Redacted()
}

// String is the setting as a log line shows it, without a password.
func (p Proxy) String() string {
	if p.URL == "" {
		return p.Mode
	}
	return p.Mode + " " + p.Redacted()
}

// ProxyReport is what an agent says about its proxy at each check-in
// (Facts.Proxy). Its URLs carry no credentials.
type ProxyReport struct {
	// Using is the setting in use and where it came from.
	Using ProxyUse `json:"using"`
	// Wanted is the setting the agent should use, when it is not the one
	// in use: a new one it could not reach the engine through, from which
	// it fell back (D-PX-19), with Error saying why.
	Wanted ProxyUse `json:"wanted,omitzero"`
	Error  string   `json:"error,omitempty"`
	// RetryAt is when the agent next tries Wanted, RFC 3339.
	RetryAt string `json:"retry_at,omitempty"`
	// Note is something worth knowing about the setting in use: the
	// system's proxy is a PAC file the agent does not read, say.
	Note string `json:"note,omitempty"`
}

// ProxyUse is one proxy setting as the agent resolves it.
type ProxyUse struct {
	Mode string `json:"mode"`
	// From is "group" or "local" (agent.json, or the default when it
	// says nothing).
	From string `json:"from,omitempty"`
	// Via is the proxy the engine connection goes through, host:port
	// (with socks5:// or https:// in front for those); empty is direct.
	Via string `json:"via,omitempty"`
	// Source names where a system proxy was read: WinHTTP, scutil,
	// /etc/environment, the service's environment.
	Source string `json:"source,omitempty"`
}

// Falling says whether the agent is not using the setting it should.
func (r ProxyReport) Falling() bool { return r.Wanted.Mode != "" }

// Describe is the setting in use in a few words, for a page or a log
// line: "system (WinHTTP), through proxy:8080", "none, direct".
func (u ProxyUse) Describe() string {
	if u.Mode == "" {
		return ""
	}
	s := u.Mode
	if u.Source != "" {
		s += " (" + u.Source + ")"
	}
	if u.Via != "" {
		return s + ", through " + u.Via
	}
	return s + ", direct"
}
