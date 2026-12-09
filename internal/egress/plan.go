// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import "net/url"

// Plan is the setting as a program that reads a proxy configuration of
// its own applies it: ClickHouse, whose cold tier writes to a bucket
// itself (#405, the installer's config.d/egress.xml). It names proxies
// by URL without credentials and lists no_proxy entries in the forms
// such a program matches.
type Plan struct {
	// HTTPS and HTTP are the proxies for https and http URLs, "" for
	// direct.
	HTTPS string
	HTTP  string
	// NoProxy are the hosts that go direct: names, ".suffix" for the
	// names under one, addresses and CIDRs, as the setting or NO_PROXY
	// had them. An entry limited to a port is left out (it then goes
	// through the proxy), since the program has no port form.
	NoProxy []string
	// Credentials says the proxy has a user name, which the plan cannot
	// carry: ClickHouse sends no credentials to a proxy.
	Credentials bool
	// Unsupported is a proxy scheme the program cannot use (socks5):
	// its calls then go direct.
	Unsupported string
}

// Proxied says some calls go through a proxy.
func (p Plan) Proxied() bool { return p.HTTPS != "" || p.HTTP != "" }

// PlanFor is the plan for s, the environment mode reading getenv (the
// engine's environment as engine.env sets it, since ClickHouse's own
// unit does not load that file).
func PlanFor(s Settings, getenv func(string) string) Plan {
	var p Plan
	get := func(names ...string) string {
		for _, n := range names {
			if v := getenv(n); v != "" {
				return v
			}
		}
		return ""
	}
	clean := func(u *url.URL) string {
		if u == nil {
			return ""
		}
		if u.User != nil {
			p.Credentials = true
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			p.Unsupported = u.Scheme
			return ""
		}
		return redactURL(u)
	}
	var npList []string
	switch s.Proxy.Mode {
	case ModeOff:
		return Plan{}
	case ModeManual:
		if s.Proxy.URL == "" {
			return Plan{}
		}
		u, err := ParseProxyURL(s.Proxy.URL)
		if err != nil {
			return Plan{}
		}
		p.Credentials = s.Proxy.Username != ""
		p.HTTPS = clean(u)
		p.HTTP = p.HTTPS
		npList = s.Proxy.NoProxy
	default:
		if raw := get("HTTPS_PROXY", "https_proxy"); raw != "" {
			if u, err := parseEnvProxy(raw); err == nil {
				p.HTTPS = clean(u)
			}
		}
		if raw := get("HTTP_PROXY", "http_proxy"); raw != "" {
			if u, err := parseEnvProxy(raw); err == nil {
				p.HTTP = clean(u)
			}
		}
		if v := get("NO_PROXY", "no_proxy"); v != "" {
			npList = []string{v}
		}
	}
	np, _, _ := parseNoProxy(npList, false) // cannot fail: lenient
	if np.all {
		return Plan{}
	}
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			p.NoProxy = append(p.NoProxy, s)
		}
	}
	for _, e := range np.entries {
		if e.port != "" {
			continue
		}
		switch {
		case e.prefix.IsValid():
			add(e.prefix.String())
		case e.addr.IsValid():
			add(e.addr.String())
		case e.suffix:
			add("." + e.name)
		default:
			// A name covers the names under it, as no_proxy reads it.
			add(e.name)
			add("." + e.name)
		}
	}
	return p
}
