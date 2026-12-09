// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

// The machine's proxy as a service sees it (the proxy mode "system",
// D-PX-18): WinHTTP's machine setting on Windows (sysproxy_windows.go),
// the system configuration's on macOS (scutil --proxy,
// sysproxy_darwin.go), and on Linux the service's environment, else
// /etc/environment (sysproxy_other.go). The parsing is here, so the
// tests read every system's answers on any system.

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// SystemProxy is the machine's proxy for https as the agent read it.
type SystemProxy struct {
	// Source names where it was read: WinHTTP, scutil, /etc/environment,
	// the service's environment.
	Source string
	// HTTPS is the proxy for https, a URL or host:port; empty is direct.
	HTTPS string
	// Bypass are the hosts, suffixes, globs, addresses and networks that
	// go direct.
	Bypass []string
	// Local sends simple host names (no dot) direct: WinHTTP's <local>,
	// macOS's "exclude simple host names".
	Local bool
	// Auto, when set, says the system finds its proxy itself, with a PAC
	// file or by auto-detection, which the agent does not do (D-PX-2):
	// "a PAC file (http://wpad/proxy.pac)", "auto-detection".
	Auto string
}

// SystemProxyReader reads the machine's proxy; each system has its own
// (readSystemProxy), and the tests give theirs.
type SystemProxyReader interface {
	ReadSystemProxy() (SystemProxy, error)
}

// SystemProxyFunc is a SystemProxyReader in a function.
type SystemProxyFunc func() (SystemProxy, error)

// ReadSystemProxy calls f.
func (f SystemProxyFunc) ReadSystemProxy() (SystemProxy, error) { return f() }

// The access types of WinHTTP's WINHTTP_PROXY_INFO.
const (
	winhttpDefaultProxy   = 0
	winhttpNoProxy        = 1
	winhttpNamedProxy     = 3
	winhttpAutomaticProxy = 4
)

// parseWinHTTP reads WinHttpGetDefaultProxyConfiguration's answer: its
// access type, its proxy list ("proxy:8080", or per scheme
// "http=p1:80;https=p2:443") and its bypass list ("*.corp;10.*;<local>").
func parseWinHTTP(access uint32, proxy, bypass string) SystemProxy {
	sp := SystemProxy{Source: "WinHTTP"}
	switch access {
	case winhttpNamedProxy:
	case winhttpAutomaticProxy:
		sp.Auto = "auto-detection"
		return sp
	default: // no proxy, or the default (none set)
		return sp
	}
	var plain string
	for _, e := range splitList(proxy, ";") {
		scheme, rest, ok := strings.Cut(e, "=")
		if !ok {
			if plain == "" {
				plain = e
			}
			continue
		}
		if strings.EqualFold(strings.TrimSpace(scheme), "https") && sp.HTTPS == "" {
			sp.HTTPS = strings.TrimSpace(rest)
		}
	}
	if sp.HTTPS == "" {
		// An entry without a scheme serves every scheme; "http=" alone
		// serves http only, so https goes direct.
		sp.HTTPS = plain
	}
	for _, b := range splitList(bypass, ";") {
		if strings.EqualFold(b, "<local>") {
			sp.Local = true
			continue
		}
		sp.Bypass = append(sp.Bypass, b)
	}
	return sp
}

// splitList splits a list on sep and on white space, dropping empty
// entries.
func splitList(s, sep string) []string {
	var out []string
	for _, f := range strings.Fields(strings.ReplaceAll(s, sep, " ")) {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// parseScutil reads `scutil --proxy`: a dictionary of "Key : value"
// lines, with arrays ("ExceptionsList : <array> {", "0 : *.local", "}").
func parseScutil(out string) SystemProxy {
	sp := SystemProxy{Source: "scutil"}
	vals := map[string]string{}
	var exceptions []string
	// Depth 1 is the dictionary's own keys; ExceptionsList's entries are
	// at depth 2, and nested dictionaries (per-interface settings) are
	// not read.
	depth, inExceptions := 0, false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "}" {
			depth--
			if depth <= 1 {
				inExceptions = false
			}
			continue
		}
		k, v, ok := strings.Cut(line, " : ")
		if !ok {
			if strings.HasSuffix(line, "{") {
				depth++
			}
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if strings.HasSuffix(v, "{") {
			depth++
			inExceptions = depth == 2 && k == "ExceptionsList"
			continue
		}
		switch {
		case depth == 1:
			vals[k] = v
		case depth == 2 && inExceptions:
			exceptions = append(exceptions, v)
		}
	}
	on := func(k string) bool { return vals[k] == "1" }
	hostPort := func(hk, pk string) string {
		h := vals[hk]
		if h == "" {
			return ""
		}
		if p, err := strconv.Atoi(vals[pk]); err == nil && p > 0 {
			return h + ":" + strconv.Itoa(p)
		}
		return h
	}
	switch {
	case on("HTTPSEnable") && vals["HTTPSProxy"] != "":
		sp.HTTPS = hostPort("HTTPSProxy", "HTTPSPort")
	case on("SOCKSEnable") && vals["SOCKSProxy"] != "":
		sp.HTTPS = "socks5://" + hostPort("SOCKSProxy", "SOCKSPort")
	}
	switch {
	case on("ProxyAutoConfigEnable"):
		sp.Auto = "a PAC file"
		if u := vals["ProxyAutoConfigURLString"]; u != "" {
			sp.Auto += " (" + u + ")"
		}
	case on("ProxyAutoDiscoveryEnable"):
		sp.Auto = "auto-detection"
	}
	sp.Bypass = exceptions
	sp.Local = on("ExcludeSimpleHostnames")
	return sp
}

// parseEnvironmentFile reads /etc/environment: KEY=value lines, the
// value maybe quoted, with comments and an "export " the file does not
// need but sometimes has.
func parseEnvironmentFile(text string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// envProxy reads the proxy variables as Go and curl do for an https
// URL: HTTPS_PROXY (or https_proxy) and NO_PROXY (or no_proxy).
func envProxy(get func(string) string, source string) SystemProxy {
	first := func(names ...string) string {
		for _, n := range names {
			if v := strings.TrimSpace(get(n)); v != "" {
				return v
			}
		}
		return ""
	}
	sp := SystemProxy{Source: source, HTTPS: first("HTTPS_PROXY", "https_proxy")}
	sp.Bypass = splitList(first("NO_PROXY", "no_proxy"), ",")
	return sp
}

// linuxSystemProxy is the service's environment's proxy, else the one in
// file (/etc/environment).
func linuxSystemProxy(getenv func(string) string, file string) (SystemProxy, error) {
	if sp := envProxy(getenv, "the service's environment"); sp.HTTPS != "" {
		return sp, nil
	}
	b, err := os.ReadFile(file) // #nosec G304 -- /etc/environment, or a test's stand-in
	if errors.Is(err, fs.ErrNotExist) {
		return SystemProxy{Source: file}, nil
	}
	if err != nil {
		return SystemProxy{Source: file}, err
	}
	vars := parseEnvironmentFile(string(b))
	return envProxy(func(k string) string { return vars[k] }, file), nil
}
