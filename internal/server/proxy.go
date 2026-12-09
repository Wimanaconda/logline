// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/Wimanaconda/logline/internal/sso"
)

// forwarded is what a trusted proxy said about the request: the scheme
// and host the browser used, and the proxy's own address.
type forwarded struct {
	proto, host, proxy string
}

type forwardedKey struct{}

// fromProxy resolves the client behind a trusted reverse proxy. When the
// request's peer is one of the trusted proxies (Settings, Authentication),
// the client's address becomes the rightmost X-Forwarded-For entry that
// is not itself a trusted proxy (X-Real-IP when there is no
// X-Forwarded-For), so lockouts, sessions and the audit log see the
// client rather than the proxy; and X-Forwarded-Proto and
// X-Forwarded-Host say how browsers reached the engine, for the OIDC
// redirect URL and the Secure flag on cookies. From any other peer the
// headers are ignored, since anyone can send them.
func (s *Server) fromProxy(r *http.Request) *http.Request {
	if s.cfg.SSO == nil {
		return r
	}
	nets := s.cfg.SSO.TrustedNets()
	if len(nets) == 0 {
		return r
	}
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if !sso.Trusted(nets, peer) {
		return r
	}
	client := ""
	if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
		var hops []string
		for _, v := range xff {
			for _, h := range strings.Split(v, ",") {
				if h = strings.TrimSpace(h); h != "" {
					hops = append(hops, h)
				}
			}
		}
		// Walk from the proxy nearest us outward; the first hop that is
		// not a trusted proxy is the client (a proxy appends the address
		// it saw, so anything left of it came from the client itself).
		for i := len(hops) - 1; i >= 0; i-- {
			h := stripPort(hops[i])
			if net.ParseIP(h) == nil {
				break
			}
			client = h
			if !sso.Trusted(nets, h) {
				break
			}
		}
	} else if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" {
		if h := stripPort(v); net.ParseIP(h) != nil {
			client = h
		}
	}
	f := forwarded{proxy: peer}
	if p := strings.ToLower(strings.TrimSpace(firstValue(r.Header.Get("X-Forwarded-Proto")))); p == "http" || p == "https" {
		f.proto = p
	}
	if h := strings.TrimSpace(firstValue(r.Header.Get("X-Forwarded-Host"))); h != "" && !strings.ContainsAny(h, "/ \\") {
		f.host = h
	}
	r2 := r.WithContext(context.WithValue(r.Context(), forwardedKey{}, f))
	if client != "" {
		r2.RemoteAddr = net.JoinHostPort(client, "0")
	}
	return r2
}

// firstValue is the first of a comma-separated header value: a chain of
// proxies may append to X-Forwarded-Proto and X-Forwarded-Host too, and
// the first entry is the one the browser saw.
func firstValue(v string) string {
	v, _, _ = strings.Cut(v, ",")
	return v
}

// stripPort drops a :port from an address that has one (an IPv6 address
// in brackets, or a bare IPv4 with a port), leaving a plain address.
func stripPort(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return strings.Trim(h, "[]")
}

// forwardedFrom is what the trusted proxy said, or the zero value.
func forwardedFrom(r *http.Request) forwarded {
	f, _ := r.Context().Value(forwardedKey{}).(forwarded)
	return f
}

// secure reports whether the request reached the engine over TLS: its
// own, the --secure-cookies flag, or a trusted proxy saying so.
func (s *Server) secure(r *http.Request) bool {
	return s.cfg.SecureCookies || r.TLS != nil || forwardedFrom(r).proto == "https"
}
