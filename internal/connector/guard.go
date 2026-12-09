// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

// ErrHost is a request to a host the connector does not name (D117-2).
var ErrHost = errors.New("not one of the connector's hosts")

// guard is the transport every request of a connector goes through,
// its token exchanges and redirects included: HTTPS, and only to the
// connector's hosts.
type guard struct {
	hosts []string
	base  http.RoundTripper
	// insecure lets tests use httptest's TLS servers on 127.0.0.1.
	allowLoopback bool
	// internal marks every request as a call to an internal service
	// (egress.Internal): the app was installed with its internal
	// endpoints acknowledged.
	internal bool
}

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, fmt.Errorf("%s: only https", r.URL.Redacted())
	}
	h := strings.ToLower(r.URL.Hostname())
	if !hostAllowed(h, g.hosts) && !(g.allowLoopback && (h == "127.0.0.1" || h == "localhost")) {
		return nil, fmt.Errorf("%s: %w (%s)", h, ErrHost, strings.Join(g.hosts, ", "))
	}
	if g.internal {
		r = r.WithContext(egress.Internal(r.Context()))
	}
	return g.base.RoundTrip(r)
}

// newHTTPClient is a connector's client: the guard, a minute per
// request, at most five redirects (each checked by the guard). The
// outbound address policy (internal/egress) judges every address the
// connector's hosts resolve to.
func newHTTPClient(hosts []string, base http.RoundTripper, allowLoopback, internal bool) *http.Client {
	if base == nil {
		base = egress.TransportWith(egress.PurposeConnectors, egress.Options{MaxIdleConnsPerHost: 2})
	}
	// The guard wraps base, egress's connectors transport unless a test gives another.
	// nosemgrep: logline-http-outside-egress
	return &http.Client{
		Transport: &guard{hosts: hosts, base: base, allowLoopback: allowLoopback, internal: internal},
		Timeout:   time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("more than five redirects")
			}
			// Credentials set on the first request are not carried to
			// another host.
			if !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}
