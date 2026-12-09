// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/lookup"
)

// FetchTimeout bounds one request.
const FetchTimeout = 2 * time.Minute

// UserAgent is what the feeds' requests say they are.
const UserAgent = "Logline threat intelligence feed fetch"

// fetcher requests one feed's URLs with its authentication.
type fetcher struct {
	client *http.Client
	auth   Auth
	secret string
}

func (m *Manager) fetcherFor(f Feed) (*fetcher, error) {
	secret := ""
	if f.Auth.Secret != "" {
		s, err := m.Key.Open(secretPurpse, f.Auth.Secret)
		if err != nil {
			return nil, fmt.Errorf("the feed's secret cannot be read: %w", err)
		}
		secret = s
	}
	return &fetcher{client: m.client(), auth: f.Auth, secret: secret}, nil
}

// client is the HTTP client feeds are fetched with: never to this
// host's loopback, link-local, multicast or unspecified addresses (as
// URL lookups, docs/LOOKUPS.md), through the outbound proxy with the
// target checked before it is asked (D-PX-9), five redirects at most.
func (m *Manager) client() *http.Client {
	if m.HTTP != nil {
		return m.HTTP
	}
	return lookup.SafeClient(egress.PurposeIntel, m.Allow, FetchTimeout, "threat intelligence feeds")
}

// url is a feed's URL with its key in place of {key}.
func (fe *fetcher) url(raw string) string {
	if fe.auth.Kind == "key" {
		return strings.ReplaceAll(raw, "{key}", fe.secret)
	}
	return raw
}

// redact takes the secret out of text that may carry it (a URL in an
// error), so neither the page nor a log shows it.
func (fe *fetcher) redact(s string) string {
	if fe.secret != "" && len(fe.secret) >= 4 {
		s = strings.ReplaceAll(s, fe.secret, "{key}")
	}
	return s
}

// get requests a URL and reads its body, gunzipped when it is gzip.
func (fe *fetcher) get(ctx context.Context, raw, accept string, max int64) ([]byte, http.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	u := fe.url(raw)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, errors.New(fe.redact(err.Error()))
	}
	req.Header.Set("User-Agent", UserAgent)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	switch fe.auth.Kind {
	case "header":
		req.Header.Set(fe.auth.Header, fe.secret)
	case "basic":
		req.SetBasicAuth(fe.auth.User, fe.secret)
	}
	res, err := fe.client.Do(req)
	if err != nil {
		return nil, nil, errors.New(fe.redact(err.Error()))
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("%s answered %s", fe.redact(hostOf(u)), res.Status)
		switch res.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			msg += ": the key or credentials were refused"
		case http.StatusGone:
			msg += ": the source no longer serves this address"
		case http.StatusTooManyRequests:
			msg += ": the source limits how often it is fetched; refresh less often"
		}
		return nil, nil, errors.New(msg)
	}
	body := res.Body
	if strings.Contains(res.Header.Get("Content-Encoding"), "gzip") || strings.HasSuffix(strings.ToLower(req.URL.Path), ".gz") {
		// readAll below stops at max.
		// nosemgrep: logline-unbounded-decompression
		zr, err := gzip.NewReader(res.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("the body is not gzip: %w", err)
		}
		defer zr.Close()
		body = zr
	}
	data, err := readAll(body, max)
	if err != nil {
		return nil, nil, errors.New(fe.redact(err.Error()))
	}
	return data, res.Header, nil
}

func hostOf(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[:j]
		}
		return rest
	}
	return u
}

// AllowAll lets tests fetch from their own loopback servers.
func AllowAll(netip.Addr) bool { return true }
