// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// Limits on requests that are not searches (#413): HSTS, the longer
// read deadline of the uploads, and the per-account budgets of the
// expensive endpoints. Searches have their own caps and quotas
// (docs/SEARCH-LIMITS.md).

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// HSTSEnv set to off leaves Strict-Transport-Security out (Config.NoHSTS).
const HSTSEnv = "LOGLINE_HSTS"

// hstsValue is a year, for this host name only: the engine does not own
// the domain it is served under, so it never claims its subdomains or
// asks to be preloaded.
const hstsValue = "max-age=31536000"

// setHSTS adds Strict-Transport-Security to an answer that went out over
// TLS: the engine's own, or a TLS proxy's when --secure-cookies says
// there is one. Never over plain HTTP, where a browser ignores it.
func (s *Server) setHSTS(h http.Header, r *http.Request) {
	if s.cfg.NoHSTS {
		return
	}
	if r.TLS != nil || s.cfg.SecureCookies {
		h.Set("Strict-Transport-Security", hstsValue)
	}
}

// uiCSP is the UI's content security policy: its own scripts, styles and
// API only, never framed, its forms (all sent by script) submitting
// nowhere else, and no <base> to move its relative URLs.
const uiCSP = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"

// permissionsPolicy turns off the browser features the UI does not use;
// it keeps full screen (a dashboard's) and writing to the clipboard (the
// copy buttons) for its own pages.
const permissionsPolicy = "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), geolocation=(), gyroscope=(), hid=(), idle-detection=(), magnetometer=(), microphone=(), midi=(), payment=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=(), clipboard-read=(), clipboard-write=(self), fullscreen=(self)"

// setIsolation adds the headers that keep other sites' pages away from
// the engine's: Permissions-Policy everywhere; Cross-Origin-Opener-Policy
// and Cross-Origin-Resource-Policy everywhere but /embed/, whose panel
// pages and images other sites frame and load (docs/DASHBOARDS.md,
// "Embedding a panel"); and Cache-Control: no-store on /api/ answers,
// which a handler with an answer that may be kept (the SPL vocabulary,
// the OpenAPI document) replaces with its own.
func setIsolation(h http.Header, r *http.Request) {
	h.Set("Permissions-Policy", permissionsPolicy)
	if !strings.HasPrefix(r.URL.Path, "/embed/") {
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		h.Set("Cache-Control", "no-store")
	}
}

// uploadReadTimeout is the read deadline of the upload handlers, which
// take files of up to gigabytes from an administrator (a release, a
// GeoIP database, a vulnerability import, a lookup): an hour from when
// the handler starts, in place of the server's readTimeout. Only a
// request that passed its guard gets it.
const uploadReadTimeout = time.Hour

// extendUpload gives an upload handler's request uploadReadTimeout to
// arrive.
func extendUpload(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(uploadReadTimeout)) // best effort: a connection that takes no deadline keeps the server's
}

// DefaultBudget is how many calls a minute an account may make to each
// expensive endpoint by default; BudgetEnv sets another number, and 0 or
// off turns the budgets off.
const (
	DefaultBudget = 10
	BudgetEnv     = "LOGLINE_REQUEST_BUDGET"
)

// budgeted are the endpoints with a budget: exports, previews and Test
// buttons, which each run something costly (a render, a query, a call
// out, a build) whenever they are asked. One budget per account per
// endpoint, so an administrator working through the Destinations page
// does not run out of previews for an alert.
var budgeted = map[string]bool{
	"GET /api/dashboards/{id}/export":   true,
	"GET /api/cases/{id}/export":        true,
	"POST /api/saved/preview":           true,
	"POST /api/destinations/preview":    true,
	"POST /api/destinations/test":       true,
	"POST /api/mail/test":               true,
	"POST /api/egress/test":             true,
	"POST /api/sso/providers/{id}/test": true,
	"POST /api/intel/preview":           true,
	"POST /api/intel/allowlist/preview": true,
	"POST /api/baselines/preview":       true,
	"POST /api/agent-downloads":         true,
}

// budgets are token buckets by account and endpoint.
type budgets struct {
	mu sync.Mutex
	m  map[string]*bucket
}

type bucket struct {
	tokens float64
	at     time.Time
}

// maxBuckets bounds the table; past it the full buckets (accounts that
// have not called lately) are dropped.
const maxBuckets = 10_000

// take spends one call of key's budget of perMin a minute. When there is
// none it says how long until there is.
func (b *budgets) take(key string, perMin int, now time.Time) (bool, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]*bucket{}
	}
	limit := float64(perMin)
	rate := limit / 60 // a second
	k := b.m[key]
	if k == nil {
		if len(b.m) >= maxBuckets {
			b.prune(now, limit, rate)
		}
		k = &bucket{tokens: limit, at: now}
		b.m[key] = k
	}
	k.tokens = math.Min(limit, k.tokens+now.Sub(k.at).Seconds()*rate)
	k.at = now
	if k.tokens >= 1 {
		k.tokens--
		return true, 0
	}
	return false, time.Duration((1 - k.tokens) / rate * float64(time.Second))
}

// prune drops the buckets that have filled up again. Lock held.
func (b *budgets) prune(now time.Time, limit, rate float64) {
	for key, k := range b.m {
		if k.tokens+now.Sub(k.at).Seconds()*rate >= limit {
			delete(b.m, key)
		}
	}
}

// withinBudget spends a call of the account's budget for the endpoint
// the request matched, and answers 429 with Retry-After when there is
// none left. Endpoints without a budget always pass.
func (s *Server) withinBudget(w http.ResponseWriter, r *http.Request, p principal) bool {
	perMin := s.cfg.BudgetPerMinute
	if perMin == 0 {
		perMin = DefaultBudget
	}
	if perMin < 0 || !budgeted[r.Pattern] {
		return true
	}
	ok, wait := s.budgets.take(p.User.Name+" "+r.Pattern, perMin, time.Now())
	if ok {
		return true
	}
	secs := max(int(math.Ceil(wait.Seconds())), 1)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{
		"error": "this endpoint takes " + strconv.Itoa(perMin) + " calls a minute from one account; try again in " + strconv.Itoa(secs) + " s",
		"kind":  "busy", "retry_after_s": secs,
	})
	return false
}
