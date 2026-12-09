// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// Vector checks the tokens, but only after the front has read the body,
// and for /raw unpacked and rebuilt it. So the front checks first, against
// the same list Vector is given (ingest.Render: every enabled, unexpired
// token of the input), and a request without one of them costs no more
// than its headers. Vector still checks every request it is sent.

// tokenSum is one token the front accepts: the SHA-256 of its secret,
// compared in constant time, and when it stops being accepted.
type tokenSum struct {
	sum     [sha256.Size]byte
	expires *time.Time
}

// setTokens records the enabled tokens of an input; an expiry is read at
// each request.
func (f *Front) setTokens(in *ingest.Input) {
	var sums []tokenSum
	for _, t := range in.Tokens {
		if !t.Enabled || t.Secret == "" {
			continue
		}
		sums = append(sums, tokenSum{sum: sha256.Sum256([]byte(t.Secret)), expires: t.Expires})
	}
	f.tmu.Lock()
	f.tokens[in.ID] = sums
	f.tmu.Unlock()
}

// keepTokens forgets the tokens of the inputs not in want.
func (f *Front) keepTokens(want map[string]bool) {
	f.tmu.Lock()
	defer f.tmu.Unlock()
	for id := range f.tokens {
		if !want[id] {
			delete(f.tokens, id)
		}
	}
}

// accepts reports whether secret is a live token of the input at now.
func (f *Front) accepts(input, secret string, now time.Time) bool {
	got := sha256.Sum256([]byte(secret))
	f.tmu.RLock()
	defer f.tmu.RUnlock()
	ok := false
	for _, t := range f.tokens[input] {
		match := subtle.ConstantTimeCompare(got[:], t.sum[:]) == 1
		if match && (t.expires == nil || now.Before(*t.expires)) {
			ok = true
		}
	}
	return ok
}

// admit answers a request whose token the input does not accept with the
// collector protocol's codes (401 without a token, 403 with one it does
// not know), and reports whether it may go on. The token is the header's
// last word whatever the scheme before it: the front only has to be no
// stricter than Vector, which checks the header again.
func (h *handler) admit(w http.ResponseWriter, r *http.Request) bool {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if header == "" {
		reply(w, http.StatusUnauthorized, "Token is required", 2)
		return false
	}
	secret := header
	if i := strings.LastIndexAny(header, " \t"); i >= 0 {
		secret = header[i+1:]
	}
	if !h.f.accepts(h.input, secret, time.Now()) {
		reply(w, http.StatusForbidden, "Invalid token", 4)
		return false
	}
	return true
}
