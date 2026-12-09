// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// Timeouts and backoff.
const (
	sendTimeout = 15 * time.Second
	// rateWait is how long a message waits for room under the rate
	// limit before it is dropped.
	rateWait = 5 * time.Second
	// maxRetryAfter caps how long a 429's Retry-After is honoured.
	maxRetryAfter = 20 * time.Second
	// MaxLog is the deliveries kept per destination, newest first.
	MaxLog = 300
)

// Delivery statuses.
const (
	StatusSent        = "sent"
	StatusFailed      = "failed"
	StatusRateLimited = "rate_limited"
	StatusSkipped     = "skipped"
)

// Delivery is one message to a destination, as its log keeps it: never
// the secret, never the message body.
type Delivery struct {
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`
	Alert    string    `json:"alert,omitempty"`
	Title    string    `json:"title,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Items    []int64   `json:"items,omitempty"`
	Status   string    `json:"status"`
	// Attempts is how many times it was tried; Code the last HTTP
	// status (0 when nothing answered).
	Attempts int     `json:"attempts"`
	Code     int     `json:"code,omitempty"`
	Error    string  `json:"error,omitempty"`
	MS       float64 `json:"ms"`
	// By is who sent a test or made the change a notice is about.
	By string `json:"by,omitempty"`
}

// Sender sends messages: the HTTP calls with their retries, the rate
// limits, the delivery log, and what follows the inbox items.
type Sender struct {
	Store  *Store
	Logger *slog.Logger
	// Client is the HTTP client; nil is one with sendTimeout.
	Client *http.Client
	// Sleep waits between tries; replaceable in tests.
	Sleep func(ctx context.Context, d time.Duration) error
	Now   func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
	logMu   sync.Mutex
}

// NewSender is a sender on the store.
func NewSender(st *Store, logger *slog.Logger) *Sender {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return &Sender{Store: st, Logger: logger, Client: egress.Client(egress.PurposeDestinations, sendTimeout), Sleep: sleepCtx, Now: time.Now, buckets: map[string]*bucket{}}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// ---- the rate limit ---------------------------------------------------------------

// bucket is a token bucket: limit tokens, refilled at limit a minute.
type bucket struct {
	limit  int
	tokens float64
	at     time.Time
}

// take waits up to rateWait for a token; false is none came.
func (s *Sender) take(ctx context.Context, d Destination) bool {
	deadline := s.Now().Add(rateWait)
	for {
		s.mu.Lock()
		b := s.buckets[d.ID]
		now := s.Now()
		if b == nil || b.limit != d.Limit() {
			b = &bucket{limit: d.Limit(), tokens: float64(d.Limit()), at: now}
			s.buckets[d.ID] = b
		}
		b.tokens = min(float64(b.limit), b.tokens+now.Sub(b.at).Minutes()*float64(b.limit))
		b.at = now
		if b.tokens >= 1 {
			b.tokens--
			s.mu.Unlock()
			return true
		}
		need := time.Duration((1 - b.tokens) / float64(b.limit) * float64(time.Minute))
		s.mu.Unlock()
		if now.Add(need).After(deadline) {
			return false
		}
		if err := s.Sleep(ctx, need); err != nil {
			return false
		}
	}
}

// ---- sending -----------------------------------------------------------------------

// result is one delivery's outcome before it is logged.
type result struct {
	attempts int
	code     int
	body     []byte
	err      error
}

// post sends body to url with the destination's retries: no answer, a
// 5xx and a 429 are tried again after 1, 4, 16... seconds (a 429's
// Retry-After instead, up to maxRetryAfter); anything else is final.
// check reads a 2xx answer for a failure the product reports in its
// body (Slack's {"ok": false}).
func (s *Sender) post(ctx context.Context, d Destination, url string, header http.Header, body []byte, check func(code int, b []byte) (bool, error)) result {
	var r result
	tries := d.Tries()
	wait := time.Second
	rctx := ctx
	if d.Internal {
		// Marked as an internal service (settings.write): the address
		// policy's loopback and private rules do not apply to it.
		rctx = egress.Internal(ctx)
	}
	for r.attempts < tries {
		r.attempts++
		req, err := http.NewRequestWithContext(rctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			r.err = err
			return r
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("User-Agent", "logline-alert")
		for k, v := range header {
			req.Header[k] = v
		}
		client := s.Client
		if client == nil {
			client = egress.Client(egress.PurposeDestinations, sendTimeout)
		}
		resp, err := client.Do(req)
		retry := false
		var after time.Duration
		if pe := egress.AsPolicy(err); pe != nil {
			// The address policy's refusal does not change on a retry.
			r.code, r.body = 0, nil
			r.err = fmt.Errorf("%s: %w", notify.Redact(url), pe)
			return r
		}
		if err != nil {
			r.code, r.body = 0, nil
			r.err = fmt.Errorf("%s: %v", notify.Redact(url), redactErr(err, url))
			retry = ctx.Err() == nil
		} else {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10)) // best effort: the status is the answer, the body a detail
			resp.Body.Close()
			r.code, r.body = resp.StatusCode, b
			switch {
			case resp.StatusCode >= 200 && resp.StatusCode <= 299:
				r.err = nil
				if check != nil {
					var again bool
					again, r.err = check(resp.StatusCode, b)
					retry = again
				}
				if r.err == nil {
					return r
				}
			case resp.StatusCode == http.StatusTooManyRequests:
				r.err = fmt.Errorf("%s answered 429: rate limited by the service", notify.Redact(url))
				retry = true
				if n, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && n > 0 {
					after = min(time.Duration(n)*time.Second, maxRetryAfter)
				}
			default:
				text := notify.AnswerHint(b)
				if text != "" {
					text = ": " + text
				}
				r.err = fmt.Errorf("%s answered %d%s", notify.Redact(url), resp.StatusCode, text)
				retry = resp.StatusCode >= 500
			}
		}
		if !retry || r.attempts >= tries {
			return r
		}
		if after == 0 {
			after = wait
			wait *= 4
		}
		if err := s.Sleep(ctx, after); err != nil {
			return r
		}
	}
	return r
}

// redactErr is a transport error without the URL in it: the URL's path
// is often the secret, and Go's errors quote the whole URL.
func redactErr(err error, url string) string {
	msg := err.Error()
	if url != "" {
		msg = strings.ReplaceAll(msg, url, notify.Redact(url))
	}
	return msg
}

// Sent is what one send did, for the caller and the log.
type Sent struct {
	Status   string `json:"status"`
	Attempts int    `json:"attempts"`
	Code     int    `json:"code,omitempty"`
	Error    string `json:"error,omitempty"`
	// TS is a Slack bot's message timestamp, the thread replies go to.
	TS string `json:"-"`
	// Payload is what was sent, for a test's answer; never logged.
	Payload any `json:"payload,omitempty"`
}

// Deliver sends one message to d: the product's payload, under the rate
// limit (a resolve or an acknowledge always goes), with the retries,
// and logs it. thread is a Slack bot's thread to reply in.
func (s *Sender) Deliver(ctx context.Context, d Destination, m Message, key, thread string) Sent {
	start := s.Now()
	logged := Delivery{At: start.UTC().Truncate(time.Millisecond), Kind: m.Kind, Alert: m.Alert, Title: clip(m.Title, 200), Severity: m.Severity, By: m.By}
	for _, r := range m.Items {
		logged.Items = append(logged.Items, r.ID)
	}
	finish := func(out Sent) Sent {
		logged.Status, logged.Attempts, logged.Code, logged.Error = out.Status, out.Attempts, out.Code, out.Error
		logged.MS = float64(s.Now().Sub(start).Microseconds()) / 1000
		if d.ID != "" { // a form's draft, tried before it is saved, has no log
			s.log(d.ID, logged)
		}
		return out
	}
	if d.Disabled {
		return finish(Sent{Status: StatusSkipped, Error: "the destination is turned off"})
	}
	urgent := m.Kind == KindResolve || m.Kind == KindAck
	if !urgent && !s.take(ctx, d) {
		return finish(Sent{Status: StatusRateLimited, Error: fmt.Sprintf("rate limited: %d messages a minute", d.Limit())})
	}
	payload := Payload(d, m, key)
	if thread != "" {
		payload["thread_ts"] = thread
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return finish(Sent{Status: StatusFailed, Error: err.Error()})
	}
	var r result
	switch {
	case d.Type == TypeSlack && d.Mode == SlackBot:
		h := http.Header{"Authorization": {"Bearer " + d.Token}}
		var ts string
		r = s.post(ctx, d, d.SlackAPI()+"/chat.postMessage", h, body, func(code int, b []byte) (bool, error) {
			var ans struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
				TS    string `json:"ts"`
			}
			if err := json.Unmarshal(b, &ans); err != nil {
				return false, fmt.Errorf("Slack answered %d with something other than JSON", code)
			}
			if !ans.OK {
				return ans.Error == "ratelimited", fmt.Errorf("Slack refused the message: %s", ans.Error)
			}
			ts = ans.TS
			return false, nil
		})
		if r.err == nil {
			out := finish(Sent{Status: StatusSent, Attempts: r.attempts, Code: r.code, Payload: payload})
			out.TS = ts
			return out
		}
	case d.Type == TypePagerDuty:
		r = s.post(ctx, d, d.PagerDutyURL(), nil, body, nil)
	default:
		r = s.post(ctx, d, d.URL, nil, body, nil)
	}
	if r.err != nil {
		return finish(Sent{Status: StatusFailed, Attempts: r.attempts, Code: r.code, Error: r.err.Error()})
	}
	return finish(Sent{Status: StatusSent, Attempts: r.attempts, Code: r.code, Payload: payload})
}

// ---- the delivery log --------------------------------------------------------------

func logDoc(id string) string { return LogPrefix + id + ".json" }

// log keeps a delivery at the head of the destination's log.
func (s *Sender) log(id string, d Delivery) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	err := state.Update(s.Store.st, logDoc(id), func(data []byte) ([]byte, error) {
		var all []Delivery
		if len(data) > 0 {
			if err := json.Unmarshal(data, &all); err != nil {
				all = nil // a log that does not read starts over
			}
		}
		all = append([]Delivery{d}, all...)
		if len(all) > MaxLog {
			all = all[:MaxLog]
		}
		return state.Marshal(all)
	})
	if err != nil {
		s.Logger.Warn("destinations: a delivery was not logged", "destination", id, "err", err.Error())
	}
}

// Log is a destination's deliveries, newest first.
func (s *Store) Log(id string) ([]Delivery, error) {
	var all []Delivery
	if err := state.Get(s.st, logDoc(id), &all); err != nil {
		return nil, err
	}
	if all == nil {
		all = []Delivery{}
	}
	return all, nil
}

// Stats sums a log over the last day.
type Stats struct {
	Sent        int       `json:"sent"`
	Failed      int       `json:"failed"`
	RateLimited int       `json:"rate_limited"`
	Skipped     int       `json:"skipped"`
	Retried     int       `json:"retried"`
	Last        *Delivery `json:"last,omitempty"`
	LastOK      time.Time `json:"last_ok,omitzero"`
	// Hours are the last 24 hours' deliveries, oldest first, for the
	// strip on the page: sent and failed per hour.
	Hours [][2]int `json:"hours"`
}

// Summarize sums a log as of now.
func Summarize(log []Delivery, now time.Time) Stats {
	st := Stats{Hours: make([][2]int, 24)}
	if len(log) > 0 {
		l := log[0]
		st.Last = &l
	}
	for _, d := range log {
		if d.Status == StatusSent && st.LastOK.IsZero() {
			st.LastOK = d.At
		}
		age := now.Sub(d.At)
		if age >= 24*time.Hour || age < 0 {
			continue
		}
		h := 23 - int(age/time.Hour)
		switch d.Status {
		case StatusSent:
			st.Sent++
			st.Hours[h][0]++
		case StatusFailed:
			st.Failed++
			st.Hours[h][1]++
		case StatusRateLimited:
			st.RateLimited++
			st.Hours[h][1]++
		case StatusSkipped:
			st.Skipped++
		}
		if d.Attempts > 1 {
			st.Retried++
		}
	}
	return st
}

// ---- the dedup keys ---------------------------------------------------------------

// site is this tenant's short random id, made once and kept, so two
// Loglines on one PagerDuty service never share a dedup key.
func (s *Store) site() (string, error) {
	var doc struct {
		ID string `json:"id"`
	}
	ver, err := state.ReadJSON(s.st, SiteDoc, &doc)
	if err == nil && doc.ID != "" {
		return doc.ID, nil
	}
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		return "", err
	}
	if errors.Is(err, state.ErrNotFound) {
		ver = state.Absent
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b) // cannot fail: crypto/rand.Read never returns an error (Go 1.24+)
	doc.ID = hex.EncodeToString(b)
	if _, err := state.WriteJSON(s.st, SiteDoc, doc, ver); errors.Is(err, state.ErrConflict) {
		if err := state.Get(s.st, SiteDoc, &doc); err != nil {
			return "", err
		}
		return doc.ID, nil
	} else if err != nil {
		return "", err
	}
	return doc.ID, nil
}

// ItemKey is the dedup key of an inbox item's incident.
func ItemKey(site string, item int64) string { return fmt.Sprintf("logline-%s-item-%d", site, item) }

// AlertKey is the dedup key of an alert's incident when the firing has
// no inbox item: the alert, and its combination of throttle fields.
func AlertKey(site, alert, group string) string {
	k := fmt.Sprintf("logline-%s-alert-%s", site, alert)
	if group != "" {
		k += "-" + shortHash(group)
	}
	return k
}

func shortHash(s string) string {
	// FNV-1a, 64 bits: a stable short name for a combination.
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return strconv.FormatUint(h, 36)
}

// routed says whether the action and its destination send at the
// alert's severity, and if not why.
func routed(d Destination, a saved.Action, sev string) string {
	if !a.Routes(sev) {
		return fmt.Sprintf("severity %s is not routed to this action (it sends %s)", sev, strings.Join(a.Severities, ", "))
	}
	if !d.Routes(sev) {
		return fmt.Sprintf("severity %s is not routed to %s (it takes %s)", sev, d.Name, strings.Join(d.Severities, ", "))
	}
	return ""
}
