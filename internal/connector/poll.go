// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Checkpoint is where a connector input stands (D117-3); the runner keeps
// it as a document and commits it at every step.
type Checkpoint struct {
	// Committed is the end of the last window read whole: the next window
	// starts there, less the overlap.
	Committed time.Time `json:"committed,omitempty"`
	// A window in progress: its bounds and the next page (a URL for link
	// pagination, a cursor otherwise; "" for the first).
	Start time.Time `json:"start,omitempty"`
	End   time.Time `json:"end,omitempty"`
	Page  string    `json:"page,omitempty"`
	// Seen are the ids of the last window's records in its overlap, which
	// this window reads again and skips; Next collects this window's.
	Seen []string `json:"seen,omitempty"`
	Next []string `json:"next,omitempty"`
}

// maxSeen bounds the ids kept for the overlap.
const maxSeen = 20000

// Event is one record as an event.
type Event struct {
	Time       time.Time
	Raw        string
	ID         string
	Sourcetype string
	Source     string
	Host       string
}

// Sink takes a page's events and returns once they are durable; an error
// stops the poll without moving the checkpoint past them.
type Sink func(ctx context.Context, events []Event) error

// Commit saves the checkpoint.
type Commit func(cp Checkpoint) error

// Stats says what a poll did.
type Stats struct {
	Requests int
	Pages    int
	Records  int
	Skipped  int // read again in the overlap
	Events   int
	Window   [2]time.Time
}

// Connector is a spec with an input's settings, ready to poll.
type Connector struct {
	spec *Spec
	v    vars
	hc   *http.Client
	auth authorizer

	loopback bool // tests: 127.0.0.1 is allowed

	mu   sync.Mutex
	next time.Time // the rate limit's next slot
	// Now is the clock; time.Now unless a test sets it.
	Now func() time.Time
}

// Options are what the engine gives a connector beyond its settings.
type Options struct {
	// Transport is the base transport; tests give httptest's.
	Transport http.RoundTripper
	// AllowLoopback lets a connector reach 127.0.0.1, for tests only.
	AllowLoopback bool
	// Internal says the connector's app was installed with its internal
	// endpoints acknowledged (#416): the outbound address policy's
	// loopback and private rules do not apply to its calls.
	Internal bool
}

// New prepares a connector with settings already cleaned by
// CleanSettings (secrets opened).
func New(spec *Spec, settings map[string]string, o Options) (*Connector, error) {
	c := &Connector{spec: spec, v: vars{settings: settings}, Now: time.Now, loopback: o.AllowLoopback}
	c.hc = newHTTPClient(spec.Hosts, o.Transport, o.AllowLoopback, o.Internal)
	a, err := newAuthorizer(spec.Auth, c.v, c.hc)
	if err != nil {
		return nil, err
	}
	c.auth = a
	return c, nil
}

// Spec is the connector's spec.
func (c *Connector) Spec() *Spec { return c.spec }

// ErrAuth is an API refusing the credentials (401, 403).
var ErrAuth = errors.New("the API refused the credentials")

// APIError is an answer the poll could not use.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	if e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden {
		return fmt.Sprintf("%v (%d): %s", ErrAuth, e.Status, e.Body)
	}
	return fmt.Sprintf("the API answered %d: %s", e.Status, e.Body)
}

func (e *APIError) Unwrap() error {
	if e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden {
		return ErrAuth
	}
	return nil
}

// Poll reads one window: the one in progress in cp, or the next one. It
// commits after every page and at the end, and returns the last
// checkpoint. Nothing to read (the window would be empty) is no error.
func (c *Connector) Poll(ctx context.Context, cp Checkpoint, sink Sink, commit Commit) (Checkpoint, Stats, error) {
	var st Stats
	w := c.spec.Window
	now := c.Now().UTC()
	if cp.End.IsZero() {
		start := cp.Committed
		if start.IsZero() {
			start = now.Add(-w.Start.D())
		} else {
			start = start.Add(-w.Overlap.D())
		}
		end := now.Add(-w.Delay.D())
		if end.Sub(start) > w.Max.D() {
			end = start.Add(w.Max.D())
		}
		if !end.After(start.Add(time.Second)) {
			return cp, st, nil
		}
		cp.Start, cp.End, cp.Page, cp.Next = start.Truncate(time.Second), end.Truncate(time.Second), "", nil
		if err := commit(cp); err != nil {
			return cp, st, err
		}
	}
	st.Window = [2]time.Time{cp.Start, cp.End}
	seen := map[string]bool{}
	for _, id := range cp.Seen {
		seen[id] = true
	}
	tail := cp.End.Add(-w.Overlap.D())
	restarted := false
	for page := 0; ; page++ {
		if page >= c.spec.Pages.MaxPages {
			return cp, st, fmt.Errorf("more than %d pages in one window; narrow the window (max)", c.spec.Pages.MaxPages)
		}
		body, hdr, err := c.fetch(ctx, cp, &st)
		if err != nil {
			var ae *APIError
			// A page position the API no longer honours: the window
			// again from its first page (duplicates are possible).
			if cp.Page != "" && !restarted && errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 && !errors.Is(err, ErrAuth) && ae.Status != http.StatusTooManyRequests {
				restarted = true
				cp.Page, cp.Next = "", nil
				if err := commit(cp); err != nil {
					return cp, st, err
				}
				continue
			}
			return cp, st, err
		}
		st.Pages++
		recs, err := c.pageRecords(ctx, body, &st)
		if err != nil {
			return cp, st, err
		}
		st.Records += len(recs)
		var events []Event
		for _, r := range recs {
			ev, err := c.event(r)
			if err != nil {
				return cp, st, err
			}
			if ev.ID != "" && seen[ev.ID] {
				st.Skipped++
				continue
			}
			// A followed document is listed by its own time, not its
			// records', so every id of the window is kept for the
			// overlap: a blob listed again holds records of any age.
			if ev.ID != "" && (c.spec.Records.Follow != "" || !ev.Time.Before(tail)) && len(cp.Next) < maxSeen {
				cp.Next = append(cp.Next, ev.ID)
			}
			events = append(events, ev)
		}
		if len(events) > 0 {
			if err := sink(ctx, events); err != nil {
				return cp, st, err
			}
			st.Events += len(events)
		}
		next := c.nextPage(body, hdr, len(recs))
		if next == "" {
			break
		}
		cp.Page = next
		if err := commit(cp); err != nil {
			return cp, st, err
		}
	}
	cp.Committed, cp.Seen = cp.End, cp.Next
	cp.Start, cp.End, cp.Page, cp.Next = time.Time{}, time.Time{}, "", nil
	return cp, st, commit(cp)
}

// fetch makes the request for the page cp is on, within the rate limit,
// retrying a busy API (429, 5xx, a network failure) up to four times.
func (c *Connector) fetch(ctx context.Context, cp Checkpoint, st *Stats) ([]byte, http.Header, error) {
	v := c.v
	v.start, v.end = cp.Start, cp.End
	return c.send(ctx, st, func() (*http.Request, []byte, error) { return c.request(ctx, v, cp.Page) })
}

// pageRecords are a page's records: the page's own, or, for a connector
// that follows, those of every document the page lists.
func (c *Connector) pageRecords(ctx context.Context, body []byte, st *Stats) ([]json.RawMessage, error) {
	r := c.spec.Records
	if r.Follow == "" {
		return c.records(body, r.Path)
	}
	listed, err := c.records(body, r.FollowPath)
	if err != nil {
		return nil, err
	}
	var out []json.RawMessage
	for _, l := range listed {
		var m any
		if json.Unmarshal(l, &m) != nil {
			continue
		}
		u, ok := lookupString(m, r.Follow)
		if !ok || u == "" {
			continue
		}
		if err := c.checkPageURL(u); err != nil {
			return nil, err
		}
		doc, _, err := c.send(ctx, st, func() (*http.Request, []byte, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, nil, err
			}
			c.headers(req, c.v)
			return req, nil, nil
		})
		if err != nil {
			return nil, fmt.Errorf("fetching %s: %w", u, err)
		}
		recs, err := c.records(doc, r.Path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", u, err)
		}
		out = append(out, recs...)
	}
	return out, nil
}

// checkPageURL refuses a URL an answer gave (a next page, a document to
// follow) unless it is https on the connector's hosts.
func (c *Connector) checkPageURL(page string) error {
	h, err := urlHost(page)
	if err != nil || !strings.HasPrefix(page, "https://") || (!hostAllowed(h, c.spec.Hosts) && !(c.loopback && h == "127.0.0.1")) {
		return fmt.Errorf("the next page %q is not on the connector's hosts", page)
	}
	return nil
}

// send makes one request, built afresh for every attempt, within the
// rate limit, retrying a busy API (429, 5xx, a network failure) up to
// four times.
func (c *Connector) send(ctx context.Context, st *Stats, build func() (*http.Request, []byte, error)) ([]byte, http.Header, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if err := c.wait(ctx); err != nil {
			return nil, nil, err
		}
		req, body, err := build()
		if err != nil {
			return nil, nil, err
		}
		if err := c.auth.authorize(ctx, req, body); err != nil {
			return nil, nil, err
		}
		st.Requests++
		res, err := c.hc.Do(req)
		var retryAfter time.Duration
		if err == nil {
			data, rerr := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
			res.Body.Close() // best effort: read to the end above
			switch {
			case rerr != nil:
				err = rerr
			case len(data) > maxAnswer:
				return nil, nil, fmt.Errorf("an answer larger than %d MiB", maxAnswer>>20)
			case res.StatusCode == http.StatusOK:
				return data, res.Header, nil
			case res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
				err = &APIError{Status: res.StatusCode, Body: snippet(data)}
				retryAfter = parseRetryAfter(res.Header.Get("Retry-After"))
			default:
				return nil, nil, &APIError{Status: res.StatusCode, Body: snippet(data)}
			}
		} else if errors.Is(err, ErrHost) || ctx.Err() != nil {
			return nil, nil, err
		}
		lastErr = err
		wait := time.Duration(1<<attempt) * time.Second
		if retryAfter > wait {
			wait = retryAfter
		}
		if wait > 2*time.Minute {
			wait = 2 * time.Minute
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, nil, ctx.Err()
		case <-t.C:
		}
	}
	return nil, nil, lastErr
}

const maxAnswer = 32 << 20

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func parseRetryAfter(v string) time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return time.Until(t)
	}
	return 0
}

// wait holds the connector to its requests per minute.
func (c *Connector) wait(ctx context.Context) error {
	gap := time.Minute / time.Duration(c.spec.RequestsPerMinute)
	c.mu.Lock()
	now := time.Now()
	at := c.next
	if at.Before(now) {
		at = now
	}
	c.next = at.Add(gap)
	c.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// request builds the request for a page: the template for the first
// page and cursor pages, the link itself for link and header pages.
func (c *Connector) request(ctx context.Context, v vars, page string) (*http.Request, []byte, error) {
	r := c.spec.Request
	p := c.spec.Pages
	if (p.Type == "link" || p.Type == "header") && page != "" {
		if err := c.checkPageURL(page); err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, page, nil)
		if err != nil {
			return nil, nil, err
		}
		c.headers(req, v)
		return req, nil, nil
	}
	if p.Type == "cursor" {
		v.cursor = page
	}
	u, err := v.renderURL(r.URL)
	if err != nil {
		return nil, nil, err
	}
	pu, _ := url.Parse(u) // cannot fail: renderURL parsed it
	q := pu.Query()
	for k, t := range r.Query {
		if val, _, single := v.single(t); single && val == "" {
			continue
		}
		q.Set(k, v.render(t, nil))
	}
	if p.Type == "cursor" && p.In == "query" && page != "" {
		q.Set(p.Param, page)
	}
	pu.RawQuery = q.Encode()
	var body []byte
	if len(r.Body) > 0 {
		var tmpl any
		json.Unmarshal(r.Body, &tmpl) // cannot fail: Check parsed it
		out := v.renderBody(tmpl).(map[string]any)
		if p.Type == "cursor" && p.In == "body" && page != "" {
			out[p.Param] = page
		}
		body, _ = json.Marshal(out) // cannot fail: decoded JSON
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, pu.String(), bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.headers(req, v)
	return req, body, nil
}

func (c *Connector) headers(req *http.Request, v vars) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "logline-connector/"+c.spec.Name)
	for k, t := range c.spec.Request.Headers {
		if val, _, single := v.single(t); single && val == "" {
			continue
		}
		req.Header.Set(k, v.render(t, nil))
	}
}

// records are the records of an answer at path ("" for the answer
// itself), each as its raw JSON.
func (c *Connector) records(body []byte, path string) ([]json.RawMessage, error) {
	var doc any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("the answer is not JSON: %w", err)
	}
	arr := doc
	if path != "" {
		v, ok := lookup(doc, path)
		if !ok {
			return nil, nil // no records on this page
		}
		arr = v
	}
	list, ok := arr.([]any)
	if !ok {
		if arr == nil {
			return nil, nil
		}
		return nil, fmt.Errorf("records: %q is not an array", path)
	}
	out := make([]json.RawMessage, 0, len(list))
	for _, e := range list {
		b, err := json.Marshal(e)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// event makes a record an event.
func (c *Connector) event(rec json.RawMessage) (Event, error) {
	var m any
	dec := json.NewDecoder(bytes.NewReader(rec))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return Event{}, err
	}
	r := c.spec.Records
	ev := Event{Raw: string(rec)}
	if r.Raw != "" {
		if s, ok := lookupString(m, r.Raw); ok && s != "" {
			ev.Raw = s
		}
	}
	if id, ok := lookupString(m, r.ID); ok {
		ev.ID = id
	}
	ev.Time = c.Now().UTC()
	if tv, ok := lookup(m, r.Time); ok {
		if t, ok := parseTime(tv, r.TimeFormat); ok {
			ev.Time = t
		}
	}
	ev.Sourcetype = c.v.render(c.spec.Event.Sourcetype, nil)
	ev.Source = c.v.render(c.spec.Event.Source, nil)
	if ev.Source == "" {
		ev.Source = "connector:" + c.spec.Name
	}
	ev.Host = c.v.render(c.spec.Event.Host, nil)
	return ev, nil
}

var linkNextRe = regexp.MustCompile(`<([^>]+)>\s*;[^,]*rel="?next"?`)

// nextPage is the next page's link or cursor; "" at the end.
func (c *Connector) nextPage(body []byte, hdr http.Header, records int) string {
	switch c.spec.Pages.Type {
	case "link":
		if records == 0 {
			return ""
		}
		for _, l := range hdr.Values("Link") {
			if m := linkNextRe.FindStringSubmatch(l); m != nil {
				return m[1]
			}
		}
	case "header":
		if records == 0 {
			return ""
		}
		return strings.TrimSpace(hdr.Get(c.spec.Pages.Header))
	case "cursor":
		var doc any
		if json.Unmarshal(body, &doc) != nil {
			return ""
		}
		if s, ok := lookupString(doc, c.spec.Pages.Next); ok {
			return s
		}
		// Duo's offsets are two strings, sent back joined with a comma.
		if arr, ok := lookup(doc, c.spec.Pages.Next); ok {
			if list, ok := arr.([]any); ok && len(list) > 0 {
				parts := make([]string, 0, len(list))
				for _, e := range list {
					s, ok := e.(string)
					if !ok {
						return ""
					}
					parts = append(parts, s)
				}
				return strings.Join(parts, ",")
			}
		}
	}
	return ""
}

// lookup follows a dot path through decoded JSON.
func lookup(v any, path string) (any, bool) {
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[k]; !ok {
			return nil, false
		}
	}
	return v, true
}

func lookupString(v any, path string) (string, bool) {
	x, ok := lookup(v, path)
	if !ok || x == nil {
		return "", false
	}
	switch s := x.(type) {
	case string:
		return s, true
	case json.Number:
		return s.String(), true
	case float64:
		return strconv.FormatFloat(s, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(s), true
	}
	return "", false
}

func parseTime(v any, format string) (time.Time, bool) {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case json.Number:
		s = x.String()
	case float64:
		s = strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return time.Time{}, false
	}
	switch format {
	case "unix", "unix_ms":
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return time.Time{}, false
		}
		if format == "unix_ms" {
			return time.UnixMilli(int64(f)).UTC(), true
		}
		sec := int64(f)
		return time.Unix(sec, int64((f-float64(sec))*1e9)).UTC(), true
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		// A time without a zone (Microsoft 365's CreationTime) is UTC.
		t, err = time.Parse("2006-01-02T15:04:05.999999999", s)
		if err != nil {
			return time.Time{}, false
		}
	}
	return t.UTC(), true
}
