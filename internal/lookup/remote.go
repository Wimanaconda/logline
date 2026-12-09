// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// ---- lookups from a URL (docs/LOOKUPS.md, "Lookups from a URL") ---------------

// KindURL is a lookup whose contents are fetched from a URL.
const KindURL = "url"

// Fetch limits: how long a fetch may take, how often a schedule may
// fetch, and how rarely.
const (
	FetchTimeout = 60 * time.Second
	EveryMin     = 5 * time.Minute
	EveryMax     = 7 * 24 * time.Hour
)

// valuePurpose is what a source's header value is sealed for.
const valuePurpose = "lookup-source-header"

// Source is where a URL lookup comes from and how its last fetch went.
type Source struct {
	URL    string `json:"url"`
	Format string `json:"format,omitempty"`  // csv, json, or "" to tell by the response
	Every  int    `json:"every_s,omitempty"` // seconds between fetches; 0 fetches on demand only
	// Header is a header sent with the request (Authorization, say), and
	// Value its value, sealed with the master key; the API never returns
	// it, only that one is set (ValueSet).
	Header   string `json:"header,omitempty"`
	Value    string `json:"value,omitempty"`
	ValueSet bool   `json:"value_set,omitempty"`

	LastFetch time.Time `json:"last_fetch,omitempty"`
	LastOK    time.Time `json:"last_ok,omitempty"`
	LastBytes int       `json:"last_bytes,omitempty"`
	LastRows  int       `json:"last_rows,omitempty"`
	LastError string    `json:"last_error,omitempty"`
}

// Public is the description as the API shows it: a source's header
// value left out.
func (m Meta) Public() Meta {
	if m.Source != nil {
		src := *m.Source
		src.ValueSet, src.Value = src.Value != "", ""
		m.Source = &src
	}
	return m
}

// checkSource validates a source as given.
func checkSource(src *Source) error {
	u, err := url.Parse(strings.TrimSpace(src.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return invalid("the URL must be http:// or https:// with a host")
	}
	if u.User != nil {
		return invalid("put credentials in a header, not in the URL")
	}
	src.URL = u.String()
	switch src.Format {
	case "", "csv", "json":
	default:
		return invalid("the format is csv or json, or empty to tell by the response")
	}
	if src.Every != 0 && (time.Duration(src.Every)*time.Second < EveryMin || time.Duration(src.Every)*time.Second > EveryMax) {
		return invalid("a schedule fetches every %s to %s, or 0 for on demand only", EveryMin, EveryMax)
	}
	if src.Header != "" && !headerRe(src.Header) {
		return invalid("%q is not a header name", src.Header)
	}
	if src.Header == "" && src.Value != "" {
		return invalid("a header value needs a header name")
	}
	return nil
}

func headerRe(s string) bool {
	if len(s) > 100 {
		return false
	}
	for _, c := range s {
		if !(c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return s != "" && !strings.EqualFold(s, "Host")
}

// PrepareSource checks a URL lookup's source as given and readies it to store, keeping the status of the one stored.
// An empty Value keeps the value set before; the value is sealed with
// the store's key. It does not fetch; the caller does (Fetcher).
func (s *Store) PrepareSource(name string, src Source, keepValue bool) (*Source, error) {
	if err := checkSource(&src); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, err := s.get(name); err == nil {
		if m.Kind != KindURL {
			return nil, invalid("%s is a lookup of another kind; delete it first to fetch it from a URL", name)
		}
		if m.Source != nil {
			src.LastFetch, src.LastOK, src.LastBytes, src.LastRows, src.LastError = m.Source.LastFetch, m.Source.LastOK, m.Source.LastBytes, m.Source.LastRows, m.Source.LastError
			if keepValue && src.Value == "" && src.Header == m.Source.Header {
				src.Value = m.Source.Value
			}
		}
	}
	if src.Value != "" && !secrets.IsSealed(src.Value) {
		sealed, err := s.Key.Seal(valuePurpose, src.Value)
		if err != nil {
			return nil, err
		}
		src.Value = sealed
	}
	return &src, nil
}

// Fetcher fetches URL lookups.
type Fetcher struct {
	Store  *Store
	Client *http.Client // nil makes one that refuses unsafe addresses
	// Allow says whether an address may be fetched from; nil refuses
	// loopback, link-local (cloud metadata services), multicast and
	// unspecified addresses.
	Allow func(netip.Addr) bool
}

// SafeAddr is the default address rule: not loopback, link-local,
// multicast or unspecified.
func SafeAddr(a netip.Addr) bool {
	a = a.Unmap()
	return !(a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast())
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return SafeClient(egress.PurposeLookups, f.Allow, FetchTimeout, "lookups")
}

// SafeClient is an HTTP client for purpose (internal/egress) that
// reaches only addresses allow accepts (SafeAddr when nil), follows at
// most five redirects and only to http or https; what names the feature
// in the refusal ("lookups are not fetched from 127.0.0.1"). It goes
// through the outbound proxy (D-PX-9): directly, each dialed address
// is checked; through a proxy, every address the target's name
// resolves to is checked before the proxy is asked, redirects included,
// and the proxy's own address is not, so a local authenticating proxy
// on loopback works.
func SafeClient(purpose string, allow func(netip.Addr) bool, timeout time.Duration, what string) *http.Client {
	if allow == nil {
		allow = SafeAddr
	}
	guard := func(a netip.Addr) error {
		if !allow(a) {
			return fmt.Errorf("%s are not fetched from %s (loopback, link-local or multicast)", what, a)
		}
		return nil
	}
	tr := egress.TransportWith(purpose, egress.Options{Guard: guard})
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("more than five redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return fmt.Errorf("a redirect to %s is not followed", req.URL.Scheme)
		}
		return nil
	}}
}

// Create makes a URL lookup from its first fetch: nothing is stored
// when the fetch fails.
func (f *Fetcher) Create(ctx context.Context, name, description string, src *Source, by string) (Meta, *Table, error) {
	t, n, err := f.get(ctx, name, src)
	if err != nil {
		return Meta{}, nil, err
	}
	now := f.Store.Now().UTC().Truncate(time.Millisecond)
	src.LastFetch, src.LastOK, src.LastBytes, src.LastRows, src.LastError = now, now, n, len(t.Rows), ""
	f.Store.mu.Lock()
	defer f.Store.mu.Unlock()
	if _, err := f.Store.get(name); err == nil {
		return Meta{}, nil, invalid("a lookup named %s exists", name)
	}
	m, err := f.Store.putSource(t, description, by, src)
	return m, t, err
}

// Update changes an existing URL lookup's source and fetches it; a
// fetch that fails keeps the contents and records the error.
func (f *Fetcher) Update(ctx context.Context, name, description string, src *Source, by string) (Meta, *Table, error) {
	f.Store.mu.Lock()
	m, err := f.Store.get(name)
	if err == nil && description == "" {
		description = m.Description
	}
	f.Store.mu.Unlock()
	if err != nil {
		return Meta{}, nil, err
	}
	return f.fetchInto(ctx, name, description, src, by)
}

// Fetch fetches a URL lookup again with its source as stored.
func (f *Fetcher) Fetch(ctx context.Context, name, by string) (Meta, *Table, error) {
	m, err := f.Store.Get(name)
	if err != nil {
		return Meta{}, nil, err
	}
	if m.Kind != KindURL || m.Source == nil {
		return Meta{}, nil, invalid("%s is not fetched from a URL", name)
	}
	src := *m.Source
	return f.fetchInto(ctx, name, m.Description, &src, by)
}

func (f *Fetcher) fetchInto(ctx context.Context, name, description string, src *Source, by string) (Meta, *Table, error) {
	t, n, ferr := f.get(ctx, name, src)
	now := f.Store.Now().UTC().Truncate(time.Millisecond)
	src.LastFetch = now
	f.Store.mu.Lock()
	defer f.Store.mu.Unlock()
	if ferr != nil {
		src.LastError = ferr.Error()
		m, err := f.Store.setSource(name, src)
		if err != nil {
			return Meta{}, nil, err
		}
		return m, nil, ferr
	}
	src.LastOK, src.LastBytes, src.LastRows, src.LastError = now, n, len(t.Rows), ""
	m, err := f.Store.putSource(t, description, by, src)
	return m, t, err
}

// get requests the URL and parses what comes back.
func (f *Fetcher) get(ctx context.Context, name string, src *Source) (*Table, int, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "Logline lookup fetch")
	if src.Header != "" && src.Value != "" {
		v, err := f.Store.Key.Open(valuePurpose, src.Value)
		if err != nil {
			return nil, 0, fmt.Errorf("the header value cannot be read: %w", err)
		}
		req.Header.Set(src.Header, v)
	}
	res, err := f.client().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("the URL answered %s", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, MaxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if len(data) > MaxBytes {
		return nil, 0, invalid("the URL gave more than %d MiB", MaxBytes>>20)
	}
	format := src.Format
	if format == "" {
		format = "csv"
		if strings.Contains(res.Header.Get("Content-Type"), "json") || bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
			format = "json"
		}
	}
	var t *Table
	if format == "json" {
		t, err = ParseJSON(name, data)
	} else {
		t, err = Parse(name, bytes.NewReader(data))
	}
	if err != nil {
		return nil, 0, err
	}
	return t, len(data), nil
}

// putSource stores contents and a source under the lock.
func (s *Store) putSource(t *Table, description, by string, src *Source) (Meta, error) {
	if _, err := s.put(t, description, by, KindURL); err != nil {
		return Meta{}, err
	}
	return s.setSource(t.Name, src)
}

// setSource stores a lookup's source alone, under the lock.
func (s *Store) setSource(name string, src *Source) (Meta, error) {
	all, err := s.read()
	if err != nil {
		return Meta{}, err
	}
	for i := range all {
		if all[i].Name == name {
			c := *src
			all[i].Source = &c
			return all[i], s.write(all)
		}
	}
	return Meta{}, ErrNotFound
}

// Due are the URL lookups whose schedule says to fetch now.
func (s *Store) Due(now time.Time) ([]string, error) {
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range all {
		if m.Kind != KindURL || m.Source == nil || m.Source.Every <= 0 {
			continue
		}
		if now.Sub(m.Source.LastFetch) >= time.Duration(m.Source.Every)*time.Second {
			out = append(out, m.Name)
		}
	}
	return out, nil
}
