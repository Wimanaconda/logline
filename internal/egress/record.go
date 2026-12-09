// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"errors"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxOutcomes bounds what the recorder keeps; the oldest goes first.
const maxOutcomes = 512

// Outcome is the last request of a purpose to a host: when, how it
// went (through a proxy or direct), the HTTP status or the error. The
// error is the transport's, credentials removed; the request's path,
// which may hold a secret (a webhook URL), is never kept.
type Outcome struct {
	Purpose string    `json:"purpose"`
	Host    string    `json:"host"`
	At      time.Time `json:"at"`
	Via     string    `json:"via"`
	Status  int       `json:"status,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// OK says the request got an answer below 500.
func (o Outcome) OK() bool { return o.Error == "" && o.Status > 0 && o.Status < 500 }

type recorder struct {
	mu sync.Mutex
	m  map[string]Outcome
}

// HostKey is how a URL's host is kept: lower case, with its port.
func HostKey(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		port = defaultPort(u.Scheme)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + port
}

func (r *recorder) record(purpose string, u *url.URL, via string, status int, err error, now time.Time) {
	if u == nil {
		return
	}
	o := Outcome{Purpose: purpose, Host: HostKey(u), At: now.UTC(), Via: via, Status: status}
	if err != nil {
		o.Error = errText(err)
		o.Status = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]Outcome{}
	}
	r.m[purpose+"\x00"+o.Host] = o
	if len(r.m) > maxOutcomes {
		oldest := ""
		var at time.Time
		for k, v := range r.m {
			if oldest == "" || v.At.Before(at) {
				oldest, at = k, v.At
			}
		}
		delete(r.m, oldest)
	}
}

// errText is an error as the destinations list shows it: the
// transport's words without the URL a *url.Error wraps them in, with
// credentials removed, at most 300 characters.
func errText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := Redact(err.Error())
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// Outcomes are every recorded outcome, newest first.
func (m *Manager) Outcomes() []Outcome {
	m.rec.mu.Lock()
	out := make([]Outcome, 0, len(m.rec.m))
	for _, o := range m.rec.m {
		out = append(out, o)
	}
	m.rec.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}

// Last is the newest outcome for a host (HostKey's form), of the
// purpose or, with purpose "", of any.
func (m *Manager) Last(purpose, host string) (Outcome, bool) {
	m.rec.mu.Lock()
	defer m.rec.mu.Unlock()
	if purpose != "" {
		o, ok := m.rec.m[purpose+"\x00"+host]
		return o, ok
	}
	var best Outcome
	found := false
	for _, o := range m.rec.m {
		if o.Host == host && (!found || o.At.After(best.At)) {
			best, found = o, true
		}
	}
	return best, found
}

// Record notes an outcome a caller observed itself (the Test button).
func (m *Manager) Record(purpose string, u *url.URL, via string, status int, err error) {
	m.rec.record(purpose, u, via, status, err, m.now())
}
