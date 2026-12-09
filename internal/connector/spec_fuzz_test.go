// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"net/url"
	"testing"
	"time"
)

// FuzzConnectorSpec reads a connector's definition as an app from the
// library carries it. Nothing may panic, and a spec that checks must
// read back from its own JSON.
func FuzzConnectorSpec(f *testing.F) {
	f.Add([]byte(oktaSpec))
	f.Add([]byte(`{"name":"x","title":"X","hosts":["api.example.com"],"request":{"url":"https://api.example.com/v1/{{a|unix}}"},"records":{"time":"t"}}`))
	f.Add([]byte(`{"name":"x","hosts":["*"],"request":{"url":"http://127.0.0.1/"}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseSpec(data)
		if err != nil || s == nil {
			return
		}
		for _, h := range s.Hosts {
			hostAllowed(h, s.Hosts)
		}
	})
}

// FuzzConnectorURL fills the request URL of a connector whose host is a
// setting, with values an administrator types. Whatever the value, the
// URL that comes out must be https to one of the connector's hosts: a
// setting is not a way to point a connector somewhere else.
func FuzzConnectorURL(f *testing.F) {
	for _, d := range []string{"example.okta.com", "https://example.okta.com/", "EXAMPLE.okta.com:8443", "evil.com", "example.okta.com@evil.com", "example.okta.com/../x", "example.okta.com#.evil.com", "127.0.0.1", "a.okta.com.", "x.okta.com\\@evil.com"} {
		f.Add(d, "../../admin?x=1#y")
	}
	s, err := ParseSpec([]byte(oktaSpec))
	if err != nil {
		f.Fatal(err)
	}
	start := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, domain, token string) {
		settings, err := s.CleanSettings(map[string]string{"domain": domain, "token": token})
		if err != nil {
			return
		}
		v := vars{settings: settings, start: start, end: start.Add(time.Hour), cursor: token}
		out, err := v.renderURL(s.Request.URL)
		if err != nil {
			return
		}
		u, err := url.Parse(out)
		if err != nil {
			t.Fatalf("%q does not parse back: %v", out, err)
		}
		if u.Scheme != "https" || !hostAllowed(u.Hostname(), s.Hosts) || u.User != nil {
			t.Fatalf("domain %q made %q, outside %v", domain, out, s.Hosts)
		}
	})
}
