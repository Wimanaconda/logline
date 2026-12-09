// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package connector

import (
	"net/http"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
)

func TestAddressHosts(t *testing.T) {
	for h, want := range map[string]bool{
		"10.0.0.5": true, "192.168.*.10": true, "*.0.0.1": true, "127.0.0.1": true,
		"example.com": false, "api.1password.com": false, "*.okta.com": false, "1.2.3": false, "1.2.3.4.5": false,
	} {
		if IsAddressHost(h) != want {
			t.Errorf("IsAddressHost(%q) = %v", h, !want)
		}
	}
	s := &Spec{Hosts: []string{"example.com", "10.0.0.5"}}
	if got := s.AddressHosts(); len(got) != 1 || got[0] != "10.0.0.5" {
		t.Fatalf("AddressHosts: %v", got)
	}
}

// TestGuardMarksInternal: the connector of an app installed with its
// internal endpoints acknowledged marks its requests for the outbound
// address policy; another's are not marked.
func TestGuardMarksInternal(t *testing.T) {
	var seen []bool
	probe := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, egress.IsInternal(r.Context()))
		return &http.Response{StatusCode: 200, Body: http.NoBody, Request: r}, nil
	})
	for _, internal := range []bool{true, false} {
		c := newHTTPClient([]string{"example.com"}, probe, false, internal)
		resp, err := c.Get("https://example.com/x")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if len(seen) != 2 || !seen[0] || seen[1] {
		t.Fatalf("marked: %v", seen)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
