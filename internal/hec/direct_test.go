// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package hec

import (
	"net/http"
	"testing"
)

// TestUpstreamNeverProxied: the front's requests to Vector on this host
// never follow a proxy in the environment (D-PX-8).
func TestUpstreamNeverProxied(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	f := New(Options{})
	tr, ok := f.o.Client.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("the upstream client may be proxied: %T", f.o.Client.Transport)
	}
}
