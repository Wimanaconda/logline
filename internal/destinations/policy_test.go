// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package destinations

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/saved"
)

// TestAddressPolicy: a destination on loopback is refused by the
// outbound address policy, at once and without retries, with the
// policy's words; marked as an internal service it is delivered. The
// sender's client is a manager of its own, which TestMain's loopback
// allowance does not reach.
func TestAddressPolicy(t *testing.T) {
	s, store := newTestSender(t)
	m := &egress.Manager{}
	s.Client = &http.Client{Transport: m.Transport(egress.PurposeDestinations, egress.Options{}), Timeout: 5 * time.Second}
	f := newFake(t)
	d, err := store.Create(Destination{Name: "Chat", Type: TypeTeams, URL: f.srv.URL + "/workflows/secret-signature"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sv, firing := sampleFiring()
	_, err = s.Send(context.Background(), sv, saved.Action{Type: TypeTeams, Destination: d.ID}, firing)
	if err == nil || !strings.Contains(err.Error(), "egress: 127.0.0.1 is a loopback address") || !strings.Contains(err.Error(), "mark the destination as an internal service on its page") || strings.Contains(err.Error(), "secret-signature") {
		t.Fatalf("not refused by the policy: %v", err)
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("%d requests reached the server", n)
	}
	log, err := store.Log(d.ID)
	if err != nil || len(log) != 1 || log[0].Attempts != 1 {
		t.Fatalf("one attempt, no retry: %+v %v", log, err)
	}

	d.Internal = true
	if _, err := store.Update(d, "admin"); err != nil {
		t.Fatal(err)
	}
	f.queue(answer{code: 202})
	if _, err := s.Send(context.Background(), sv, saved.Action{Type: TypeTeams, Destination: d.ID}, firing); err != nil {
		t.Fatalf("marked internal: %v", err)
	}
	if n := len(f.requests()); n != 1 {
		t.Fatalf("%d requests", n)
	}
}

// TestRefusalBodyIsShort: a refusing answer's body comes back as at
// most 64 bytes without control characters.
func TestRefusalBodyIsShort(t *testing.T) {
	s, store := newTestSender(t)
	f := newFake(t)
	d, err := store.Create(Destination{Name: "Chat", Type: TypeTeams, URL: f.srv.URL + "/w"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	sv, firing := sampleFiring()
	f.queue(answer{code: 400, body: "line one\r\nline two " + strings.Repeat("internal page text ", 30)})
	_, err = s.Send(context.Background(), sv, saved.Action{Type: TypeTeams, Destination: d.ID}, firing)
	if err == nil {
		t.Fatal("a 400 is a failure")
	}
	_, hint, _ := strings.Cut(err.Error(), "answered 400: ")
	if hint == "" || len(hint) > 64 || strings.ContainsAny(hint, "\r\n") {
		t.Fatalf("hint %q", hint)
	}
}
