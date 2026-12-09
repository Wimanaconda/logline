// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package apps

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/signing/signingtest"
)

// FuzzAppParse reads an app document as an upload or the library gives
// it, seeded with the built-in apps. Nothing may panic.
func FuzzAppParse(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("builtin", "*.json")) // cannot fail: the pattern is fixed
	for _, p := range files {
		if data, err := os.ReadFile(p); err == nil {
			f.Add(data)
		}
	}
	f.Add([]byte(`{"format":1,"name":"x","version":"1.0.0","requires":"9.0.0"}`))
	f.Add([]byte(`{"format":1,"unknown":true}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		Parse(data, "1.6.0") // best effort: only a panic is a finding
	})
}

// FuzzAppEnvelope opens envelopes as the engine takes them from the
// library, against a test key. Nothing may panic, and an envelope that
// opens must hold the app and the terms that were signed: a publisher
// cannot change the app, its name, its review or "official" after the
// signature (D279-1, U5).
func FuzzAppEnvelope(f *testing.F) {
	_, priv := signingtest.Keys(f)
	app := []byte(`{"format":1,"name":"acme","version":"1.0.0","title":"Acme"}`)
	reviewed := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	signed := map[string]Envelope{}
	for _, m := range []Meta{
		{Publisher: "Acme", Item: "acme/audit", Version: 3, Signed: reviewed.Add(-time.Hour)},
		{Publisher: "Carbon Hammer", Official: true, Item: "official/linux", Version: 1, Signed: reviewed, Reviewed: &reviewed},
	} {
		e := Sign(app, m, priv)
		signed[e.Signature] = e
		data, err := json.Marshal(e)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var e Envelope
		if json.Unmarshal(data, &e) != nil {
			return
		}
		got, err := e.Open()
		if err != nil {
			return
		}
		want, ok := signed[e.Signature]
		if !ok || !bytes.Equal(got, want.App) || e.Meta.SignedText() != want.Meta.SignedText() {
			t.Fatalf("a changed envelope opened: %s", data)
		}
	})
}
