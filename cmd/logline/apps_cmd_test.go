// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/apps"
	"github.com/Wimanaconda/logline/internal/signing/signingtest"
)

const testAppDoc = `{
  "format": 1, "name": "acme", "version": "1.0.0", "title": "Acme", "description": "Acme's audit log.", "publisher": "Acme Inc.",
  "connectors": [{
    "name": "audit", "title": "Audit log", "hosts": ["example.com"],
    "settings": [{"name": "token", "title": "Token", "type": "secret", "required": true}],
    "auth": {"type": "header", "name": "Authorization", "value": "Bearer {{token}}"},
    "request": {"url": "https://example.com/audit", "query": {"since": "{{window.start}}"}},
    "records": {"path": "items", "time": "ts", "id": "id"},
    "event": {"sourcetype": "acme:audit"}
  }]
}`

// A file is a library envelope, whose review the installed app records
// as the library signed it, or a bare document, which nobody reviewed
// and which needs --unsigned (D279-2).
func TestReadAppFileReview(t *testing.T) {
	_, priv := signingtest.Keys(t)
	reviewed := time.Date(2026, 11, 16, 8, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		meta   apps.Meta
		review string
		source string
	}{
		{"reviewed", apps.Meta{Publisher: "Ada", Item: "acme-x1", Version: 2, Signed: time.Now(), Reviewed: &reviewed}, "reviewed by staff on 2026-11-16", "library, published by Ada"},
		{"before review", apps.Meta{Publisher: "Carbon Hammer", Official: true, Item: "acme-x1", Version: 1, Signed: time.Now()}, "published before review existed", "library, official"},
	} {
		// Marshalling compacts the app's bytes, so they are signed compact.
		var compact bytes.Buffer
		json.Compact(&compact, []byte(testAppDoc))
		env := apps.Sign(compact.Bytes(), tc.meta, priv)
		raw, _ := json.Marshal(env)
		a, src, err := readAppFile(raw, false)
		if err != nil || a.Name != "acme" {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if src.Review() != tc.review || sourceText(src) != tc.source {
			t.Errorf("%s: %q, %q", tc.name, src.Review(), sourceText(src))
		}
	}
	if _, _, err := readAppFile([]byte(testAppDoc), false); err == nil || !strings.Contains(err.Error(), "nobody reviewed it") || !strings.Contains(err.Error(), "--unsigned") {
		t.Errorf("bare document: %v", err)
	}
	_, src, err := readAppFile([]byte(testAppDoc), true)
	if err != nil {
		t.Fatal(err)
	}
	if src.Kind != apps.FromFile || src.Review() != "unreviewed: from a file, published by Acme Inc." || sourceText(src) != "a file, not signed" {
		t.Errorf("file: %+v, %q", src, src.Review())
	}
}
