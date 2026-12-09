// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/vector"
)

// A sample line goes through an input and a sourcetype in real Vector
// (the pinned image with Docker) as the Inputs page tries it.
func TestTrialThroughVector(t *testing.T) {
	r, err := vector.Find()
	if err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	in := &Input{ID: "secure", Type: InputSyslog, Port: 5516, Index: "os", Sourcetype: "linux_secure"}
	var st *Sourcetype
	for _, b := range Builtins() {
		if b.Name == "linux_secure" {
			st = &b
		}
	}
	out, err := Trial(ctx, r, in, st, []string{"<38>Nov  5 14:22:04 bastion sshd[2240]: Failed password for invalid user admin from 203.0.113.40 port 40112 ssh2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 {
		t.Fatalf("%d events", len(out))
	}
	ev := out[0]
	f, _ := ev["fields"].(map[string]any)
	if ev["index"] != "os" || ev["source"] != "syslog:5516" || ev["sourcetype"] != "linux_secure" || ev["host"] != "bastion" ||
		f["action"] != "failure" || f["user"] != "admin" || f["src"] != "203.0.113.40" || f["input_id"] != "secure" {
		t.Errorf("event: %v", ev)
	}
	// Without a sourcetype the line is kept as it came.
	out, err = Trial(ctx, r, &Input{ID: "raw", Type: InputTCP, Port: 5600}, nil, []string{"hello"}, "h1")
	if err != nil || len(out) != 1 || out[0]["_raw"] != "hello" || out[0]["source"] != "tcp:5600" || out[0]["index"] != "main" {
		t.Errorf("raw: %v %v", err, out)
	}
	if f, _ := out[0]["fields"].(map[string]any); f["input_id"] != "raw" || len(f) != 1 {
		t.Errorf("raw fields: %v", out[0]["fields"])
	}
	// The input that took the event in wins over an input_id field the
	// event carries itself, here a JSON line parsed into the fields.
	var js *Sourcetype
	for _, b := range Builtins() {
		if b.Name == "json" {
			js = &b
		}
	}
	out, err = Trial(ctx, r, &Input{ID: "app", Type: InputTCP, Port: 5601, Sourcetype: "json"}, js, []string{`{"input_id":"spoofed","msg":"hi"}`}, "h1")
	if err != nil || len(out) != 1 {
		t.Fatalf("json: %v %v", err, out)
	}
	if f, _ := out[0]["fields"].(map[string]any); f["input_id"] != "app" || f["msg"] != "hi" {
		t.Errorf("json fields: %v", out[0]["fields"])
	} // A Filebeat-shaped line carries an input object of its own; its keys
	// survive beside input_id (an input field would have replaced them).
	out, err = Trial(ctx, r, &Input{ID: "beats", Type: InputTCP, Port: 5602, Sourcetype: "json"}, js, []string{`{"input":{"type":"log"},"message":"x"}`}, "h1")
	if err != nil || len(out) != 1 {
		t.Fatalf("filebeat: %v %v", err, out)
	}
	beats, _ := out[0]["fields"].(map[string]any)
	nested, _ := beats["input"].(map[string]any)
	if nested["type"] != "log" || beats["input_id"] != "beats" {
		t.Errorf("filebeat fields: %v", out[0]["fields"])
	}
}
