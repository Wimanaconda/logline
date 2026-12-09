// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/xml"
	"io"
	"strconv"
	"strings"
	"testing"
)

func TestDarwinPlist(t *testing.T) {
	const prog, cfg = "/Library/Application Support/Logline Agent/bin/logline-agent", "/Library/Application Support/Logline Agent/agent.json"
	root := darwinPlistText(prog, cfg, "")
	if strings.Contains(root, "UserName") {
		t.Fatalf("root is the default; the plist names a user:\n%s", root)
	}
	user := darwinPlistText(prog, cfg, darwinUser)
	if !strings.Contains(user, "<key>UserName</key><string>_logline</string>") || !strings.Contains(user, "<key>GroupName</key><string>_logline</string>") {
		t.Fatalf("--run-as-user:\n%s", user)
	}
	for _, text := range []string{root, user} {
		d := xml.NewDecoder(strings.NewReader(text))
		d.Strict = true
		for {
			_, err := d.Token()
			if err != nil {
				if err != io.EOF {
					t.Fatalf("not well-formed XML: %v\n%s", err, text)
				}
				break
			}
		}
		if !strings.Contains(text, "<string>"+prog+"</string>") || !strings.Contains(text, "<string>"+cfg+"</string>") {
			t.Fatalf("paths:\n%s", text)
		}
	}
}

func TestFreeSystemID(t *testing.T) {
	listing := "_amavisd                 83\n_analyticsd              263\n_logd                    272\nalice                    501\nroot                     0\n_x 300\n_y 301\n"
	if id, ok := freeSystemID(listing, 300, 499); !ok || id != 302 {
		t.Fatalf("got %d %v", id, ok)
	}
	full := ""
	for i := 300; i <= 302; i++ {
		full += "_u " + strconv.Itoa(i) + "\n"
	}
	if _, ok := freeSystemID(full, 300, 302); ok {
		t.Fatal("found an id in a full range")
	}
}
