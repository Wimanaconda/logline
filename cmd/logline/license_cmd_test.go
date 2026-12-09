// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/support"
)

// TestLicenseShim: every `logline license` subcommand of 1.8, with the
// flags it took, exits 0 with the one-line note on stderr and nothing
// else; `license agreement` prints the license text on stdout first and
// `license show --json` the status the API answers.
func TestLicenseShim(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"show"},
		{"show", "--root", "/tmp/x", "--file", "/etc/logline/logline.license"},
		{"install", "/tmp/logline.license"},
		{"check-in", "--server", "https://example.invalid"},
		{"beacon", "--show"},
		{"lease", "install", "/tmp/lease"},
		{"agreement", "--accept"},
		{"fingerprint"},
		{"keygen", "--out", "/tmp/keys"},
		{"sign", "--key", "k.pem", "--licensee", "Acme", "--days", "365", "--lease-days", "0"},
		{"sign-lease", "--key", "k.pem", "--license", "l", "--days", "14"},
		{"nonsense", "--unknown-flag"},
	} {
		var out, errb bytes.Buffer
		if err := licenseShim(args, &out, &errb); err != nil {
			t.Errorf("license %v: %v", args, err)
		}
		if errb.String() != install.NoLicenseNote+"\n" {
			t.Errorf("license %v: stderr %q", args, errb.String())
		}
		if len(args) > 0 && args[0] == "agreement" {
			if out.String() != logline.License || !strings.Contains(out.String(), "Apache License") {
				t.Errorf("license agreement: stdout is not the license text (%d bytes)", out.Len())
			}
		} else if out.Len() != 0 {
			t.Errorf("license %v: stdout %q", args, out.String())
		}
	}
	var out, errb bytes.Buffer
	if err := licenseShim([]string{"show", "--json"}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["mode"] != "licensed" || got["required"] != false || got["license"] != "Apache-2.0" || len(got) != 3 {
		t.Fatalf("show --json: %s %v", out.String(), err)
	}
	if !strings.Contains(install.NoLicenseNote, "Apache License 2.0 since 1.9.0") || !strings.Contains(install.NoLicenseNote, "goes away in 2.0") {
		t.Fatalf("the note: %q", install.NoLicenseNote)
	}
	// Through the command line: exit 0.
	if err := run([]string{"license", "show"}); err != nil {
		t.Fatalf("logline license show: %v", err)
	}
}

// TestAcceptLicenseFlagsParse: --accept-license (and install's --license
// FILE, serve's --license and --license-server) still parse wherever
// they did, so scripts written for 1.8 run unchanged. upgrade is stopped
// right after its flags by an unexpected argument, install by
// --artifacts, which only prints.
func TestAcceptLicenseFlagsParse(t *testing.T) {
	if err := run([]string{"upgrade", "--yes", "--accept-license", "extra"}); err == nil || !strings.Contains(err.Error(), `"extra"`) || strings.Contains(err.Error(), "not defined") {
		t.Errorf("upgrade: %v", err)
	}
	out := captureStdout(t, func() error {
		return run([]string{"install", "--yes", "--accept-license", "--license", "/tmp/logline.license", "--artifacts"})
	})
	if !strings.Contains(out, "# amd64") {
		t.Errorf("install --artifacts: %q", out)
	}
	// serve's flags, parsed the way serve parses them.
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("license", "", "")
	fs.String("license-server", "", "")
	if err := fs.Parse([]string{"--license", "/etc/logline/logline.license", "--license-server", "https://logline.cloud/api/license/lease"}); err != nil {
		t.Fatal(err)
	}
}

// TestSupportBundleSendRecords: `support-bundle --send` records its case
// with the claim code in the document the UI keeps the cases it sent in,
// so the engine follows it; the case carries no license and no host.
func TestSupportBundleSendRecords(t *testing.T) {
	var opened map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/cases":
			_ = json.NewDecoder(r.Body).Decode(&opened)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "SC-CLI1", "url": "https://logline.cloud/account/support/SC-CLI1", "claim": "CLAIMCLI0001",
				"upload": map[string]any{"url": "http://" + r.Host + "/upload/SC-CLI1", "method": "PUT"}})
		case r.Method == http.MethodPut:
			_, _ = io.Copy(io.Discard, r.Body)
		case strings.HasSuffix(r.URL.Path, "/complete"):
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "SC-CLI1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	bundle := t.TempDir() + "/bundle.tar.gz"
	if err := os.WriteFile(bundle, bytes.Repeat([]byte("x"), 100), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	c := support.Case{Kind: support.KindBundle, Subject: "From the shell", Text: "hello", Parts: []string{"doctor"}, Bundle: bundle}
	if err := sendSupportCase(context.Background(), support.Sender{URL: srv.URL + "/cases", Version: "test"}, c, 100, func() (state.Store, error) { return st, nil }, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "sent case SC-CLI1") || !strings.Contains(out.String(), "claim code CLAIMCLI0001") || !strings.Contains(out.String(), "recorded") {
		t.Fatalf("output: %s", out.String())
	}
	for _, f := range []string{"license", "host"} {
		if _, has := opened[f]; has {
			t.Errorf("the case carries %s", f)
		}
	}
	list, err := support.ReadSent(st)
	if err != nil || len(list) != 1 {
		t.Fatalf("sent list: %+v %v", list, err)
	}
	if got := list[0]; got.ID != "SC-CLI1" || got.Claim != "CLAIMCLI0001" || got.Kind != "bundle" || got.Subject != "From the shell" || got.Bytes != 100 || got.At.IsZero() {
		t.Fatalf("recorded: %+v", got)
	}
	// Nowhere to record (a rehearsal root): sent, nothing recorded, no error.
	out.Reset()
	if err := sendSupportCase(context.Background(), support.Sender{URL: srv.URL + "/cases", Version: "test"}, c, 100, func() (state.Store, error) { return nil, nil }, &out); err != nil || strings.Contains(out.String(), "recorded") {
		t.Fatalf("without a store: %v %s", err, out.String())
	}
}

func captureStdout(t *testing.T, f func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	prev := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r) // best effort: a short read shows up as missing output in the assertions
		done <- buf.String()
	}()
	ferr := f()
	os.Stdout = prev
	_ = w.Close() // best effort: closing the write end ends the copy; nothing is left to lose
	out := <-done
	_ = r.Close() // best effort: the pipe has been drained
	if ferr != nil {
		t.Fatalf("%v\n%s", ferr, out)
	}
	return out
}
