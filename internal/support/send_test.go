// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeCases is a server implementing the support-cases contract in its
// three steps: POST JSON opens the case (201 with the id, the link, a
// claim code, and for a bundle the signed upload
// address), PUT stores the archive, POST .../complete checks the object
// and its size. Refusals carry a message.
type fakeCases struct {
	t       *testing.T
	mu      sync.Mutex
	status  int    // a refusal for step one, 0 for none
	message string // its message
	// noUpload answers step one without an upload address.
	noUpload bool
	// loseUpload drops the uploaded bytes so complete answers 409.
	loseUpload bool
	calls      int
	last       map[string]any // step one's body
	lastUA     string
	putHeaders http.Header
	putBytes   []byte
	complete   map[string]any // step three's body
	completed  bool
}

func (f *fakeCases) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastUA = r.Header.Get("User-Agent")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/cases":
		f.calls++
		if r.Header.Get("Content-Type") != "application/json" {
			f.t.Errorf("step one Content-Type %q", r.Header.Get("Content-Type"))
		}
		f.last = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&f.last)
		if f.status != 0 {
			w.WriteHeader(f.status)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": f.message})
			return
		}
		id := fmt.Sprintf("SC-%04d", f.calls)
		out := map[string]any{"id": id, "url": "https://logline.cloud/account/support/" + id}
		out["claim"] = "ABCDEFGHJKLM"
		if f.last["kind"] == KindBundle && !f.noUpload || f.last["bundle_bytes"] != nil && !f.noUpload {
			out["upload"] = map[string]any{"url": "http://" + r.Host + "/upload/" + id, "method": "PUT", "headers": map[string]string{"Content-Type": "application/gzip", "x-upsert": "true"}, "expires": "2026-11-16T12:00:00Z"}
		}
		f.putBytes, f.completed, f.complete = nil, false, nil
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/upload/"):
		f.putHeaders = r.Header.Clone()
		if r.ContentLength <= 0 {
			f.t.Error("the upload must carry its length")
		}
		b, _ := io.ReadAll(r.Body)
		if !f.loseUpload {
			f.putBytes = b
		}
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/complete"):
		f.complete = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&f.complete)
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/cases/"), "/complete")
		if id != fmt.Sprintf("SC-%04d", f.calls) {
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "no such case"})
			return
		}
		sum := sha256.Sum256(f.putBytes)
		if f.putBytes == nil || float64(len(f.putBytes)) != f.complete["bundle_bytes"] || hex.EncodeToString(sum[:]) != f.complete["sha256"] {
			w.WriteHeader(409)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "the bundle is missing or its size differs"})
			return
		}
		f.completed = true
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id, "url": "https://logline.cloud/account/support/" + id})
	default:
		w.WriteHeader(404)
	}
}

func writeBundleFile(t *testing.T, size int) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "logline-support-test.tar.gz")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSend(t *testing.T) {
	f := &fakeCases{t: t}
	srv := httptest.NewServer(f)
	defer srv.Close()
	s := Sender{URL: srv.URL + "/cases", Version: "1.3.0-test"}
	ctx := context.Background()

	t.Run("a bundle in three steps, proven by its claim code", func(t *testing.T) {
		path := writeBundleFile(t, 1234)
		rc, err := s.Send(ctx, Case{Kind: KindBundle, Subject: "Vector restarts", Text: "every hour", Parts: []string{"config", "logs"}, Bundle: path})
		if err != nil || rc.ID != "SC-0001" || rc.URL == "" || rc.Claim != "ABCDEFGHJKLM" {
			t.Fatalf("%+v %v", rc, err)
		}
		want := map[string]any{"kind": "bundle", "subject": "Vector restarts", "text": "every hour", "version": "1.3.0-test", "bundle_bytes": float64(1234)}
		for k, v := range want {
			if f.last[k] != v {
				t.Errorf("field %s: %v, want %v", k, f.last[k], v)
			}
		}
		if parts, _ := f.last["parts"].([]any); len(parts) != 2 || parts[0] != "config" || parts[1] != "logs" {
			t.Errorf("parts: %v", f.last["parts"])
		}
		// Since 1.9.0 no license and no host fingerprint is sent.
		for _, absent := range []string{"license", "host"} {
			if _, ok := f.last[absent]; ok {
				t.Errorf("step one sent %s", absent)
			}
			if _, ok := f.complete[absent]; ok {
				t.Errorf("the completion sent %s", absent)
			}
		}
		if len(f.putBytes) != 1234 || f.putHeaders.Get("Content-Type") != "application/gzip" || f.putHeaders.Get("x-upsert") != "true" {
			t.Errorf("upload: %d bytes, headers %v", len(f.putBytes), f.putHeaders)
		}
		if !f.completed || f.complete["bundle_bytes"] != float64(1234) || f.complete["claim"] != "ABCDEFGHJKLM" {
			t.Errorf("complete: %v", f.complete)
		}
		if f.lastUA != "logline/1.3.0-test" {
			t.Errorf("User-Agent %q", f.lastUA)
		}
	})
	t.Run("a message gets a claim code and stops after step one", func(t *testing.T) {
		rc, err := s.Send(ctx, Case{Kind: KindMessage, Subject: "Hello", Text: "A question."})
		if err != nil || rc.Claim != "ABCDEFGHJKLM" || rc.ID != "SC-0002" {
			t.Fatalf("%+v %v", rc, err)
		}
		for _, absent := range []string{"license", "host", "parts", "bundle_bytes"} {
			if _, ok := f.last[absent]; ok {
				t.Errorf("field %s sent empty", absent)
			}
		}
		if f.putBytes != nil || f.complete != nil {
			t.Error("a message uploads nothing")
		}
	})
	t.Run("a bug with a bundle: the claim completes it", func(t *testing.T) {
		rc, err := s.Send(ctx, Case{Kind: KindBug, Subject: "Panic", Text: "Logline bug report", Bundle: writeBundleFile(t, 10), Parts: Parts})
		if err != nil || rc.ID == "" || f.last["kind"] != "bug" || len(f.putBytes) != 10 || !f.completed {
			t.Fatalf("%+v %v %v", rc, err, f.last)
		}
		if f.complete["claim"] != "ABCDEFGHJKLM" || f.complete["license"] != nil {
			t.Errorf("complete: %v", f.complete)
		}
	})
	t.Run("refusals of step one carry the service's message", func(t *testing.T) {
		for _, c := range []struct {
			status int
			msg    string
		}{{400, "subject is required"}, {413, "the bundle is over 64 MiB"}, {429, "more than 20 cases today; try tomorrow"}, {500, "storage failed"}} {
			f.status, f.message = c.status, c.msg
			_, err := s.Send(ctx, Case{Kind: KindMessage, Subject: "x", Text: "y"})
			var se *ServerError
			if !errors.As(err, &se) || se.Status != c.status || err.Error() != c.msg {
				t.Errorf("%d: %v", c.status, err)
			}
		}
		f.status, f.message = 0, ""
	})
	t.Run("a lost upload is a 409 the case survives", func(t *testing.T) {
		f.loseUpload = true
		rc, err := s.Send(ctx, Case{Kind: KindBundle, Subject: "x", Text: "y", Bundle: writeBundleFile(t, 50)})
		f.loseUpload = false
		var ue *UploadError
		var se *ServerError
		if !errors.As(err, &ue) || ue.Receipt.ID == "" || rc.ID != ue.Receipt.ID || !errors.As(err, &se) || se.Status != 409 || !strings.Contains(err.Error(), "size differs") {
			t.Errorf("%+v %v", rc, err)
		}
	})
	t.Run("no upload address is reported with the open case", func(t *testing.T) {
		f.noUpload = true
		rc, err := s.Send(ctx, Case{Kind: KindBundle, Subject: "x", Text: "y", Bundle: writeBundleFile(t, 5)})
		f.noUpload = false
		var ue *UploadError
		if !errors.As(err, &ue) || rc.ID == "" || !strings.Contains(err.Error(), "no upload address") {
			t.Errorf("%+v %v", rc, err)
		}
	})
	t.Run("checked before anything is sent", func(t *testing.T) {
		f.last = nil
		bad := []Case{
			{Kind: "ticket", Subject: "x", Text: "y"},
			{Kind: KindMessage, Subject: "", Text: "y"},
			{Kind: KindMessage, Subject: strings.Repeat("s", 201), Text: "y"},
			{Kind: KindMessage, Subject: "x", Text: strings.Repeat("t", 20001)},
			{Kind: KindBundle, Subject: "x", Text: "y"},
			{Kind: KindBundle, Subject: "x", Text: "y", Bundle: filepath.Join(t.TempDir(), "missing.tar.gz")},
		}
		for _, c := range bad {
			if _, err := s.Send(ctx, c); err == nil {
				t.Errorf("%+v was sent", c)
			}
		}
		if f.last != nil {
			t.Error("a refused case reached the service")
		}
	})
	t.Run("the cap", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "big.tar.gz")
		big, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := big.Truncate(MaxBundleBytes + 1); err != nil {
			t.Fatal(err)
		}
		big.Close()
		f.last = nil
		_, err = s.Send(ctx, Case{Kind: KindBundle, Subject: "x", Text: "y", Bundle: path})
		if err == nil || !strings.Contains(err.Error(), "64 MiB") || f.last != nil {
			t.Errorf("over the cap: %v", err)
		}
	})
	t.Run("the server from the environment", func(t *testing.T) {
		t.Setenv(ServerEnv, "http://127.0.0.1:1/cases")
		if got := (Sender{}).Server(); got != "http://127.0.0.1:1/cases" {
			t.Errorf("Server(): %s", got)
		}
		if got := (Sender{URL: "http://x/"}).Server(); got != "http://x/" {
			t.Errorf("Server() with URL: %s", got)
		}
		t.Setenv(ServerEnv, "")
		if got := (Sender{}).Server(); got != DefaultServer {
			t.Errorf("Server() default: %s", got)
		}
		if got := CompleteURL(DefaultServer, "SC-7K3Q"); got != "https://logline.cloud/api/support/cases/SC-7K3Q/complete" {
			t.Errorf("CompleteURL: %s", got)
		}
	})
}
