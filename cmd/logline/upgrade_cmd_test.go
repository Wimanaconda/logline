// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/signing"
)

// TestUpgradeFetchFailures: every way `logline upgrade fetch` (the
// page's "Fetch from logline.cloud") can fail says what happened, that
// nothing was staged, and what to do; and nothing is left in the
// staging directory (#357).
func TestUpgradeFetchFailures(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signing.SetKeysForTest(pub))
	bin := append([]byte{0x7f, 'E', 'L', 'F'}, bytes.Repeat([]byte("1.4.1 "), 4000)...)
	s := sha256.Sum256(bin)
	name := release.BinaryName(runtime.GOARCH)
	good := release.Sign(release.Manifest{Version: "1.4.1", Released: "2026-11-20", Signed: time.Now(),
		Files: []release.File{{Name: name, SHA256: hex.EncodeToString(s[:]), Size: int64(len(bin))}}}, priv)
	bad := good
	bad.Notes = "changed on the way" // the signature no longer covers it

	// mode says how the fake site answers the download; body is what the
	// last download sent.
	mode, body := "", ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/latest"):
			if mode == "signature" {
				json.NewEncoder(w).Encode(bad)
				return
			}
			json.NewEncoder(w).Encode(good)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/1.4.1/"+name):
			b, _ := io.ReadAll(r.Body)
			body = string(b)
			switch mode {
			case "refused":
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte(`{"message":"not today"}`))
			case "cut":
				// Announce the whole file, send a third, close.
				hj, _ := w.(http.Hijacker)
				conn, buf, err := hj.Hijack()
				if err != nil {
					return
				}
				fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: application/octet-stream\r\n\r\n", len(bin))
				buf.Write(bin[:len(bin)/3])
				buf.Flush()
				conn.Close()
			case "checksum":
				other := bytes.Repeat([]byte("x"), len(bin))
				w.Write(other)
			default:
				w.Write(bin)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// A host with no license file: since 1.9.0 every host fetches.
	newHost := func(t *testing.T) (string, install.Paths) {
		root := t.TempDir()
		return root, install.Paths{Root: root}
	}
	staged := func(t *testing.T, p install.Paths) {
		t.Helper()
		entries, _ := os.ReadDir(p.Upgrades())
		for _, e := range entries {
			t.Errorf("left in the staging directory: %s", e.Name())
		}
	}
	cases := []struct {
		name, mode, server string
		free               int64
		want               []string
	}{
		{"unreachable", "", "http://127.0.0.1:1/api/releases", 0, []string{"logline.cloud did not answer", "Nothing was staged", "port 443", "upload it with its manifest"}},
		{"signature", "signature", "", 0, []string{"signature does not verify", "never used", "do not upgrade from it"}},
		{"refused", "refused", "", 0, []string{"answered 403: not today", "Nothing was staged", "refused the download"}},
		{"cut off", "cut", "", 0, []string{"bytes arrived", "cut off", "partial file was removed", "Fetch again"}},
		{"checksum", "checksum", "", 0, []string{"is not release 1.4.1's", "was not staged", "Fetch it again"}},
		{"disk space", "", "", 1 << 20, []string{"1.0 MiB free", "Free space on the filesystem", "Nothing was staged"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mode = c.mode
			server := c.server
			if server == "" {
				server = srv.URL + "/api/releases"
			}
			t.Setenv(release.ServerEnv, server)
			free := c.free
			old := diskFree
			diskFree = func(string) (int64, int64, error) {
				if free > 0 {
					return free, 100 << 30, nil
				}
				return 50 << 30, 100 << 30, nil
			}
			defer func() { diskFree = old }()
			root, p := newHost(t)
			var err error
			captureStdout(t, func() error {
				err = upgradeFetchCmd([]string{"--root", root})
				return nil
			})
			if err == nil {
				t.Fatal("the fetch did not fail")
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the error does not say %q:\n%s", w, err)
				}
			}
			staged(t, p)
		})
	}

	// And the fetch that works stages the release.
	t.Run("ok", func(t *testing.T) {
		mode = ""
		t.Setenv(release.ServerEnv, srv.URL+"/api/releases")
		root, p := newHost(t)
		out := captureStdout(t, func() error { return upgradeFetchCmd([]string{"--root", root}) })
		if _, err := (release.Staging{Dir: p.Upgrades()}).Get("1.4.1"); err != nil {
			t.Fatalf("not staged: %v\n%s", err, out)
		}
		if body != "{}" {
			t.Errorf("the download sent %q, want {}", body)
		}
		sc := bufio.NewScanner(strings.NewReader(out))
		steps := 0
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "==> [") {
				steps++
			}
		}
		if steps != 3 {
			t.Errorf("%d steps:\n%s", steps, out)
		}
	})
}
