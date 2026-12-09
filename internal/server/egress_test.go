// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

func egressTestEnv(t *testing.T, releaseServer string) (*testEnv, *egress.Manager) {
	t.Helper()
	m := &egress.Manager{Getenv: func(string) string { return "" }}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		store := egress.OpenStore(st, secrets.Generate())
		if err := m.Use(store); err != nil {
			t.Fatal(err)
		}
		c.Egress, c.EgressManager, c.ReleaseServer = store, m, releaseServer
	})
	return env, m
}

// TestEgressAPI: the setting is read without its password, written with
// the version read, tested through on save, and the password is in no
// answer, no audit line and no file but sealed.
func TestEgressAPI(t *testing.T) {
	var tested string
	rel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { tested = r.URL.Path; io.WriteString(w, "ok") }))
	t.Cleanup(rel.Close)
	env, m := egressTestEnv(t, rel.URL+"/api/releases")
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/egress", ""); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/egress", "")
	eg := body["egress"].(map[string]any)
	if code != 200 || eg["mode"] != "environment" || eg["version"] != "" || eg["password_set"] != false {
		t.Fatalf("get: %d %v", code, body)
	}
	const pw = "Sup3r-Proxy-Secret"
	put := `{"mode":"manual","url":"http://proxy.corp.example:8080","username":"svc-logline","password":"` + pw + `","no_proxy":["127.0.0.0/8",".corp.example"],"version":""}`
	code, body = call(t, env.admin, env.srv, "PUT", "/api/egress", put)
	if code != 200 {
		t.Fatalf("put: %d %v", code, body)
	}
	eg = body["egress"].(map[string]any)
	if eg["password_set"] != true || eg["mode"] != "manual" || eg["version"] == "" {
		t.Fatalf("put answer: %v", body)
	}
	// The save tested the release manifest the update check asks for
	// (loopback here, so direct).
	tr := body["test"].(map[string]any)
	if tr["ok"] != true || tr["status"].(float64) != 200 || tested != "/api/releases/latest" {
		t.Fatalf("the save's test: %v (path %q)", tr, tested)
	}
	if r := m.RouteOf("https://logline.cloud/"); r.Via != "proxy" || r.Proxy != "http://svc-logline@proxy.corp.example:8080" && r.Proxy != "http://proxy.corp.example:8080" {
		t.Fatalf("the manager did not take the save: %+v", r)
	}
	// A stale version is refused.
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/egress", put); code != 409 {
		t.Fatalf("stale put: %d", code)
	}
	// Omitting the password keeps it; the version comes from the answer.
	v := eg["version"].(string)
	code, body = call(t, env.admin, env.srv, "PUT", "/api/egress", `{"mode":"manual","url":"http://proxy.corp.example:8080","username":"svc-logline","version":"`+v+`"}`)
	if code != 200 || body["egress"].(map[string]any)["password_set"] != true {
		t.Fatalf("keep: %d %v", code, body)
	}
	// A refused setting says why and changes nothing.
	v = body["egress"].(map[string]any)["version"].(string)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/egress", `{"mode":"manual","url":"http://u:p@proxy.example:1","version":"`+v+`"}`); code != 400 || !strings.Contains(body["error"].(string), "credentials") {
		t.Fatalf("credentials in the URL: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "PUT", "/api/egress", `{"mode":"manual","url":"http://proxy.example:1"}`); code != 400 {
		t.Fatalf("no version: %d", code)
	}
	// The password is nowhere but sealed in egress.json.
	for _, dir := range []string{env.dir, env.server.cfg.Root} {
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			b, _ := os.ReadFile(p) // best effort: a file gone since the walk saw it
			if strings.Contains(string(b), pw) {
				t.Errorf("%s holds the password", p)
			}
			if filepath.Base(p) == egress.File && !strings.Contains(string(b), secrets.Prefix) {
				t.Errorf("egress.json holds no sealed password: %s", b)
			}
			return nil
		})
	}
	audit := readAll(t, env.dir, "audit")
	if !strings.Contains(audit, `"egress.update"`) || !strings.Contains(audit, `"password_changed":true`) {
		t.Fatalf("audit: %s", audit)
	}
	raw, _ := json.Marshal(body) // cannot fail: decoded JSON
	if strings.Contains(string(raw), pw) {
		t.Fatal("an answer holds the password")
	}
}

func readAll(t *testing.T, dir, sub string) string {
	t.Helper()
	var b strings.Builder
	filepath.WalkDir(filepath.Join(dir, sub), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			data, _ := os.ReadFile(p) // best effort: a file gone since the walk saw it
			b.Write(data)
		}
		return nil
	})
	return b.String()
}

// TestEgressTestNamesTheIssuer: a server whose certificate comes from a
// CA the system does not know is named by its issuer, the
// destinations list carries the outcome, and with the CA in the bundle
// the test passes.
func TestEgressTestNamesTheIssuer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Corp Inspection Root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafT, ca, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	env, _ := egressTestEnv(t, srv.URL+"/api/releases")
	code, body := call(t, env.admin, env.srv, "POST", "/api/egress/test", `{"url":"`+srv.URL+`/"}`)
	if code != 200 || body["ok"] != false || body["inspected"] != true || body["issuer"] != "Corp Inspection Root" || !strings.Contains(body["message"].(string), "Add that root CA under Trusted CA") {
		t.Fatalf("test: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/egress/destinations", "")
	if code != 200 {
		t.Fatalf("destinations: %d %v", code, body)
	}
	var rel map[string]any
	for _, d := range body["destinations"].([]any) {
		if d.(map[string]any)["feature"] == "Upgrade" {
			rel = d.(map[string]any)
		}
	}
	if rel == nil || rel["last"] == nil || rel["route"].(map[string]any)["via"] != "direct" {
		t.Fatalf("release destination: %v", body["destinations"])
	}
	// With the CA in the bundle the same test passes, and says the
	// bundle trusted it.
	pemCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	b, _ := json.Marshal(map[string]any{"mode": "environment", "ca_bundle": pemCA, "version": ""}) // cannot fail: plain values
	code, body = call(t, env.admin, env.srv, "PUT", "/api/egress", string(b))
	if code != 200 {
		t.Fatalf("put: %d %v", code, body)
	}
	cas := body["egress"].(map[string]any)["cas"].([]any)
	if len(cas) != 1 || cas[0].(map[string]any)["subject"] != "Corp Inspection Root" || cas[0].(map[string]any)["in_system"] != false {
		t.Fatalf("cas: %v", cas)
	}
	if tr := body["test"].(map[string]any); tr["ok"] != true || tr["trusted_by"] != "bundle" {
		t.Fatalf("the save's test: %v", tr)
	}
	if !strings.Contains(readAll(t, env.dir, "audit"), `"egress.test"`) {
		t.Fatal("no egress.test in the audit")
	}
}
