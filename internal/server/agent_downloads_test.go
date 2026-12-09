// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/agentd"
	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/state"
)

// buildDir is a directory of agent builds, as mkagents writes one, with
// a stand-in program for linux/amd64.
func buildDir(t *testing.T, program string) string {
	t.Helper()
	dir := t.TempDir()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	io.WriteString(zw, program)
	zw.Close()
	name := "logline-agent-linux-amd64.gz"
	if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(program))
	m := agentbuilds.Manifest{Version: "1.2.3", Builds: []agentbuilds.Build{{OS: "linux", Arch: "amd64", Version: "1.2.3", File: name,
		Size: int64(b.Len()), RawSize: int64(len(program)), SHA256: hex.EncodeToString(sum[:])}}}
	data, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(dir, agentbuilds.ManifestFile), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// testCAPEM is a self-signed CA certificate.
func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestAgentDownload(t *testing.T) {
	builds, err := agentbuilds.Load(buildDir(t, "#!/bin/sh\necho agent\n"))
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Deploy = deploy.New(st)
		c.AgentBuilds = builds
		c.AgentTrust = func() (string, bool) { return testCAPEM(t), false }
	})
	pat := env.account(t, "pat", auth.RolePower)

	// The page lists the build and what a download would say.
	code, body := call(t, env.admin, env.srv, "GET", "/api/agents", "")
	if code != 200 || len(body["builds"].([]any)) != 1 || body["download"].(map[string]any)["pinned"] != true {
		t.Fatalf("agents: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "POST", "/api/agent-downloads", `{"os":"linux","arch":"amd64"}`); code != 403 {
		t.Errorf("a power user downloaded: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/agent-downloads", `{"os":"darwin","arch":"arm64"}`); code != 404 || !strings.Contains(body["error"].(string), "darwin/arm64") {
		t.Errorf("no build: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/agent-downloads", `{"os":"linux","arch":"amd64","servers":["http://plain"]}`); code != 400 {
		t.Errorf("an http server: %d", code)
	}

	// A download: the archive, with agent.json the agent reads.
	req, _ := http.NewRequest("POST", env.srv.URL+"/api/agent-downloads", strings.NewReader(`{"os":"linux","arch":"amd64","tags":["web"],"days":2,"servers":["https://logline.example:8443/"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ClientHeader, "web")
	res, err := env.admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(res.Header.Get("Content-Disposition"), "logline-agent-1.2.3-linux-amd64.tar.gz") || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("download: %d %v", res.StatusCode, res.Header)
	}
	zr, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		files[filepath.Base(h.Name)] = b
	}
	if string(files["logline-agent"]) != "#!/bin/sh\necho agent\n" || files["install.sh"] == nil || files["README.txt"] == nil {
		t.Fatalf("files: %v", len(files))
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	os.WriteFile(path, files["agent.json"], 0o600)
	l, err := agentd.LoadLocal(path)
	if err != nil {
		t.Fatalf("the agent does not read agent.json: %v", err)
	}
	if len(l.Servers) != 1 || l.Servers[0] != "https://logline.example:8443" || l.CA == "" || l.PublicTLS || !strings.HasPrefix(l.EnrollKey, "lle_") {
		t.Errorf("agent.json: %+v", l)
	}
	// The key it carries enrolls, with the download's tags.
	eb, _ := json.Marshal(agent.EnrollRequest{Key: l.EnrollKey, Facts: agent.Facts{Hostname: "web-02", OS: "linux"}})
	if code, body := agentCall(t, env.srv, "/enroll", "", eb, false); code != 200 {
		t.Fatalf("enroll with the download's key: %d %v", code, body)
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/agents", "")
	ag := body["agents"].([]any)[0].(map[string]any)
	if tags, _ := ag["tags"].([]any); len(tags) != 1 || tags[0] != "web" {
		t.Errorf("the agent's tags: %v", ag)
	}
}

// TestAgentUpgradeOffer: the engine offers its build when an operator
// asks or the group upgrades on its own, serves it to the agent, and
// stops offering once the agent reports the version.
func TestAgentUpgradeOffer(t *testing.T) {
	program := "#!/bin/sh\necho agent 1.2.3\n"
	builds, err := agentbuilds.Load(buildDir(t, program))
	if err != nil {
		t.Fatal(err)
	}
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Deploy = deploy.New(st)
		c.AgentBuilds = builds
	})
	_, key, _ := env.server.cfg.Deploy.CreateKey("k", nil, 0, 0, "test")
	eb, _ := json.Marshal(agent.EnrollRequest{Key: key, Facts: agent.Facts{Hostname: "web-03", OS: "linux", Arch: "amd64", Version: "1.1.0"}})
	code, body := agentCall(t, env.srv, "/enroll", "", eb, false)
	if code != 200 {
		t.Fatalf("enroll: %d %v", code, body)
	}
	id := body["id"].(string)
	bearer := id + "." + body["secret"].(string)
	checkin := func(version string) map[string]any {
		cb, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: "web-03", OS: "linux", Arch: "amd64", Version: version}})
		code, body := agentCall(t, env.srv, "/checkin", bearer, cb, false)
		if code != 200 {
			t.Fatalf("checkin: %d %v", code, body)
		}
		return body
	}
	if up := checkin("1.1.0")["upgrade"]; up != nil {
		t.Errorf("offered without being asked: %v", up)
	}
	// Asked on the page.
	if code, body := call(t, env.admin, env.srv, "PATCH", "/api/agents/"+id, `{"upgrade":true}`); code != 200 {
		t.Fatalf("patch: %d %v", code, body)
	}
	up, _ := checkin("1.1.0")["upgrade"].(map[string]any)
	if up == nil || up["version"] != "1.2.3" || up["size"] != float64(len(program)) {
		t.Fatalf("the offer: %v", up)
	}
	// The build, to the agent's credential only.
	req, _ := http.NewRequest("GET", env.srv.URL+up["path"].(string), nil)
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 401 {
		t.Errorf("the build without a credential: %v", res.StatusCode)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(res.Body)
	res.Body.Close()
	sum := sha256.Sum256(got)
	if string(got) != program || hex.EncodeToString(sum[:]) != up["sha256"] {
		t.Errorf("the build: %q", got)
	}
	// Upgraded: no offer, and the request is cleared.
	if up := checkin("1.2.3")["upgrade"]; up != nil {
		t.Errorf("offered at the build's version: %v", up)
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/agents", "")
	if ag := body["agents"].([]any)[0].(map[string]any); ag["upgrade"] != nil {
		t.Errorf("the request stays: %v", ag["upgrade"])
	}
	// A group that upgrades on its own: an agent behind is offered the
	// build, one ahead is not.
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/agent-groups/all", `{"settings":{"upgrade":"auto"}}`); code != 200 {
		t.Fatalf("group: %d %v", code, body)
	}
	if up := checkin("1.1.5")["upgrade"]; up == nil {
		t.Error("auto: not offered to an agent behind")
	}
	if up := checkin("1.3.0")["upgrade"]; up != nil {
		t.Error("auto: offered to an agent ahead")
	}
	// A platform with no build cannot be asked to upgrade.
	checkin2, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: "web-03", OS: "darwin", Arch: "arm64", Version: "1.1.0"}})
	agentCall(t, env.srv, "/checkin", bearer, checkin2, false)
	if code, _ := call(t, env.admin, env.srv, "PATCH", "/api/agents/"+id, `{"upgrade":true}`); code != 409 {
		t.Errorf("no build for the platform: %d", code)
	}
}
