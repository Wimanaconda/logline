// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/agentbuilds"
	"github.com/Wimanaconda/logline/internal/agentd"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vector"
)

// selfSigned is a server certificate for 127.0.0.1 that is its own CA,
// as the engine's CA-signed certificate is to an agent that pins the CA.
func selfSigned(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "engine"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// agentsEnv is an engine with the agents set up against a fake HEC
// source, served over TLS as the engine's listener serves it.
type agentsEnv struct {
	*testEnv
	hec   *fakeHEC
	tls   *httptest.Server
	caPEM string
}

func newAgentsEnv(t *testing.T, configure ...func(*Config)) *agentsEnv {
	t.Helper()
	hec := &fakeHEC{}
	hsrv := httptest.NewServer(hec)
	t.Cleanup(hsrv.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(hsrv.URL, "http://"))
	upPort, _ := strconv.Atoi(port)
	store, err := ingest.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AddInput(ingest.Input{ID: deploy.InputID, Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: upPort - 20000,
		Tokens: []ingest.HECToken{{Name: deploy.AgentsToken, Enabled: true, Secret: "tok", Created: time.Now()}}}); err != nil {
		t.Fatal(err)
	}
	env := newTest(t, lookupCH, append([]func(*Config){func(c *Config) {
		c.Store = store
		c.Vector = &VectorSettings{OutDir: filepath.Join(store.Dir, "vector"), Find: func() (*vector.Runner, error) { return nil, errors.New("no vector here") }}
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Deploy = deploy.New(st)
	}}, configure...)...)
	cert, caPEM := selfSigned(t)
	ts := httptest.NewUnstartedServer(env.server)
	ts.EnableHTTP2 = true
	ts.TLS = AgentTLS(&tls.Config{Certificates: []tls.Certificate{cert}})
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return &agentsEnv{testEnv: env, hec: hec, tls: ts, caPEM: caPEM}
}

// rawAgent is an agent's HTTPS client made by hand: the engine's CA, the
// agents' ALPN, and a client certificate or none.
func (e *agentsEnv) rawAgent(t *testing.T, cert *tls.Certificate) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(e.caPEM))
	tc := &tls.Config{RootCAs: pool, NextProtos: []string{"http/1.1", agent.ALPN}, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if cert != nil {
			return cert, nil
		}
		return &tls.Certificate{}, nil
	}}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 30 * time.Second}
}

func postAgent(t *testing.T, c *http.Client, url, bearer string, body []byte, gz bool) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func gzEvents(evs ...agent.Event) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	for _, ev := range evs {
		json.NewEncoder(zw).Encode(ev)
	}
	zw.Close()
	return b.Bytes()
}

// TestAgentMutualTLSEndToEnd runs the real agent against the engine over
// TLS: it enrolls and gets a client certificate, a group requires one,
// its events arrive and show in the live tail, a request without the
// certificate is refused, and a revoked certificate stops the agent,
// which drops it.
func TestAgentMutualTLSEndToEnd(t *testing.T) {
	e := newAgentsEnv(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	os.WriteFile(logPath, nil, 0o644)
	code, body := call(t, e.admin, e.srv, "PUT", "/api/agent-groups/all", `{"inputs":[{"id":"app","type":"file","paths":[`+strconv.Quote(filepath.ToSlash(logPath))+`],"sourcetype":"app","start_at":"beginning"}],"settings":{"require_cert":true,"checkin_s":10}}`)
	if code != 200 {
		t.Fatalf("group: %d %v", code, body)
	}
	code, body = call(t, e.admin, e.srv, "POST", "/api/agent-keys", `{"name":"fleet"}`)
	if code != 201 {
		t.Fatalf("key: %d %v", code, body)
	}
	local := &agentd.Local{Servers: []string{e.tls.URL}, CA: e.caPEM, EnrollKey: body["value"].(string), StateDir: filepath.Join(dir, "state")}
	if err := local.Validate(); err != nil {
		t.Fatal(err)
	}
	a, err := agentd.New(local, "1.3.0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()

	// Enrolled with a certificate, which the registry records. The
	// engine records it before its answer reaches the agent, which then
	// writes the file, so the wait is for both.
	var ag deploy.Agent
	waitUntil(t, func() bool {
		all, _ := e.server.cfg.Deploy.Agents()
		if _, err := os.Stat(filepath.Join(local.StateDir, "client.crt")); err != nil {
			return false
		}
		if len(all) == 1 && all[0].Cert != nil {
			ag = all[0]
			return true
		}
		return false
	})
	certPEM, err := os.ReadFile(filepath.Join(local.StateDir, "client.crt"))
	if err != nil {
		t.Fatalf("client.crt: %v", err)
	}
	b, _ := pem.Decode(certPEM)
	leaf, _ := x509.ParseCertificate(b.Bytes)
	if leaf.Subject.CommonName != ag.ID || deploy.SerialOf(leaf) != ag.Cert.Serial {
		t.Errorf("the certificate is not the registry's: %s %s", leaf.Subject.CommonName, deploy.SerialOf(leaf))
	}

	// The live tail: watched, an event appears as the engine took it.
	code, body = call(t, e.admin, e.srv, "GET", "/api/agents/"+ag.ID+"/tail", "")
	if code != 200 || body["checkin_s"] != float64(tailCheckinS) {
		t.Fatalf("tail: %d %v", code, body)
	}
	os.WriteFile(logPath, []byte("hello over mutual TLS\n"), 0o644)
	waitUntil2(t, 20*time.Second, func() bool {
		_, body := call(t, e.admin, e.srv, "GET", "/api/agents/"+ag.ID+"/tail?after=0", "")
		for _, x := range body["events"].([]any) {
			l := x.(map[string]any)
			if l["text"] == "hello over mutual TLS" && l["input"] == "all/app" && l["sourcetype"] == "app" {
				return true
			}
		}
		return false
	})

	// Without the certificate, the secret alone is refused: the group
	// requires one. With it, the same request goes through.
	idJSON, _ := os.ReadFile(filepath.Join(local.StateDir, "identity.json"))
	var id agentd.Identity
	json.Unmarshal(idJSON, &id)
	bearer := id.ID + "." + id.Secret
	ev := gzEvents(agent.Event{Time: float64(time.Now().Unix()), Raw: "by hand", Input: "all/app"})
	if code, body := postAgent(t, e.rawAgent(t, nil), e.tls.URL+agent.PathPrefix+"/events", bearer, ev, true); code != 403 || body["kind"] != "certificate" {
		t.Errorf("without a certificate: %d %v", code, body)
	}
	keyPEM, _ := os.ReadFile(filepath.Join(local.StateDir, "client.key"))
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := postAgent(t, e.rawAgent(t, &pair), e.tls.URL+agent.PathPrefix+"/events", bearer, ev, true); code != 200 {
		t.Errorf("with the certificate: %d %v", code, body)
	}
	// Another agent's secret with this certificate: refused.
	other := enrollRaw(t, e)
	if code, body := postAgent(t, e.rawAgent(t, &pair), e.tls.URL+agent.PathPrefix+"/events", other, ev, true); code != 403 || body["kind"] != "certificate" {
		t.Errorf("another agent's secret: %d %v", code, body)
	}
	// A browser (no agents' ALPN) is never asked for a certificate.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(e.caPEM))
	asked := false
	browser := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked = true
		return &tls.Certificate{}, nil
	}}}}
	if res, err := browser.Get(e.tls.URL + "/"); err != nil {
		t.Errorf("a browser: %v", err)
	} else {
		res.Body.Close()
	}
	if asked {
		t.Error("a browser was asked for a client certificate")
	}

	// Revoked: the agent's next send is refused, its check-in too, and it
	// drops the certificate.
	if code, body := call(t, e.admin, e.srv, "POST", "/api/agents/"+ag.ID+"/certificate/revoke", ""); code != 200 {
		t.Fatalf("revoke: %d %v", code, body)
	}
	os.WriteFile(logPath, []byte("hello over mutual TLS\nafter the revocation\n"), 0o644)
	waitUntil2(t, 30*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(local.StateDir, "client.crt"))
		return errors.Is(err, os.ErrNotExist)
	})
	if code, body := postAgent(t, e.rawAgent(t, &pair), e.tls.URL+agent.PathPrefix+"/events", bearer, ev, true); code != 403 {
		t.Errorf("the revoked certificate: %d %v", code, body)
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents", "")
	var listed map[string]any
	for _, x := range body["agents"].([]any) {
		if m := x.(map[string]any); m["id"] == ag.ID {
			listed = m
		}
	}
	if listed["cert_revoked"] != true || listed["require_cert"] != true {
		t.Errorf("listed: %v", listed)
	}
	if certs := body["certificates"].(map[string]any); certs["mode"] != "on" || certs["ca_expires"] == nil {
		t.Errorf("certificates: %v", certs)
	}
}

func waitUntil2(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("timed out")
}

// enrollRaw enrolls a second agent by hand and answers its bearer.
func enrollRaw(t *testing.T, e *agentsEnv) string {
	t.Helper()
	_, key, err := e.server.cfg.Deploy.CreateKey("other-"+strconv.FormatInt(time.Now().UnixNano(), 36), nil, 0, 0, "test")
	if err != nil {
		t.Fatal(err)
	}
	eb, _ := json.Marshal(agent.EnrollRequest{Key: key, Facts: agent.Facts{Hostname: "other", OS: "linux"}})
	code, body := agentCall(t, e.srv, "/enroll", "", eb, false)
	if code != 200 {
		t.Fatalf("enroll: %d %v", code, body)
	}
	return body["id"].(string) + "." + body["secret"].(string)
}

// TestAgentCertModes: secret-only mode issues and checks nothing and
// lets a requiring group's agents in; an old agent with no key is
// refused where a certificate is required.
func TestAgentCertModes(t *testing.T) {
	e := newAgentsEnv(t)
	if code, body := call(t, e.admin, e.srv, "PUT", "/api/agent-groups/all", `{"settings":{"require_cert":true}}`); code != 200 {
		t.Fatalf("group: %d %v", code, body)
	}
	bearer := enrollRaw(t, e)
	cb, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: "other", OS: "linux", Version: "1.2.0"}})
	if code, body := postAgent(t, e.rawAgent(t, nil), e.tls.URL+agent.PathPrefix+"/checkin", bearer, cb, false); code != 403 || body["kind"] != "certificate" {
		t.Errorf("an old agent where one is required: %d %v", code, body)
	}
	if code, _ := call(t, e.viewer(t), e.srv, "PUT", "/api/agent-settings", `{"client_certs":"off"}`); code != 403 {
		t.Errorf("a viewer changed the settings: %d", code)
	}
	if code, body := call(t, e.admin, e.srv, "PUT", "/api/agent-settings", `{"client_certs":"maybe"}`); code != 400 {
		t.Errorf("a bad mode: %d %v", code, body)
	}
	if code, body := call(t, e.admin, e.srv, "PUT", "/api/agent-settings", `{"client_certs":"off"}`); code != 200 {
		t.Fatalf("off: %d %v", code, body)
	}
	if code, body := postAgent(t, e.rawAgent(t, nil), e.tls.URL+agent.PathPrefix+"/checkin", bearer, cb, false); code != 200 || body["certificate"] != nil {
		t.Errorf("secret-only: %d %v", code, body)
	}
}

func (e *agentsEnv) viewer(t *testing.T) *http.Client { return e.login(t, "viewer", testPassword) }

// TestAgentTailAndLog: the log lines a watched agent sends with its
// check-in are kept, and the answer tells it to check in often; an
// agent nobody watches is told nothing and nothing is kept.
func TestAgentTailAndLog(t *testing.T) {
	e := newAgentsEnv(t)
	bearer := enrollRaw(t, e)
	id, _, _ := strings.Cut(bearer, ".")
	checkin := func(lines ...string) map[string]any {
		cb, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: "other", OS: "linux"}, LogTail: lines})
		code, body := agentCall(t, e.srv, "/checkin", bearer, cb, false)
		if code != 200 {
			t.Fatalf("checkin: %d %v", code, body)
		}
		return body
	}
	if body := checkin("before anyone watched"); body["tail_s"] != nil {
		t.Errorf("unwatched: %v", body["tail_s"])
	}
	if code, _ := call(t, e.admin, e.srv, "GET", "/api/agents/nope/tail", ""); code != 404 {
		t.Errorf("no such agent: %d", code)
	}
	_, body := call(t, e.admin, e.srv, "GET", "/api/agents/"+id+"/tail", "")
	next := body["next"].(float64)
	if body := checkin("level=INFO msg=\"configuration applied\"", strings.Repeat("x", 5000)); body["tail_s"] != float64(tailCheckinS) {
		t.Errorf("watched: %v", body["tail_s"])
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents/"+id+"/tail?after="+strconv.FormatFloat(next, 'f', 0, 64), "")
	logs := body["log"].([]any)
	if len(logs) != 2 || logs[0].(map[string]any)["text"] != "level=INFO msg=\"configuration applied\"" || len(logs[1].(map[string]any)["text"].(string)) > tailLineBytes+3 {
		t.Errorf("log: %v", logs)
	}
	for _, l := range logs {
		if strings.Contains(l.(map[string]any)["text"].(string), "before anyone") {
			t.Error("a line from before the watch")
		}
	}
	// Asked from the last line on: nothing new.
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents/"+id+"/tail?after="+strconv.FormatFloat(body["next"].(float64), 'f', 0, 64), "")
	if len(body["log"].([]any)) != 0 {
		t.Errorf("again: %v", body["log"])
	}
}

// TestAgentGroupUpgrade: a group upgrade offers the build in name order,
// skips the agents it cannot take, and asks an agent whose health check
// failed to roll back.
func TestAgentGroupUpgrade(t *testing.T) {
	builds, err := agentbuilds.Load(buildDir(t, "#!/bin/sh\necho agent 1.2.3\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := newAgentsEnv(t, func(c *Config) { c.AgentBuilds = builds })
	if code, body := call(t, e.admin, e.srv, "PUT", "/api/agent-groups/web", `{"match":{"names":["web-*"]}}`); code != 200 {
		t.Fatalf("group: %d %v", code, body)
	}
	enroll := func(host, os, version string) string {
		_, key, _ := e.server.cfg.Deploy.CreateKey("k-"+host, nil, 0, 0, "t")
		eb, _ := json.Marshal(agent.EnrollRequest{Key: key, Facts: agent.Facts{Hostname: host, OS: os, Arch: "amd64", Version: version}})
		_, body := agentCall(t, e.srv, "/enroll", "", eb, false)
		return body["id"].(string) + "." + body["secret"].(string)
	}
	checkin := func(bearer, host, os, version string, st agent.Status) map[string]any {
		cb, _ := json.Marshal(agent.CheckinRequest{Facts: agent.Facts{Hostname: host, OS: os, Arch: "amd64", Version: version}, Status: st})
		code, body := agentCall(t, e.srv, "/checkin", bearer, cb, false)
		if code != 200 {
			t.Fatalf("checkin %s: %d %v", host, code, body)
		}
		return body
	}
	w2 := enroll("web-02", "linux", "1.2.0")
	w1 := enroll("web-01", "linux", "1.2.0")
	mac := enroll("web-03", "darwin", "1.2.0")
	enroll("web-04", "linux", "1.2.0") // never checks in
	for _, x := range [][2]string{{w1, "web-01"}, {w2, "web-02"}} {
		checkin(x[0], x[1], "linux", "1.2.0", agent.Status{})
	}
	checkin(mac, "web-03", "darwin", "1.2.0", agent.Status{})
	code, body := call(t, e.admin, e.srv, "POST", "/api/agent-groups/web/upgrade", `{"batch":1,"health_s":30,"require_events":true}`)
	if code != 201 {
		t.Fatalf("start: %d %v", code, body)
	}
	ro := body["rollout"].(map[string]any)
	why := map[string]string{}
	for _, x := range ro["agents"].([]any) {
		a := x.(map[string]any)
		why[a["name"].(string)] = a["state"].(string) + ": " + func() string { s, _ := a["why"].(string); return s }()
	}
	if !strings.HasPrefix(why["web-01"], "offered") || !strings.HasPrefix(why["web-02"], "pending") || !strings.Contains(why["web-03"], "no build for darwin/amd64") || !strings.Contains(why["web-04"], "not seen yet") {
		t.Errorf("the plan: %v", why)
	}
	if code, _ := call(t, e.admin, e.srv, "POST", "/api/agent-groups/web/upgrade", `{}`); code != 409 {
		t.Errorf("a second at once: %d", code)
	}
	// web-01 first, web-02 not yet.
	if up := checkin(w2, "web-02", "linux", "1.2.0", agent.Status{})["upgrade"]; up != nil {
		t.Errorf("web-02 offered first: %v", up)
	}
	up, _ := checkin(w1, "web-01", "linux", "1.2.0", agent.Status{})["upgrade"].(map[string]any)
	if up == nil || up["version"] != "1.2.3" {
		t.Fatalf("web-01's offer: %v", up)
	}
	// Upgraded, then quiet past the health window: asked to roll back.
	checkin(w1, "web-01", "linux", "1.2.3", agent.Status{})
	reg := e.server.cfg.Deploy
	reg.Now = func() time.Time { return time.Now().Add(time.Minute) }
	body = checkin(w1, "web-01", "linux", "1.2.3", agent.Status{})
	cmds, _ := body["commands"].([]any)
	if len(cmds) != 1 || cmds[0] != agent.CommandRollback || body["upgrade"] != nil {
		t.Errorf("no rollback: %v", body)
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents", "")
	got := body["rollouts"].([]any)[0].(map[string]any)
	if got["state"] != "failed" || !strings.Contains(got["why"].(string), "no events") {
		t.Errorf("the rollout: %v", got)
	}
	if up := checkin(w2, "web-02", "linux", "1.2.0", agent.Status{})["upgrade"]; up != nil {
		t.Errorf("web-02 offered after the failure: %v", up)
	}
	checkin(w1, "web-01", "linux", "1.2.0", agent.Status{UpgradeState: "upgrade to 1.2.3 was undone"})
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents", "")
	for _, x := range body["rollouts"].([]any)[0].(map[string]any)["agents"].([]any) {
		if a := x.(map[string]any); a["name"] == "web-01" && a["state"] != deploy.StepRolledBack {
			t.Errorf("web-01: %v", a)
		}
	}
}

// TestSearchTime: the last check-in reads as the search answers it.
func TestSearchTime(t *testing.T) {
	want := time.UnixMilli(1794856495921).UTC()
	for _, v := range []any{1794856495.921, "1794856495.921", want.Format(time.RFC3339Nano), want} {
		if got := searchTime(v); !got.Equal(want) {
			t.Errorf("%v: %v", v, got)
		}
	}
	if !searchTime(nil).IsZero() || !searchTime("nope").IsZero() {
		t.Error("nothing read as a time")
	}
}

// TestAgentKeyInstall: a key made on the page comes with the one-line
// install, whose package download takes the key without using it up and
// carries it in agent.json; the keys list has no hashes.
func TestAgentKeyInstall(t *testing.T) {
	builds, err := agentbuilds.Load(buildDir(t, "#!/bin/sh\necho agent 1.2.3\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := newAgentsEnv(t, func(c *Config) {
		c.AgentBuilds = builds
		c.AgentTrust = func() (string, bool) { return "-----BEGIN CERTIFICATE-----\nca\n-----END CERTIFICATE-----\n", false }
		c.AgentPin = func() string { return "sha256//cGlu" }
	})
	code, body := call(t, e.admin, e.srv, "POST", "/api/agent-keys", `{"name":"fleet","max_uses":3,"tags":["prod"]}`)
	if code != 201 {
		t.Fatalf("key: %d %v", code, body)
	}
	value := body["value"].(string)
	install, _ := body["install"].(string)
	if !strings.Contains(install, "--pinnedpubkey 'sha256//cGlu'") || !strings.Contains(install, "Bearer "+value) || !strings.Contains(install, agent.PathPrefix+"/package/$(uname -s)/$(uname -m)") {
		t.Errorf("install: %s", install)
	}
	get := func(path, key string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", e.srv.URL+agent.PathPrefix+path, nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		return res, data
	}
	if res, _ := get("/package/Linux/x86_64", ""); res.StatusCode != 401 {
		t.Errorf("no key: %d", res.StatusCode)
	}
	if res, _ := get("/package/Linux/x86_64", "lle_"+strings.Repeat("0", 48)); res.StatusCode != 403 {
		t.Errorf("a wrong key: %d", res.StatusCode)
	}
	if res, _ := get("/package/Darwin/arm64", value); res.StatusCode != 404 {
		t.Errorf("no build: %d", res.StatusCode)
	}
	res, data := get("/package/Linux/x86_64", value)
	if res.StatusCode != 200 {
		t.Fatalf("package: %d %s", res.StatusCode, data)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var file agentFile
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if strings.HasSuffix(h.Name, "/agent.json") {
			json.NewDecoder(tr).Decode(&file)
		}
	}
	if file.EnrollKey != value || len(file.Tags) != 1 || file.CA == "" || file.PublicTLS {
		t.Errorf("agent.json: %+v", file)
	}
	_, body = call(t, e.admin, e.srv, "GET", "/api/agents", "")
	k := body["keys"].([]any)[0].(map[string]any)
	if k["uses"] != float64(0) || k["uses_left"] != float64(3) || k["state"] != "valid" || k["hash"] != nil {
		t.Errorf("the key after a download: %v", k)
	}
}
