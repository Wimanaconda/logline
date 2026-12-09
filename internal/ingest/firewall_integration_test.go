// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package ingest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/vector"
)

func mustWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// selfSigned writes a throwaway certificate and key into dir.
func selfSigned(t *testing.T, dir string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "logline-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, TLSCertFileName), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	mustWrite(t, filepath.Join(dir, TLSKeyFileName), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}))
}

// Every form the rules render in is accepted by the pinned Vector:
// permitted origins on TCP (IPv4 and dual-stack, with TLS and a
// connection limit), the firewall stage on UDP and syslog over UDP, the
// custom authorization on http, and the sink's proxy switch.
func TestFirewallValidatesInVector(t *testing.T) {
	r, err := vector.Find()
	if err != nil {
		t.Skip(err)
	}
	inputs := []Input{
		{ID: "tcp4", Type: InputTCP, Enabled: true, Port: 5520, TLS: true},
		{ID: "tcp6", Type: InputTCP, Enabled: true, Port: 5521, Bind: "[::]"},
		{ID: "sys-tcp", Type: InputSyslog, Protocol: "tcp", Enabled: true, Port: 5522},
		{ID: "dg", Type: InputUDP, Enabled: true, Port: 5523, Decoding: "ndjson"},
		{ID: "sys-udp", Type: InputSyslog, Enabled: true, Port: 5524},
		{ID: "hooks", Type: InputHTTP, Enabled: true, Port: 5525, Bind: "[::]"},
		{ID: "hooks2", Type: InputHTTP, Enabled: true, Port: 5526, TLS: true},
	}
	scopes := map[string]firewall.Scope{
		firewall.ScopeAll: {Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "198.51.100.0/24"}, {Match: "2001:db8:bad::/48"}}},
		"input:tcp4":      {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "@private"}}, Deny: []firewall.Entry{{Match: "10.9.0.0/16"}}, MaxConnections: 100},
		"input:tcp6":      {Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: "203.0.113.7"}}, MaxConnections: 50},
		"input:sys-tcp":   {MaxConnections: 20},
		"input:dg":        {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}, {Match: "fc00::/7"}}},
		"input:hooks":     {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8"}}, Deny: []firewall.Entry{{Match: "10.6.6.6"}}},
		"input:hooks2":    {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "192.168.0.0/16"}}},
	}
	dir := t.TempDir()
	selfSigned(t, dir)
	rendered, err := Render(inputs, Builtins(), "pw", RenderOptions{ClickHouseEndpoint: "http://127.0.0.1:8123", ConfigDir: "/etc/vector", DataDir: "/tmp",
		TLSCert: "/etc/vector/" + TLSCertFileName, TLSKey: "/etc/vector/" + TLSKeyFileName, Firewall: scopes})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vector.yaml"), []byte(rendered.YAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SecretsFileName), []byte(rendered.SecretsFile()), 0o644); err != nil {
		t.Fatal(err)
	}
	if r.Binary != "" {
		t.Skip("the rendered paths name /etc/vector, which only the Docker image mounts")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := r.Validate(ctx, filepath.Join(dir, "vector.yaml"), "/etc/vector"); err != nil {
		t.Fatalf("%v\n%s", err, rendered.YAML)
	}
}

// docker runs a docker command and returns its output.
func docker(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("docker", args...)
	cmd.Env = append(os.Environ(), "MSYS_NO_PATHCONV=1")
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// The rules hold in a running Vector: on a network of its own, a TCP
// connection from an address the rules refuse is refused and one from an
// allowed address gets through; a datagram from a denied address is
// dropped and counted as the UDP input's firewall stage's discarded
// event; an http request from a denied address gets 401 and an allowed
// one 200.
func TestFirewallThroughVector(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker is not available")
	}
	if _, err := docker(t, "image", "inspect", vector.Image); err != nil {
		t.Skipf("the image %s is not pulled", vector.Image)
	}
	name := fmt.Sprintf("logline-fwtest-%d", os.Getpid())
	subnet, prefix := "10.231.77.0/24", "10.231.77."
	if out, err := docker(t, "network", "create", "--subnet", subnet, name); err != nil {
		t.Skipf("a test network: %v %s", err, out)
	}
	defer docker(t, "network", "rm", name)
	vec, allowed, denied, outsider := prefix+"10", prefix+"20", prefix+"30", prefix+"40"

	inputs := []Input{
		{ID: "t", Type: InputTCP, Enabled: true, Port: 9101},
		{ID: "u", Type: InputUDP, Enabled: true, Port: 9102},
		{ID: "h", Type: InputHTTP, Enabled: true, Port: 9103},
	}
	scopes := map[string]firewall.Scope{
		"input:t": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: allowed}, {Match: denied}}, Deny: []firewall.Entry{{Match: denied}}, MaxConnections: 10},
		"input:u": {Mode: firewall.Enforce, Deny: []firewall.Entry{{Match: denied}}},
		"input:h": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: subnet}}, Deny: []firewall.Entry{{Match: denied}}},
	}
	dir := t.TempDir()
	rendered, err := Render(inputs, nil, "pw", RenderOptions{ClickHouseEndpoint: "http://127.0.0.1:8123", ConfigDir: "/etc/vector", DataDir: "/tmp", Firewall: scopes})
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "vector.yaml"), []byte(rendered.YAML))
	mustWrite(t, filepath.Join(dir, SecretsFileName), []byte(rendered.SecretsFile()))
	vname := name + "-vector"
	if out, err := docker(t, "run", "-d", "--name", vname, "--network", name, "--ip", vec, "-v", filepath.ToSlash(dir)+":/etc/vector:ro", vector.Image, "--config", "/etc/vector/vector.yaml"); err != nil {
		t.Fatalf("start Vector: %v %s", err, out)
	}
	defer docker(t, "rm", "-f", vname)
	// Up once its exporter answers.
	for i := 0; ; i++ {
		if _, err := docker(t, "exec", vname, "wget", "-q", "-O-", "http://127.0.0.1:9598/metrics"); err == nil {
			break
		}
		if i == 30 {
			logs, _ := docker(t, "logs", vname) // best effort: for the message
			t.Fatalf("Vector did not start:\n%s", logs)
		}
		time.Sleep(time.Second)
	}

	client := func(ip, script string) string {
		out, _ := docker(t, "run", "--rm", "--network", name, "--ip", ip, "--entrypoint", "sh", vector.Image, "-c", script) // the outcome is read from Vector's counters
		return out
	}
	post := func(n string) string {
		return fmt.Sprintf("wget -q -S -O- --post-data %s http://%s:9103/ 2>&1 | head -1; echo %s | nc -u -w1 %s 9102; echo %s | nc -w1 %s 9101", n, vec, n, vec, n, vec)
	}
	okOut := client(allowed, post("from-allowed"))
	deniedOut := client(denied, post("from-denied"))
	client(outsider, fmt.Sprintf("echo from-outsider | nc -w1 %s 9101", vec))

	if !strings.Contains(okOut, "200") {
		t.Errorf("an allowed http request: %s", okOut)
	}
	if !strings.Contains(deniedOut, "401") {
		t.Errorf("a denied http request: %s", deniedOut)
	}
	// The exporter shows Vector's counters as of its last scrape, every
	// ten seconds in the rendered configuration: wait for one that has
	// all the traffic.
	var ms []vector.Metric
	sum := func(name, comp string, labels map[string]string) float64 {
		var n float64
	next:
		for _, m := range ms {
			if m.Name != name || m.Labels["component_id"] != comp {
				continue
			}
			for k, v := range labels {
				if m.Labels[k] != v {
					continue next
				}
			}
			n += m.Value
		}
		return n
	}
	for i := 0; i < 30; i++ {
		metrics, err := docker(t, "exec", vname, "wget", "-q", "-O-", "http://127.0.0.1:9598/metrics")
		if err != nil {
			t.Fatalf("metrics: %v %s", err, metrics)
		}
		ms = vector.ParseMetrics(strings.NewReader(metrics))
		if sum("vector_component_discarded_events_total", "fw_u", nil) >= 1 && sum("vector_component_errors_total", "in_t", map[string]string{"error_code": "socket_receive"}) >= 2 &&
			sum("vector_component_received_events_total", "in_t", nil) >= 1 && sum("vector_component_errors_total", "in_h", map[string]string{"error_code": "http_response_401"}) >= 1 {
			break
		}
		time.Sleep(time.Second)
	}
	if n := sum("vector_component_discarded_events_total", "fw_u", nil); n != 1 {
		t.Errorf("datagrams dropped by fw_u = %v, want 1", n)
	}
	if n := sum("vector_component_sent_events_total", "fw_u", nil); n != 1 {
		t.Errorf("datagrams passed by fw_u = %v, want 1", n)
	}
	if n := sum("vector_component_errors_total", "in_h", map[string]string{"error_code": "http_response_401"}); n != 1 {
		t.Errorf("http requests refused = %v, want 1", n)
	}
	if n := sum("vector_component_received_events_total", "in_h", nil); n != 1 {
		t.Errorf("http events received = %v, want 1", n)
	}
	if n := sum("vector_component_errors_total", "in_t", map[string]string{"error_code": "socket_receive"}); n != 2 {
		t.Errorf("tcp connections refused = %v, want 2 (denied and not allowed)", n)
	}
	if n := sum("vector_component_received_events_total", "in_t", nil); n != 1 {
		t.Errorf("tcp events received = %v, want 1", n)
	}
	if t.Failed() {
		logs, _ := docker(t, "logs", vname) // best effort: for the message
		t.Logf("Vector's log:\n%s", logs)
	}
}
