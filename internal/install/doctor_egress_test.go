// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/health"
)

type fixedEgress struct{ s egress.Settings }

func (f fixedEgress) Load() (egress.Settings, string, error) { return f.s, "1", nil }
func (f fixedEgress) Version() string                        { return "1" }

func caPEM(t *testing.T, name string, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestEgressCheck(t *testing.T) {
	now := time.Now()
	run := func(s egress.Settings, env map[string]string, prep func(*egress.Manager)) health.Report {
		m := &egress.Manager{Getenv: func(k string) string { return env[k] }}
		if err := m.Use(fixedEgress{s}); err != nil {
			t.Fatal(err)
		}
		if prep != nil {
			prep(m)
		}
		var r health.Report
		egressCheck(&r, m, func(k string) string { return env[k] }, now)
		return r
	}
	text := func(r health.Report) string {
		var b strings.Builder
		for _, c := range r {
			b.WriteString(string(c.Status) + " " + c.Message + "\n")
		}
		return b.String()
	}
	// A CA expiring within 30 days, and one expired, warn.
	bundle := caPEM(t, "Soon Root", now.Add(10*24*time.Hour)) + caPEM(t, "Gone Root", now.Add(-time.Hour))
	got := text(run(egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeEnvironment}, CABundle: bundle}, nil, nil))
	if !strings.Contains(got, "warn the trusted CA Soon Root expires on") || !strings.Contains(got, "warn the trusted CA Gone Root expired on") {
		t.Fatalf("expiry: %s", got)
	}
	// Off with a proxy in the environment: said, not warned.
	got = text(run(egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}}, map[string]string{"HTTPS_PROXY": "http://u:secret@proxy.example:3128"}, nil))
	if !strings.HasPrefix(got, "ok off") || !strings.Contains(got, "HTTPS_PROXY") || strings.Contains(got, "secret") {
		t.Fatalf("off: %s", got)
	}
	// Manual with the last update check failing through the proxy.
	manual := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeManual, URL: "http://proxy.corp.example:8080"}}
	got = text(run(manual, nil, func(m *egress.Manager) {
		u, _ := url.Parse("https://logline.cloud/api/releases/latest") // cannot fail: a literal
		m.Record(egress.PurposeRelease, u, "proxy", 0, errors.New("407 Proxy Authentication Required"))
	}))
	if !strings.Contains(got, "warn the last call to logline.cloud through the proxy failed") || !strings.Contains(got, "407") {
		t.Fatalf("manual failing: %s", got)
	}
	got = text(run(manual, nil, nil))
	if !strings.HasPrefix(got, "ok manual: through http://proxy.corp.example:8080") {
		t.Fatalf("manual: %s", got)
	}
	got = text(run(egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeEnvironment}}, map[string]string{"HTTPS_PROXY": "http://u:secret@proxy.example:3128"}, nil))
	if !strings.Contains(got, "ok environment: through http://u:xxxxx@proxy.example:3128") {
		t.Fatalf("environment: %s", got)
	}
	// The allow-list: blocked calls in the last day warn, naming the
	// features; would-be blocks in monitor are said.
	enforce := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}, Allow: egress.Allow{Mode: egress.AllowEnforce, Hosts: []egress.AllowEntry{{Match: "logline.cloud"}}}}
	got = text(run(enforce, nil, func(m *egress.Manager) {
		m.Check(egress.PurposeMail, "smtp.gmail.com:587") // best effort: the refusal is what is counted
	}))
	if !strings.Contains(got, "warn the outbound allow-list blocked calls in the last day: smtp.gmail.com (mail), 1 calls") {
		t.Fatalf("blocked: %s", got)
	}
	monitor := enforce
	monitor.Allow.Mode = egress.AllowMonitor
	got = text(run(monitor, nil, func(m *egress.Manager) {
		m.Check(egress.PurposeWebhook, "hooks.example:443") // best effort: monitor lets it through
	}))
	if !strings.Contains(got, "ok monitor: enforcing the allow-list would have blocked in the last day: hooks.example (webhook), 1 calls") ||
		!strings.Contains(got, "the allow-list in monitor with 1 hosts") {
		t.Fatalf("monitor: %s", got)
	}
	// The address policy (#416): its mode by default; a refusal warns,
	// naming the rule and the feature; a private address in monitor is
	// said.
	got = text(run(egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}}, nil, nil))
	if !strings.Contains(got, "ok private addresses for webhooks, destinations and connectors: monitor") {
		t.Fatalf("policy: %s", got)
	}
	got = text(run(egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}}, nil, func(m *egress.Manager) {
		m.Check(egress.PurposeMail, "169.254.169.254:25") // best effort: the refusal is what is counted
		m.Check(egress.PurposeWebhook, "10.0.0.5:443")    // best effort: monitor lets it through
	}))
	if !strings.Contains(got, "warn the outbound address policy refused calls in the last day: 169.254.169.254 (metadata; mail), 1 calls") {
		t.Fatalf("policy refused: %s", got)
	}
	if !strings.Contains(got, "ok monitor: webhooks, destinations or connectors reached private addresses in the last day, which the enforce mode would refuse: 10.0.0.5 (private; webhook), 1 calls") {
		t.Fatalf("policy monitor: %s", got)
	}
	// Internal services kept from before 1.6 warn until reviewed (D416-15).
	kept := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}, Policy: egress.Policy{Internal: []egress.AllowEntry{{Match: "127.0.0.1:9000"}}, Kept: []string{"127.0.0.1:9000"}}}
	got = text(run(kept, nil, nil))
	if !strings.Contains(got, "warn 1 internal services kept from before 1.6 so the webhooks, destinations or connectors that reached loopback keep working; review: 127.0.0.1:9000") {
		t.Fatalf("kept: %s", got)
	}
}

func TestClickHouseEgressCheck(t *testing.T) {
	text := func(r health.Report) string {
		var b strings.Builder
		for _, c := range r {
			b.WriteString(string(c.Status) + " " + c.Message + "\n")
		}
		return b.String()
	}
	p := egressHost(t, true)
	manual := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeManual, URL: "http://proxy.corp.example:3128", Username: "svc"}}
	var r health.Report
	clickHouseEgressCheck(&r, p, manual, noEnv)
	if got := text(r); !strings.Contains(got, "warn ClickHouse uses an older proxy setting") || !strings.Contains(got, "sends no credentials") {
		t.Fatalf("before the apply: %s", got)
	}
	var none health.Report
	clickHouseEgressCheck(&none, egressHost(t, false), manual, noEnv)
	if len(none) != 0 {
		t.Fatalf("no cold tier: %s", text(none))
	}
}
