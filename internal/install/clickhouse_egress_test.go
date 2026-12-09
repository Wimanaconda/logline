// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files of the tests")

const fakeRoots = "-----BEGIN CERTIFICATE-----\nU1lTVEVNIFJPT1RT\n-----END CERTIFICATE-----\n"

// egressHost is a rehearsal root with the system's roots, the local CA
// and, when tier, a cold tier in a bucket.
func egressHost(t *testing.T, tier bool) Paths {
	t.Helper()
	p := Paths{Root: t.TempDir()}
	for path, data := range map[string]string{
		p.j("etc/ssl/certs/ca-certificates.crt"): fakeRoots,
		p.CACert():                               caPEM(t, "Logline cluster CA", time.Now().Add(365*24*time.Hour)),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(p.ClickHouseEtc(), 0o755); err != nil {
		t.Fatal(err)
	}
	if tier {
		st := Storage{Tiers: []StorageTier{{Name: "cold", Kind: TierS3, S3: &TierBucket{Region: "eu-west-3", Bucket: "logs", AccessKey: "AK", SecretKey: "sealed"}, CacheBytes: 1 << 30}}}
		writeJSONFile(t, p.StorageState(), st)
	}
	return p
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func joinCluster(t *testing.T, p Paths) {
	t.Helper()
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	if err := os.MkdirAll(p.Etc(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeCluster(p, sys, testMembership(t)); err != nil {
		t.Fatal(err)
	}
}

// chEgressDoc is the part of egress.xml the tests read.
type chEgressDoc struct {
	XMLName xml.Name `xml:"clickhouse"`
	Proxy   *struct {
		HTTPS   []string `xml:"https>uri"`
		HTTP    []string `xml:"http>uri"`
		NoProxy string   `xml:"no_proxy"`
	} `xml:"proxy"`
	Client struct {
		CA      string `xml:"caConfig"`
		Default string `xml:"loadDefaultCAFile"`
		Mode    string `xml:"verificationMode"`
	} `xml:"openSSL>client"`
}

func parseEgressXML(t *testing.T, s string) chEgressDoc {
	t.Helper()
	var d chEgressDoc
	if err := xml.Unmarshal([]byte(s), &d); err != nil {
		t.Fatalf("%v\n%s", err, s)
	}
	return d
}

func noEnv(string) string { return "" }

func TestClickHouseEgressWhenItApplies(t *testing.T) {
	// No cold tier in a bucket: ClickHouse makes no outbound call.
	p := egressHost(t, false)
	r, err := RenderClickHouseEgress(p, egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeManual, URL: "http://proxy.example:3128"}}, noEnv)
	if err != nil || r.Applies {
		t.Fatalf("no tier: %+v %v", r, err)
	}
	// A tier, but nothing to apply on one host.
	p = egressHost(t, true)
	r, err = RenderClickHouseEgress(p, egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeEnvironment}}, noEnv)
	if err != nil || r.Applies || len(r.Endpoints) != 1 || r.Endpoints[0] != "https://s3.eu-west-3.amazonaws.com" {
		t.Fatalf("one host, direct: %+v %v", r, err)
	}
}

func TestClickHouseEgressManualProxy(t *testing.T) {
	p := egressHost(t, true)
	set := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeManual, URL: "http://proxy.corp.example:3128", Username: "svc", Password: "never-written",
		NoProxy: []string{".corp.example", "10.0.0.0/8", "idp.example:8443"}}}
	r, err := RenderClickHouseEgress(p, set, noEnv)
	if err != nil || !r.Applies {
		t.Fatalf("%+v %v", r, err)
	}
	d := parseEgressXML(t, r.XML)
	if d.Proxy == nil || len(d.Proxy.HTTPS) != 1 || d.Proxy.HTTPS[0] != "http://proxy.corp.example:3128" || len(d.Proxy.HTTP) != 1 {
		t.Fatalf("proxy: %+v", d.Proxy)
	}
	if d.Proxy.NoProxy != "127.0.0.1,::1,localhost,.corp.example,10.0.0.0/8" {
		t.Fatalf("no_proxy: %q", d.Proxy.NoProxy)
	}
	if d.Client.CA != filepath.ToSlash(p.ClickHouseEgressCA()) || d.Client.Default != "false" || d.Client.Mode != "strict" {
		t.Fatalf("client: %+v", d.Client)
	}
	if strings.Contains(r.XML, "svc") || strings.Contains(r.XML, "never-written") {
		t.Fatal("the credentials are in egress.xml")
	}
	if len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "sends no credentials") {
		t.Fatalf("notes: %v", r.Notes)
	}
	if string(r.CA) != fakeRoots+"\n" {
		t.Fatalf("CA file: %q", r.CA)
	}
	// SOCKS: ClickHouse cannot use it, so nothing to apply on one host.
	r, err = RenderClickHouseEgress(p, egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeManual, URL: "socks5://socks.example:1080"}}, noEnv)
	if err != nil || r.Applies || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "socks5") {
		t.Fatalf("socks5: %+v %v", r, err)
	}
}

func TestClickHouseEgressBundleAndCluster(t *testing.T) {
	bundle := caPEM(t, "Inspecting Root CA", time.Now().Add(365*24*time.Hour))
	p := egressHost(t, true)
	r, err := RenderClickHouseEgress(p, egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}, CABundle: bundle}, noEnv)
	if err != nil || !r.Applies {
		t.Fatalf("bundle: %+v %v", r, err)
	}
	if d := parseEgressXML(t, r.XML); d.Proxy != nil {
		t.Fatalf("a proxy without one: %+v", d.Proxy)
	}
	if !strings.HasPrefix(string(r.CA), fakeRoots) || !strings.Contains(string(r.CA), strings.TrimSpace(bundle)) {
		t.Fatal("the CA file lacks the roots or the bundle")
	}

	// A cluster node: its client context trusts the cluster CA alone, so
	// even without a proxy or a bundle the bucket needs the combined
	// file (D-PX-15).
	joinCluster(t, p)
	clusterCA, err := os.ReadFile(p.CACert())
	if err != nil {
		t.Fatal(err)
	}
	r, err = RenderClickHouseEgress(p, egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeEnvironment}}, noEnv)
	if err != nil || !r.Applies || !strings.Contains(r.Reason, "cluster") {
		t.Fatalf("cluster: %+v %v", r, err)
	}
	if !strings.HasPrefix(string(r.CA), fakeRoots) || !strings.Contains(string(r.CA), strings.TrimSpace(string(clusterCA))) {
		t.Fatal("the cluster's CA file lacks the roots or the cluster CA")
	}
	// The environment mode reads engine.env's variables; the nodes are
	// never proxied.
	env := map[string]string{"HTTPS_PROXY": "http://proxy.corp.example:3128", "NO_PROXY": ".corp.example"}
	r, err = RenderClickHouseEgress(p, egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeEnvironment}, CABundle: bundle}, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	d := parseEgressXML(t, r.XML)
	if d.Proxy == nil || d.Proxy.HTTPS[0] != "http://proxy.corp.example:3128" || len(d.Proxy.HTTP) != 0 ||
		d.Proxy.NoProxy != "127.0.0.1,::1,localhost,10.0.0.1,10.0.0.2,10.0.0.3,.corp.example" {
		t.Fatalf("environment on a cluster node: %+v", d.Proxy)
	}
	golden := filepath.Join("testdata", "clickhouse-egress.xml")
	got := strings.ReplaceAll(r.XML, filepath.ToSlash(p.Root), "")
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
		t.Fatalf("egress.xml differs from %s (go test -run TestClickHouseEgressBundleAndCluster -update):\n%s", golden, got)
	}
}

func TestClickHouseEgressWriteStateAndApply(t *testing.T) {
	p := egressHost(t, true)
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	if st := ClickHouseEgressState(p, egress.Settings{}, noEnv); st.Applies || !st.Current {
		t.Fatalf("nothing to apply: %+v", st)
	}
	// The engine's copy of the setting is what root renders from.
	set := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeManual, URL: "http://proxy.corp.example:3128", Password: "pw", Username: "u"}}
	if err := os.MkdirAll(p.EngineData(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := egress.WriteCache(p.EgressCache(), set); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p.EgressCache()); strings.Contains(string(b), `"pw"`) { // best effort: a missing file fails the next check
		t.Fatal("the cache holds the password")
	}
	if st := ClickHouseEgressState(p, set, noEnv); !st.Applies || st.Current {
		t.Fatalf("before the apply: %+v", st)
	}
	restarts := 0
	msg, err := ApplyClickHouseEgress(context.Background(), p, sys, func(context.Context) error { restarts++; time.Sleep(5 * time.Millisecond); return nil })
	if err != nil || restarts != 1 || !strings.Contains(msg, "restarted") {
		t.Fatalf("apply: %q %v (%d restarts)", msg, err, restarts)
	}
	for _, f := range []string{p.ClickHouseEgressConfig(), p.ClickHouseEgressCA(), p.ClickHouseEgressStamp()} {
		if !exists(f) {
			t.Fatalf("%s not written", f)
		}
	}
	st := ClickHouseEgressState(p, set, noEnv)
	if !st.Applies || !st.Current || st.RestartMillis <= 0 || st.Applied.IsZero() {
		t.Fatalf("after the apply: %+v", st)
	}
	// Again: nothing changed, no restart.
	if msg, err := ApplyClickHouseEgress(context.Background(), p, sys, func(context.Context) error { restarts++; return nil }); err != nil || restarts != 1 || !strings.Contains(msg, "nothing to do") {
		t.Fatalf("second apply: %q %v", msg, err)
	}
	// The setting changes: ClickHouse uses an older one until applied.
	changed := set
	changed.Proxy.URL = "http://other-proxy.corp.example:8080"
	if st := ClickHouseEgressState(p, changed, noEnv); st.Current {
		t.Fatalf("a changed setting reads as current: %+v", st)
	}
	// Off: the files go.
	if err := egress.WriteCache(p.EgressCache(), egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyClickHouseEgress(context.Background(), p, sys, func(context.Context) error { restarts++; return nil }); err != nil || restarts != 2 {
		t.Fatalf("off: %v (%d restarts)", err, restarts)
	}
	if exists(p.ClickHouseEgressConfig()) || exists(p.ClickHouseEgressCA()) {
		t.Fatal("the files stayed")
	}
	if st := ClickHouseEgressState(p, egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeOff}}, noEnv); st.Applies || !st.Current {
		t.Fatalf("after off: %+v", st)
	}
}

// The helper's action in a rehearsal writes the files and restarts
// nothing.
func TestClickHouseEgressRehearsal(t *testing.T) {
	p := egressHost(t, true)
	joinCluster(t, p)
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	msg, err := ApplyClickHouseEgress(context.Background(), p, sys, nil)
	if err != nil || !strings.Contains(msg, "rehearsal") || !exists(p.ClickHouseEgressConfig()) {
		t.Fatalf("%q %v", msg, err)
	}
}
