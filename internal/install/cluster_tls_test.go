// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
)

// tlsXML is what a TLS step changes in cluster.xml and keeper.xml.
type tlsXML struct {
	SSL struct {
		Server struct {
			Cert string `xml:"certificateFile"`
			Mode string `xml:"verificationMode"`
		} `xml:"server"`
		Client struct {
			Cert string `xml:"certificateFile"`
			Key  string `xml:"privateKeyFile"`
			Mode string `xml:"verificationMode"`
		} `xml:"client"`
	} `xml:"openSSL"`
	Keeper struct {
		Port       int    `xml:"tcp_port"`
		SecurePort int    `xml:"tcp_port_secure"`
		Secure     string `xml:"raft_configuration>secure"`
	} `xml:"keeper_server"`
	ZK []struct {
		Port   int `xml:"port"`
		Secure int `xml:"secure"`
	} `xml:"zookeeper>node"`
}

func parseTLSXML(t *testing.T, s string) tlsXML {
	t.Helper()
	var d tlsXML
	if err := xml.Unmarshal([]byte(s), &d); err != nil {
		t.Fatalf("%v\n%s", err, s)
	}
	return d
}

func atLevel(loc cluster.Local, level cluster.TLSLevel, clients bool) cluster.Local {
	for i := range loc.Nodes {
		loc.Nodes[i].TLS = level
	}
	if clients {
		loc.TLS = &cluster.TLSState{Clients: true}
	}
	return loc
}

// Each level renders what it says, and plain renders what 1.5 did.
func TestClusterXMLTLSLevels(t *testing.T) {
	p := Paths{Root: "/"}
	plain := ClusterXML(p, testMembership(t), "x")
	if strings.Contains(plain, "tcp_port_secure>9281") || strings.Contains(plain, "<secure>true") || strings.Contains(plain, "<secure>1</secure>\n        </node>") {
		t.Fatalf("plain renders TLS:\n%s", plain)
	}
	cases := []struct {
		level        cluster.TLSLevel
		clients      bool
		mode         string
		clientCert   bool
		plainPort    bool
		securePort   bool
		raftSecure   bool
		zkSecurePort bool
	}{
		{cluster.TLSPlain, false, "none", false, true, false, false, false},
		{cluster.TLSCerts, false, "none", true, true, false, false, false},
		{cluster.TLSKeeper, false, "none", true, true, true, true, false},
		{cluster.TLSKeeper, true, "none", true, true, true, true, true},
		{cluster.TLSStrict, true, "strict", true, false, true, true, true},
	}
	for _, c := range cases {
		d := parseTLSXML(t, ClusterXML(p, atLevel(testMembership(t), c.level, c.clients), "x"))
		if d.SSL.Server.Mode != c.mode || (d.SSL.Client.Cert != "") != c.clientCert || d.SSL.Client.Mode != "strict" {
			t.Errorf("level %d: openSSL %+v", c.level, d.SSL)
		}
		if c.clientCert && (d.SSL.Client.Cert != "/etc/logline/clickhouse/tls/clickhouse.crt" || d.SSL.Client.Key != "/etc/logline/clickhouse/tls/clickhouse.key") {
			t.Errorf("level %d: the client presents %q %q", c.level, d.SSL.Client.Cert, d.SSL.Client.Key)
		}
		if (d.Keeper.Port == cluster.KeeperPort) != c.plainPort || (d.Keeper.SecurePort == cluster.KeeperSecurePort) != c.securePort || (d.Keeper.Secure == "true") != c.raftSecure {
			t.Errorf("level %d: keeper_server %+v", c.level, d.Keeper)
		}
		for _, z := range d.ZK {
			if (z.Port == cluster.KeeperSecurePort && z.Secure == 1) != c.zkSecurePort {
				t.Errorf("level %d clients %v: zookeeper node %+v", c.level, c.clients, z)
			}
		}
	}
}

// A witness's keeper.xml carries the openSSL section from the
// certificates step on, with its own installed files.
func TestKeeperXMLTLSLevels(t *testing.T) {
	p := Paths{Root: "/"}
	loc := testMembership(t)
	loc.This = "w"
	if out := KeeperXML(p, loc); strings.Contains(out, "openSSL") || strings.Contains(out, "9281") {
		t.Fatalf("plain witness renders TLS:\n%s", out)
	}
	d := parseTLSXML(t, KeeperXML(p, atLevel(loc, cluster.TLSKeeper, false)))
	if d.SSL.Server.Cert != "/etc/logline/keeper/tls/keeper.crt" || d.SSL.Client.Cert != "/etc/logline/keeper/tls/keeper.crt" || d.Keeper.SecurePort != cluster.KeeperSecurePort || d.Keeper.Port != cluster.KeeperPort || d.Keeper.Secure != "true" {
		t.Fatalf("witness at Keeper level: %+v", d)
	}
	d = parseTLSXML(t, KeeperXML(p, atLevel(loc, cluster.TLSStrict, true)))
	if d.SSL.Server.Mode != "strict" || d.Keeper.Port != 0 {
		t.Fatalf("strict witness: %+v", d)
	}
}

func TestNodeCertPurposes(t *testing.T) {
	dir := t.TempDir()
	ca, certPEM, keyPEM, err := NewLocalCA("test")
	if err != nil {
		t.Fatal(err)
	}
	_ = keyPEM
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	nc, nk, err := ca.NodeCert([]string{"localhost"}, []net.IP{net.ParseIP("10.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "n.crt"), nc, 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := ReadCertDetails(filepath.Join(dir, "n.crt"))
	if err != nil || !d.Client || d.SHA256 == "" {
		t.Fatalf("node certificate: %+v %v", d, err)
	}
	if _, err := tls.X509KeyPair(nc, nk); err != nil {
		t.Fatal(err)
	}
	sc, _, err := ca.ServerCert([]string{"localhost"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "s.crt"), sc, 0o644); err != nil {
		t.Fatal(err)
	}
	if d, _ := ReadCertDetails(filepath.Join(dir, "s.crt")); d.Client {
		t.Fatal("a server certificate reads as having the client purpose")
	}
}

// A data node issues its certificates from its copy of the CA, keeps
// them while they do, and issues them again after a rotation; its files
// are rendered plain until they are there.
func TestEnsureNodeCerts(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	_, caPEM, caKey, err := NewLocalCA("test")
	if err != nil {
		t.Fatal(err)
	}
	mkdirs(t, p.TLS(), p.ClickHouseTLS())
	for _, f := range []struct {
		path string
		data []byte
	}{{p.CACert(), caPEM}, {p.CAKey(), caKey}, {p.ClickHouseCA(), caPEM}} {
		if err := sys.WriteFile(f.path, f.data, 0o600, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	n := cluster.Node{Name: "a", Addr: "10.0.0.1", Roles: cluster.FullNode, KeeperID: 1, TLS: cluster.TLSCerts}
	if got := effectiveLevel(p, &n); got != cluster.TLSPlain {
		t.Fatalf("without certificates the level is %d", got)
	}
	issued, err := ensureNodeCerts(sys, p, n, time.Time{})
	if err != nil || len(issued) != 2 {
		t.Fatalf("issued %v, %v", issued, err)
	}
	if got := effectiveLevel(p, &n); got != cluster.TLSCerts {
		t.Fatalf("with certificates the level is %d", got)
	}
	if again, err := ensureNodeCerts(sys, p, n, time.Time{}); err != nil || len(again) != 0 {
		t.Fatalf("good certificates were issued again: %v %v", again, err)
	}
	if again, err := ensureNodeCerts(sys, p, n, time.Now().Add(2*time.Hour)); err != nil || len(again) != 2 {
		t.Fatalf("a rotation did not reissue: %v %v", again, err)
	}
	if s := EngineClientCertState(p); s == "" {
		t.Fatal("the engine's record says it has no client certificate")
	}
	// The certificate source takes a new pair from disk.
	src := &certSource{cert: p.ClusterClientCert(), key: p.ClusterClientKey()}
	c1, _ := src.get(nil)
	if len(c1.Certificate) == 0 {
		t.Fatal("no certificate presented")
	}
	future := time.Now().Add(time.Hour)
	if _, err := ensureNodeCerts(sys, p, n, time.Now().Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(p.ClusterClientCert(), future, future)
	c2, _ := src.get(nil)
	if string(c2.Certificate[0]) == string(c1.Certificate[0]) {
		t.Fatal("the rotated certificate was not taken up")
	}
	missing := &certSource{cert: filepath.Join(root, "none.crt"), key: filepath.Join(root, "none.key")}
	if c, err := missing.get(nil); err != nil || len(c.Certificate) != 0 {
		t.Fatalf("a missing pair presents %v, %v", c, err)
	}
}

func TestTLSWanted(t *testing.T) {
	if w := tlsWanted(cluster.TLSPlain, true); w != (tlsRunning{Plain: true}) {
		t.Fatalf("plain: %+v", w)
	}
	if w := tlsWanted(cluster.TLSCerts, true); w != (tlsRunning{Plain: true}) {
		t.Fatalf("certs: %+v", w)
	}
	if w := tlsWanted(cluster.TLSKeeper, true); w != (tlsRunning{Plain: true, Secure: true}) {
		t.Fatalf("keeper: %+v", w)
	}
	if w := tlsWanted(cluster.TLSStrict, true); w != (tlsRunning{Secure: true, Strict: true}) {
		t.Fatalf("strict: %+v", w)
	}
	if w := tlsWanted(cluster.TLSKeeper, false); w != (tlsRunning{}) {
		t.Fatalf("ingest at keeper: %+v", w)
	}
	if w := tlsWanted(cluster.TLSStrict, false); w != (tlsRunning{Strict: true}) {
		t.Fatalf("ingest strict: %+v", w)
	}
}

func TestLongestGap(t *testing.T) {
	t0 := time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	ts := []time.Time{at(0), at(0.5), at(1), at(9), at(9.5), at(10)}
	if g := longestGap(ts, at(0.2), at(9.8)); g != 8*time.Second {
		t.Fatalf("gap %s", g)
	}
	if g := longestGap(nil, at(0), at(5)); g != 5*time.Second {
		t.Fatalf("no writes at all: %s", g)
	}
	if g := longestGap(ts, at(9.1), at(9.4)); g > time.Second {
		t.Fatalf("a quiet window: %s", g)
	}
}

// A witness's certificate file is made on a data node and installed on
// the witness, where its record says so.
func TestWitnessBundle(t *testing.T) {
	data := t.TempDir()
	p := Paths{Root: data}
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	_, caPEM, caKey, err := NewLocalCA("test")
	if err != nil {
		t.Fatal(err)
	}
	mkdirs(t, p.TLS(), filepath.Join(data, "root"))
	_ = sys.WriteFile(p.CACert(), caPEM, 0o644, "", "")
	_ = sys.WriteFile(p.CAKey(), caKey, 0o600, "", "")
	loc := testMembership(t)
	if _, err := WriteWitnessBundle(p, sys, loc, "b", time.Now()); err == nil {
		t.Fatal("a bundle for a data node was made")
	}
	path, err := WriteWitnessBundle(p, sys, loc, "w", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	var b TLSBundle
	if err := json.Unmarshal(raw, &b); err != nil || b.Node != "w" || b.Cluster != loc.ID {
		t.Fatalf("bundle %+v %v", b, err)
	}
	wit := Paths{Root: t.TempDir()}
	mkdirs(t, wit.KeeperEtc())
	wloc := loc
	wloc.This = "w"
	data2, _ := wloc.Marshal()
	_ = sys.WriteFile(wit.ClusterState(), data2, 0o640, "", "")
	d, err := InstallWitnessBundle(context.Background(), wit, sys, path, "1.6.0")
	if err != nil || !d.Client {
		t.Fatalf("install: %+v %v", d, err)
	}
	if WitnessCertState(wit) == "" {
		t.Fatal("the witness's record says no certificate")
	}
	n := wloc.Self()
	n.TLS = cluster.TLSKeeper
	if got := effectiveLevel(wit, n); got != cluster.TLSKeeper {
		t.Fatalf("the installed witness renders at %d", got)
	}
	// The file is checked against the host.
	other := loc
	other.This = "a"
	data3, _ := other.Marshal()
	_ = sys.WriteFile(wit.ClusterState(), data3, 0o640, "", "")
	if _, err := InstallWitnessBundle(context.Background(), wit, sys, path, "1.6.0"); err == nil {
		t.Fatal("a data node took a witness's file")
	}
}

// doctor warns while the cluster's traffic is plain or partly on TLS,
// and is quiet once it is authenticated.
func TestDoctorClusterTLS(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	for _, c := range []struct {
		level   cluster.TLSLevel
		clients bool
		want    health.Status
		says    string
	}{
		{cluster.TLSPlain, false, health.Warn, "not encrypted"},
		{cluster.TLSKeeper, false, health.Warn, "part way"},
		{cluster.TLSKeeper, true, health.Warn, "not yet authenticated"},
		{cluster.TLSStrict, true, health.OK, "authenticated"},
	} {
		ck := &checker{p: p, sys: &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}}
		loc := atLevel(testMembership(t), c.level, c.clients)
		loc.This = "w" // no certificates of its own to check
		ck.clusterTLS(loc, time.Now())
		var got *health.Check
		for i := range ck.r {
			if ck.r[i].Name == "cluster tls" {
				got = &ck.r[i]
			}
		}
		if got == nil || got.Status != c.want || !strings.Contains(got.Message, c.says) {
			t.Errorf("level %d clients %v: %+v", c.level, c.clients, got)
		}
	}
}

// An upgrade to an engine that does not know the TLS fields is refused
// on a cluster that uses them.
func TestUpgradeRefusesTLSDowngrade(t *testing.T) {
	loc := atLevel(testMembership(t), cluster.TLSCerts, false)
	f := clusterFacts{Loc: loc, Keepers: map[string]string{}, Replicas: map[string]string{}, Now: time.Now()}
	r := clusterRefusals(f, "1.6.0", "1.5.2", false)
	found := false
	for _, c := range r {
		if c.Name == "cluster tls" && c.Status == health.Fail {
			found = true
		}
	}
	if !found {
		t.Fatalf("not refused: %+v", r)
	}
	r = clusterRefusals(f, "1.6.0", "1.6.1", false)
	for _, c := range r {
		if c.Name == "cluster tls" {
			t.Fatalf("an upgrade to a version that knows TLS refused: %+v", c)
		}
	}
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// A rollback to an engine that does not know the TLS fields is refused
// on a cluster that uses them, as an upgrade to one is.
func TestRollbackRefusesTLSDowngrade(t *testing.T) {
	loc := atLevel(testMembership(t), cluster.TLSCerts, false)
	if name, msg, _ := rollbackTLSRefusal(loc, "1.5.2", time.Now()); name != "cluster tls" || !strings.Contains(msg, "1.5.2 does not know it") {
		t.Fatalf("a rollback to 1.5.2 on TLS: %q %q", name, msg)
	}
	if name, _, _ := rollbackTLSRefusal(loc, "1.6.0", time.Now()); name != "" {
		t.Fatalf("a rollback to a version that knows TLS refused: %q", name)
	}
	plain := atLevel(testMembership(t), cluster.TLSPlain, false)
	if name, _, _ := rollbackTLSRefusal(plain, "1.5.2", time.Now()); name != "" {
		t.Fatalf("a rollback on a plain cluster refused: %q", name)
	}
}
