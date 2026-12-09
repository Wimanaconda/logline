// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/health"
)

// The files of the cluster's encryption on a node (docs/CLUSTER.md,
// "Encrypting the cluster's own traffic"): which certificate each
// process presents to the other nodes, how a node issues its own, and
// how the node's servers are found running.

// ClusterClientCert is the engine's certificate for the other nodes:
// its own, since the ClickHouse user's key is not the engine's to read.
// root:logline 0640, as server.key.
func (p Paths) ClusterClientCert() string { return filepath.Join(p.TLS(), "cluster.crt") }
func (p Paths) ClusterClientKey() string  { return filepath.Join(p.TLS(), "cluster.key") }

// A witness's certificate, made on a data node and installed with
// `cluster tls install` (it has no CA key): root:logline-clickhouse.
func (p Paths) WitnessTLS() string  { return filepath.Join(p.KeeperEtc(), "tls") }
func (p Paths) WitnessCert() string { return filepath.Join(p.WitnessTLS(), "keeper.crt") }
func (p Paths) WitnessKey() string  { return filepath.Join(p.WitnessTLS(), "keeper.key") }
func (p Paths) WitnessCA() string   { return filepath.Join(p.WitnessTLS(), "ca.crt") }

// tlsFiles is one identity's certificate, key and the CA it trusts.
type tlsFiles struct{ cert, key, ca string }

// rootTLSFiles are the files root presents on this host: ClickHouse's
// on a data or ingest node, the Keeper's on a witness.
func rootTLSFiles(p Paths) tlsFiles {
	if loc, ok, err := LoadCluster(p); err == nil && ok {
		if self := loc.Self(); self != nil && self.Has(cluster.RoleWitness) && !self.Has(cluster.RoleEngine) {
			return tlsFiles{p.WitnessCert(), p.WitnessKey(), p.WitnessCA()}
		}
	}
	return tlsFiles{p.ClickHouseCert(), p.ClickHouseKey(), p.CACert()}
}

// engineTLSFiles are the engine's.
func engineTLSFiles(p Paths) tlsFiles {
	return tlsFiles{p.ClusterClientCert(), p.ClusterClientKey(), p.CACert()}
}

// certSource reads a certificate pair when it changes on disk, so a
// rotation is taken up by the next handshake; a pair that is missing or
// does not load presents none.
type certSource struct {
	cert, key string
	mu        sync.Mutex
	mod       time.Time
	have      *tls.Certificate
}

func (s *certSource) get(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, err := os.Stat(s.cert)
	if err != nil {
		return &tls.Certificate{}, nil
	}
	if s.have != nil && fi.ModTime().Equal(s.mod) {
		return s.have, nil
	}
	pair, err := tls.LoadX509KeyPair(s.cert, s.key)
	if err != nil {
		return &tls.Certificate{}, nil
	}
	s.have, s.mod = &pair, fi.ModTime()
	return s.have, nil
}

// clientTLS builds the TLS configuration of one identity: the cluster's
// CA alone trusted, its certificate presented when a server asks.
func clientTLS(f tlsFiles) (*tls.Config, error) {
	caPEM, err := os.ReadFile(f.ca)
	if err != nil {
		return nil, fmt.Errorf("the cluster's CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%s holds no certificate", f.ca)
	}
	src := &certSource{cert: f.cert, key: f.key}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, GetClientCertificate: src.get}, nil
}

// RootClusterTLS is root's TLS configuration toward the other nodes.
func RootClusterTLS(p Paths) (*tls.Config, error) { return clientTLS(rootTLSFiles(p)) }

// EngineClusterTLS is the engine's, and the function its ClickHouse
// clients present the certificate with.
func EngineClusterTLS(p Paths) (*tls.Config, error) { return clientTLS(engineTLSFiles(p)) }

// EngineClientCert is what the engine's ClickHouse clients to the other
// nodes present (ch.Client.WithClientCert).
func EngineClientCert(p Paths) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	f := engineTLSFiles(p)
	return (&certSource{cert: f.cert, key: f.key}).get
}

// RootClientCert is root's.
func RootClientCert(p Paths) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	f := rootTLSFiles(p)
	return (&certSource{cert: f.cert, key: f.key}).get
}

// EngineClientCertState is what the engine's version record says of its
// client certificate: its expiry when it is in place with the client
// purpose, "" when not (D414-22).
func EngineClientCertState(p Paths) string {
	d, err := ReadCertDetails(p.ClusterClientCert())
	if err != nil || !d.Client {
		return ""
	}
	if _, err := tls.LoadX509KeyPair(p.ClusterClientCert(), p.ClusterClientKey()); err != nil {
		return ""
	}
	return d.NotAfter.UTC().Format(time.RFC3339)
}

// WitnessCertState is EngineClientCertState for a witness: its Keeper's
// installed certificate.
func WitnessCertState(p Paths) string {
	d, err := ReadCertDetails(p.WitnessCert())
	if err != nil || !d.Client || !exists(p.WitnessKey()) {
		return ""
	}
	return d.NotAfter.UTC().Format(time.RFC3339)
}

// ProbeKeeperAt asks the Keeper at addr for its state as root: over TLS
// with root's certificate when addr is a TLS port, plain otherwise.
func ProbeKeeperAt(ctx context.Context, p Paths, addr string) (cluster.KeeperInfo, error) {
	if _, port, _ := net.SplitHostPort(addr); port == strconv.Itoa(cluster.KeeperSecurePort) { // best effort: an address without a port is not the TLS port
		conf, err := RootClusterTLS(p)
		if err != nil {
			return cluster.KeeperInfo{}, err
		}
		return cluster.ProbeKeeperTLS(ctx, addr, conf)
	}
	return cluster.ProbeKeeper(ctx, addr)
}

// nodeCertNames are the names and addresses a node's certificate covers:
// localhost, the host name, loopback and the node's addresses.
func nodeCertNames(n cluster.Node) ([]string, []net.IP) {
	names := []string{"localhost"}
	if host, _ := os.Hostname(); host != "" { // best effort: without a host name the certificate covers localhost and the addresses
		names = append(names, strings.ToLower(host))
	}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	for _, a := range []string{n.Addr, n.Moving} {
		if ip := net.ParseIP(a); ip != nil {
			ips = append(ips, ip)
		}
	}
	return names, ips
}

// certGood says whether the certificate at path does for a node: it
// covers the names and addresses, has the client purpose, has more than
// thirty days left and was issued after the last rotation.
func certGood(path string, names []string, ips []net.IP, rotated time.Time) bool {
	d, err := ReadCertDetails(path)
	if err != nil {
		return false
	}
	return covers(d.Names, names) && coversIPs(d.IPs, ips) && d.Client && time.Until(d.NotAfter) > 30*24*time.Hour && (rotated.IsZero() || d.NotBefore.Add(time.Hour).After(rotated))
}

// ensureNodeCerts issues, from this node's copy of the cluster's CA, the
// certificates a data or ingest node needs from the certificates step
// on: ClickHouse's, with both purposes, and the engine's client one.
// Each is kept while it does. What was issued is returned.
func ensureNodeCerts(sys *Sys, p Paths, n cluster.Node, rotated time.Time) (changed []string, err error) {
	names, ips := nodeCertNames(n)
	want := []struct {
		cert, key, group, what string
	}{
		{p.ClickHouseCert(), p.ClickHouseKey(), ClickHouseUser, "ClickHouse's certificate (server and client)"},
		{p.ClusterClientCert(), p.ClusterClientKey(), EngineUser, "the engine's client certificate"},
	}
	var ca *LocalCA
	for _, w := range want {
		if certGood(w.cert, names, ips, rotated) {
			continue
		}
		if ca == nil {
			if ca, err = LoadLocalCA(p.CACert(), p.CAKey()); err != nil {
				return changed, fmt.Errorf("the cluster's CA (%s): %w", p.Host(p.CAKey()), err)
			}
		}
		certPEM, keyPEM, err := ca.NodeCert(names, ips)
		if err != nil {
			return changed, err
		}
		if err := sys.WriteFile(w.key, keyPEM, 0o640, "", w.group); err != nil {
			return changed, err
		}
		if err := sys.WriteFile(w.cert, certPEM, 0o644, "", ""); err != nil {
			return changed, err
		}
		changed = append(changed, w.what)
	}
	return changed, nil
}

// effectiveLevel is the level a node's files are rendered at: its own,
// but plain while the certificate the level needs is not in place (a
// witness whose certificate is not installed, a node whose CA key is
// gone), so a configuration that names missing files is never written.
func effectiveLevel(p Paths, n *cluster.Node) cluster.TLSLevel {
	if n == nil || n.TLS == cluster.TLSPlain {
		return cluster.TLSPlain
	}
	f := tlsFiles{p.ClickHouseCert(), p.ClickHouseKey(), p.ClickHouseCA()}
	if n.Has(cluster.RoleWitness) && !n.Has(cluster.RoleEngine) {
		f = tlsFiles{p.WitnessCert(), p.WitnessKey(), p.WitnessCA()}
	}
	d, err := ReadCertDetails(f.cert)
	if err != nil || !d.Client || !exists(f.key) || !exists(f.ca) {
		return cluster.TLSPlain
	}
	return n.TLS
}

// readKeeperMembershipAny reads the copy of the membership from this
// node's Keeper, or another's when this one does not answer.
func readKeeperMembershipAny(ctx context.Context, sys *Sys, p Paths, m cluster.Membership, self string) (cluster.Membership, error) {
	q := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: sys.Rehearsal}
	hosts := []string{}
	if n := m.Node(self); n != nil && n.KeeperID != 0 {
		hosts = append(hosts, "127.0.0.1")
	}
	for _, k := range m.Keepers() {
		if k.Name != self {
			hosts = append(hosts, k.Addr)
		}
	}
	var last error = errors.New("no Keeper")
	for _, h := range hosts {
		kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		km, _, err := ReadKeeperMembership(kctx, q, p, h)
		cancel()
		if err == nil {
			return km, nil
		}
		last = err
	}
	return cluster.Membership{}, last
}

// tlsRunning is what a node's servers are found doing.
type tlsRunning struct {
	Secure bool // the Keeper's TLS client port answers
	Plain  bool // the Keeper's plain client port answers
	Strict bool // a client without a certificate is refused
}

// tlsWanted is what the level asks of a node's servers.
func tlsWanted(level cluster.TLSLevel, keeper bool) tlsRunning {
	w := tlsRunning{Strict: level >= cluster.TLSStrict}
	if keeper {
		w.Secure = level >= cluster.TLSKeeper
		w.Plain = level < cluster.TLSStrict
	}
	return w
}

// probeLocalTLS looks at this host's servers from loopback: the Keeper's
// two client ports (keeper true) and whether a client without a
// certificate is refused, on ClickHouse's HTTPS port (a data or ingest
// node) or the Keeper's TLS port (a witness).
func probeLocalTLS(ctx context.Context, p Paths, keeper, witness bool) tlsRunning {
	var r tlsRunning
	dial := func(port int) bool {
		var d net.Dialer
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			return false
		}
		_ = conn.Close() // best effort: the port answered
		return true
	}
	if keeper {
		r.Secure, r.Plain = dial(cluster.KeeperSecurePort), dial(cluster.KeeperPort)
	}
	ca := p.ClickHouseCA()
	if witness {
		ca = p.WitnessCA()
	}
	caPEM, err := os.ReadFile(ca) // #nosec G304 -- the cluster's CA copy of the install
	if err != nil {
		return r
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	conf := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: "127.0.0.1"}
	if witness {
		if r.Secure {
			_, err := cluster.ProbeKeeperTLS(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(cluster.KeeperSecurePort)), conf)
			r.Strict = err != nil && certRequired(err)
		}
		return r
	}
	r.Strict = httpsRefusesBareClient(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(cluster.HTTPSPort)), conf)
	return r
}

// httpsRefusesBareClient says whether the HTTPS server at addr refuses a
// client that presents no certificate.
func httpsRefusesBareClient(ctx context.Context, addr string, conf *tls.Config) bool {
	// This host's own ClickHouse, or another node's: internal traffic,
	// never through a proxy.
	tr := egress.Direct().Clone()
	tr.TLSClientConfig, tr.DisableKeepAlives = conf, true
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/ping", nil)
	if err != nil {
		return false
	}
	resp, err := hc.Do(req) // #nosec G704 -- loopback, this host's own ClickHouse
	if err != nil {
		return certRequired(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10)) // best effort: the answer is not read
	_ = resp.Body.Close()                                        // best effort: as above
	return false
}

// certRequired says whether a TLS error is the server asking for a
// certificate the client did not give.
func certRequired(err error) bool {
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return alert == 116 || alert == 42 || alert == 40 // certificate_required, bad_certificate, handshake_failure
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "certificate required") || strings.Contains(s, "bad certificate") || strings.Contains(s, "handshake failure")
}

// clusterTLS is doctor's and the Health page's word on the encryption of
// the cluster's own traffic (D414-24): a warning while any of it is plain
// or a step stopped part way, with the next step to take; this node's
// certificates and when they expire.
func (c *checker) clusterTLS(loc cluster.Local, now time.Time) {
	if len(loc.Nodes) < 2 {
		return
	}
	s := loc.TLSSummary()
	next := "sudo logline cluster tls enable on a data node, one step at a time (docs/CLUSTER.md, \"Encrypting the cluster's own traffic\")"
	switch st := loc.TLSStepUnderWay(); {
	case st != nil && now.Sub(st.Started) > cluster.TLSStepStale:
		c.r.Add("cluster tls", health.Warn, fmt.Sprintf("the TLS step %q started on %s at %s did not finish", st.Name, st.By, st.Started.UTC().Format("2006-01-02 15:04 UTC")), "sudo logline cluster tls status, then enable (or disable) goes on from where it stopped")
	case st != nil:
		c.r.Add("cluster tls", health.Warn, fmt.Sprintf("the TLS step %q is under way on %s since %s", st.Name, st.By, st.Started.UTC().Format("15:04 UTC")), "it says what it does in its own output; wait for it")
	case s.Stage == cluster.StagePlain && !s.Mixed:
		c.r.Add("cluster tls", health.Warn, "the cluster's own traffic is not encrypted: the Keepers' client and Raft traffic is plain text, and no node asks the others for a certificate (ClickHouse's ports between the nodes are TLS)", next)
	case s.Authenticated:
		c.r.Add("cluster tls", health.OK, "encrypted and authenticated: the Keepers' traffic is TLS and every node asks for a certificate from the cluster's CA", "")
	case s.Encrypted:
		c.r.Add("cluster tls", health.Warn, "encrypted, not yet authenticated: the Keepers' client and Raft traffic is TLS, but the nodes do not ask for a certificate", next+"; the last step is strict")
	default:
		c.r.Add("cluster tls", health.Warn, fmt.Sprintf("part way: %s (next step: %s); the Keepers' traffic is not all encrypted yet", s.Stage, orNone([]string{s.Next})), next)
	}
	self := loc.Self()
	if self == nil || self.TLS < cluster.TLSCerts || !self.Has(cluster.RoleEngine) {
		return
	}
	var bad, soon []string
	for _, f := range []struct{ what, path string }{{"ClickHouse's", c.p.ClickHouseCert()}, {"the engine's client", c.p.ClusterClientCert()}} {
		d, err := ReadCertDetails(f.path)
		switch {
		case err != nil:
			bad = append(bad, f.what+" certificate is not readable: "+err.Error())
		case !d.Client:
			bad = append(bad, f.what+" certificate has the server purpose alone")
		case !d.NotAfter.After(now):
			bad = append(bad, f.what+" certificate expired "+d.NotAfter.UTC().Format("2006-01-02"))
		case d.NotAfter.Sub(now) < 30*24*time.Hour:
			soon = append(soon, f.what+" certificate expires "+d.NotAfter.UTC().Format("2006-01-02"))
		}
	}
	switch {
	case len(bad) > 0 && self.TLS >= cluster.TLSStrict:
		c.r.Add("cluster tls certificates", health.Fail, strings.Join(bad, "; ")+": the other nodes refuse this one", "sudo logline cluster tls rotate on a data node")
	case len(bad) > 0:
		c.r.Add("cluster tls certificates", health.Warn, strings.Join(bad, "; "), "sudo logline cluster tls rotate on a data node")
	case len(soon) > 0:
		c.r.Add("cluster tls certificates", health.Warn, strings.Join(soon, "; "), "sudo logline cluster tls rotate on a data node before then")
	default:
		c.r.Add("cluster tls certificates", health.OK, "this node's certificates have both purposes and more than 30 days left", "")
	}
}

// waitBatch waits, for a node in the step's batch, until the step's
// time, so the nodes of the flip restart together (D414-18); a time
// further off than five minutes is not waited for.
func waitBatch(ctx context.Context, m cluster.Membership, self string, now func() time.Time) {
	st := m.TLSStepUnderWay()
	if st == nil || st.At.IsZero() {
		return
	}
	in := false
	for _, b := range st.Batch {
		in = in || b == self
	}
	d := st.At.Sub(now())
	if !in || d <= 0 || d > 5*time.Minute {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
