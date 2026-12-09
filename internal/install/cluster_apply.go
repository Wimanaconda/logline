// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// ApplyMembership brings a node's files to a membership: the local copy,
// cluster.xml and users.xml, each rewritten only where it differs. The
// root helper runs it for the engine's reconciler (the cluster-apply
// action), so a node joining or leaving reaches every other node's
// ClickHouse without a hand on each host; ClickHouse reloads the two
// files on its own. The membership must be this node's cluster and name
// this node. What was rewritten is returned.
func ApplyMembership(p Paths, sys *Sys, m cluster.Membership) (changed []string, err error) {
	unlock, err := lockApply(p, sys)
	if err != nil {
		return nil, err
	}
	defer unlock()
	loc, ok, err := LoadCluster(p)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("this host is not in a cluster")
	}
	if m.ID != loc.ID {
		return nil, fmt.Errorf("the membership is cluster %s's; this node is in %s", m.ID, loc.ID)
	}
	self := m.Node(loc.This)
	if self == nil {
		return nil, fmt.Errorf("node %s is not in the membership", loc.This)
	}
	next := cluster.Local{Membership: m, This: loc.This}
	write := func(path string, data []byte, mode os.FileMode, group, what string) error {
		if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, data) { // #nosec G304 -- a cluster file of the install, compared before it is written
			return nil
		}
		if err := sys.WriteFile(path, data, mode, "", group); err != nil {
			return err
		}
		changed = append(changed, what)
		return nil
	}
	data, err := next.Marshal()
	if err != nil {
		return nil, err
	}
	group := EngineUser
	if !self.Has(cluster.RoleEngine) {
		group = "" // a witness has no engine and no logline user
	}
	if err := write(p.ClusterState(), append(data, '\n'), 0o640, group, "cluster.json"); err != nil {
		return changed, err
	}
	// A node with a Keeper keeps the membership in it too, for the
	// witness, whose files follow from there (cluster_witness.go). A
	// write that fails does not fail the apply: every data node makes
	// the same write, and the next change makes it again.
	if self.KeeperID != 0 && !sys.Rehearsal {
		ctx, cancel := context.WithTimeout(context.Background(), keeperWriteTimeout)
		wrote, err := writeKeeperMembership(ctx, sys, p, "127.0.0.1", m)
		cancel()
		switch {
		case err != nil:
			changed = append(changed, "the copy in Keeper not written: "+err.Error())
		case wrote:
			changed = append(changed, "the copy in Keeper")
		}
	}
	if self.Has(cluster.RoleWitness) && !self.Has(cluster.RoleEngine) {
		return changed, nil
	}
	// The bundles this node made that are done with (used, cancelled,
	// expired) go with this membership (D328-2).
	changed = append(changed, sweepBundlesSoon(p, sys, m)...)
	// A data node and an ingest node both carry cluster.xml (the shards
	// an ingest node's Distributed tables route to, the Keepers) and
	// users.xml; until 1.4.0 an ingest node's were left as the day it
	// joined (#318).
	key := MasterKey(p)
	if key == nil {
		return changed, fmt.Errorf("no master key at %s", p.Host(p.MasterKey()))
	}
	interserver, err := key.Open(cluster.Interserver, m.Interserver)
	if err != nil {
		return changed, fmt.Errorf("the membership's interserver credential does not open with %s: %w", p.Host(p.MasterKey()), err)
	}
	// The cluster's encryption (docs/CLUSTER.md, "Encrypting the
	// cluster's own traffic"): from the certificates step on, the node
	// issues itself its certificates from the cluster's CA, and its files
	// are rendered at the level whose certificates are in place.
	if self.TLS >= cluster.TLSCerts && !sys.Rehearsal {
		issued, err := ensureNodeCerts(sys, p, *self, m.TLSRotated())
		changed = append(changed, issued...)
		if err != nil {
			changed = append(changed, "certificates not issued: "+err.Error())
		}
	}
	render := next
	render.Membership = withLevel(m, loc.This, renderLevel(p, sys, self))
	if err := write(p.ClickHouseClusterConfig(), []byte(ClusterXML(p, render, interserver)), 0o640, ClickHouseUser, "cluster.xml"); err != nil {
		return changed, err
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return changed, err
	}
	if err := openPasswords(p, key, &st); err != nil {
		return changed, err
	}
	over, err := readLocalLimits(p)
	if err != nil {
		return changed, err
	}
	lim := over.WithDefaults(st.Profile.Search)
	users := ClickHouseUsersFrom(st.CHPassword, st.CHSearchPassword, st.Profile, lim, clusterNetworks(&next), true)
	if err := write(p.ClickHouseUsers(), []byte(users), 0o640, ClickHouseUser, "users.xml"); err != nil {
		return changed, err
	}
	// ClickHouse's proxy lists the nodes among the hosts it never
	// proxies; ClickHouse reloads the proxy section on its own.
	if wrote, err := writeClickHouseEgressFor(p, sys); err != nil {
		changed = append(changed, "egress.xml not written: "+err.Error())
	} else if wrote {
		changed = append(changed, "egress.xml")
	}
	// A level that changes what the node's servers listen on or ask for
	// needs a restart, which a reload does not do (D414-16): made when
	// the node's servers are found doing something else, after the step's
	// time for a node of the flip.
	if old := loc.Self(); !sys.Rehearsal && (old == nil || old.TLS != self.TLS || m.TLSStepUnderWay() != nil) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute+5*time.Minute)
		var revert func() error
		if old != nil && old.TLS != self.TLS {
			prev := next
			prev.Membership = withLevel(m, loc.This, renderLevel(p, sys, &cluster.Node{Name: old.Name, Roles: old.Roles, TLS: old.TLS}))
			revert = func() error {
				return sys.WriteFile(p.ClickHouseClusterConfig(), []byte(ClusterXML(p, prev, interserver)), 0o640, "", ClickHouseUser)
			}
		}
		restarted, err := restartForTLS(ctx, p, sys, m, *render.Self(), false, old == nil || old.TLS != self.TLS, revert, time.Now)
		cancel()
		if err != nil {
			return changed, err
		}
		if restarted != "" {
			changed = append(changed, restarted)
		}
	}
	// This node's own address (cluster set-address, D318-4): while it
	// moves, ClickHouse listens on both addresses and its certificate
	// covers both, which a reload takes up; once the new one is written
	// as the node's, the old one goes and ClickHouse restarts, since the
	// interserver host its replicas register in Keeper and the embedded
	// Keeper's client port are read at start.
	old := loc.Self()
	if old == nil || (old.Addr == self.Addr && old.Moving == self.Moving) {
		return changed, nil
	}
	have := func(ip string) bool { return sys.Rehearsal || hasIP(hostIPs(), net.ParseIP(ip)) }
	listen := listenFor(*self, have)
	var ips []net.IP
	for _, h := range listen {
		ips = append(ips, net.ParseIP(h))
	}
	hostName, _ := os.Hostname() // best effort: without a host name the certificate covers localhost and the addresses
	names := []string{"localhost"}
	if hostName != "" {
		names = append(names, strings.ToLower(hostName))
	}
	if err := clickhouseCert(sys, p, names, ips); err != nil {
		return changed, fmt.Errorf("ClickHouse's certificate for %s: %w", strings.Join(listen[1:], ", "), err)
	}
	conf, err := os.ReadFile(p.ClickHouseConfig())
	if err != nil {
		return changed, err
	}
	if err := write(p.ClickHouseConfig(), []byte(rewriteListen(string(conf), listen)), 0o640, ClickHouseUser, "config.xml (listens on "+strings.Join(listen, ", ")+")"); err != nil {
		return changed, err
	}
	if old.Addr != self.Addr && !sys.Rehearsal {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if err := restartLocalClickHouse(ctx, sys); err != nil {
			return changed, fmt.Errorf("restarting ClickHouse for the address %s: %w", self.Addr, err)
		}
		changed = append(changed, "ClickHouse restarted for the address "+self.Addr)
	}
	return changed, nil
}

// listenFor is what a node's ClickHouse listens on: loopback, its
// address and the address it is moving to, the ones the host has (a
// listen address the host lacks keeps ClickHouse from starting); its
// address alone when the host has neither.
func listenFor(n cluster.Node, have func(string) bool) []string {
	out := []string{"127.0.0.1"}
	for _, a := range []string{n.Addr, n.Moving} {
		if a != "" && have(a) {
			out = append(out, a)
		}
	}
	if len(out) == 1 {
		out = append(out, n.Addr)
	}
	return out
}

// rewriteListen puts hosts in place of config.xml's listen_host lines,
// where the first one was, leaving the rest of the file as the installer
// or tune wrote it.
func rewriteListen(conf string, hosts []string) string {
	var b strings.Builder
	done := false
	for _, line := range strings.SplitAfter(conf, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "<listen_host>") {
			if !done {
				for _, h := range hosts {
					fmt.Fprintf(&b, "    <listen_host>%s</listen_host>\n", xmlText(h))
				}
				done = true
			}
			continue
		}
		b.WriteString(line)
	}
	return b.String()
}

// restartLocalClickHouse restarts this host's ClickHouse and waits until
// its HTTP port on loopback answers again.
func restartLocalClickHouse(ctx context.Context, sys *Sys) error {
	if err := sys.Systemctl(ctx, "restart", ClickHouseUnit); err != nil {
		return err
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ClickHouseHTTPPort))
	for {
		var d net.Dialer
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := d.DialContext(dctx, "tcp", addr)
		cancel()
		if err == nil {
			conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("ClickHouse did not come back (journalctl -u %s): %w", ClickHouseUnit, ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

// openPasswords decrypts the ClickHouse passwords install.json keeps
// sealed with the master key; users.xml is rewritten from them, so they
// must open.
func openPasswords(p Paths, key secrets.Key, st *State) error {
	for name, f := range map[string]*string{"ClickHouse password": &st.CHPassword, "search password": &st.CHSearchPassword} {
		if !secrets.IsSealed(*f) {
			continue
		}
		if key == nil {
			return fmt.Errorf("the %s in %s is encrypted and there is no master key at %s", name, p.Host(p.State()), p.Host(p.MasterKey()))
		}
		v, err := key.Open(secrets.PurposeClickHouse, *f)
		if err != nil {
			return fmt.Errorf("the %s in %s does not decrypt with %s: %w", name, p.Host(p.State()), p.Host(p.MasterKey()), err)
		}
		*f = v
	}
	return nil
}

// writeClusterConfig writes what a data node's ClickHouse needs beyond
// config.xml and users.xml: the Keeper's directories, cluster.xml and
// the unit drop-in that lets ClickHouse write the Keeper's files.
func writeClusterConfig(p Paths, sys *Sys, loc cluster.Local, interserver string) error {
	for _, d := range []string{p.KeeperData(), filepath.Join(p.KeeperData(), "log"), filepath.Join(p.KeeperData(), "snapshots")} {
		if err := sys.Dir(d, 0o750, ClickHouseUser, ClickHouseUser); err != nil {
			return err
		}
	}
	if err := sys.Dir(filepath.Dir(p.ClickHouseClusterConfig()), 0o750, "", ClickHouseUser); err != nil {
		return err
	}
	if err := sys.WriteFile(p.ClickHouseClusterConfig(), []byte(ClusterXML(p, loc, interserver)), 0o640, "", ClickHouseUser); err != nil {
		return err
	}
	if err := sys.Dir(filepath.Dir(p.ClickHouseKeeperDropIn()), 0o755, "", ""); err != nil {
		return err
	}
	return sys.WriteFile(p.ClickHouseKeeperDropIn(), []byte(KeeperDropIn(p)), 0o644, "", "")
}

// lockApply serializes the applies of a membership on one host: the
// engine's reconciler (through the helper) and a command's own apply of
// what it just wrote can run at once, and with a TLS step's restart
// between reading cluster.json and writing it, the second would restart
// ClickHouse again (D414-19). The second waits, up to four minutes.
func lockApply(p Paths, sys *Sys) (func(), error) {
	if sys.Rehearsal {
		return func() {}, nil
	}
	path := filepath.Join(p.Etc(), ".cluster-apply.lock")
	deadline := time.Now().Add(4 * time.Minute)
	for {
		unlock, err := lockFile(path)
		if err == nil {
			return unlock, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("another apply of the membership holds %s: %w", path, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// renderLevel is the level a node's files are written at: its own, or
// plain while the certificates it needs are missing. A rehearsal renders
// the membership's level as it is.
func renderLevel(p Paths, sys *Sys, n *cluster.Node) cluster.TLSLevel {
	if sys.Rehearsal || n == nil {
		if n == nil {
			return cluster.TLSPlain
		}
		return n.TLS
	}
	return effectiveLevel(p, n)
}

// withLevel is m with node name's level set.
func withLevel(m cluster.Membership, name string, level cluster.TLSLevel) cluster.Membership {
	nodes := append([]cluster.Node(nil), m.Nodes...)
	for i := range nodes {
		if nodes[i].Name == name {
			nodes[i].TLS = level
		}
	}
	m.Nodes = nodes
	return m
}

// restartForTLS restarts this node's ClickHouse (a witness's Keeper)
// when its servers are not doing what the node's level asks: which TLS
// ports the Keeper has open and whether a client without a certificate
// is refused. A node of a phase with a time waits for it, and restarts
// only once the step has confirmed the phase in Keeper (D414-19): a step
// that called the phase off, or stopped, confirms nothing, and nothing
// restarts. What was done is returned, "" for nothing.
//
// changed says the node's level changed with this membership. When it
// did not (a step is under way and this is another of its writes), the
// servers may be found starting, from this node's own restart a moment
// ago: they are given up to 45 s to show the level before a restart is
// taken to be missing, so a second restart never follows the first.
//
// revert, when given, puts the files back at the level before; a node
// of the flip whose Keeper finds no quorum within 90 s of its restart
// uses it and restarts again, so a flip that went wrong (a node of the
// new side lost at the flip itself) goes back on its own, with no
// write to the store, which has no quorum then either.
func restartForTLS(ctx context.Context, p Paths, sys *Sys, m cluster.Membership, self cluster.Node, witness, changed bool, revert func() error, now func() time.Time) (string, error) {
	keeper := self.KeeperID != 0
	if !keeper && !self.Has(cluster.RoleData) && !self.Has(cluster.RoleIngest) {
		return "", nil
	}
	want := tlsWanted(self.TLS, keeper)
	if probeLocalTLS(ctx, p, keeper, witness) == want {
		return "", nil
	}
	if !changed {
		settled := false
		for deadline := now().Add(45 * time.Second); !settled && now().Before(deadline); {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(3 * time.Second):
			}
			settled = probeLocalTLS(ctx, p, keeper, witness) == want
		}
		if settled {
			return "", nil
		}
	}
	st := m.TLSStepUnderWay()
	timed := st != nil && !st.At.IsZero() && inBatch(st, self.Name)
	if timed {
		// The confirmation is read before the time, while the quorum is
		// whole: at the time the other nodes of the flip restart, and a
		// Keeper of the old side may answer nothing (seen on the test
		// cluster: the witness then waited for a go it could not read).
		waitUntil(ctx, st.At.Add(-goReadAhead), now)
		if !phaseConfirmed(ctx, sys, p, m, self.Name, st.At, now) {
			return "restart not made: the step did not confirm the phase before its time (called off, or stopped)", nil
		}
		waitBatch(ctx, m, self.Name, now)
	}
	start := time.Now()
	if err := restartService(ctx, sys, witness); err != nil {
		return "", fmt.Errorf("restarting for TLS (%s): %w", self.TLS, err)
	}
	did := fmt.Sprintf("%s restarted for TLS (%s) in %s", serviceName(witness), self.TLS, time.Since(start).Round(100*time.Millisecond))
	if !timed || !st.Flip || revert == nil || !keeper {
		return did, nil
	}
	// The flip: the Keeper should be in a quorum on its new side soon.
	if keeperInQuorum(ctx, p, self, 90*time.Second, now) {
		return did, nil
	}
	if err := revert(); err != nil {
		return did, fmt.Errorf("no quorum after the flip, and the files not put back: %w", err)
	}
	if err := restartService(ctx, sys, witness); err != nil {
		return did, fmt.Errorf("no quorum after the flip, and the restart back: %w", err)
	}
	return did + "; no quorum within 90 s of the flip, so back to the level before and restarted again", nil
}

func serviceName(witness bool) string {
	if witness {
		return KeeperUnit
	}
	return ClickHouseUnit
}

func restartService(ctx context.Context, sys *Sys, witness bool) error {
	if witness {
		return sys.Systemctl(ctx, "restart", KeeperUnit)
	}
	return restartLocalClickHouse(ctx, sys)
}

func inBatch(st *cluster.TLSStep, name string) bool {
	for _, b := range st.Batch {
		if b == name {
			return true
		}
	}
	return false
}

// keeperInQuorum waits up to d for this host's Keeper to lead or follow,
// on whichever client port answers.
func keeperInQuorum(ctx context.Context, p Paths, self cluster.Node, d time.Duration, now func() time.Time) bool {
	deadline := now().Add(d)
	for {
		for _, port := range []int{cluster.KeeperSecurePort, cluster.KeeperPort} {
			pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			info, err := ProbeKeeperAt(pctx, p, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			cancel()
			if err == nil && info.InQuorum() {
				return true
			}
		}
		if now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(2 * time.Second):
		}
	}
}

// goReadAhead is how long before a phase's time its nodes start reading
// the confirmation; the step writes it a few seconds before that.
const goReadAhead = 6 * time.Second

// waitUntil waits until t, or ctx's end.
func waitUntil(ctx context.Context, t time.Time, now func() time.Time) {
	if d := t.Sub(now()); d > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
}

// TLSGoNode is where a TLS step confirms a restart phase in Keeper, with
// the phase's time, just before it: the nodes of the phase restart only
// on it, so a step that called the phase off or died restarts nothing.
const TLSGoNode = "/logline/tls-go"

// phaseConfirmed reads the confirmation for the phase at at, from this
// host's Keeper or another, for up to 20 s past the time.
func phaseConfirmed(ctx context.Context, sys *Sys, p Paths, m cluster.Membership, self string, at time.Time, now func() time.Time) bool {
	q := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: sys.Rehearsal}
	want := at.UTC().Format(time.RFC3339Nano)
	hosts := []string{}
	if n := m.Node(self); n != nil && n.KeeperID != 0 {
		hosts = append(hosts, "127.0.0.1")
	}
	for _, k := range m.Keepers() {
		if k.Name != self {
			hosts = append(hosts, k.Addr)
		}
	}
	deadline := at.Add(10 * time.Second)
	for {
		for _, h := range hosts {
			kctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			out, err := keeperClient(kctx, q, p, h, "get "+TLSGoNode)
			cancel()
			if err == nil && strings.TrimSpace(out) == want {
				return true
			}
		}
		if now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}
