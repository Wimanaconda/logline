// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/cluster"
)

// KeeperMembershipNode is the znode the data nodes' engines keep a copy
// of the membership in, for the host that has no engine and no client of
// the state store: the witness reads it from its own Keeper, which
// replicates it like every other node, and brings its cluster.json and
// keeper.xml in step (docs/CLUSTER.md, "The witness"; #271). The
// membership is a document in the state store first; this copy follows
// it from every data node's reconciler.
const KeeperMembershipNode = "/logline/membership"

// The witness's sync: a oneshot unit a timer runs every minute.
const (
	WitnessSyncUnit  = "logline-witness-sync.service"
	WitnessSyncTimer = "logline-witness-sync.timer"
)

// errNoKeeperMembership says the znode is not there yet.
var errNoKeeperMembership = errors.New("the membership is not in Keeper yet")

// errKeeperNoNode says a keeper-client query named a znode, or a parent
// of one, that does not exist.
var errKeeperNoNode = errors.New("no such znode")

// keeperClient runs one keeper-client query against the Keeper at host.
// keeper-client exits 0 when a query fails and says why on stderr, so
// that is read too: a failure there is the error, errKeeperNoNode when a
// znode is missing.
//
// Once the cluster's Keeper clients moved to the TLS port (the clients
// step, docs/CLUSTER.md), the query goes there with root's certificate;
// a Keeper that does not take the connection one way is asked the other
// way too, since a step that stopped part way can leave either port
// alone open on a node.
func keeperClient(ctx context.Context, sys *Sys, p Paths, host, query string) (string, error) {
	secure := false
	if loc, ok, err := LoadCluster(p); err == nil && ok {
		secure = loc.TLSClients()
	}
	out, err := keeperClientAs(ctx, sys, p, host, query, secure)
	if err != nil && keeperUnreachable(err) {
		if o2, e2 := keeperClientAs(ctx, sys, p, host, query, !secure); e2 == nil || !keeperUnreachable(e2) {
			return o2, e2
		}
	}
	return out, err
}

// keeperClientAs is one keeper-client run, plain or over TLS.
func keeperClientAs(ctx context.Context, sys *Sys, p Paths, host, query string, secure bool) (string, error) {
	args := []string{"keeper-client", "--host", host, "--port", strconv.Itoa(cluster.KeeperPort)}
	if secure {
		f := rootTLSFiles(p)
		args = []string{"keeper-client", "--host", host, "--port", strconv.Itoa(cluster.KeeperSecurePort), "--secure", "--tls-ca-file", p.Host(f.ca), "--tls-cert-file", p.Host(f.cert), "--tls-key-file", p.Host(f.key)}
	}
	out, stderr, err := sys.RunStderr(ctx, p.ClickHouseBinary(), append(args, "-q", query)...)
	if err != nil {
		// keeper-client repeats its exception once per try: the first
		// line says it.
		if line, _, _ := strings.Cut(strings.TrimSpace(stderr), "\n"); line != "" {
			return out, fmt.Errorf("%w: %s", err, line)
		}
		return out, err
	}
	return out, keeperFailure(stderr)
}

// keeperUnreachable says a keeper-client failure is the connection's.
func keeperUnreachable(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection tries failed") || strings.Contains(s, "connection refused") || strings.Contains(s, "connection reset") || strings.Contains(s, "ssl") || strings.Contains(s, "timeout")
}

// keeperFailure reads keeper-client's stderr: nil when it reports no
// failure, errKeeperNoNode when a znode is missing, else the message.
func keeperFailure(stderr string) error {
	msg := strings.TrimSpace(stderr)
	low := strings.ToLower(msg)
	switch {
	case msg == "":
		return nil
	case strings.Contains(low, "no node") || strings.Contains(low, "doesn't exist") || strings.Contains(low, "does not exist"):
		return fmt.Errorf("%w: %s", errKeeperNoNode, msg)
	case strings.Contains(low, "error") || strings.Contains(low, "exception") || strings.Contains(low, "can't") || strings.Contains(low, "cannot"):
		return errors.New(msg)
	}
	return nil
}

// keeperPaths is the znodes to make, the root's child first, so that a
// value can be set at path: every ancestor and path itself.
func keeperPaths(path string) []string {
	var out []string
	for i := 1; i < len(path); i++ {
		if path[i] == '/' {
			out = append(out, path[:i])
		}
	}
	return append(out, path)
}

// keeperLiteral quotes s as keeper-client reads a value: a single-quoted
// string with backslash escapes.
func keeperLiteral(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// ReadKeeperMembership reads the membership copy from the Keeper at
// host; errNoKeeperMembership when the znode does not exist. The raw
// value comes back too, for a comparison without a second marshal.
func ReadKeeperMembership(ctx context.Context, sys *Sys, p Paths, host string) (cluster.Membership, string, error) {
	out, err := keeperClient(ctx, sys, p, host, "get "+KeeperMembershipNode)
	if errors.Is(err, errKeeperNoNode) {
		return cluster.Membership{}, "", errNoKeeperMembership
	}
	if err != nil {
		return cluster.Membership{}, "", fmt.Errorf("reading %s from the Keeper at %s: %w", KeeperMembershipNode, host, err)
	}
	raw := strings.TrimSpace(out)
	if raw == "" || strings.Contains(raw, "node doesn't exist") || strings.HasPrefix(raw, "Can't get data") {
		return cluster.Membership{}, "", errNoKeeperMembership
	}
	m, err := cluster.Parse([]byte(raw))
	if err != nil {
		return cluster.Membership{}, raw, fmt.Errorf("%s in the Keeper at %s: %w", KeeperMembershipNode, host, err)
	}
	return m, raw, nil
}

// writeKeeperMembership puts m at KeeperMembershipNode in the Keeper at
// host when what is there differs; changed says whether it wrote.
func writeKeeperMembership(ctx context.Context, sys *Sys, p Paths, host string, m cluster.Membership) (changed bool, err error) {
	want, err := json.Marshal(m)
	if err != nil {
		return false, err
	}
	_, have, err := ReadKeeperMembership(ctx, sys, p, host)
	if err != nil && !errors.Is(err, errNoKeeperMembership) && have == "" {
		return false, err
	}
	if have == string(want) {
		return false, nil
	}
	if err := keeperSet(ctx, sys, p, host, KeeperMembershipNode, string(want)); err != nil {
		return false, err
	}
	return true, nil
}

// keeperSet puts value at path in the Keeper at host, making the path
// and every parent of it that is missing (on a cluster whose data nodes
// still run a release before 1.3.0, nothing has made /logline yet).
func keeperSet(ctx context.Context, sys *Sys, p Paths, host, path, value string) error {
	var qs []string
	for _, z := range keeperPaths(path) {
		qs = append(qs, "touch "+z)
	}
	for _, q := range append(qs, "set "+path+" "+keeperLiteral(value)) {
		out, err := keeperClient(ctx, sys, p, host, q)
		if err != nil {
			return fmt.Errorf("keeper-client %s: %w", strings.Fields(q)[0], err)
		}
		if strings.Contains(strings.ToLower(out), "exception") {
			return fmt.Errorf("keeper-client %s: %s", strings.Fields(q)[0], strings.TrimSpace(out))
		}
	}
	return nil
}

// ApplyWitnessMembership brings a witness's files to m: cluster.json and
// keeper.xml, each rewritten where it differs (the running Keeper learnt
// the quorum's changes through the joins' reconfiguration; the file is
// for its next start). The membership must be this witness's cluster and
// name it. What was rewritten is returned.
func ApplyWitnessMembership(p Paths, sys *Sys, m cluster.Membership) (changed []string, err error) {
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
	if !self.Has(cluster.RoleWitness) {
		return nil, fmt.Errorf("node %s is not a witness; its engine's reconciler keeps its files in step", loc.This)
	}
	next := cluster.Local{Membership: m, This: loc.This}
	data, err := next.Marshal()
	if err != nil {
		return nil, err
	}
	// keeper.xml at the level whose certificate is installed (a witness
	// has no CA key: `cluster tls install` puts its certificate in place).
	render := next
	render.Membership = withLevel(m, loc.This, renderLevel(p, sys, self))
	for _, f := range []struct {
		path  string
		data  []byte
		group string
		what  string
	}{
		{p.ClusterState(), append(data, '\n'), "", "cluster.json"},
		{p.KeeperConfig(), []byte(KeeperXML(p, render)), ClickHouseUser, "keeper.xml"},
	} {
		if sameContent(f.path, f.data) {
			continue
		}
		if err := sys.WriteFile(f.path, f.data, 0o640, "", f.group); err != nil {
			return changed, err
		}
		changed = append(changed, f.what)
	}
	// The Keeper reads its ports and Raft's kind at start: a level that
	// changes them restarts it (after the step's time, for the flip).
	if old := loc.Self(); !sys.Rehearsal && (old == nil || old.TLS != self.TLS || m.TLSStepUnderWay() != nil) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		var revert func() error
		if old != nil && old.TLS != self.TLS {
			prev := next
			prev.Membership = withLevel(m, loc.This, renderLevel(p, sys, &cluster.Node{Name: old.Name, Roles: old.Roles, TLS: old.TLS}))
			revert = func() error {
				return sys.WriteFile(p.KeeperConfig(), []byte(KeeperXML(p, prev)), 0o640, "", ClickHouseUser)
			}
		}
		restarted, err := restartForTLS(ctx, p, sys, m, *render.Self(), true, old == nil || old.TLS != self.TLS, revert, time.Now)
		cancel()
		if err != nil {
			return changed, err
		}
		if restarted != "" {
			changed = append(changed, restarted)
		}
	}
	return changed, nil
}

// sameContent says whether the file at path holds data.
func sameContent(path string, data []byte) bool {
	have, err := os.ReadFile(path) // #nosec G304 -- a file of the install, compared before it is written
	return err == nil && bytes.Equal(have, data)
}

// WitnessSync is `logline cluster witness-sync`: the membership from
// this witness's own Keeper onto its files, and the timer that runs this
// every minute put in place when it is missing. Nothing is written when
// everything is in step.
func WitnessSync(ctx context.Context, p Paths, sys *Sys) (changed []string, err error) {
	loc, ok, err := LoadCluster(p)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("this host is not in a cluster (%s is absent)", p.Host(p.ClusterState()))
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleWitness) {
		return nil, errors.New("this host is not a witness; a data or ingest node's engine keeps its files in step")
	}
	if units, err := witnessSyncUnits(ctx, p, sys); err != nil {
		return nil, err
	} else if units {
		changed = append(changed, "the sync timer")
	}
	m, _, err := ReadKeeperMembership(ctx, sys, p, "127.0.0.1")
	if err != nil && !errors.Is(err, errNoKeeperMembership) {
		// This Keeper may be out of the quorum, on the other side of a
		// TLS step's flip (docs/CLUSTER.md, "Encrypting the cluster's own
		// traffic"): the others have the copy, and the step's next write
		// is what brings this one back.
		for _, k := range loc.Keepers() {
			if k.Name == loc.This {
				continue
			}
			if km, _, kerr := ReadKeeperMembership(ctx, sys, p, k.Addr); kerr == nil {
				m, err = km, nil
				changed = append(changed, "(the membership read from Keeper "+strconv.Itoa(k.KeeperID)+": this one is out of the quorum)")
				break
			}
		}
	}
	if errors.Is(err, errNoKeeperMembership) {
		return changed, fmt.Errorf("%w (%s): a data node's engine writes it when it starts and when the membership changes; the data nodes need 1.3.0 or later", err, KeeperMembershipNode)
	}
	if err != nil {
		return changed, err
	}
	files, err := ApplyWitnessMembership(p, sys, m)
	return append(changed, files...), err
}

// witnessSyncUnits writes the sync unit and timer where they differ and
// starts the timer; written says whether anything was.
func witnessSyncUnits(ctx context.Context, p Paths, sys *Sys) (written bool, err error) {
	for _, u := range []struct{ name, body string }{{WitnessSyncUnit, WitnessSyncUnitFile(p)}, {WitnessSyncTimer, WitnessSyncTimerFile()}} {
		if sameContent(p.Unit(u.name), []byte(u.body)) {
			continue
		}
		if err := sys.WriteFile(p.Unit(u.name), []byte(u.body), 0o644, "", ""); err != nil {
			return written, err
		}
		written = true
	}
	if !written || sys.Rehearsal {
		return written, nil
	}
	if err := sys.Systemctl(ctx, "daemon-reload"); err != nil {
		return written, err
	}
	return written, sys.Systemctl(ctx, "enable", "--now", WitnessSyncTimer)
}

// WitnessSyncUnitFile renders logline-witness-sync.service.
func WitnessSyncUnitFile(p Paths) string {
	return fmt.Sprintf(`# Written by `+"`logline cluster join --witness`"+`. Started every minute by %[1]s; see docs/CLUSTER.md, "The witness".
[Unit]
Description=Logline cluster witness: cluster.json and keeper.xml follow the membership
Documentation=https://logline.cloud/docs/cluster
After=%[2]s
Wants=%[2]s

[Service]
Type=oneshot
ExecStart=%[3]s cluster witness-sync
Nice=10
`, WitnessSyncTimer, KeeperUnit, p.Host(p.Engine()))
}

// WitnessSyncTimerFile renders logline-witness-sync.timer: a minute
// after the Keeper starts, then every minute.
func WitnessSyncTimerFile() string {
	return `# Written by ` + "`logline cluster join --witness`" + `. systemctl list-timers ` + WitnessSyncTimer + ` shows the next run.
[Unit]
Description=Logline cluster witness sync

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
`
}

// keeperWriteTimeout bounds the keeper-client runs of one write.
const keeperWriteTimeout = 20 * time.Second
