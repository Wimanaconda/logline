// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// What each node runs, for the upgrade (docs/decisions/CLUSTER-UPGRADE.md,
// D234-5): a document per node in the state store, written by its engine
// at start and every minute, and for the witness by `logline upgrade`
// through its Keeper (a data node's engine copies it here). A document
// per node rather than a field in the membership: the membership's
// version is what every reconciler watches, and a minute's tick must not
// make every node render its configuration again.

// NodesPrefix is where the records live; NodeDocument is one node's.
const NodesPrefix = "cluster/nodes/"

// NodeDocument names a node's record.
func NodeDocument(name string) string { return NodesPrefix + name + ".json" }

const (
	// NodeVersionsEvery is how often an engine looks at its record.
	NodeVersionsEvery = time.Minute
	// NodeVersionsRewrite is how old an unchanged record may get before
	// the engine writes it again, so Seen says the node is alive without
	// a write every minute.
	NodeVersionsRewrite = 5 * time.Minute
	// NodeVersionsStale is when a record is no longer believed to
	// describe a running node.
	NodeVersionsStale = 15 * time.Minute
)

// NodeVersions is one node's record.
type NodeVersions struct {
	Node       string    `json:"node"`
	Engine     string    `json:"engine"`
	ClickHouse string    `json:"clickhouse,omitempty"`
	Vector     string    `json:"vector,omitempty"`
	Roles      []Role    `json:"roles,omitempty"`
	Seen       time.Time `json:"seen"`
	// Via says who wrote it: "engine" (the node's own, every minute) or
	// "upgrade" (the witness's, through its Keeper; a data node's at the
	// end of its upgrade).
	Via string `json:"via,omitempty"`
	// TLSClient is the expiry (RFC 3339) of the certificate the node
	// presents to the other nodes when it carries the client purpose: the
	// engine's, or a witness's Keeper's; "" when it has none. The strict
	// TLS step waits for it on every node (docs/CLUSTER.md, "Encrypting
	// the cluster's own traffic").
	TLSClient string `json:"tls_client,omitempty"`
}

// Same says whether two records describe the same versions and roles;
// Seen and Via do not count.
func (v NodeVersions) Same(o NodeVersions) bool {
	if v.Node != o.Node || v.Engine != o.Engine || v.ClickHouse != o.ClickHouse || v.Vector != o.Vector || v.TLSClient != o.TLSClient || len(v.Roles) != len(o.Roles) {
		return false
	}
	for i := range v.Roles {
		if v.Roles[i] != o.Roles[i] {
			return false
		}
	}
	return true
}

// Stale says whether the record is older than NodeVersionsStale at now.
func (v NodeVersions) Stale(now time.Time) bool { return now.Sub(v.Seen) > NodeVersionsStale }

// WriteNodeVersions records v when the record differs or is older than
// NodeVersionsRewrite (or than v.Seen, for a record copied from
// elsewhere); written says whether it did. The newest wins; a conflict
// with another writer is left for the next tick.
func WriteNodeVersions(st state.Store, v NodeVersions) (written bool, err error) {
	if v.Node == "" {
		return false, errors.New("a node record needs a name")
	}
	name := NodeDocument(v.Node)
	data, version, err := st.Read(name)
	switch {
	case errors.Is(err, state.ErrNotFound):
		version = state.Absent
	case err != nil:
		return false, err
	default:
		var have NodeVersions
		if json.Unmarshal(data, &have) == nil && have.Same(v) && have.Via == v.Via && v.Seen.Sub(have.Seen) < NodeVersionsRewrite {
			return false, nil
		}
	}
	out, err := json.Marshal(v)
	if err != nil {
		return false, err
	}
	_, err = st.Write(name, out, version)
	if errors.Is(err, state.ErrConflict) {
		return false, nil
	}
	return err == nil, err
}

// ReadNodeVersions reads every node's record, by node name. A record
// that does not parse is left out.
func ReadNodeVersions(st state.Store) (map[string]NodeVersions, error) {
	names, err := st.List(NodesPrefix)
	if err != nil {
		return nil, err
	}
	out := map[string]NodeVersions{}
	for _, n := range names {
		data, _, err := st.Read(n)
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return out, err
		}
		var v NodeVersions
		if json.Unmarshal(data, &v) != nil || v.Node == "" {
			continue
		}
		out[v.Node] = v
	}
	return out, nil
}

// EngineVersions groups the membership's nodes by the engine version
// their records say, oldest first by name of the version, for the
// messages of `cluster status`, doctor and the upgrade: "1.2.0: a, b;
// 1.3.0: c; no record: w". less orders two versions (install.CompareVersions);
// nil orders them as strings.
func EngineVersions(m Membership, vs map[string]NodeVersions, less func(a, b string) bool) string {
	byVersion := map[string][]string{}
	var none []string
	for _, n := range m.Nodes {
		v, ok := vs[n.Name]
		if !ok || v.Engine == "" {
			none = append(none, n.Name)
			continue
		}
		byVersion[v.Engine] = append(byVersion[v.Engine], n.Name)
	}
	versions := make([]string, 0, len(byVersion))
	for v := range byVersion {
		versions = append(versions, v)
	}
	if less == nil {
		less = func(a, b string) bool { return a < b }
	}
	sort.Slice(versions, func(i, j int) bool { return less(versions[i], versions[j]) })
	var parts []string
	for _, v := range versions {
		parts = append(parts, v+": "+strings.Join(byVersion[v], ", "))
	}
	if len(none) > 0 {
		parts = append(parts, "no record: "+strings.Join(none, ", "))
	}
	return strings.Join(parts, "; ")
}

// UpgradeDocument is the round under way: written by the first
// `upgrade` of a round, carried through every node, removed when every
// node is on the target.
const UpgradeDocument = "cluster/upgrade.json"

// UpgradeRound is the document.
type UpgradeRound struct {
	Target    string    `json:"target"`
	From      string    `json:"from,omitempty"` // the version the cluster leaves
	StartedBy string    `json:"started_by"`
	Started   time.Time `json:"started"`
	// Nodes are the nodes done, in order.
	Nodes []UpgradedNode `json:"nodes,omitempty"`
	// Backups are the pre-upgrade backups of the events table, one per
	// shard (keys are shard numbers), taken by the first node of each
	// shard to upgrade (D234-8).
	Backups map[string]RoundBackup `json:"backups,omitempty"`
}

// UpgradedNode is one node's upgrade in the round.
type UpgradedNode struct {
	Node string    `json:"node"`
	From string    `json:"from,omitempty"`
	At   time.Time `json:"at"`
}

// RoundBackup is a shard's pre-upgrade backup.
type RoundBackup struct {
	Node string    `json:"node"`
	Name string    `json:"name"`
	At   time.Time `json:"at"`
}

// Done says whether the node finished its upgrade in this round.
func (r *UpgradeRound) Done(node string) bool {
	for _, n := range r.Nodes {
		if n.Node == node {
			return true
		}
	}
	return false
}

// Backup is the shard's pre-upgrade backup in this round, if one was
// taken.
func (r *UpgradeRound) Backup(shard int) (RoundBackup, bool) {
	b, ok := r.Backups[strconv.Itoa(shard)]
	return b, ok
}

// SetBackup records the shard's backup.
func (r *UpgradeRound) SetBackup(shard int, b RoundBackup) {
	if r.Backups == nil {
		r.Backups = map[string]RoundBackup{}
	}
	r.Backups[strconv.Itoa(shard)] = b
}

// DoneNames are the nodes done, for a message.
func (r *UpgradeRound) DoneNames() []string {
	out := make([]string, 0, len(r.Nodes))
	for _, n := range r.Nodes {
		out = append(out, n.Node)
	}
	return out
}

// ReadUpgradeRound reads the round under way; nil and no error when
// there is none.
func ReadUpgradeRound(st state.Store) (*UpgradeRound, string, error) {
	data, version, err := st.Read(UpgradeDocument)
	if errors.Is(err, state.ErrNotFound) {
		return nil, state.Absent, nil
	}
	if err != nil {
		return nil, "", err
	}
	var r UpgradeRound
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, version, fmt.Errorf("%s: %w", UpgradeDocument, err)
	}
	return &r, version, nil
}

// WriteUpgradeRound writes the round; expect is the version read, or
// state.Absent for a new one.
func WriteUpgradeRound(st state.Store, r UpgradeRound, expect string) (string, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return st.Write(UpgradeDocument, data, expect)
}

// UpdateUpgradeRound applies fn to the round under way and writes it
// back, trying again when another node wrote meanwhile. No round is an
// error: the first upgrade of a round writes it.
func UpdateUpgradeRound(st state.Store, fn func(*UpgradeRound)) error {
	for attempt := 0; ; attempt++ {
		r, version, err := ReadUpgradeRound(st)
		if err != nil {
			return err
		}
		if r == nil {
			return errors.New("no upgrade round is recorded")
		}
		fn(r)
		if _, err := WriteUpgradeRound(st, *r, version); errors.Is(err, state.ErrConflict) && attempt < 5 {
			continue
		} else if err != nil {
			return err
		}
		return nil
	}
}

// RemoveUpgradeRound closes the round.
func RemoveUpgradeRound(st state.Store) error { return st.Remove(UpgradeDocument) }
