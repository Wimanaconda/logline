// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/state"
)

// What each node runs (docs/decisions/CLUSTER-UPGRADE.md, D234-5): the
// engines' records in the state store (cluster.NodeVersions) and, for a
// witness, the record its upgrade left in Keeper, read here through this
// node's ClickHouse for `cluster status`, the Cluster page, doctor and
// the upgrade's checks.

// ClusterVersions is every node's record: the state store's, and the
// witnesses' from Keeper (KeeperNodeRecords), the newer of the two. client
// may be nil: then the store's alone.
func ClusterVersions(ctx context.Context, client *ch.Client, st state.Store) map[string]cluster.NodeVersions {
	vs, err := cluster.ReadNodeVersions(st)
	if err != nil || vs == nil {
		vs = map[string]cluster.NodeVersions{}
	}
	if client != nil {
		kctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		recs, _ := KeeperNodeRecords(kctx, client) // best effort: without Keeper's records the witness reads as unrecorded
		cancel()
		for _, v := range recs {
			if have, ok := vs[v.Node]; !ok || v.Seen.After(have.Seen) {
				vs[v.Node] = v
			}
		}
	}
	return vs
}

// unconfirmedFor is how long a record written for a node by its upgrade
// or its rollback waits for the node's engine to report over it: the
// engine records itself when it starts and every
// cluster.NodeVersionsEvery.
const unconfirmedFor = 2 * cluster.NodeVersionsEvery

// unconfirmedRecords names the records among vs, skip's aside, that may
// not say what their node runs now, each with why: one an upgrade or a
// rollback wrote for a node with an engine in the last two minutes,
// which that engine has not reported over yet, and one older than
// cluster.NodeVersionsStale (a node that is down, or whose engine stopped
// recording). The version checks say so beside a count of versions, so
// a refusal that rests on them is asked again rather than acted on
// (#361).
func unconfirmedRecords(loc cluster.Local, vs map[string]cluster.NodeVersions, skip string, now time.Time) []string {
	var out []string
	for _, n := range loc.Nodes {
		v, ok := vs[n.Name]
		if n.Name == skip || !ok || v.Engine == "" {
			continue
		}
		switch age := now.Sub(v.Seen); {
		case v.Stale(now):
			out = append(out, fmt.Sprintf("%s's record (%s) is %s old", n.Name, v.Engine, age.Round(time.Minute)))
		case v.Via == "upgrade" && n.Has(cluster.RoleEngine) && age < unconfirmedFor:
			out = append(out, fmt.Sprintf("%s's record (%s) was written by its upgrade or rollback %s ago, and its engine has not reported since", n.Name, v.Engine, age.Round(time.Second)))
		}
	}
	return out
}

// KeeperNodesPath is where a node without an engine (the witness) leaves
// its version record, written by `logline upgrade` with keeper-client; a
// data node's engine copies it into the state store every minute, and
// the upgrade's checks read both.
const KeeperNodesPath = "/logline/nodes"

// KeeperNodeRecords reads the version records in Keeper through this
// node's ClickHouse (system.zookeeper); none when the path is not there.
func KeeperNodeRecords(ctx context.Context, client *ch.Client) ([]cluster.NodeVersions, error) {
	parent, name := KeeperNodesPath[:strings.LastIndex(KeeperNodesPath, "/")], KeeperNodesPath[strings.LastIndex(KeeperNodesPath, "/")+1:]
	res, err := client.Query(ctx, fmt.Sprintf("SELECT count() FROM system.zookeeper WHERE path = '%s' AND name = '%s'", parent, name))
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 || len(res.Rows[0]) == 0 || toInt(res.Rows[0][0]) == 0 {
		return nil, nil
	}
	res, err = client.Query(ctx, fmt.Sprintf("SELECT name, value FROM system.zookeeper WHERE path = '%s' ORDER BY name", KeeperNodesPath))
	if err != nil {
		return nil, err
	}
	var out []cluster.NodeVersions
	for _, row := range res.Rows {
		if len(row) < 2 {
			continue
		}
		var v cluster.NodeVersions
		if json.Unmarshal([]byte(fmt.Sprint(row[1])), &v) != nil || v.Node == "" {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// orNone joins names, or says none.
func orNone(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// Components reads versions.json: the ClickHouse and Vector versions
// installed, by name; empty when the file is not there.
func Components(p Paths) map[string]string {
	have := map[string]string{}
	_ = readJSON(p.Versions(), &have) // best effort: a missing file reads as nothing installed
	return have
}
