// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

// The nightly backup on a cluster of shards (docs/CLUSTER.md, "Shards";
// D129-7): each shard is backed up once a night, by one of its nodes,
// with a BACKUP of its own replica to that node's disk and target. The
// leader takes its own shard's; for every other shard it records the
// node it finds furthest ahead among the shard's replicas in step, and
// the timer on each node reads that record to know whether the night's
// backup of its shard is its own.

// BackupNodesDocument is where the leader records which node backs up
// each shard.
const BackupNodesDocument = "cluster/backup-nodes.json"

// BackupNodesFresh is how long the leader's record is believed: the
// leader rewrites it every BackupNodesEvery, so an older one is from a
// leader that is gone, and the shard falls back to its first node.
const (
	BackupNodesEvery = time.Minute
	BackupNodesFresh = 15 * time.Minute
)

// backupNodesDoc is the record: the leader that wrote it, when, and the
// node per shard (keys are shard numbers).
type backupNodesDoc struct {
	Leader  string            `json:"leader"`
	Updated time.Time         `json:"updated"`
	Shards  map[string]string `json:"shards"`
}

// WriteBackupNodes records, as the leader, the node that backs up each
// shard. It writes only when the nodes changed or the record is older
// than a third of BackupNodesFresh, so the store sees a write every few
// minutes at most.
func WriteBackupNodes(st state.Store, leader string, nodes map[int]string, now time.Time) error {
	want := backupNodesDoc{Leader: leader, Updated: now.UTC(), Shards: map[string]string{}}
	for s, n := range nodes {
		want.Shards[strconv.Itoa(s)] = n
	}
	data, version, err := st.Read(BackupNodesDocument)
	switch {
	case errors.Is(err, state.ErrNotFound):
		version = state.Absent
	case err != nil:
		return err
	default:
		var have backupNodesDoc
		if json.Unmarshal(data, &have) == nil && have.Leader == leader && sameNodes(have.Shards, want.Shards) && now.Sub(have.Updated) < BackupNodesFresh/3 {
			return nil
		}
	}
	out, err := json.Marshal(want)
	if err != nil {
		return err
	}
	_, err = st.Write(BackupNodesDocument, out, version)
	if errors.Is(err, state.ErrConflict) {
		return nil // another write landed first; the next round writes again
	}
	return err
}

func sameNodes(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// BackupNode is the node that takes the nightly backup of shard: the
// leader for its own shard; for another, the node the leader last
// recorded when the record is fresh and names a data node of the shard,
// else the shard's first data node by name.
func BackupNode(st state.Store, m Membership, leader string, shard int, now time.Time) (string, error) {
	if n := m.Node(leader); n != nil && shardOf(*n) == shard {
		return leader, nil
	}
	var names []string
	for _, n := range m.ShardNodes(shard) {
		names = append(names, n.Name)
	}
	if len(names) == 0 {
		return "", fmt.Errorf("the cluster has no shard %d", shard)
	}
	sort.Strings(names)
	data, _, err := st.Read(BackupNodesDocument)
	if errors.Is(err, state.ErrNotFound) {
		return names[0], nil
	}
	if err != nil {
		return names[0], err
	}
	var d backupNodesDoc
	if err := json.Unmarshal(data, &d); err != nil {
		return names[0], fmt.Errorf("%s: %w", BackupNodesDocument, err)
	}
	if now.Sub(d.Updated) > BackupNodesFresh {
		return names[0], nil
	}
	if n := d.Shards[strconv.Itoa(shard)]; n != "" {
		for _, name := range names {
			if name == n {
				return n, nil
			}
		}
	}
	return names[0], nil
}

// ShardBackupDocument is where a shard's last nightly backup is
// recorded, by the node that took it, for the leader's status, the
// Cluster page and doctor.
func ShardBackupDocument(shard int) string {
	return "cluster/backups/shard-" + strconv.Itoa(shard) + ".json"
}

// ShardBackup is a shard's last backup as its node recorded it.
type ShardBackup struct {
	Shard      int       `json:"shard"`
	Node       string    `json:"node"`
	Name       string    `json:"name,omitempty"`
	Time       time.Time `json:"time"`
	OK         bool      `json:"ok"`
	ClickHouse bool      `json:"clickhouse"`
	Size       int64     `json:"size,omitempty"`
	Copy       string    `json:"copy,omitempty"`
	Copied     bool      `json:"copied,omitempty"`
	CopyError  string    `json:"copy_error,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// WriteShardBackup records a shard's backup; the newest wins.
func WriteShardBackup(st state.Store, b ShardBackup) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	_, err = st.Write(ShardBackupDocument(b.Shard), data, state.Any)
	return err
}

// ReadShardBackups reads the last backup recorded for each shard; a
// shard with none is left out.
func ReadShardBackups(st state.Store, shards []int) ([]ShardBackup, error) {
	var out []ShardBackup
	for _, s := range shards {
		data, _, err := st.Read(ShardBackupDocument(s))
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return out, err
		}
		var b ShardBackup
		if err := json.Unmarshal(data, &b); err != nil {
			return out, fmt.Errorf("%s: %w", ShardBackupDocument(s), err)
		}
		out = append(out, b)
	}
	return out, nil
}
