// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

func TestBackupNode(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := Membership{ID: NewID(), Name: "logline"}
	for i, n := range []struct {
		name  string
		shard int
	}{{"a", 1}, {"b", 1}, {"d", 2}, {"c", 2}} {
		if err := m.Add(Node{Name: n.name, Addr: "10.0.0." + string(rune('1'+i)), Roles: FullNode, KeeperID: i + 1, Shard: n.shard}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 10, 2, 0, 0, 0, time.UTC)
	node := func(leader string, shard int, at time.Time) string {
		t.Helper()
		n, err := BackupNode(st, m, leader, shard, at)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The leader takes its own shard; another shard with no record falls
	// back to its first node by name.
	if n := node("b", 1, now); n != "b" {
		t.Errorf("leader's shard: %s", n)
	}
	if n := node("b", 2, now); n != "c" {
		t.Errorf("no record: %s", n)
	}
	// The leader's record names d for shard 2; a rewrite with the same
	// nodes soon after is skipped.
	if err := WriteBackupNodes(st, "b", map[int]string{1: "b", 2: "d"}, now); err != nil {
		t.Fatal(err)
	}
	_, v1, _ := st.Read(BackupNodesDocument)
	if err := WriteBackupNodes(st, "b", map[int]string{1: "b", 2: "d"}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, v2, _ := st.Read(BackupNodesDocument); v2 != v1 {
		t.Error("an unchanged record was rewritten")
	}
	if n := node("b", 2, now.Add(time.Minute)); n != "d" {
		t.Errorf("recorded: %s", n)
	}
	// A stale record, or one naming a node not in the shard, falls back.
	if n := node("b", 2, now.Add(BackupNodesFresh+time.Minute)); n != "c" {
		t.Errorf("stale: %s", n)
	}
	if err := WriteBackupNodes(st, "b", map[int]string{2: "a"}, now); err != nil {
		t.Fatal(err)
	}
	if n := node("b", 2, now); n != "c" {
		t.Errorf("a node of another shard: %s", n)
	}
	if _, err := BackupNode(st, m, "b", 3, now); err == nil {
		t.Error("shard 3 does not exist")
	}

	// Each shard's last backup, the newest written winning.
	if err := WriteShardBackup(st, ShardBackup{Shard: 2, Node: "d", Name: "x1", Time: now, OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := WriteShardBackup(st, ShardBackup{Shard: 2, Node: "c", Name: "x2", Time: now.Add(time.Hour), OK: false, Error: "disk full"}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadShardBackups(st, []int{1, 2})
	if err != nil || len(got) != 1 || got[0].Name != "x2" || got[0].Node != "c" || got[0].Error != "disk full" {
		t.Errorf("shard backups %+v %v", got, err)
	}
}
