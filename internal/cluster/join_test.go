// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

func TestJoins(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	m := Membership{ID: NewID(), Name: "logline", Created: now}
	if err := m.Add(Node{Name: "a", Addr: "10.0.0.1", Roles: FullNode, KeeperID: 1, Added: now}); err != nil {
		t.Fatal(err)
	}
	tok1, j1 := m.NewJoin("a", "10.0.0.2", 1, now)
	tok2, j2 := m.NewJoin("a", "10.0.0.3", m.NextShard(), now.Add(time.Minute))
	if j1.KeeperID != 2 || j2.KeeperID != 3 || m.NextKeeperID() != 4 || j1.Addr != "10.0.0.2" || j1.Shard != 1 || j2.Shard != 2 || m.NextShard() != 3 {
		t.Fatalf("reserved ids %d %d, next %d; shards %d %d, next %d", j1.KeeperID, j2.KeeperID, m.NextKeeperID(), j1.Shard, j2.Shard, m.NextShard())
	}
	if got := strings.Join(m.Expected(), ","); got != "10.0.0.2,10.0.0.3" {
		t.Errorf("expected hosts %s", got)
	}
	if tok1 == tok2 || len(tok1) != 48 || m.FindJoin(tok1) == nil || m.FindJoin("nope") != nil || strings.Contains(string(mustMarshal(t, m)), tok1) {
		t.Fatal("the token is not kept in the membership, only its hash")
	}
	m2, err := Parse(mustMarshal(t, m))
	if err != nil || len(m2.Joins) != 2 {
		t.Fatalf("round trip: %v %+v", err, m2.Joins)
	}
	j, err := m2.Consume(tok1, now.Add(time.Hour))
	if err != nil || j.KeeperID != 2 || len(m2.Joins) != 1 {
		t.Fatalf("consume: %v %+v", err, m2.Joins)
	}
	if _, err := m2.Consume(tok1, now); err == nil || !strings.Contains(err.Error(), "used already") {
		t.Errorf("second consume: %v", err)
	}
	if _, err := m2.Consume(tok2, now.Add(JoinTTL+2*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") || len(m2.Joins) != 0 {
		t.Errorf("expired consume: %v %+v", err, m2.Joins)
	}
	m3 := m
	m3.Joins = append([]Join(nil), m.Joins...)
	m3.Prune(now.Add(JoinTTL + time.Hour))
	if len(m3.Joins) != 0 || len(m.Joins) != 2 {
		t.Errorf("prune: %d left, original %d", len(m3.Joins), len(m.Joins))
	}
	if err := m2.Add(Node{Name: "b", Addr: "10.0.0.2", Roles: FullNode, KeeperID: j.KeeperID, Added: now}); err != nil {
		t.Fatal(err)
	}
}

func mustMarshal(t *testing.T, m Membership) []byte {
	t.Helper()
	data, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestBundle(t *testing.T) {
	b := Bundle{Membership: Membership{ID: "abc", Nodes: []Node{{Name: "a", Roles: FullNode}}}, Token: "t", Addr: "10.0.0.2", KeeperID: 2, MasterKey: "00", CACert: "c", CAKey: "k", CHPassword: "p", CHSearchPassword: "s"}
	data, err := b.Marshal()
	if err != nil || !strings.Contains(string(data), BundleNote) {
		t.Fatalf("marshal: %v", err)
	}
	got, err := ParseBundle(data)
	if err != nil || got.Token != "t" || got.KeeperID != 2 || got.Note != BundleNote || got.Shard != 1 || got.Membership.Nodes[0].Shard != 1 {
		t.Fatalf("parse: %v %+v", err, got)
	}
	b.Shard = 2
	data, _ = b.Marshal()
	if got, err := ParseBundle(data); err != nil || got.Shard != 2 {
		t.Fatalf("parse with a shard: %v %+v", err, got)
	}
	for name, bad := range map[string]func(*Bundle){
		"token":    func(b *Bundle) { b.Token = "" },
		"address":  func(b *Bundle) { b.Addr = "" },
		"key":      func(b *Bundle) { b.MasterKey = "" },
		"password": func(b *Bundle) { b.CHPassword = "" },
		"nodes":    func(b *Bundle) { b.Membership.Nodes = nil },
		"shard":    func(b *Bundle) { b.Shard = -1 },
	} {
		c := b
		bad(&c)
		d, _ := c.Marshal()
		if _, err := ParseBundle(d); err == nil {
			t.Errorf("a bundle without its %s was accepted", name)
		}
	}
}

func TestReconciler(t *testing.T) {
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var applied []string
	fail := false
	r := &Reconciler{Store: st, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Apply: func(ctx context.Context, m Membership) error {
		if fail {
			return errors.New("boom")
		}
		applied = append(applied, m.Nodes[len(m.Nodes)-1].Name)
		return nil
	}}
	ctx := context.Background()
	if ok, err := r.Once(ctx); err != nil || ok {
		t.Fatalf("no document yet: %v %v", ok, err)
	}
	m := Membership{ID: NewID(), Name: "logline", Created: time.Now()}
	if err := m.Add(Node{Name: "a", Addr: "10.0.0.1", Roles: FullNode, KeeperID: 1}); err != nil {
		t.Fatal(err)
	}
	write := func() {
		if _, err := st.Write(Document, mustMarshal(t, m), state.Any); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if ok, err := r.Once(ctx); err != nil || !ok {
		t.Fatalf("first apply: %v %v", ok, err)
	}
	if ok, _ := r.Once(ctx); ok {
		t.Error("an unchanged version was applied again")
	}
	if err := m.Add(Node{Name: "b", Addr: "10.0.0.2", Roles: FullNode, KeeperID: 2}); err != nil {
		t.Fatal(err)
	}
	fail = true
	write()
	if ok, err := r.Once(ctx); err == nil || ok {
		t.Error("a failed apply counted as applied")
	}
	fail = false
	if ok, err := r.Once(ctx); err != nil || !ok {
		t.Errorf("the failed apply was not tried again: %v %v", ok, err)
	}
	if got := strings.Join(applied, ","); got != "a,b" {
		t.Errorf("applied %s", got)
	}
}

func TestProbeKeeper(t *testing.T) {
	serve := func(t *testing.T, answer string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					buf := make([]byte, 4)
					if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "mntr" {
						return
					}
					fmt.Fprint(c, answer)
				}(conn)
			}
		}()
		return ln.Addr().String()
	}
	ctx := context.Background()
	info, err := ProbeKeeper(ctx, serve(t, "zk_version\t26.8\nzk_server_state\tleader\nzk_followers\t2\nzk_synced_followers\t1\n"))
	if err != nil || info.State != "leader" || info.Followers != 2 || info.SyncedFollowers != 1 || info.Version != "26.8" || !info.InQuorum() {
		t.Errorf("leader: %+v %v", info, err)
	}
	if _, err := ProbeKeeper(ctx, serve(t, "This instance is not currently serving requests\n")); err == nil || !strings.Contains(err.Error(), "not serving") {
		t.Errorf("not serving: %v", err)
	}
	if _, err := ProbeKeeper(ctx, "127.0.0.1:1"); err == nil {
		t.Error("a closed port answered")
	}
	if (KeeperInfo{State: "observer"}).InQuorum() {
		t.Error("an observer is not in the quorum")
	}
}
