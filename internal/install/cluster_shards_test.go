// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/health"
)

// fakeReplica answers the queries ReadShards and ReadDistQueue make, as
// a replica in the given state with the given figures.
func fakeReplica(t *testing.T, readOnly, delay int, rows string) *ch.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := string(body)
		switch {
		case strings.Contains(q, "system.replicas"):
			io.WriteString(w, `["is_readonly","absolute_delay","queue_size","active_replicas","total_replicas","zookeeper_exception"]`+"\n"+
				`["UInt8","UInt64","UInt32","UInt8","UInt8","String"]`+"\n"+
				`[`+strconv.Itoa(readOnly)+`,"`+strconv.Itoa(delay)+`",0,2,2,""]`+"\n")
		case strings.Contains(q, "system.parts"):
			io.WriteString(w, `["sum(rows)","sum(bytes_on_disk)","count()"]`+"\n"+`["UInt64","UInt64","UInt64"]`+"\n"+`["`+rows+`","2048","3"]`+"\n")
		case strings.Contains(q, "system.distribution_queue"):
			io.WriteString(w, `["f","b","br","e","bl","le"]`+"\n"+`["UInt64","UInt64","UInt64","UInt64","UInt8","String"]`+"\n"+`["2","100","0","4",0,"Code: 516"]`+"\n")
		default:
			http.Error(w, "unexpected: "+q, http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := ch.Open(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestReadShards(t *testing.T) {
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline"}
	for i, n := range []struct {
		name  string
		shard int
	}{{"a", 1}, {"b", 1}, {"c", 2}, {"d", 2}, {"e", 3}} {
		if err := m.Add(cluster.Node{Name: n.name, Addr: "10.0.0." + string(rune('1'+i)), Roles: cluster.FullNode, KeeperID: i + 1, Shard: n.shard}); err != nil {
			t.Fatal(err)
		}
	}
	loc := cluster.Local{Membership: m, This: "b"}
	clients := map[string]*ch.Client{
		"b": fakeReplica(t, 0, 0, "500"),
		"c": fakeReplica(t, 1, 0, "0"),
		"d": fakeReplica(t, 0, 3, "700"),
	}
	opened := []string{}
	open := func(n cluster.Node) (*ch.Client, error) {
		opened = append(opened, n.Name)
		if c, ok := clients[n.Name]; ok {
			return c, nil
		}
		return nil, errors.New("connection refused")
	}
	got := ReadShards(context.Background(), loc, clients["b"], open)
	if len(got) != 3 {
		t.Fatalf("shards %+v", got)
	}
	// Shard 1 is read on this node, without the network.
	if s := got[0]; s.Node != "b" || s.Rows != 500 || s.Parts != 3 || s.Error != "" || strings.Join(s.Nodes, ",") != "a,b" {
		t.Errorf("shard 1: %+v", s)
	}
	// Shard 2: c is read-only, d is in step.
	if s := got[1]; s.Node != "d" || s.Rows != 700 || s.Delay != 3 || s.Error != "" {
		t.Errorf("shard 2: %+v", s)
	}
	// Shard 3: its only node does not answer.
	if s := got[2]; s.Node != "" || !strings.Contains(s.Error, "no replica in step: e: connection refused") {
		t.Errorf("shard 3: %+v", s)
	}
	if strings.Join(opened, ",") != "c,d,e" {
		t.Errorf("opened %v", opened)
	}
	q, err := ReadDistQueue(context.Background(), clients["b"])
	if err != nil || q.Files != 2 || q.Bytes != 100 || q.Errors != 4 || q.LastError != "Code: 516" {
		t.Errorf("queue %+v %v", q, err)
	}
}

// The Health page runs the shard checks as the engine, which cannot read
// root's install.json: they reach the other nodes with the opener the
// engine gives them (#356), and without one name the root-only file.
func TestShardChecksOpener(t *testing.T) {
	m := cluster.Membership{ID: cluster.NewID(), Name: "logline"}
	for i, n := range []struct {
		name  string
		shard int
	}{{"a", 1}, {"c", 2}} {
		if err := m.Add(cluster.Node{Name: n.name, Addr: "10.0.0." + string(rune('1'+i)), Roles: cluster.FullNode, KeeperID: i + 1, Shard: n.shard}); err != nil {
			t.Fatal(err)
		}
	}
	loc := cluster.Local{Membership: m, This: "a"}
	local, remote := fakeReplica(t, 0, 0, "500"), fakeReplica(t, 0, 0, "700")
	find := func(r health.Report, name string) health.Check {
		for _, c := range r {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("no %q check in %+v", name, r)
		return health.Check{}
	}

	var opened []string
	c := &checker{p: Paths{Root: t.TempDir()}, client: local, open: func(n cluster.Node) (*ch.Client, error) {
		opened = append(opened, n.Name)
		return remote, nil
	}}
	c.shards(context.Background(), loc)
	if got := find(c.r, "cluster shard 2"); got.Status != health.OK || !strings.Contains(got.Message, "read on c") {
		t.Errorf("shard 2 with the engine's opener: %+v", got)
	}
	if strings.Join(opened, ",") != "c" {
		t.Errorf("opened %v", opened)
	}

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // the permission case needs a file this account cannot read
	}
	p := Paths{Root: t.TempDir()}
	if err := os.MkdirAll(p.Etc(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.State(), []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	c = &checker{p: p, client: local}
	c.shards(context.Background(), loc)
	if got := find(c.r, "cluster shard 2"); got.Status != health.Fail || !strings.Contains(got.Message, "is root's alone; run sudo logline doctor") {
		t.Errorf("shard 2 without an opener: %+v", got)
	}
}
