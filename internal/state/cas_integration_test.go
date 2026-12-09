// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package state_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/state"
)

// casDB is the scratch database the tests below create and drop.
const casDB = "logline_state_cas_test"

// casEngines opens one ClickHouse backend per engine over casDB: three
// on LOGLINE_CH_DSN (engines sharing one server), or one per server of
// LOGLINE_CH_REPLICAS (comma-separated DSNs of the replicas of one
// cluster with a Keeper, each engine on its own replica, as on a
// Logline cluster), with the documents table replicated across them.
func casEngines(t *testing.T, replicas bool) []*state.ClickHouse {
	t.Helper()
	var dsns []string
	if replicas {
		if v := os.Getenv("LOGLINE_CH_REPLICAS"); v != "" {
			dsns = strings.Split(v, ",")
		}
		if len(dsns) < 2 {
			t.Skip("LOGLINE_CH_REPLICAS not set (two or more replicas with a Keeper)")
		}
	} else {
		dsn := os.Getenv("LOGLINE_CH_DSN")
		if dsn == "" {
			t.Skip("LOGLINE_CH_DSN not set")
		}
		dsns = []string{dsn, dsn, dsn}
	}
	ctx := context.Background()
	var clients []*ch.Client
	for _, dsn := range dsns {
		c, err := ch.Open(strings.TrimSpace(dsn), "")
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	drop := func() {
		for _, c := range clients {
			_ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+casDB+"` SYNC") // best effort: the scratch database
		}
	}
	drop()
	t.Cleanup(drop)
	if replicas {
		// The table each replica holds, at one Keeper path, as the
		// cluster's documents table is at the first shard's path.
		for i, c := range clients {
			for _, stmt := range state.StatementsOn(casDB, true) {
				stmt = strings.Replace(stmt, "ReplicatedReplacingMergeTree(`version`)",
					fmt.Sprintf("ReplicatedReplacingMergeTree('/clickhouse/tables/logline-cas-test/%s/documents', 'e%d', `version`)", casDB, i), 1)
				if err := c.Exec(ctx, stmt); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	var out []*state.ClickHouse
	for _, c := range clients {
		s, err := state.OpenClickHouse(ctx, c, casDB, 50*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		out = append(out, s)
	}
	return out
}

// counter is the document the engines change: a count, and who added.
type counter struct {
	N  int      `json:"n"`
	By []string `json:"by"`
}

// TestEnginesWriteOneVersion: every engine read the same version and
// writes on top of it in the same instant; exactly one write may land,
// the others are conflicts. Before #338 the version check and the insert
// were two statements, so several landed and all but the newest were
// lost.
func TestEnginesWriteOneVersion(t *testing.T) {
	for _, replicas := range []bool{false, true} {
		t.Run(fmt.Sprintf("replicas=%v", replicas), func(t *testing.T) {
			engines := casEngines(t, replicas)
			const name = "cas/one.json"
			if _, err := engines[0].Write(name, []byte(`{"n":0}`), state.Absent); err != nil {
				t.Fatal(err)
			}
			for round := range 20 {
				// Every engine reads the same version first.
				var ver string
				deadline := time.Now().Add(10 * time.Second)
				for {
					vs := map[string]bool{}
					for _, e := range engines {
						_, v, err := e.Read(name)
						if errors.Is(err, state.ErrNotFound) {
							v = "not yet on this replica"
						} else if err != nil {
							t.Fatal(err)
						}
						vs[v] = true
						ver = v
					}
					if len(vs) == 1 {
						break
					}
					if time.Now().After(deadline) {
						t.Fatalf("round %d: the replicas never agreed: %v", round, vs)
					}
					time.Sleep(20 * time.Millisecond)
				}
				var wg sync.WaitGroup
				start := make(chan struct{})
				landed := make([]bool, len(engines))
				for i, e := range engines {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						_, err := e.Write(name, []byte(fmt.Sprintf(`{"n":%d,"by":["e%d"]}`, round+1, i)), ver)
						if err != nil && !errors.Is(err, state.ErrConflict) {
							t.Error(err)
						}
						landed[i] = err == nil
					}()
				}
				close(start)
				wg.Wait()
				n := 0
				for _, l := range landed {
					if l {
						n++
					}
				}
				if n != 1 {
					t.Fatalf("round %d: %d writes on top of version %s landed, want exactly 1", round, n, ver)
				}
			}
		})
	}
}

// TestEnginesNeverLoseAChange: every engine adds to one document many
// times at once, reading, changing and writing at the version read and
// starting over on a conflict, as the inbox and every store do; the
// count at the end is every addition.
func TestEnginesNeverLoseAChange(t *testing.T) {
	for _, replicas := range []bool{false, true} {
		t.Run(fmt.Sprintf("replicas=%v", replicas), func(t *testing.T) {
			engines := casEngines(t, replicas)
			const name = "cas/counter.json"
			const each = 15
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i, e := range engines {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					for range each {
						if err := add(e, name, fmt.Sprintf("e%d", i)); err != nil {
							t.Error(err)
							return
						}
					}
				}()
			}
			close(start)
			wg.Wait()
			want := each * len(engines)
			deadline := time.Now().Add(10 * time.Second)
			for {
				data, _, err := engines[0].Read(name)
				if err != nil {
					t.Fatal(err)
				}
				var c counter
				if err := json.Unmarshal(data, &c); err != nil {
					t.Fatal(err)
				}
				if c.N == want && len(c.By) == want {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("%d of %d changes kept (%d names)", c.N, want, len(c.By))
				}
				time.Sleep(100 * time.Millisecond)
			}
		})
	}
}

// add is one change: read, add, write at the version read, and again
// from the top on a conflict.
func add(e state.Store, name, by string) error {
	for range 400 {
		var c counter
		ver, err := state.ReadJSON(e, name, &c)
		if errors.Is(err, state.ErrNotFound) {
			ver = state.Absent
		} else if err != nil {
			return err
		}
		c.N++
		c.By = append(c.By, by)
		data, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if _, err := e.Write(name, data, ver); !errors.Is(err, state.ErrConflict) {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
	return errors.New("still conflicting after 400 tries")
}

// TestStaleReplica is #338 as the lab cluster showed it: an engine whose
// replica has not fetched another engine's write checks the version
// against what it has, finds its own read current, and writes. The
// write must be refused, and once the replica catches up the change is
// made again on top of the other one.
func TestStaleReplica(t *testing.T) {
	engines := casEngines(t, true)
	lagging, err := ch.Open(strings.TrimSpace(strings.Split(os.Getenv("LOGLINE_CH_REPLICAS"), ",")[1]), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const name = "cas/stale.json"
	if err := add(engines[0], name, "e0"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, _, err := engines[1].Read(name); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second replica never fetched the first write")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := lagging.Exec(ctx, "SYSTEM STOP FETCHES `"+casDB+"`.`documents`"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = lagging.Exec(context.Background(), "SYSTEM START FETCHES `"+casDB+"`.`documents`") // best effort: the table is dropped next
	})
	if err := add(engines[0], name, "e0"); err != nil {
		t.Fatal(err)
	}
	// The lagging engine reads the first version and writes on top of it.
	var c counter
	ver, err := state.ReadJSON(engines[1], name, &c)
	if err != nil {
		t.Fatal(err)
	}
	if c.N != 1 {
		t.Fatalf("the lagging replica already has the second write (n=%d); the test needs it behind", c.N)
	}
	c.N++
	c.By = append(c.By, "e1")
	data, _ := json.Marshal(c) // cannot fail: a struct of plain fields
	if _, err := engines[1].Write(name, data, ver); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("a write on top of a version another replica replaced: %v, want a conflict", err)
	}
	if err := lagging.Exec(ctx, "SYSTEM START FETCHES `"+casDB+"`.`documents`"); err != nil {
		t.Fatal(err)
	}
	if err := add(engines[1], name, "e1"); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		var got counter
		if _, err := state.ReadJSON(engines[0], name, &got); err != nil {
			t.Fatal(err)
		}
		if got.N == 3 && strings.Join(got.By, ",") == "e0,e0,e1" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("kept %+v, want all three changes", got)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// interposed is a ClickHouse in front of LOGLINE_CH_DSN that lets a
// test act after an insert of one engine has committed and before the
// engine hears the answer: after runs then, once, for the next insert,
// and drop makes that answer never arrive (the connection is cut), as
// a timeout or a failed network would.
type interposed struct {
	mu    sync.Mutex
	after func()
	drop  bool
}

func (p *interposed) arm(after func(), drop bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.after, p.drop = after, drop
}

// casProxy opens an engine that reaches ClickHouse through an
// interposed proxy, a second engine and a client that reach it
// directly, all on the scratch database.
func casProxy(t *testing.T) (*interposed, *state.ClickHouse, *state.ClickHouse, *ch.Client) {
	t.Helper()
	engines := casEngines(t, false)
	dsn := strings.TrimSpace(os.Getenv("LOGLINE_CH_DSN"))
	target, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	p := &interposed{}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: target.Scheme, Host: target.Host})
	proxy.ModifyResponse = func(resp *http.Response) error {
		if !strings.HasPrefix(resp.Request.URL.Query().Get("query"), "INSERT INTO") {
			return nil
		}
		p.mu.Lock()
		after, drop := p.after, p.drop
		p.after, p.drop = nil, false
		p.mu.Unlock()
		if after != nil {
			after()
		}
		if drop {
			return errors.New("the answer is lost")
		}
		return nil
	}
	proxy.ErrorHandler = func(http.ResponseWriter, *http.Request, error) {
		panic(http.ErrAbortHandler) // the engine sees the connection cut
	}
	srv := httptest.NewServer(proxy)
	t.Cleanup(srv.Close)
	front, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	via := *target
	via.Host = front.Host
	c, err := ch.Open(via.String(), "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := state.OpenClickHouse(context.Background(), c, casDB, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	direct, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	return p, s, engines[1], direct
}

// newest is the document's newest row as the table holds it, read past
// every engine's cache.
func newest(t *testing.T, c *ch.Client, name string) counter {
	t.Helper()
	res, err := c.Query(context.Background(), "SELECT data FROM `"+casDB+"`.`documents` WHERE name = '"+name+"' ORDER BY version DESC LIMIT 1")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 {
		t.Fatalf("%s: %d rows", name, len(res.Rows))
	}
	var got counter
	if err := json.Unmarshal([]byte(fmt.Sprint(res.Rows[0][0])), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestWriteKeptWhenMergedAway is #420: an engine's write lands, another
// engine writes on top of it and a merge drops the replaced row, all
// before the first engine looks for its row. The write was kept and the
// engine must say so; when it answered "conflict" the caller made the
// change again and the document held it twice (46 of 45).
func TestWriteKeptWhenMergedAway(t *testing.T) {
	p, slow, other, direct := casProxy(t)
	const name = "cas/merged.json"
	if err := add(slow, name, "a"); err != nil {
		t.Fatal(err)
	}
	p.arm(func() {
		if err := add(other, name, "b"); err != nil {
			t.Error(err)
		}
		if err := direct.Exec(context.Background(), "OPTIMIZE TABLE `"+casDB+"`.`documents` FINAL"); err != nil {
			t.Error(err)
		}
	}, false)
	if err := add(slow, name, "a"); err != nil {
		t.Fatal(err)
	}
	if got := newest(t, direct, name); got.N != 3 || strings.Join(got.By, ",") != "a,a,b" {
		t.Fatalf("kept %+v, want the three changes once each (a, a, b)", got)
	}
}

// TestWriteKeptWhenTheAnswerIsLost: the insert commits and its answer
// never arrives. The engine must find out that the write was kept and
// say so, not report a failure, nor a conflict the caller would make
// the change again after.
func TestWriteKeptWhenTheAnswerIsLost(t *testing.T) {
	p, slow, _, direct := casProxy(t)
	const name = "cas/lost.json"
	if err := add(slow, name, "a"); err != nil {
		t.Fatal(err)
	}
	p.arm(nil, true)
	if err := add(slow, name, "a"); err != nil {
		t.Fatalf("a write whose answer was lost: %v", err)
	}
	if got := newest(t, direct, name); got.N != 2 || strings.Join(got.By, ",") != "a,a" {
		t.Fatalf("kept %+v, want the two changes once each", got)
	}
}

// TestOldTableGetsLineage: a documents table made by an engine before
// #420 gets the lineage column when a newer engine opens it, its rows
// stay readable, and a write on top of a row without marks works.
func TestOldTableGetsLineage(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	c, err := ch.Open(strings.TrimSpace(dsn), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	drop := func() { _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+casDB+"` SYNC") } // best effort: the scratch database
	drop()
	t.Cleanup(drop)
	for _, stmt := range []string{
		"CREATE DATABASE `" + casDB + "`",
		// The table as 1.5.0 made it.
		"CREATE TABLE `" + casDB + "`.`documents` (`name` String, `version` UInt64, `deleted` UInt8, `data` String CODEC(ZSTD(3)), `written` DateTime64(3, 'UTC') DEFAULT now64(3)) ENGINE = ReplacingMergeTree(`version`) ORDER BY `name` SETTINGS non_replicated_deduplication_window = 10000",
		"INSERT INTO `" + casDB + "`.`documents` (name, version, deleted, data) VALUES ('cas/old.json', 5, 0, '{\"n\":1,\"by\":[\"old\"]}')",
	} {
		if err := c.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 { // the second open finds the column there
		s, err := state.OpenClickHouse(ctx, c, casDB, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	res, err := c.Query(ctx, "SELECT create_table_query FROM system.tables WHERE database = '"+casDB+"' AND name = 'documents'")
	if err != nil {
		t.Fatal(err)
	}
	if create := fmt.Sprint(res.Rows[0][0]); !strings.Contains(create, "`lineage` Array(String)") {
		t.Fatalf("the table after the upgrade: %s", create)
	}
	s, err := state.OpenClickHouse(ctx, c, casDB, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := add(s, "cas/old.json", "new"); err != nil {
		t.Fatal(err)
	}
	if got := newest(t, c, "cas/old.json"); got.N != 2 || strings.Join(got.By, ",") != "old,new" {
		t.Fatalf("kept %+v, want old,new", got)
	}
}
