// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
)

// rebalanceFake is two shards' ClickHouse as a rebalance sees them: one
// host, h-x, on shard 1 while the hash picks shard 2. old is its rows on
// shard 1; on shard 2, pre is its rows from before (up to shard 1's
// bound) and copied the ones a copy added.
type rebalanceFake struct {
	mu                                sync.Mutex
	old, pre, copied                  int64
	inserts, deletes                  int
	failInsert, failDelete, shortCopy bool
}

func (f *rebalanceFake) server(t *testing.T) *ch.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := string(body)
		f.mu.Lock()
		defer f.mu.Unlock()
		row := func(names, types string, vals ...string) {
			io.WriteString(w, names+"\n"+types+"\n")
			for _, v := range vals {
				io.WriteString(w, v+"\n")
			}
		}
		n := func(v int64) string { return `"` + strconv.FormatInt(v, 10) + `"` }
		switch {
		case strings.Contains(q, "system.clusters"):
			row(`["a","b"]`, `["UInt64","UInt64"]`, `["1","2"]`)
		case strings.Contains(q, "system.replicas"):
			row(`["r","d","q","a","t","z"]`, `["UInt8","UInt64","UInt32","UInt8","UInt8","String"]`, `[0,"0",0,1,1,""]`)
		case strings.Contains(q, "system.parts"):
			row(`["r","b","p"]`, `["UInt64","UInt64","UInt64"]`, `["10","100","1"]`)
		case strings.Contains(q, "HAVING from_shard != target"):
			if f.old > 0 {
				row(`["s","h","t","c","b"]`, `["UInt32","String","UInt64","UInt64","UInt64"]`, `[1,"h-x","2",`+n(f.old)+`,"500"]`)
			} else {
				row(`["s","h","t","c","b"]`, `["UInt32","String","UInt64","UInt64","UInt64"]`)
			}
		case strings.Contains(q, "toString(max(_indextime)) FROM `logline`.`events` WHERE host = 'h-x'"):
			row(`["c","m"]`, `["UInt64","String"]`, `[`+n(f.old)+`,"2026-11-10 12:00:00.000"]`)
		case strings.Contains(q, "FROM `logline`.`events_all` WHERE _shard_num = 2 AND host = 'h-x' AND _indextime <= toDateTime64('2026-11-10 12:00:00.000', 3, 'UTC')"):
			row(`["c"]`, `["UInt64"]`, `[`+n(f.pre+f.copied)+`]`)
		case strings.HasPrefix(q, "INSERT INTO `logline`.`events_all`") && strings.Contains(q, "WHERE host = 'h-x' AND _indextime <= "):
			f.inserts++
			if f.failInsert {
				http.Error(w, "Code: 516. DB::Exception: Authentication failed", http.StatusForbidden)
				return
			}
			f.copied = f.old
			if f.shortCopy {
				f.copied--
			}
		case strings.HasPrefix(q, "ALTER TABLE `logline`.`events` DELETE WHERE host = 'h-x' AND _indextime <= ") && strings.Contains(q, "mutations_sync = 2"):
			f.deletes++
			if f.failDelete {
				http.Error(w, "Code: 341. DB::Exception: mutation failed", http.StatusInternalServerError)
				return
			}
			f.old = 0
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

func TestClusterRebalance(t *testing.T) {
	_, p := rehearsalInstall(t)
	writeShardedJSON(t, p, "a", "a/1", "c/2")
	// Shard 2 holds 3 of the host's events from before shard 1 stopped
	// getting them.
	f := &rebalanceFake{old: 10, pre: 3}
	local, remote := f.server(t), f.server(t)
	sys := &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}
	ctx := context.Background()
	opt := RebalanceOptions{Client: local, Open: func(n cluster.Node) (*ch.Client, error) { return remote, nil }}
	run := func(dry bool) (RebalanceResult, error) {
		o := opt
		o.DryRun = dry
		return ClusterRebalance(ctx, p, sys, o)
	}
	st, _, err := OpenState(ctx, p, local)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	journaled := func() bool {
		j, _, err := readJournal(st)
		if err != nil {
			t.Fatal(err)
		}
		_, ok := j["h-x"]
		return ok
	}

	// A dry run lists the host and moves nothing.
	res, err := run(true)
	if err != nil || len(res.Moves) != 1 || res.Moves[0].Host != "h-x" || res.Moves[0].From != 1 || res.Moves[0].To != 2 || res.Moves[0].Rows != 10 || f.inserts != 0 || journaled() {
		t.Fatalf("dry run: %+v %v, inserts %d", res, err, f.inserts)
	}
	// The copy fails: nothing is deleted, and the journal says what shard 2
	// held before it.
	f.failInsert = true
	if _, err := run(false); err == nil || !strings.Contains(err.Error(), "copying") || f.deletes != 0 || f.old != 10 || !journaled() {
		t.Fatalf("failed copy: %v, deletes %d, old %d", err, f.deletes, f.old)
	}
	// The next run finds shard 2 as it was before, copies and deletes.
	f.failInsert = false
	res, err = run(false)
	if err != nil || !res.Moves[0].Moved || res.Moves[0].Copied || f.inserts != 2 || f.deletes != 1 || f.old != 0 || f.copied != 10 || journaled() {
		t.Fatalf("resumed copy: %+v %v, inserts %d deletes %d", res, err, f.inserts, f.deletes)
	}
	// A copy that comes up short keeps the old rows and the journal; the
	// next run finds neither count and stops for a look by hand.
	f.old, f.pre, f.copied, f.shortCopy = 8, 0, 0, true
	if _, err := run(false); err == nil || !strings.Contains(err.Error(), "holds 7 of the host's events") || f.old != 8 || !journaled() {
		t.Fatalf("short copy: %v", err)
	}
	if _, err := run(false); err == nil || !strings.Contains(err.Error(), "needs a look by hand") || f.old != 8 {
		t.Fatalf("after a short copy: %v", err)
	}
	if err := setJournal(st, "h-x", nil); err != nil {
		t.Fatal(err)
	}
	// The delete fails after the copy: the next run finds the copy and
	// only deletes.
	f.copied, f.shortCopy, f.failDelete = 0, false, true
	inserts := f.inserts
	if _, err := run(false); err == nil || !strings.Contains(err.Error(), "the copy stands") || f.inserts != inserts+1 || !journaled() {
		t.Fatalf("failed delete: %v", err)
	}
	f.failDelete = false
	res, err = run(false)
	if err != nil || !res.Moves[0].Moved || !res.Moves[0].Copied || f.inserts != inserts+1 || f.old != 0 || journaled() {
		t.Fatalf("resumed delete: %+v %v, inserts %d", res, err, f.inserts)
	}
	// Nothing left to move.
	if res, err := run(false); err != nil || len(res.Moves) != 0 {
		t.Fatalf("balanced: %+v %v", res, err)
	}
	// One shard: nothing to do.
	writeShardedJSON(t, p, "a", "a/1", "b/1")
	if _, err := run(true); err == nil || !strings.Contains(err.Error(), "one shard") {
		t.Fatalf("one shard: %v", err)
	}
	if got := chString(`a'b\c`); got != `'a\'b\\c'` {
		t.Errorf("chString: %s", got)
	}
}
