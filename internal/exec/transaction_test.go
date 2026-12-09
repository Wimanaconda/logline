// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/spl"
)

// txnEvents are newest first, as a search gives them: minute m of the
// hour, user, action.
func txnEvents(evs ...string) *Table {
	t := &Table{Columns: []string{"_time", "_raw", "user", "action"}}
	for i := len(evs) - 1; i >= 0; i-- {
		var m int
		var user, action string
		fmt.Sscanf(evs[i], "%d %s %s", &m, &user, &action)
		row := Row{"_time": time.Date(2026, 11, 1, 10, m, 0, 0, time.UTC), "_raw": evs[i], "action": action}
		if user != "-" {
			row["user"] = user
		}
		t.Rows = append(t.Rows, row)
	}
	return t
}

func runTxn(t *testing.T, query string, in *Table) []string {
	t.Helper()
	p, err := spl.Parse("x | " + query)
	if err != nil {
		t.Fatal(err)
	}
	step, err := FromCommand(p.Commands[1], &Env{})
	if err != nil {
		t.Fatal(err)
	}
	out, err := step.Apply(in)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range out.Rows {
		s := fmt.Sprintf("%s n=%v d=%v", strings.ReplaceAll(stringOf(r["_raw"]), "\n", ";"), r["eventcount"], r["duration"])
		if v, ok := r["closed_txn"]; ok {
			s += fmt.Sprintf(" closed=%v", v)
		}
		got = append(got, s)
	}
	return got
}

func TestTransaction(t *testing.T) {
	in := func() *Table {
		return txnEvents("0 alice login", "1 bob login", "2 alice view", "3 alice logout", "20 alice login", "21 bob logout")
	}
	for _, c := range []struct {
		query string
		want  string
	}{
		// By user: newest transaction first, events oldest first inside.
		{"transaction user", "1 bob login;21 bob logout n=2 d=1200 | 0 alice login;2 alice view;3 alice logout;20 alice login n=4 d=1200"},
		{"transaction user maxpause=5m", "21 bob logout n=1 d=0 | 20 alice login n=1 d=0 | 1 bob login n=1 d=0 | 0 alice login;2 alice view;3 alice logout n=3 d=180"},
		{"transaction user maxspan=2m", "21 bob logout n=1 d=0 | 20 alice login n=1 d=0 | 3 alice logout n=1 d=0 | 1 bob login n=1 d=0 | 0 alice login;2 alice view n=2 d=120"},
		{"transaction user maxevents=2", "3 alice logout;20 alice login n=2 d=1020 | 1 bob login;21 bob logout n=2 d=1200 | 0 alice login;2 alice view n=2 d=120"},
		// startswith opens a new one; without an end the last is evicted.
		{`transaction user startswith="login" endswith="logout"`, "1 bob login;21 bob logout n=2 d=1200 | 0 alice login;2 alice view;3 alice logout n=3 d=180"},
		{`transaction user startswith=eval(action="login") endswith=eval(action="logout") keepevicted=true`, "20 alice login n=1 d=0 closed=0 | 1 bob login;21 bob logout n=2 d=1200 closed=1 | 0 alice login;2 alice view;3 alice logout n=3 d=180 closed=1"},
		// No fields: one stream, cut by the pause.
		{"transaction maxpause=10m", "20 alice login;21 bob logout n=2 d=60 | 0 alice login;1 bob login;2 alice view;3 alice logout n=4 d=180"},
	} {
		got := strings.Join(runTxn(t, c.query, in()), " | ")
		if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.query, got, c.want)
		}
	}
}

func TestTransactionValues(t *testing.T) {
	in := txnEvents("0 alice login", "1 alice view", "2 alice view", "3 alice logout")
	p, _ := spl.Parse("x | transaction user")
	step, _ := FromCommand(p.Commands[1], &Env{})
	out, _ := step.Apply(in)
	if got := fmt.Sprint(out.Rows[0]["action"]); got != "[login logout view]" {
		t.Errorf("distinct sorted: %s", got)
	}
	if out.Rows[0]["user"] != "alice" {
		t.Errorf("one value stays one: %v", out.Rows[0]["user"])
	}
	p, _ = spl.Parse("x | transaction user mvlist=action")
	step, _ = FromCommand(p.Commands[1], &Env{})
	out, _ = step.Apply(txnEvents("0 alice login", "1 alice view", "2 alice view", "3 alice logout"))
	if got := fmt.Sprint(out.Rows[0]["action"]); got != "[login view view logout]" {
		t.Errorf("mvlist: %s", got)
	}
	if got := out.Rows[0]["_time"].(time.Time).Minute(); got != 0 {
		t.Errorf("_time is the first event's: minute %d", got)
	}
}

func TestTransactionConnected(t *testing.T) {
	// The second event has no user: with connected=true (the default) it
	// shares no instantiated field value and opens its own transaction.
	in := func() *Table {
		t := &Table{Columns: []string{"_time", "_raw", "user", "session"}}
		at := func(m int) time.Time { return time.Date(2026, 11, 1, 10, m, 0, 0, time.UTC) }
		t.Rows = []Row{
			{"_time": at(2), "_raw": "c", "user": "alice", "session": "s1"},
			{"_time": at(1), "_raw": "b", "session": "s1"},
			{"_time": at(0), "_raw": "a", "user": "alice"},
		}
		return t
	}
	if got := strings.Join(runTxn(t, "transaction user, session", in()), " | "); got != "b;c n=2 d=60 | a n=1 d=0" {
		t.Errorf("connected: %s", got)
	}
	if got := strings.Join(runTxn(t, "transaction user, session connected=false", in()), " | "); got != "a;b;c n=3 d=120" {
		t.Errorf("not connected: %s", got)
	}
}
