// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package exec

import (
	"errors"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// ---- transaction (docs/TRANSACTION.md) ----------------------------------------

// Transaction groups events into transactions, oldest first, and gives
// one event per transaction (docs/TRANSACTION.md has the rules).
type Transaction struct {
	Cmd *spl.TransactionCmd
	Env *Env
}

func (x *Transaction) Describe() string { return spl.FormatCommand(x.Cmd) }

type txn struct {
	rows    []Row
	vals    map[string]string // the first value of each field
	first   float64
	last    float64
	started bool
	ended   bool
	order   int
}

// txnEvent is an event with its time, in the order the input gave it.
type txnEvent struct {
	row Row
	at  float64
	pos int
}

func (x *Transaction) matches(f *spl.TxnFilter, r Row, t *Table) (bool, error) {
	if f == nil {
		return false, nil
	}
	if f.Eval != nil {
		v, err := x.Env.Eval(f.Eval, r)
		if err != nil {
			return false, err
		}
		b, ok := Truth(v)
		return ok && b, nil
	}
	return searchMatch(f.Search, r, t)
}

func (x *Transaction) Apply(t *Table) (*Table, error) {
	c := x.Cmd
	events := make([]txnEvent, 0, len(t.Rows))
	for i, r := range t.Rows {
		at, ok := toFloat(r["_time"])
		if !ok || r["_time"] == nil {
			return nil, errors.New("transaction needs events, each with a _time")
		}
		events = append(events, txnEvent{row: r, at: at, pos: i})
	}
	// Oldest first; events at the same time in the reverse of the input's
	// order, which is newest first for events.
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].pos > events[j].pos
	})
	maxSpan, maxPause := c.MaxSpan.Seconds(), c.MaxPause.Seconds()
	var open, done []*txn
	n := 0
	closeTxn := func(tx *txn) {
		for i, o := range open {
			if o == tx {
				open = append(open[:i], open[i+1:]...)
				break
			}
		}
		done = append(done, tx)
	}
	for _, ev := range events {
		kv := map[string]string{}
		for _, f := range c.Fields {
			if v := stringOf(ev.row[f]); v != "" {
				kv[f] = v
			}
		}
		if len(c.Fields) > 0 && len(kv) == 0 {
			continue // an event with none of the fields is in no transaction
		}
		// Transactions the time limits end before this event.
		for _, o := range append([]*txn(nil), open...) {
			if (maxPause > 0 && ev.at-o.last > maxPause) || (maxSpan > 0 && ev.at-o.first > maxSpan) {
				closeTxn(o)
			}
		}
		isStart, err := x.matches(c.StartsWith, ev.row, t)
		if err != nil {
			return nil, err
		}
		isEnd, err := x.matches(c.EndsWith, ev.row, t)
		if err != nil {
			return nil, err
		}
		var tx *txn
		for i := len(open) - 1; i >= 0; i-- {
			if x.joins(open[i], kv) {
				tx = open[i]
				break
			}
		}
		if tx != nil && (isStart || (c.MaxEvents > 0 && len(tx.rows) >= c.MaxEvents)) {
			closeTxn(tx)
			tx = nil
		}
		if tx == nil {
			tx = &txn{vals: map[string]string{}, first: ev.at, started: isStart, order: n}
			n++
			open = append(open, tx)
		}
		tx.rows = append(tx.rows, ev.row)
		tx.last = ev.at
		for f, v := range kv {
			if tx.vals[f] == "" {
				tx.vals[f] = v
			}
		}
		if isEnd {
			tx.ended = true
			closeTxn(tx)
		}
	}
	done = append(done, open...)
	// Newest first, as events are.
	sort.SliceStable(done, func(i, j int) bool {
		if done[i].first != done[j].first {
			return done[i].first > done[j].first
		}
		return done[i].order > done[j].order
	})
	out := &Table{Columns: []string{"_time", "_raw"}}
	for _, col := range t.Columns {
		if col != "_time" && col != "_raw" {
			out.Columns = addColumn(out.Columns, col)
		}
	}
	out.Columns = append(out.Columns, "duration", "eventcount")
	if c.KeepEvicted {
		out.Columns = append(out.Columns, "closed_txn")
	}
	mvlist := map[string]bool{}
	for _, f := range c.MvListFields {
		mvlist[f] = true
	}
	for _, tx := range done {
		closed := (c.StartsWith == nil || tx.started) && (c.EndsWith == nil || tx.ended)
		if !closed && !c.KeepEvicted {
			continue
		}
		out.Rows = append(out.Rows, x.merge(tx, t.Columns, mvlist, closed))
	}
	return out, nil
}

// joins says whether an event with these field values may join an open
// transaction: no field disagrees with the value the transaction has,
// and (connected) one of them is a value it has.
func (x *Transaction) joins(tx *txn, kv map[string]string) bool {
	if len(x.Cmd.Fields) == 0 {
		return true
	}
	shared := false
	for f, v := range kv {
		have := tx.vals[f]
		if have == "" {
			continue
		}
		if have != v {
			return false
		}
		shared = true
	}
	return shared || !x.Cmd.Connected
}

// merge makes a transaction's event: the first event's time, every raw
// text in time order, each field's values (distinct and sorted, or every
// one in order under mvlist), and the duration and count.
func (x *Transaction) merge(tx *txn, cols []string, mvlist map[string]bool, closed bool) Row {
	first := tx.rows[0]
	row := Row{"_time": first["_time"]}
	raws := make([]string, 0, len(tx.rows))
	for _, r := range tx.rows {
		if s := stringOf(r["_raw"]); s != "" {
			raws = append(raws, s)
		}
	}
	if len(raws) > 0 {
		row["_raw"] = strings.Join(raws, "\n")
	}
	for _, col := range cols {
		if col == "_time" || col == "_raw" {
			continue
		}
		if strings.HasPrefix(col, "_") {
			if v, ok := first[col]; ok {
				row[col] = v // an internal field: the first event's
			}
			continue
		}
		keepAll := x.Cmd.MvList || mvlist[col]
		var vals []any
		seen := map[string]bool{}
		for _, r := range tx.rows {
			v, ok := r[col]
			if !ok || v == nil {
				continue
			}
			items := []any{v}
			if mv, ok := v.([]any); ok {
				items = mv
			}
			for _, it := range items {
				s := stringOf(it)
				if s == "" {
					continue
				}
				if !keepAll {
					if seen[s] {
						continue
					}
					seen[s] = true
				}
				vals = append(vals, it)
			}
		}
		if !keepAll {
			sort.SliceStable(vals, func(i, j int) bool { return stringOf(vals[i]) < stringOf(vals[j]) })
		}
		switch len(vals) {
		case 0:
		case 1:
			row[col] = vals[0]
		default:
			row[col] = vals
		}
	}
	row["duration"] = tx.last - tx.first
	row["eventcount"] = int64(len(tx.rows))
	if x.Cmd.KeepEvicted {
		if closed {
			row["closed_txn"] = int64(1)
		} else {
			row["closed_txn"] = int64(0)
		}
	}
	return row
}
