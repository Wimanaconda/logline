// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"errors"
	"strings"
	"testing"
)

func TestEnsureKeys(t *testing.T) {
	tab := &Table{Name: "w", Fields: []string{"user"}, Rows: [][]string{{"alice"}, {"bob"}}}
	if err := tab.EnsureKeys(); err != nil {
		t.Fatal(err)
	}
	if tab.Fields[0] != KeyField || len(tab.Rows[0][0]) != 24 || tab.Rows[0][0] == tab.Rows[1][0] {
		t.Errorf("keys: %v %v", tab.Fields, tab.Rows)
	}
	kept := &Table{Name: "w", Fields: []string{"user", KeyField}, Rows: [][]string{{"alice", "k1"}, {"bob", ""}}}
	if err := kept.EnsureKeys(); err != nil || kept.Rows[0][1] != "k1" || kept.Rows[1][1] == "" {
		t.Errorf("kept keys: %v %v", kept.Rows, err)
	}
	dup := &Table{Name: "w", Fields: []string{KeyField}, Rows: [][]string{{"k"}, {"k"}}}
	if err := dup.EnsureKeys(); err == nil {
		t.Error("a key twice was accepted")
	}
}

func TestKVStore(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateKV("watch", nil, "", "pat"); err == nil {
		t.Error("a KV lookup with no fields was made")
	}
	m, err := st.CreateKV("watch", []string{"user", "reason", "user"}, "who to watch", "pat")
	if err != nil || m.Kind != KindKV || strings.Join(m.Fields, ",") != "_key,user,reason" || m.Rows != 0 {
		t.Fatalf("create: %+v %v", m, err)
	}
	if _, err := st.CreateKV("watch", []string{"x"}, "", "pat"); err == nil {
		t.Error("a second lookup of the same name was made")
	}
	_, k1, created, err := st.KVWrite("watch", "", KVInsert, map[string]string{"user": "alice", "reason": "travel"}, "pat")
	if err != nil || !created || len(k1) != 24 {
		t.Fatalf("insert: %s %v %v", k1, created, err)
	}
	if _, _, _, err := st.KVWrite("watch", "", KVInsert, map[string]string{"_key": k1, "user": "x"}, "pat"); !errors.Is(err, ErrKeyExists) {
		t.Errorf("insert of a key that exists: %v", err)
	}
	// Merge changes the fields given and adds a new one.
	m, _, created, err = st.KVWrite("watch", k1, KVMerge, map[string]string{"reason": "left", "until": "2026-12-01"}, "pat")
	if err != nil || created || strings.Join(m.Fields, ",") != "_key,user,reason,until" {
		t.Fatalf("merge: %+v %v", m, err)
	}
	row, _ := st.KVRow("watch", k1)
	if row["user"] != "alice" || row["reason"] != "left" || row["until"] != "2026-12-01" {
		t.Errorf("after merge: %v", row)
	}
	// Replace empties the fields not given; it makes a row that is missing.
	if _, _, _, err := st.KVWrite("watch", k1, KVReplace, map[string]string{"user": "alice"}, "pat"); err != nil {
		t.Fatal(err)
	}
	if row, _ := st.KVRow("watch", k1); row["reason"] != "" || row["user"] != "alice" {
		t.Errorf("after replace: %v", row)
	}
	if _, _, created, err := st.KVWrite("watch", "bob-1", KVReplace, map[string]string{"user": "bob"}, "pat"); err != nil || !created {
		t.Errorf("replace of a missing key: %v %v", created, err)
	}
	if _, _, _, err := st.KVWrite("watch", "nope", KVMerge, map[string]string{"user": "x"}, "pat"); !errors.Is(err, ErrNoRow) {
		t.Errorf("merge into a missing row: %v", err)
	}
	if _, _, _, err := st.KVWrite("watch", "k", KVReplace, map[string]string{"_key": "other"}, "pat"); err == nil {
		t.Error("a body key unlike the path's was accepted")
	}
	if _, err := st.KVDelete("watch", k1, "pat"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.KVRow("watch", k1); !errors.Is(err, ErrNoRow) {
		t.Errorf("deleted row: %v", err)
	}
	// A whole replace keeps the kind and gives new rows keys.
	m, err = st.Put(&Table{Name: "watch", Fields: []string{"user"}, Rows: [][]string{{"carol"}}}, "", "pat")
	if err != nil || m.Kind != KindKV || m.Fields[0] != KeyField {
		t.Errorf("replace keeps the kind: %+v %v", m, err)
	}
	// Row writes on a CSV lookup are refused.
	if _, err := st.Put(&Table{Name: "plain", Fields: []string{"a"}}, "", "pat"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.KVWrite("plain", "", KVInsert, map[string]string{"a": "1"}, "pat"); !errors.Is(err, ErrNotKV) {
		t.Errorf("a CSV lookup took a row write: %v", err)
	}
}
