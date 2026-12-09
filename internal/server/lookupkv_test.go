// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/exec"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/spl"
)

// TestKVLookups: a KV store lookup is made empty with its fields, its
// rows are read and written one at a time, and outputlookup appends to it
// or updates it by key.
func TestKVLookups(t *testing.T) {
	env := newTest(t, lookupCH, func(c *Config) {
		st, err := lookup.Open(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		c.Lookups = st
	})
	pat := env.account(t, "pat", auth.RolePower)
	viewer := env.login(t, "viewer", testPassword)

	code, body := call(t, pat, env.srv, "PUT", "/api/lookups/watch", `{"kind":"kv","fields":["user","reason"],"description":"who to watch"}`)
	if code != 201 || body["lookup"].(map[string]any)["kind"] != "kv" {
		t.Fatalf("create: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "PUT", "/api/lookups/watch", `{"kind":"other","fields":["a"]}`); code != 400 {
		t.Errorf("a bad kind: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "POST", "/api/lookups/watch/rows", `{"user":"x"}`); code != 403 {
		t.Errorf("viewer insert: %d", code)
	}
	code, body = call(t, pat, env.srv, "POST", "/api/lookups/watch/rows", `{"user":"alice","reason":"travel","since":20261101}`)
	if code != 201 {
		t.Fatalf("insert: %d %v", code, body)
	}
	key := body["key"].(string)
	if code, body := call(t, viewer, env.srv, "GET", "/api/lookups/watch/rows/"+key, ""); code != 200 || body["row"].(map[string]any)["since"] != "20261101" {
		t.Errorf("read: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "PATCH", "/api/lookups/watch/rows/"+key, `{"reason":"left"}`); code != 200 || body["key"] != key {
		t.Errorf("merge: %d %v", code, body)
	}
	if code, _ := call(t, pat, env.srv, "POST", "/api/lookups/watch/rows", `{"_key":"`+key+`","user":"dup"}`); code != 409 {
		t.Errorf("insert of a key that exists: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "PUT", "/api/lookups/watch/rows/bob", `{"user":"bob"}`); code != 201 {
		t.Errorf("replace that makes a row: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "PATCH", "/api/lookups/watch/rows/nobody", `{"user":"x"}`); code != 404 {
		t.Errorf("merge into nothing: %d", code)
	}
	if code, _ := call(t, pat, env.srv, "DELETE", "/api/lookups/watch/rows/bob", ""); code != 204 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := call(t, viewer, env.srv, "GET", "/api/lookups/watch/rows/bob", ""); code != 404 {
		t.Errorf("deleted row: %d", code)
	}
	if code, body := call(t, pat, env.srv, "PUT", "/api/lookups/plain", `{"csv":"a\n1\n"}`); code != 201 {
		t.Fatalf("plain: %d %v", code, body)
	}
	if code, body := call(t, pat, env.srv, "POST", "/api/lookups/plain/rows", `{"a":"2"}`); code != 400 || body["kind"] != "not_kv" {
		t.Errorf("row write on a CSV lookup: %d %v", code, body)
	}

	// outputlookup: append gives new rows keys; key_field updates by key.
	s, ctx := env.server, context.Background()
	write := func(cmd string, cols []string, rows ...exec.Row) error {
		t.Helper()
		pl, err := spl.Parse("x | " + cmd)
		if err != nil {
			t.Fatal(err)
		}
		out := pl.Commands[1].(*spl.OutputlookupCmd)
		_, _, err = s.writeOutputLookup(ctx, out.Table, out, cols, rows, "pat")
		return err
	}
	if err := write("outputlookup append=true watch", []string{"user", "reason"}, exec.Row{"user": "carol", "reason": "new"}); err != nil {
		t.Fatal(err)
	}
	if err := write("outputlookup key_field=_key watch", []string{"_key", "reason"}, exec.Row{"_key": key, "reason": "back"}, exec.Row{"_key": "dave-1", "reason": "fresh"}); err != nil {
		t.Fatal(err)
	}
	tab, _ := s.cfg.Lookups.Read("watch")
	var got []string
	for i := range tab.Rows {
		r := tab.Row(i)
		k := r["_key"]
		if k != key && k != "dave-1" {
			k = "new"
		}
		got = append(got, k+":"+r["user"]+":"+r["reason"])
	}
	if strings.Join(got, " ") != key+":alice:back new:carol:new dave-1::fresh" {
		t.Errorf("after outputlookup: %v", got)
	}
	if err := write("outputlookup key_field=a plain", []string{"a"}, exec.Row{"a": "1"}); err == nil || !strings.Contains(err.Error(), "KV store") {
		t.Errorf("key_field on a CSV lookup: %v", err)
	}
}
