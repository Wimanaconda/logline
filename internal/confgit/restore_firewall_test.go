// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
)

// TestRestoreFirewall: firewall.json is committed as its scopes (no
// version, trial or writer, which change without the rules changing),
// restored through the hook the caller gives, and a hook that refuses
// leaves everything as it was.
func TestRestoreFirewall(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	st := filesOf(t, dir)
	write := func(scopes map[string]firewall.Scope, trial bool) {
		t.Helper()
		_, _, err := firewall.Update(st, "admin", time.Now, func(s map[string]firewall.Scope) error {
			for k := range s {
				delete(s, k)
			}
			for k, v := range scopes {
				s[k] = v
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if trial {
			d, ver, _ := firewall.Read(st)
			d.Trial = &firewall.Trial{Until: time.Now().Add(time.Minute), By: "admin", Previous: map[string]firewall.Scope{}}
			if _, err := firewall.Write(st, d, ver); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(map[string]firewall.Scope{"ui": {Mode: firewall.Enforce, Allow: []firewall.Entry{{Match: "10.0.0.0/8", Note: "office"}}}}, true)
	r := open(t, dir)
	tree, err := Export(st)
	if err != nil {
		t.Fatal(err)
	}
	got := string(tree["firewall.json"])
	if !strings.Contains(got, `"10.0.0.0/8"`) || strings.Contains(got, "version") || strings.Contains(got, "trial") || strings.Contains(got, "updated") {
		t.Fatalf("firewall.json = %s", got)
	}
	if err := r.CommitNow(ctx, Change{Event: "firewall.update", Target: "ui", Actor: "admin", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, _ := r.Log(ctx, 1, "")
	base := first[0].SHA
	write(map[string]firewall.Scope{"ui": {Mode: firewall.Off}}, false)
	if err := r.CommitNow(ctx, Change{Event: "firewall.disable", Target: "ui", Actor: "root", Via: "cli"}); err != nil {
		t.Fatal(err)
	}

	var gotData []byte
	hook := func(data []byte) error {
		gotData = data
		doc, err := firewall.Parse(data)
		if err != nil {
			return err
		}
		_, _, err = firewall.Update(st, "admin", time.Now, func(s map[string]firewall.Scope) error {
			for k := range s {
				delete(s, k)
			}
			for k, v := range doc.Scopes {
				s[k] = v
			}
			return nil
		})
		return err
	}
	res, err := r.Restore(ctx, Stores{Firewall: hook}, RestoreOptions{Ref: base, Paths: []string{"firewall.json"}, Actor: "admin"})
	if err != nil || !res.Applied || !res.Firewall {
		t.Fatalf("restore: %v %+v", err, res)
	}
	if !strings.Contains(string(gotData), "10.0.0.0/8") {
		t.Errorf("hook got %s", gotData)
	}
	doc, _, _ := firewall.Read(st)
	if doc.Scopes["ui"].ModeOf() != firewall.Enforce || len(doc.Scopes["ui"].Allow) != 1 {
		t.Errorf("after restore: %+v", doc.Scopes)
	}

	// A hook that refuses (the server's check of the caller's address)
	// fails the restore, and the rules stay as they were.
	write(map[string]firewall.Scope{"ui": {Mode: firewall.Off}}, false)
	before, _, _ := st.Read(firewall.Doc)
	refuse := func([]byte) error { return errors.New("this change would block your own address 203.0.113.7") }
	if _, err := r.Restore(ctx, Stores{Firewall: refuse}, RestoreOptions{Ref: base, Paths: []string{"firewall.json"}, Actor: "admin"}); err == nil || !strings.Contains(err.Error(), "block your own address") {
		t.Fatalf("refused restore: %v", err)
	}
	if after, _, _ := st.Read(firewall.Doc); string(after) != string(before) {
		t.Error("a refused restore changed the rules")
	}
	if _, err := r.Restore(ctx, Stores{}, RestoreOptions{Ref: base, Paths: []string{"firewall.json"}, Actor: "admin"}); err == nil || !strings.Contains(err.Error(), "firewall") {
		t.Errorf("restore without the hook: %v", err)
	}
	if !IsConfigEvent("firewall.update") || !IsConfigEvent("firewall.revert") {
		t.Error("firewall events are not configuration events")
	}
}
