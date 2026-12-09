// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestRestoreMacros: a macro is macros/<id>.json, and a restore of
// macros/ puts back the ones deleted and drops the ones added since.
func TestRestoreMacros(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	ms := macro.OpenStore(st)
	for _, m := range []macro.Macro{
		{Name: "web", Definition: "index=web", Description: "the web index"},
		{Name: "errors_for", Args: []string{"idx"}, Definition: "index=$idx$ status>=500"},
	} {
		if _, _, err := ms.Put(m, "pat", time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	r := open(t, dir)
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	one := string(tree["macros/errors_for%281%29.json"])
	if !strings.Contains(one, `"definition": "index=$idx$ status>=500"`) || strings.Contains(one, "updated_at") {
		t.Errorf("macros/errors_for(1).json = %s", one)
	}
	if err := r.CommitNow(ctx, Change{Event: "macro.create", Target: "errors_for(1)", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, _ := r.Log(ctx, 1, "")
	if err := ms.Delete("errors_for(1)"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ms.Put(macro.Macro{Name: "later", Definition: "index=x"}, "pat", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "macro.delete", Target: "errors_for(1)", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	res, err := r.Restore(ctx, Stores{Macros: ms}, RestoreOptions{Ref: first[0].SHA, Paths: []string{"macros/"}, Actor: "admin"})
	if err != nil || !res.Applied {
		t.Fatalf("restore: %+v %v", res, err)
	}
	all, _ := ms.List()
	var ids []string
	for _, m := range all {
		ids = append(ids, m.ID())
	}
	if strings.Join(ids, ",") != "errors_for(1),web" {
		t.Errorf("after the restore: %v", ids)
	}
	if got, err := ms.Expand("`errors_for(app)`"); err != nil || got != "index=app status>=500" {
		t.Errorf("the restored macro: %q %v", got, err)
	}
}
