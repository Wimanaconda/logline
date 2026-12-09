// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"context"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/state"
)

// TestRestoreExtractions: a field extraction is
// field-extractions/<id>.json without who changed it last, its changes
// are configuration events, and a restore of field-extractions/ puts
// back the one deleted and drops the one added since.
func TestRestoreExtractions(t *testing.T) {
	needGit(t)
	ctx := context.Background()
	dir := t.TempDir()
	st, err := state.OpenFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	xs := extract.Open(st)
	sudo, err := xs.Create(extract.Extraction{Name: "sudo", Sourcetype: "linux_secure", Method: extract.MethodHighlight, Regex: `sudo: +(?<sudo_user>[\w.-]+) :`, Fields: []extract.Field{{Name: "sudo_user", CIM: "user"}}}, "pat")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := xs.Create(extract.Extraction{Name: "kv", Sourcetype: "app", Method: extract.MethodKV, Fields: []extract.Field{{Name: "user", Key: "user"}}}, "pat"); err != nil {
		t.Fatal(err)
	}
	r := open(t, dir)
	tree, err := Export(filesOf(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	one := string(tree["field-extractions/sudo.json"])
	if !strings.Contains(one, `"cim": "user"`) || !strings.Contains(one, `"created_by": "pat"`) || strings.Contains(one, "updated_at") {
		t.Errorf("field-extractions/sudo.json = %s", one)
	}
	if !IsConfigEvent("extraction.create") || !IsConfigEvent("extraction.disable") {
		t.Error("extraction events are not configuration events")
	}
	if err := r.CommitNow(ctx, Change{Event: "extraction.create", Target: "kv", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	first, _ := r.Log(ctx, 1, "")
	if _, err := xs.Delete(sudo.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := xs.Create(extract.Extraction{Name: "later", Sourcetype: "app", Regex: `x=(?<x>\d+)`}, "pat"); err != nil {
		t.Fatal(err)
	}
	if err := r.CommitNow(ctx, Change{Event: "extraction.delete", Target: "sudo", Actor: "pat", Via: "session"}); err != nil {
		t.Fatal(err)
	}
	res, err := r.Restore(ctx, Stores{Extractions: xs}, RestoreOptions{Ref: first[0].SHA, Paths: []string{"field-extractions/"}, Actor: "admin"})
	if err != nil || !res.Applied {
		t.Fatalf("restore: %+v %v", res, err)
	}
	all, _ := xs.List()
	var ids []string
	for _, x := range all {
		ids = append(ids, x.ID)
	}
	if strings.Join(ids, ",") != "kv,sudo" {
		t.Errorf("after the restore: %v", ids)
	}
	back, _ := xs.Get("sudo")
	if back.Fields[0].CIM != "user" || back.CreatedBy != "pat" || back.UpdatedBy != "admin" {
		t.Errorf("restored %+v", back)
	}
}
