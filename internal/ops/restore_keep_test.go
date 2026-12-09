// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ops

import "testing"

// TestRestoreThroughTheHelperKeepsTheSystemConfig: whatever the fields,
// the restore and its dry run through the helper pass
// --keep-system-config, so the helper never puts an archive's
// /etc/logline back (F-417-6, D417-25).
func TestRestoreThroughTheHelperKeepsTheSystemConfig(t *testing.T) {
	name := "logline-20261116T030000Z"
	for _, op := range []string{"restore-check", "restore"} {
		for _, p := range []Params{{}, {"from_remote": "true"}, {"files_only": "true"}, {"from_remote": "true", "files_only": "true"}} {
			p["name"], p["confirm"] = name, name
			o, ok := Lookup(op)
			if !ok {
				t.Fatalf("no step %s", op)
			}
			pl, err := o.build(p)
			if err != nil {
				t.Fatalf("%s %v: %v", op, p, err)
			}
			if len(pl.Args) < 2 || pl.Args[0] != "restore" || pl.Args[1] != "--keep-system-config" {
				t.Errorf("%s %v: %v", op, p, pl.Args)
			}
		}
	}
}
