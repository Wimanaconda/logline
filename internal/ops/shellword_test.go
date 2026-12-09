// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ops

import "testing"

func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{
		"backup":                  "backup",
		"--type=path":             "--type=path",
		"--path=/mnt/lab backups": "--path='/mnt/lab backups'",
		"--path=/srv/bob's share": `--path='/srv/bob'\''s share'`,
		"/mnt/50% off":            "'/mnt/50% off'",
		"--note=$(id)":            "--note='$(id)'",
		"":                        "",
	} {
		if got := shellWord(in); got != want {
			t.Errorf("shellWord(%q) = %q, want %q", in, got, want)
		}
	}
}
