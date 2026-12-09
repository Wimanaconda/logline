// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"strings"
	"testing"
)

// The checker finds what it is meant to find, and passes what the
// compiler writes.
func TestCheckShape(t *testing.T) {
	web := ShapeOptions{Indexes: []string{"web"}, Marker: "zqx"}
	read := "SELECT *\nFROM `logline`.`events`\nWHERE `_time` >= 1\n  AND (`index` = 'web')\n  AND (x = 'zqx\\') OR (\\'zqx')"
	good := []string{
		read,
		"SELECT count() FROM (\n" + read + "\n) AS t1 WHERE or(a, b) GROUP BY x",
		"SELECT * FROM cluster('c', view(" + read + "\nGROUP BY x ORDER BY y))",
		"SELECT 'FROM `logline`.`events`' AS s",
		"SELECT \"x\"\"y\", `a\\`b`",
	}
	for _, s := range good {
		if err := CheckShape(s, web); err != nil {
			t.Errorf("%s:\n%v", s, err)
		}
	}
	bad := map[string]string{
		"SELECT 1 -- x":                    "comment",
		"SELECT 1 /* x */":                 "comment",
		"SELECT 1 # x":                     "comment",
		"SELECT 1; DROP":                   "second statement",
		"SELECT 'a":                        "never closed",
		"SELECT (1":                        "left open",
		"SELECT 1)":                        "closed before",
		"SELECT $$x$$":                     "$ outside",
		"SELECT 1\x00":                     "NUL",
		"SELECT * FROM `logline`.`events`": "without WHERE",
		"SELECT * FROM `logline`.`events` WHERE (`index` = 'web') OR 1":                    "OR at its top level",
		"SELECT * FROM `logline`.`events` WHERE (`index` = 'web') or 1":                    "OR at its top level",
		"SELECT * FROM `logline`.`events` WHERE `_time` > 1":                               "lacks the index condition",
		"SELECT * FROM `logline`.`events` WHERE x AND ((`index` = 'web') OR 1)":            "lacks the index condition",
		"SELECT * FROM merge(`logline`.`events`) WHERE (`index` = 'web')":                  "other than FROM",
		"SELECT ZQX FROM `logline`.`events` WHERE (`index` = 'web')":                       "outside quotes",
		"SELECT * FROM (SELECT * FROM `logline`.`events` WHERE 1) WHERE (`index` = 'web')": "lacks the index condition",
	}
	for s, want := range bad {
		err := CheckShape(s, web)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", s, err, want)
		}
	}
	// No index list: the index condition is not looked for.
	if err := CheckShape("SELECT * FROM `logline`.`events` WHERE 1", ShapeOptions{}); err != nil {
		t.Errorf("no index list: %v", err)
	}
}
