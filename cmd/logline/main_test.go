// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"strings"
	"testing"
)

// --verbose (or -v) is taken out of the arguments wherever it stands, so
// no command's flag set sees it.
func TestGlobalFlags(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		rest string
		v    bool
	}{
		{nil, "", false},
		{[]string{"doctor"}, "doctor", false},
		{[]string{"-v", "doctor"}, "doctor", true},
		{[]string{"doctor", "--verbose", "--json"}, "doctor --json", true},
		{[]string{"storage", "add-disk", "/mnt/b", "-v"}, "storage add-disk /mnt/b", true},
		{[]string{"spl", "run", "--limit", "5", "index=main"}, "spl run --limit 5 index=main", false},
	} {
		rest, v := globalFlags(tc.in)
		if got := strings.Join(rest, " "); got != tc.rest || v != tc.v {
			t.Errorf("globalFlags(%q) = %q, %v; want %q, %v", tc.in, got, v, tc.rest, tc.v)
		}
	}
}

// A usage mistake is an error main exits 2 for; a missing or unknown
// subcommand is one. -h is flag.ErrHelp (the flag package has printed
// the flags), which main exits 0 for without an error line.
func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"nonsense"}, {"spl"}, {"spl", "frobnicate"}, {"dev"}, {"storage"}, {"storage", "shrink"}, {"users"}, {"roles", "bogus"}, {"bench"}, {"service"}, {"service", "dance"}} {
		err := run(args)
		var usage usageError
		if !errors.As(err, &usage) {
			t.Errorf("run(%q) = %v; want a usage error", args, err)
		} else if !strings.Contains(err.Error(), args[0]) {
			t.Errorf("run(%q) = %v; the message does not name the command", args, err)
		}
	}
	if err := run([]string{"doctor", "-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("doctor -h = %v; want flag.ErrHelp", err)
	}
	if err := run([]string{"version"}); err != nil {
		t.Errorf("version: %v", err)
	}
}
