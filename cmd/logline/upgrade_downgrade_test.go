// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/release"
)

// A downgrade runs only from a shell with --force; the page and the
// operations jobs (LOGLINE_ACTOR) are refused it whatever force says, and
// told what to run instead. A release the host must reach through an
// earlier one is refused everywhere.
func TestTakeRelease(t *testing.T) {
	old := version
	version = "1.7.0"
	t.Cleanup(func() { version = old })

	older := release.Manifest{Version: "1.6.0", Signed: time.Now()}
	newer := release.Manifest{Version: "1.8.0", MinVersion: "1.7.0", Signed: time.Now()}
	far := release.Manifest{Version: "1.9.0", MinVersion: "1.8.0", Signed: time.Now()}

	t.Setenv("LOGLINE_ACTOR", "") // restored after the test
	os.Unsetenv("LOGLINE_ACTOR")  // best effort: a shell sets none
	if err := takeRelease(older, false, false); err == nil || !strings.Contains(err.Error(), "a downgrade needs --force, from a shell on the host as root: sudo logline upgrade --staged 1.6.0 --force") {
		t.Errorf("shell, no force: %v", err)
	}
	if err := takeRelease(older, true, false); err != nil {
		t.Errorf("shell, --force: %v", err)
	}
	if err := takeRelease(older, false, true); err != nil {
		t.Errorf("shell, staging: %v", err)
	}
	if err := takeRelease(newer, false, false); err != nil {
		t.Errorf("an upgrade: %v", err)
	}

	t.Setenv("LOGLINE_ACTOR", "admin")
	for _, c := range []struct {
		force, staging bool
	}{{false, false}, {true, false}, {false, true}, {true, true}} {
		err := takeRelease(older, c.force, c.staging)
		var down *release.DowngradeError
		if !errors.As(err, &down) || !strings.Contains(err.Error(), "not run from the page or an operations job. From a shell on the host, as root: sudo logline upgrade --staged 1.6.0 --force") {
			t.Errorf("the page, force %v, staging %v: %v", c.force, c.staging, err)
		}
	}
	if err := takeRelease(newer, true, false); err != nil {
		t.Errorf("the page, an upgrade: %v", err)
	}
	for _, actor := range []string{"", "admin"} {
		t.Setenv("LOGLINE_ACTOR", actor)
		var minV *release.MinVersionError
		if err := takeRelease(far, true, false); !errors.As(err, &minV) || !strings.Contains(err.Error(), "upgrade to 1.8.0 first") {
			t.Errorf("actor %q, past the minimum: %v", actor, err)
		}
	}
}
