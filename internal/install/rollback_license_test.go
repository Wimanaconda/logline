// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/health"
)

// TestRollbackLicenseWarning: a rollback to a release before 1.9.0 on a
// host with no license file warns that the host starts in limited mode;
// it is a warning, never a refusal. With the license file there, or
// back to 1.9.0 or later, the check says nothing.
func TestRollbackLicenseWarning(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	if err := os.MkdirAll(p.OptBin(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.PreviousEngine(), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	record := func(from string) {
		t.Helper()
		rec := UpgradeRecord{At: time.Now().UTC(), FromEngine: from, ToEngine: "1.9.0", PreviousBinary: p.PreviousEngine(), Outcome: "ok"}
		b, _ := json.Marshal(rec) // cannot fail: plain fields
		if err := os.MkdirAll(filepath.Dir(p.UpgradeRecord()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.UpgradeRecord(), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	licenseLine := func() *health.Check {
		t.Helper()
		rep, _ := RollbackCheck(context.Background(), UpgradeOptions{Root: root})
		for i := range rep {
			if rep[i].Name == "license" {
				return &rep[i]
			}
		}
		return nil
	}

	record("1.8.0")
	c := licenseLine()
	if c == nil || c.Status != health.Warn || !strings.Contains(c.Message, "1.8.0 needs a license") || !strings.Contains(c.Message, "limited mode") ||
		!strings.Contains(c.Message, "search, alerts and dashboards") || !strings.Contains(c.Fix, "stay on 1.9.0") {
		t.Fatalf("the warning: %+v", c)
	}

	// The host kept its license file: nothing to say.
	if err := os.MkdirAll(filepath.Dir(p.License()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.License(), []byte("-----BEGIN LOGLINE LICENSE-----\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if c := licenseLine(); c != nil {
		t.Fatalf("with a license file: %+v", c)
	}
	if err := os.Remove(p.License()); err != nil {
		t.Fatal(err)
	}

	// Back to an open-source release, or a version that is not a
	// release: nothing to say.
	for _, from := range []string{"1.9.0", "1.9.1", "2.0.0", "1.9.0-dev", ""} {
		record(from)
		if c := licenseLine(); c != nil {
			t.Errorf("back to %q: %+v", from, c)
		}
	}
}
