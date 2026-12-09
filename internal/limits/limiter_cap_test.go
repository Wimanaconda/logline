// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package limits

import (
	"errors"
	"testing"
)

// TestLimiterRoleCap: a search's own Cap, from its account's role,
// replaces the user or admin cap for that account.
func TestLimiterRoleCap(t *testing.T) {
	l := NewLimiter(caps(10, 1, 2))
	withCap := func(id, user string, admin bool, cap int) Search {
		s := search(id, user, admin)
		s.Cap = cap
		return s
	}
	// alice's role allows three at once though users get one.
	for i := 1; i <= 3; i++ {
		if _, err := l.TryAcquire(withCap("a"+string(rune('0'+i)), "alice", false, 3), nil); err != nil {
			t.Fatalf("alice %d: %v", i, err)
		}
	}
	var busy *BusyError
	if _, err := l.TryAcquire(withCap("a4", "alice", false, 3), nil); !errors.As(err, &busy) || busy.Scope != "user" || busy.Cap != 3 || busy.Running != 3 {
		t.Fatalf("alice's fourth: %v", err)
	}
	// An admin whose role caps them at one gets one, not PerAdmin.
	if _, err := l.TryAcquire(withCap("r1", "root", true, 1), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.TryAcquire(withCap("r2", "root", true, 1), nil); !errors.As(err, &busy) || busy.Cap != 1 {
		t.Fatalf("admin capped by role: %v", err)
	}
	// Without a role cap the usual caps hold.
	if _, err := l.TryAcquire(search("b1", "bob", false), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.TryAcquire(search("b2", "bob", false), nil); !errors.As(err, &busy) || busy.Cap != 1 {
		t.Fatalf("bob under the user cap: %v", err)
	}
}
