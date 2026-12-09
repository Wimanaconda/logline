// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestLowerPriority: every thread is at nice 10 after, including threads
// started later, not only the one that called it.
func TestLowerPriority(t *testing.T) {
	if err := LowerPriority(); err != nil {
		t.Fatal(err)
	}
	// Make the runtime start more threads.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(20 * time.Millisecond)
		}()
	}
	wg.Wait()
	ents, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Skip(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile("/proc/self/task/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// The fields after the command's closing parenthesis; nice is
		// the 19th field of the line, the 17th after it.
		s := string(b)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+2:])
		if nice, _ := strconv.Atoi(f[16]); nice != 10 {
			t.Errorf("thread %s at nice %d", e.Name(), nice)
		}
	}
}
