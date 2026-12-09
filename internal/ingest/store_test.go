// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"fmt"
	"sync"
	"testing"
)

// Writes arriving together each read the file, change it and write it
// back; none of them may lose another's change.
func TestStoreConcurrentSaves(t *testing.T) {
	s, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- s.SaveSourcetype(Sourcetype{Name: fmt.Sprintf("st%02d", i), Decoder: "json"})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	sts, err := s.Sourcetypes()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, st := range sts {
		if !st.Builtin {
			have[st.Name] = true
		}
	}
	if len(have) != n {
		t.Errorf("%d of %d sourcetypes survived: %v", len(have), n, have)
	}
}
