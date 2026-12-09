// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package calls

import (
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
)

func record(t *testing.T, header string, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(strings.Join(append([]string{header}, names...), "\n") + "\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestRead: a record is read for its user and version; another
// version's record, a missing one and a build without records are each
// an error, the last ErrNotRecorded.
func TestRead(t *testing.T) {
	saved := embedded
	defer func() { embedded = saved }()

	embedded = nil
	if _, err := Read("engine", "1.4.0"); !errors.Is(err, ErrNotRecorded) || Recorded() {
		t.Fatalf("no records: %v", err)
	}
	embedded = fstest.MapFS{
		FileName("engine"):            {Data: record(t, Header("1.4.0", "engine"), "net/http.Get", "net/http.Server.Serve")},
		FileName("agent linux/amd64"): {Data: record(t, Header("1.3.9", "agent linux/amd64"), "os.Open")},
	}
	set, err := Read("engine", "1.4.0")
	if err != nil || len(set) != 2 || !set["net/http.Server.Serve"] {
		t.Fatalf("the engine's: %v %v", set, err)
	}
	if _, err := Read("agent linux/amd64", "1.4.0"); err == nil || !strings.Contains(err.Error(), "another build") {
		t.Errorf("another version's record: %v", err)
	}
	if _, err := Read("agent windows/amd64", "1.4.0"); err == nil {
		t.Error("a missing record read")
	}
	if FileName("agent linux/amd64") != "agent-linux-amd64.txt.gz" {
		t.Errorf("file name %q", FileName("agent linux/amd64"))
	}
}
