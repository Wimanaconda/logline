// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package calls holds what cmd/mkreach recorded when the release was
// built: for the engine and each agent build, the functions outside
// Logline's module its code can call, from a call graph of the source
// (#349). A build with -tags reach embeds the records; any other build
// has none, and the vulnerability check reads the binaries' function
// tables alone, as before.
package calls

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

// embedded is the records' directory; nil in a build without them.
var embedded fs.FS

// ErrNotRecorded: this build carries no call graph records.
var ErrNotRecorded = errors.New("this build carries no call graph (built without -tags reach)")

// FileName is the record's file for a user ("engine", "agent linux/amd64").
func FileName(user string) string {
	return strings.NewReplacer(" ", "-", "/", "-").Replace(user) + ".txt.gz"
}

// Header is a record's first line: the format, the version it was made
// for and the user.
func Header(version, user string) string {
	return "# logline-reach v1 " + version + " " + user
}

// Recorded says whether this build carries call graph records.
func Recorded() bool { return embedded != nil }

// Read is the set of functions user can call, as recorded for version:
// ErrNotRecorded in a build without records, an error when the record is
// missing or was made for another version (a build whose step was run
// with another --version than the binary's).
func Read(user, version string) (map[string]bool, error) {
	if embedded == nil {
		return nil, ErrNotRecorded
	}
	f, err := embedded.Open(FileName(user))
	if err != nil {
		return nil, fmt.Errorf("no call graph recorded for %s: %w", user, err)
	}
	defer f.Close()
	return parse(f, user, version)
}

func parse(r io.Reader, user, version string) (map[string]bool, error) {
	// The call graph embedded in this binary at build time.
	// nosemgrep: logline-unbounded-decompression
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("the call graph of %s does not read: %w", user, err)
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	if !sc.Scan() {
		return nil, fmt.Errorf("the call graph of %s is empty", user)
	}
	if got := sc.Text(); got != Header(version, user) {
		return nil, fmt.Errorf("the call graph of %s was recorded for another build (%q, this is %s)", user, strings.TrimPrefix(got, "# logline-reach v1 "), version)
	}
	out := map[string]bool{}
	for sc.Scan() {
		if line := sc.Text(); line != "" {
			out[line] = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the call graph of %s names no function", user)
	}
	return out, nil
}
