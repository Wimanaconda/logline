// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package state is where the engine keeps its tenant state: the inputs,
// sourcetypes, users, roles, sessions, tokens, dashboards, saved
// searches, lookups, search history and policies that today live as
// JSON files under the data directory. Each file is a document named by
// its path there ("users.json", "history/alice.json",
// "lookups/hosts.csv") with a version, and the stores read and write
// documents instead of files. Two backends hold them: Files, the data
// directory as it is, the default on one host; and ClickHouse, a table
// in a `logline_meta` database that every engine of a tenant can reach,
// so a second engine serves the same state. Migrate copies one to the
// other, byte for byte.
package state

import (
	"errors"
	"fmt"
	"strings"
)

// Store holds documents by name.
type Store interface {
	// Read returns a document and its version; ErrNotFound when there is
	// none.
	Read(name string) ([]byte, string, error)
	// Stat returns a document's version without its bytes, "" when there
	// is none. It is cheap: a stat, or an answer from what the ClickHouse
	// backend's poll last saw.
	Stat(name string) (string, error)
	// Write stores data as a new version of the document and returns
	// that version. expect is the version the caller read, or Absent
	// for a document that must not exist yet; a different current
	// version is ErrConflict and nothing is written. Any skips the check.
	Write(name string, data []byte, expect string) (string, error)
	// Remove deletes a document; none is fine.
	Remove(name string) error
	// List names every document under a prefix ("" for all, "history/"
	// for a directory), sorted.
	List(prefix string) ([]string, error)
	// Close releases what the backend holds (the poll, for ClickHouse).
	Close() error
}

const (
	// Absent is the version of a document that does not exist, for a
	// Write that must create.
	Absent = ""
	// Any is an expect that skips the version check: the write wins.
	Any = "*"
)

var (
	// ErrNotFound is a document that is not there.
	ErrNotFound = errors.New("no such document")
	// ErrConflict is a write whose expected version is not the current
	// one: something else wrote the document since it was read.
	ErrConflict = errors.New("the document changed since it was read")
)

// Backends.
const (
	BackendFiles      = "files"
	BackendClickHouse = "clickhouse"
)

// ValidName says a name is one the backends accept: slash-separated
// segments of letters, digits and ._@- with no empty segment and none
// starting with a dot, so it is a safe relative path and a safe SQL
// literal.
func ValidName(name string) error {
	if name == "" || len(name) > 512 {
		return fmt.Errorf("document name %q: empty or too long", name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg[0] == '.' {
			// Dotfiles are the temporary files of an atomic write, and .
			// and .. are not names.
			return fmt.Errorf("document name %q: a segment is empty or starts with a dot", name)
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '@' || c == '-') {
				return fmt.Errorf("document name %q: %q is not a letter, digit, dot, underscore, at sign or dash", name, c)
			}
		}
	}
	return nil
}
