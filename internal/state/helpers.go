// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// ReadJSON decodes a document into v. A document that is not there, or
// is empty, leaves v as it is and returns Absent: the stores treat both
// as "nothing saved yet", as they did with files.
func ReadJSON(s Store, name string, v any) (string, error) {
	data, version, err := s.Read(name)
	if errors.Is(err, ErrNotFound) {
		return Absent, nil
	}
	if err != nil {
		return "", err
	}
	if len(data) == 0 {
		return version, nil
	}
	if err := json.Unmarshal(data, v); err != nil {
		return "", fmt.Errorf("%s is not valid JSON: %w", name, err)
	}
	return version, nil
}

// Get is ReadJSON for a caller that does not need the version.
func Get(s Store, name string, v any) error {
	_, err := ReadJSON(s, name, v)
	return err
}

// Put is WriteJSON with Any: the document is replaced whatever its
// version, as the stores that read a whole collection per call and
// write it back under their own lock do.
func Put(s Store, name string, v any) error {
	_, err := WriteJSON(s, name, v, Any)
	return err
}

// WriteJSON stores v as indented JSON with a final newline, the bytes
// the stores wrote as files, so a document migrated between backends is
// the file it was.
func WriteJSON(s Store, name string, v any, expect string) (string, error) {
	data, err := Marshal(v)
	if err != nil {
		return "", err
	}
	return s.Write(name, data, expect)
}

// Marshal is the stores' JSON: indented by two spaces, a newline at the
// end.
func Marshal(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// updateTries is how many times Update retries a write another writer
// got in front of.
const updateTries = 5

// Update is a read-modify-write of one document: fn gets the current
// bytes (nil when there is no document) and returns the new ones, or
// nil to remove it; the write carries the version read, and when
// another engine wrote in between, fn runs again on the fresh bytes.
// Returning the bytes it was given writes nothing.
func Update(s Store, name string, fn func(data []byte) ([]byte, error)) error {
	var err error
	for try := 0; try < updateTries; try++ {
		data, version, rerr := s.Read(name)
		if errors.Is(rerr, ErrNotFound) {
			data, version = nil, Absent
		} else if rerr != nil {
			return rerr
		}
		out, ferr := fn(data)
		if ferr != nil {
			return ferr
		}
		if out == nil {
			if version == Absent {
				return nil
			}
			return s.Remove(name)
		}
		if version != Absent && bytes.Equal(out, data) {
			return nil // the same bytes: nothing to write
		}
		_, err = s.Write(name, out, version)
		if !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return err
}

// UpdateJSON is Update for a JSON document: v is decoded from the
// current bytes (left as it is when there is no document), fn changes
// it, and it is written back as Marshal lays it out. fn returning
// ErrUnchanged writes nothing.
func UpdateJSON(s Store, name string, v any, fn func() error) error {
	return Update(s, name, func(data []byte) ([]byte, error) {
		if len(data) > 0 {
			if err := json.Unmarshal(data, v); err != nil {
				return nil, fmt.Errorf("%s is not valid JSON: %w", name, err)
			}
		}
		if err := fn(); err != nil {
			if errors.Is(err, ErrUnchanged) {
				return data, nil
			}
			return nil, err
		}
		return Marshal(v)
	})
}

// ErrUnchanged is what an UpdateJSON fn returns to leave the document as
// it is.
var ErrUnchanged = errors.New("unchanged")

// Migrate copies every document from src to dst, byte for byte,
// replacing what dst has under the same names, and returns how many.
// What dst holds under other names stays.
func Migrate(src, dst Store) (int, error) {
	names, err := src.List("")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, name := range names {
		data, _, err := src.Read(name)
		if errors.Is(err, ErrNotFound) {
			continue // gone between the listing and the read
		}
		if err != nil {
			return n, fmt.Errorf("%s: %w", name, err)
		}
		if _, err := dst.Write(name, data, Any); err != nil {
			return n, fmt.Errorf("%s: %w", name, err)
		}
		n++
	}
	return n, nil
}

// Sync makes dst an exact copy of src: every document of src written
// to dst byte for byte, and every document dst holds under a name src
// does not have removed. It returns the names written and removed.
func Sync(src, dst Store) (written, removed []string, err error) {
	names, err := src.List("")
	if err != nil {
		return nil, nil, err
	}
	have, err := dst.List("")
	if err != nil {
		return nil, nil, err
	}
	wanted := map[string]bool{}
	for _, name := range names {
		wanted[name] = true
		data, _, err := src.Read(name)
		if errors.Is(err, ErrNotFound) {
			continue // gone between the listing and the read
		}
		if err != nil {
			return written, removed, fmt.Errorf("%s: %w", name, err)
		}
		if _, err := dst.Write(name, data, Any); err != nil {
			return written, removed, fmt.Errorf("%s: %w", name, err)
		}
		written = append(written, name)
	}
	for _, name := range have {
		if wanted[name] {
			continue
		}
		if err := dst.Remove(name); err != nil {
			return written, removed, fmt.Errorf("%s: %w", name, err)
		}
		removed = append(removed, name)
	}
	return written, removed, nil
}

// Differences compares the documents of a and b and names those that
// differ or exist on one side only, sorted; none means the two hold the
// same documents byte for byte.
func Differences(a, b Store) ([]string, error) {
	an, err := a.List("")
	if err != nil {
		return nil, err
	}
	bn, err := b.List("")
	if err != nil {
		return nil, err
	}
	inB := map[string]bool{}
	for _, n := range bn {
		inB[n] = true
	}
	var diff []string
	for _, n := range an {
		if !inB[n] {
			diff = append(diff, n+" (missing on the second)")
			continue
		}
		delete(inB, n)
		x, _, err := a.Read(n)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		y, _, err := b.Read(n)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if string(x) != string(y) {
			diff = append(diff, n+" (differs)")
		}
	}
	for n := range inB {
		diff = append(diff, n+" (missing on the first)")
	}
	return diff, nil
}
