// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// ReadJSON decodes a JSON file into v. A file that does not exist, or is
// empty, leaves v as it is: the stores treat both as "nothing saved yet".
func ReadJSON(path string, v any) error {
	data, err := os.ReadFile(path) // #nosec G304 -- the stores' own files under the engine's data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s is not valid JSON: %w", path, err)
	}
	return nil
}

// ReadJSONInside is ReadJSON of name, relative to dir, read as
// ReadInside reads it: inside an os.Root of dir, a regular file of at
// most max bytes. For a status file root reads where another account
// writes (doctor, F-417-8).
func ReadJSONInside(dir, name string, v any, max int64) error {
	data, err := ReadInside(dir, name, max)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s is not valid JSON: %w", name, err)
	}
	return nil
}

// WriteJSON writes v as indented JSON, atomically (see WriteAtomic).
func WriteJSON(path string, v any, mode os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path, append(data, '\n'), mode)
}
