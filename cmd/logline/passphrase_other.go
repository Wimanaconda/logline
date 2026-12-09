// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import "errors"

// askPassphrase asks nothing off Linux, where Logline runs: the
// passphrase comes from --passphrase-file.
func askPassphrase(prompt string) ([]byte, error) {
	return nil, errors.New("asking for the passphrase needs a Linux terminal; give --passphrase-file")
}
