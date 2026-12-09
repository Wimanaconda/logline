// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"

	"github.com/Wimanaconda/logline/internal/acme"
)

// hostTLSFiles are the certificate and key the host serves, for the
// commands that copy them for Vector: with ACME on (LOGLINE_ACME_DOMAINS)
// the files the engine exported, when they are there; else
// LOGLINE_TLS_CERT and LOGLINE_TLS_KEY.
func hostTLSFiles() (cert, key string) {
	cert, key = os.Getenv("LOGLINE_TLS_CERT"), os.Getenv("LOGLINE_TLS_KEY")
	if os.Getenv("LOGLINE_ACME_DOMAINS") == "" {
		return cert, key
	}
	dir := os.Getenv("LOGLINE_ACME_DIR")
	if dir == "" {
		dir = filepath.Join(defaultDataDir(), "acme")
	}
	c, k := filepath.Join(dir, acme.CertFileName), filepath.Join(dir, acme.KeyFileName)
	if _, err := os.Stat(c); err != nil { // #nosec G703 -- root's own command line, on paths it was given
		return cert, key
	}
	if _, err := os.Stat(k); err != nil { // #nosec G703 -- root's own command line, on paths it was given
		return cert, key
	}
	return c, k
}
