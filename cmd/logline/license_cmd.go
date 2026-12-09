// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Wimanaconda/logline"
	"github.com/Wimanaconda/logline/internal/install"
)

// licenseCmd is `logline license`, kept so the scripts written for 1.8
// and older keep working: Logline is open source under the Apache
// License 2.0 since 1.9.0 and needs no license, lease, check-in or
// agreement. Every subcommand (show, install, check-in, beacon, lease
// install, agreement, fingerprint, keygen, sign, sign-lease) prints one
// line saying so on stderr, changes nothing and exits 0. Two keep an
// output a script may read: `license agreement` prints the license text
// on stdout first, and `license show --json` prints the license status
// the API answers. It goes away in 2.0.
func licenseCmd(args []string) error {
	return licenseShim(args, os.Stdout, os.Stderr)
}

// licenseShowJSON is what `logline license show --json` prints.
var licenseShowJSON = map[string]any{"mode": "licensed", "required": false, "license": "Apache-2.0"}

func licenseShim(args []string, stdout, stderr io.Writer) error {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	// Every flag the subcommands took is accepted and ignored; only
	// --json is read.
	fs := flag.NewFlagSet("license "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "show: print the status as JSON")
	for _, name := range []string{"root", "data", "file", "server", "key", "out", "licensee", "contact", "id", "expires", "license", "note", "features", "days", "grace", "lease-days", "hosts", "gb-per-day"} {
		fs.String(name, "", "ignored since 1.9.0")
	}
	for _, name := range []string{"show", "accept"} {
		fs.Bool(name, false, "ignored since 1.9.0")
	}
	if len(args) > 1 {
		_, _ = parseMixed(fs, args[1:]) // best effort: an unknown flag changes nothing either
	}
	switch {
	case sub == "agreement":
		fmt.Fprint(stdout, logline.License)
	case sub == "show" && *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(licenseShowJSON); err != nil {
			return err
		}
	}
	fmt.Fprintln(stderr, install.NoLicenseNote)
	return nil
}
