// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build agents

package agentbuilds

import (
	"embed"
	"io/fs"
)

// dist is filled by `go run ./cmd/mkagents` before a release build with
// -tags agents.
//
//go:embed dist
var dist embed.FS

func init() {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // cannot happen: dist is embedded above
	}
	embedded = sub
}
