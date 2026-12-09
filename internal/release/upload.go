// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"regexp"
	"time"
)

// An upload is a release the page received, kept by the engine (which
// is not root) in a directory of its own under its data directory until
// `logline upgrade stage --upload ID` stages it as root: release (the
// file as uploaded), upload.json (UploadMeta) and, when one came with
// it, manifest.json. Nothing in it is trusted: the stage opens each file
// with OpenRegular and stages only what the signed manifest's sum
// matches.
const (
	UploadFile         = "release"
	UploadMetaFile     = "upload.json"
	UploadManifestFile = "manifest.json"
)

// UploadMeta is upload.json.
type UploadMeta struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"` // the file's name as the browser sent it
	Size   int64     `json:"size"`
	SHA256 string    `json:"sha256"`
	Kind   string    `json:"kind"` // binary or tarball
	At     time.Time `json:"at"`
	Actor  string    `json:"actor,omitempty"`
	// Manifest says a manifest came with the upload (manifest.json).
	Manifest bool `json:"manifest,omitempty"`
}

var uploadIDRE = regexp.MustCompile(`^\d{8}T\d{6}Z-[0-9a-f]{6}$`)

// ValidUploadID says whether id names an upload as NewUploadID makes
// them: never a path.
func ValidUploadID(id string) bool { return uploadIDRE.MatchString(id) }

// NewUploadID makes an upload's id.
func NewUploadID(now time.Time) string {
	return now.UTC().Format("20060102T150405Z") + "-" + randHex(3)
}
