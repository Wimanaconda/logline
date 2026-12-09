// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// A rollback puts back the ClickHouse and Vector of the version it goes
// back to, from the download cache or downloaded again (#415, F-SC-4).
// This binary pins the sums of its own versions only; the kept binary,
// the one the rollback puts back, pins the sums of its versions, and
// says them with `install --artifacts` (every release since 1.0 does).
// Each download is checked against them, so a tarball that is not the
// project's release is refused, as on the way forward.

// keptArtifacts runs the kept binary's `install --artifacts`; a variable
// for tests, whose kept binaries are not programs.
var keptArtifacts = func(ctx context.Context, bin string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "install", "--artifacts").Output() // #nosec G204 -- the engine binary the upgrade kept, root's, with fixed arguments
	return string(out), err
}

var (
	artifactName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.(tgz|tar\.gz)$`)
	artifactSum  = regexp.MustCompile(`^(sha256|sha512) ([0-9a-fA-F]{64}|[0-9a-fA-F]{128})$`)
)

// parseArtifactList reads `install --artifacts`: for each architecture a
// "# arch" line, then each file's name, its URL and its sum ("sha512
// <hex>" or "sha256 <hex>"), indented. It answers the sums by file name
// as an Artifact with SHA256 or SHA512 set.
func parseArtifactList(out string) map[string]Artifact {
	sums := map[string]Artifact{}
	name := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case artifactName.MatchString(line):
			name = line
		case name != "" && artifactSum.MatchString(line):
			kind, sum, _ := strings.Cut(line, " ")
			a := sums[name]
			switch {
			case kind == "sha512" && len(sum) == 128:
				a.SHA512 = strings.ToLower(sum)
			case kind == "sha256" && len(sum) == 64:
				a.SHA256 = strings.ToLower(sum)
			default:
				continue
			}
			sums[name] = a
		}
	}
	return sums
}

// keptSums are the sums the kept binary pins, by file name; none when it
// does not run or says none (a rehearsal's stand-in).
func keptSums(ctx context.Context, bin string) map[string]Artifact {
	if bin == "" || !exists(bin) {
		return nil
	}
	out, err := keptArtifacts(ctx, bin)
	if err != nil {
		return nil
	}
	return parseArtifactList(out)
}

// withKeptSum gives an artifact the sum the kept binary pins for its file
// name, and says whether it found one.
func withKeptSum(a Artifact, sums map[string]Artifact) (Artifact, bool) {
	s, ok := sums[a.Name]
	if !ok || (s.SHA256 == "" && s.SHA512 == "") {
		return a, false
	}
	a.SHA256, a.SHA512 = s.SHA256, s.SHA512
	return a, true
}
