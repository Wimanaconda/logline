// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"regexp"
	"strconv"
	"strings"
)

// VersionRe is a version as the engine and the agent carry one:
// MAJOR.MINOR.PATCH with an optional pre-release (1.2.0, 1.2.0-dev).
var VersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)

// Older says whether version a comes before b, as semantic versions: a
// pre-release before its release (1.2.0-dev before 1.2.0), pre-releases
// by their dot-separated parts. A version that does not parse is older
// than one that does, so an agent reporting nothing sensible is offered
// the engine's build.
func Older(a, b string) bool {
	if !VersionRe.MatchString(b) {
		return false
	}
	if !VersionRe.MatchString(a) {
		return true
	}
	ac, ap, _ := strings.Cut(a, "-")
	bc, bp, _ := strings.Cut(b, "-")
	an, bn := strings.Split(ac, "."), strings.Split(bc, ".")
	for i := 0; i < 3; i++ {
		x, _ := strconv.Atoi(an[i]) // cannot fail: the pattern has digits
		y, _ := strconv.Atoi(bn[i]) // cannot fail: the pattern has digits
		if x != y {
			return x < y
		}
	}
	switch {
	case ap == bp:
		return false
	case ap == "":
		return false // a release is not older than its pre-release
	case bp == "":
		return true
	}
	aa, bb := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(aa) && i < len(bb); i++ {
		if aa[i] == bb[i] {
			continue
		}
		x, xerr := strconv.Atoi(aa[i])
		y, yerr := strconv.Atoi(bb[i])
		switch {
		case xerr == nil && yerr == nil:
			return x < y
		case xerr == nil:
			return true // numbers before words
		case yerr == nil:
			return false
		}
		return aa[i] < bb[i]
	}
	return len(aa) < len(bb)
}
