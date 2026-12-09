// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package vuln is the platform's own vulnerability management
// (docs/VULNERABILITIES.md): the software bill of materials of what
// Logline runs (the engine's Go modules from its build information, the
// vendored UI libraries, the agents, ClickHouse and Vector as the host
// runs them, and the distribution packages Logline depends on), a check
// of those components against OSV.dev's advisories on a schedule and on
// demand, or against an advisory file an administrator uploads on a
// host that cannot reach it, and the decisions on each finding: patch,
// accept the risk until a date, or record a mitigation. It is about
// Logline itself, not the hosts whose logs it reads.
package vuln

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Parts of the platform a component belongs to.
const (
	PartEngine     = "engine"
	PartUI         = "ui"
	PartAgent      = "agent"
	PartClickHouse = "clickhouse"
	PartVector     = "vector"
	PartOS         = "os"
)

// Parts lists them in the order the page shows them.
var Parts = []string{PartEngine, PartUI, PartAgent, PartClickHouse, PartVector, PartOS}

// Severities, highest first. Unknown is an advisory that rates nothing.
var Severities = []string{"critical", "high", "medium", "low", "unknown"}

// SeverityRank is a severity's place, highest 0; unknown is last.
func SeverityRank(s string) int {
	if i := slices.Index(Severities, s); i >= 0 {
		return i
	}
	return len(Severities) - 1
}

// AtLeast says whether severity s is min or higher ("" min is never).
func AtLeast(s, min string) bool {
	if min == "" || min == "none" {
		return false
	}
	return SeverityRank(s) <= SeverityRank(min) && s != "unknown"
}

// Statuses of a finding, as the page filters them.
const (
	StatusOpen      = "open"      // nothing decided
	StatusAccepted  = "accepted"  // risk accepted until its expiry
	StatusMitigated = "mitigated" // a compensating control recorded
	StatusRecheck   = "recheck"   // a mitigation whose re-check date passed
	StatusFixed     = "fixed"     // no longer found
)

// Limits.
const (
	MaxReason     = 4000
	MaxHistory    = 100
	MaxImport     = 512 << 20
	MaxAcceptDays = 366
	resolvedKeep  = 180 * 24 * time.Hour
	maxDetails    = 3000
)

// Errors.
var (
	ErrBusy     = errors.New("a check is running; wait for it to finish")
	ErrNotFound = errors.New("no such finding")
)

// ValidationError is a request the store refuses, in words for the page.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// ---- versions ---------------------------------------------------------------------

// isDistro says whether an OSV ecosystem versions packages as dpkg does.
func isDistro(eco string) bool {
	return strings.HasPrefix(eco, "Ubuntu") || strings.HasPrefix(eco, "Debian")
}

// Compare orders two versions of an ecosystem: dpkg's rules for
// Ubuntu and Debian, semantic versions (with any number of numeric
// parts, so ClickHouse's four work) for the rest. It answers -1, 0, 1.
func Compare(eco, a, b string) int {
	if isDistro(eco) {
		return compareDpkg(a, b)
	}
	return compareSemver(a, b)
}

func compareSemver(a, b string) int {
	a, b = strings.TrimPrefix(strings.TrimPrefix(a, "go"), "v"), strings.TrimPrefix(strings.TrimPrefix(b, "go"), "v")
	a, _, _ = strings.Cut(a, "+")
	b, _, _ = strings.Cut(b, "+")
	ac, ap, _ := strings.Cut(a, "-")
	bc, bp, _ := strings.Cut(b, "-")
	as, bs := strings.Split(ac, "."), strings.Split(bc, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		x, y := "0", "0"
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		if c := compareIdent(x, y); c != 0 {
			return c
		}
	}
	switch {
	case ap == "" && bp == "":
		return 0
	case ap == "":
		return 1 // a release is after its pre-releases
	case bp == "":
		return -1
	}
	ai, bi := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(ai) && i < len(bi); i++ {
		if c := compareIdent(ai[i], bi[i]); c != 0 {
			return c
		}
	}
	return cmpInt(len(ai), len(bi))
}

// compareIdent compares numbers as numbers, a number before a word,
// and words as text.
func compareIdent(x, y string) int {
	xn, xerr := strconv.ParseUint(x, 10, 64)
	yn, yerr := strconv.ParseUint(y, 10, 64)
	switch {
	case xerr == nil && yerr == nil:
		return cmpInt(int(min(xn, math.MaxInt32)), int(min(yn, math.MaxInt32)))
	case xerr == nil:
		return -1
	case yerr == nil:
		return 1
	}
	return strings.Compare(x, y)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// compareDpkg is dpkg's version order: epoch, then the upstream
// version and the revision, each compared part by part with ~ before
// everything, even the end.
func compareDpkg(a, b string) int {
	ae, au, ar := splitDpkg(a)
	be, bu, br := splitDpkg(b)
	if c := cmpInt(ae, be); c != 0 {
		return c
	}
	if c := dpkgPart(au, bu); c != 0 {
		return c
	}
	return dpkgPart(ar, br)
}

func splitDpkg(v string) (int, string, string) {
	epoch := 0
	if e, rest, ok := strings.Cut(v, ":"); ok {
		if n, err := strconv.Atoi(e); err == nil {
			epoch, v = n, rest
		}
	}
	rev := ""
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		v, rev = v[:i], v[i+1:]
	}
	return epoch, v, rev
}

// dpkgOrder is a character's weight in dpkg's comparison: ~ before
// the end, the end and digits, then letters, then everything else.
func dpkgOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case c == '~':
		return -1
	case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		return int(c)
	}
	return int(c) + 256
}

// dpkgPart is dpkg's verrevcmp.
func dpkgPart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		first := 0
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := dpkgOrder(a, i), dpkgOrder(b, j)
			if ac != bc {
				return cmpInt(ac, bc)
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if first == 0 {
				first = cmpInt(int(a[i]), int(b[j]))
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if first != 0 {
			return first
		}
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// ---- severity ---------------------------------------------------------------------

// SeverityOf rates a score as CVSS does.
func SeverityOf(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return "unknown"
}

// CVSS3 is the base score of a CVSS 3.0 or 3.1 vector
// ("CVSS:3.1/AV:N/AC:L/..."), with false for one it cannot read.
func CVSS3(vector string) (float64, bool) {
	if !strings.HasPrefix(vector, "CVSS:3.") {
		return 0, false
	}
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/")[1:] {
		k, v, ok := strings.Cut(part, ":")
		if ok {
			m[k] = v
		}
	}
	pick := func(k string, vals map[string]float64) (float64, bool) {
		v, ok := vals[m[k]]
		return v, ok
	}
	changed := m["S"] == "C"
	if m["S"] != "U" && !changed {
		return 0, false
	}
	av, ok1 := pick("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac, ok2 := pick("AC", map[string]float64{"L": 0.77, "H": 0.44})
	prs := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		prs = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok3 := pick("PR", prs)
	ui, ok4 := pick("UI", map[string]float64{"N": 0.85, "R": 0.62})
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, ok5 := pick("C", cia)
	in, ok6 := pick("I", cia)
	a, ok7 := pick("A", cia)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return 0, false
	}
	iss := 1 - (1-c)*(1-in)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	expl := 8.22 * av * ac * pr * ui
	if impact <= 0 {
		return 0, true
	}
	if changed {
		return roundUp(math.Min(1.08*(impact+expl), 10)), true
	}
	return roundUp(math.Min(impact+expl, 10)), true
}

// roundUp is CVSS 3.1's Roundup: the smallest one-decimal number not
// below x, computed in integers to dodge floating error.
func roundUp(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

// ---- time ---------------------------------------------------------------------------

func day(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}
