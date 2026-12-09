// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package intel keeps the threat intelligence of the Threat Intel page
// (docs/INTEL.md): feeds of indicators (addresses and networks, domains,
// URLs, file hashes, email addresses) fetched on a schedule from a URL
// in a text, CSV, JSON or STIX form, from a TAXII 2.1 collection, or
// uploaded and pasted by hand; an allowlist of values never to match;
// and the settings of the matching. The feeds' indicators are rows of a
// ClickHouse table, a partition per fetch; a build merges the enabled
// feeds' rows into one set (the allowlist and the expired left out) and
// loads it into three dictionaries per build, which the ioc command and
// the automatic enrichment read in SQL on every node of a cluster.
package intel

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// The indicator types.
const (
	TypeIP     = "ip"
	TypeCIDR   = "cidr"
	TypeDomain = "domain"
	TypeURL    = "url"
	TypeMD5    = "md5"
	TypeSHA1   = "sha1"
	TypeSHA256 = "sha256"
	TypeEmail  = "email"
)

// Types are the indicator types in the order the page lists them.
var Types = []string{TypeIP, TypeCIDR, TypeDomain, TypeURL, TypeMD5, TypeSHA1, TypeSHA256, TypeEmail}

// DefaultFields are the fields matched when a search or the detection
// names none: the CIM names of the addresses, the web, DNS and mail
// fields and the file hashes (D334-4).
var DefaultFields = []string{"src_ip", "src", "dest_ip", "dest", "url", "query", "domain", "file_hash", "sender", "recipient"}

// Limits.
const (
	MaxFeeds      = 100
	MaxPerFeed    = 2_000_000
	MaxFetchBytes = 200 << 20
	MaxListItems  = 200_000
	MaxAllow      = 5000
	MaxFields     = 30
	MaxHistory    = 60
	MaxValueLen   = 2048
)

// Errors.
var (
	ErrNotFound = errors.New("no such feed")
	ErrConflict = errors.New("the feed changed since it was loaded; reload and try again")
	ErrBusy     = errors.New("the feed is being refreshed; wait for it to finish")
	ErrNone     = errors.New("no indicators are loaded")
)

// ValidationError is a change the store refuses, in words for the page.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// ---- indicators -----------------------------------------------------------------

// Indicator is one value a feed lists, as its parser read it.
type Indicator struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	// Confidence is the source's own, 1 to 100; 0 when it gives none.
	Confidence int       `json:"confidence,omitempty"`
	Threat     string    `json:"threat,omitempty"`
	Tags       []string  `json:"tags,omitempty"`
	Ref        string    `json:"ref,omitempty"`
	FirstSeen  time.Time `json:"first_seen,omitzero"`
	LastSeen   time.Time `json:"last_seen,omitzero"`
	// ValidUntil is the source's own expiry (STIX valid_until).
	ValidUntil time.Time `json:"valid_until,omitzero"`
}

var (
	hexRe    = regexp.MustCompile(`^[0-9a-f]+$`)
	labelRe  = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	tldRe    = regexp.MustCompile(`^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	schemeRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,15}://`)
)

// Refang undoes the usual defanging of indicators shared in text:
// hxxp, [.] and (.), [:] and [@].
func Refang(s string) string {
	s = strings.TrimSpace(s)
	r := strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".", "[:]", ":", "[://]", "://", "[@]", "@", "(@)", "@", "[at]", "@")
	s = r.Replace(s)
	low := strings.ToLower(s)
	for _, p := range []string{"hxxps://", "hxxp://", "hxxp[s]://", "fxp://"} {
		if strings.HasPrefix(low, p) {
			switch p {
			case "hxxps://":
				s = "https://" + s[len(p):]
			case "hxxp://":
				s = "http://" + s[len(p):]
			case "hxxp[s]://":
				s = "https://" + s[len(p):]
			case "fxp://":
				s = "ftp://" + s[len(p):]
			}
		}
	}
	return s
}

// Classify tells what kind of indicator a value is and gives it in the
// form it is kept and matched in: trimmed, refanged and in lower case;
// an address as written by Go (IPv4 dotted), a network as its first
// address and length, an address with a port without the port. It
// answers false for a value that is none of the types.
func Classify(raw string) (typ, value string, ok bool) {
	s := Refang(raw)
	s = strings.Trim(s, "\"'<>")
	if s == "" || len(s) > MaxValueLen {
		return "", "", false
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return TypeIP, a.Unmap().String(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return TypeIP, ap.Addr().Unmap().String(), true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.IsSingleIP() {
			return TypeIP, p.Addr().String(), true
		}
		return TypeCIDR, p.String(), true
	}
	low := strings.ToLower(s)
	if schemeRe.MatchString(low) {
		if strings.ContainsAny(low, " \t") {
			return "", "", false
		}
		return TypeURL, low, true
	}
	if hexRe.MatchString(low) {
		switch len(low) {
		case 32:
			return TypeMD5, low, true
		case 40:
			return TypeSHA1, low, true
		case 64:
			return TypeSHA256, low, true
		}
	}
	if at := strings.LastIndexByte(low, '@'); at > 0 {
		local, domain := low[:at], strings.TrimSuffix(low[at+1:], ".")
		if isDomain(domain) && !strings.ContainsAny(local, " \t<>()[],;:\"") {
			return TypeEmail, local + "@" + domain, true
		}
		return "", "", false
	}
	d := strings.TrimPrefix(strings.TrimSuffix(low, "."), "*.")
	if isDomain(d) {
		return TypeDomain, d, true
	}
	return "", "", false
}

func isDomain(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return tldRe.MatchString(labels[len(labels)-1])
}

// TriePrefix is the key an address or network has in the trie: IPv4 as
// IPv4-mapped IPv6, so one trie serves both families (as the GeoIP
// database does, D319-4); "" for every other type.
func TriePrefix(typ, value string) string {
	switch typ {
	case TypeIP:
		a, err := netip.ParseAddr(value)
		if err != nil {
			return ""
		}
		if a.Is4() {
			return "::ffff:" + a.String() + "/128"
		}
		return a.String() + "/128"
	case TypeCIDR:
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return ""
		}
		if p.Addr().Is4() {
			return "::ffff:" + p.Addr().String() + fmt.Sprintf("/%d", p.Bits()+96)
		}
		return p.String()
	}
	return ""
}

// cleanText keeps a feed's free text to one line of printable
// characters, at most n bytes.
func cleanText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > n {
		s = s[:n]
		for len(s) > 0 && !utfStart(s[len(s)-1]) {
			s = s[:len(s)-1]
		}
	}
	return s
}

func utfStart(b byte) bool { return b < 0x80 || b >= 0xc0 }

// normalizeTags splits, trims and lowers tags, dropping duplicates.
func normalizeTags(in []string) []string {
	var out []string
	for _, t := range in {
		for _, x := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ';' || r == '|' }) {
			x = cleanText(strings.ToLower(x), 64)
			if x != "" && x != "none" && x != "null" && !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
		if len(out) >= 20 {
			break
		}
	}
	return out
}

// Clean checks an indicator a parser read: its value classified (the
// type it claims must be the one its value is, but a type the parser
// did not know is taken from the value), its text kept short.
func (in *Indicator) Clean() bool {
	typ, value, ok := Classify(in.Value)
	if !ok {
		return false
	}
	switch {
	case in.Type == "" || in.Type == typ:
	case in.Type == TypeIP && typ == TypeCIDR, in.Type == TypeCIDR && typ == TypeIP:
	case in.Type == TypeURL && typ == TypeDomain:
		// a feed's url column holding a bare host is a domain
	default:
		return false
	}
	in.Type, in.Value = typ, value
	if in.Confidence < 0 || in.Confidence > 100 {
		in.Confidence = 0
	}
	in.Threat = cleanText(in.Threat, 200)
	in.Ref = cleanText(in.Ref, 500)
	in.Tags = normalizeTags(in.Tags)
	return true
}
