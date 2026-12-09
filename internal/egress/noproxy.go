// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// MaxNoProxy bounds the no_proxy list.
const MaxNoProxy = 256

// noProxy is a parsed no_proxy list: the hosts that go direct whatever
// the proxy (D-PX-3, our own matcher rather than a dependency). The
// entries are those of the NO_PROXY variable as Go reads it: a name
// matches itself and every name under it, ".suffix" and "*.suffix"
// only the names under it, an address itself, a CIDR every address in
// it, and "*" everything; each may carry ":port", which then limits it
// to that port. Case and a trailing dot do not matter.
type noProxy struct {
	all     bool
	entries []npEntry
}

type npEntry struct {
	name   string       // a host name, lower case, no trailing dot
	suffix bool         // ".name": only the names under it
	addr   netip.Addr   // an address
	prefix netip.Prefix // a CIDR
	port   string       // "" for any port
}

// parseNoProxy parses entries, returning them normalized for storing.
// strict refuses an entry it cannot read; the environment's list is
// read leniently, skipping such an entry, as Go's own reader does.
func parseNoProxy(list []string, strict bool) (noProxy, []string, error) {
	var np noProxy
	var norm []string
	for _, raw := range list {
		for _, item := range strings.Split(raw, ",") {
			item = strings.ToLower(strings.TrimSpace(item))
			if item == "" {
				continue
			}
			e, all, err := parseNPEntry(item)
			if err != nil {
				if strict {
					return noProxy{}, nil, fmt.Errorf("no_proxy %q: %v", item, err)
				}
				continue
			}
			if all {
				np.all = true
			} else {
				np.entries = append(np.entries, e)
			}
			norm = append(norm, item)
		}
	}
	if strict && len(norm) > MaxNoProxy {
		return noProxy{}, nil, fmt.Errorf("no_proxy: at most %d entries", MaxNoProxy)
	}
	return np, norm, nil
}

func parseNPEntry(s string) (e npEntry, all bool, err error) {
	if s == "*" {
		return e, true, nil
	}
	if strings.ContainsAny(s, " /\\@?#") && !looksCIDR(s) {
		return e, false, fmt.Errorf("a host name, .suffix, address or CIDR, with an optional :port")
	}
	host := s
	// A port: "host:port", "[v6]:port", "1.2.3.4:port"; a bare IPv6
	// address has colons but no port.
	if h, p, perr := net.SplitHostPort(s); perr == nil {
		n, cerr := strconv.Atoi(p)
		if cerr != nil || n < 1 || n > 65535 {
			return e, false, fmt.Errorf("the port %q is not 1 to 65535", p)
		}
		host, e.port = h, p
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	if host == "" {
		return e, false, fmt.Errorf("no host")
	}
	if pfx, perr := netip.ParsePrefix(host); perr == nil {
		e.prefix = pfx.Masked()
		return e, false, nil
	}
	if a, perr := netip.ParseAddr(host); perr == nil {
		e.addr = a.Unmap()
		return e, false, nil
	}
	if strings.HasPrefix(host, "*.") {
		host = host[1:]
	}
	if strings.HasPrefix(host, ".") {
		e.suffix = true
		host = host[1:]
	}
	host = strings.TrimSuffix(host, ".")
	if !validName(host) {
		return e, false, fmt.Errorf("%q is not a host name", host)
	}
	e.name = host
	return e, false, nil
}

func looksCIDR(s string) bool {
	h := s
	if hh, _, err := net.SplitHostPort(s); err == nil {
		h = hh
	}
	_, err := netip.ParsePrefix(h)
	return err == nil
}

// validName says s is a DNS name: labels of letters, digits, hyphens
// and underscores.
func validName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !(c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z') {
				return false
			}
		}
	}
	return true
}

// match says host (a name or an address, without brackets) on port is
// in the list.
func (np noProxy) match(host, port string) bool {
	if np.all {
		return true
	}
	if len(np.entries) == 0 {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	addr, aerr := netip.ParseAddr(host)
	isAddr := aerr == nil
	if isAddr {
		addr = addr.Unmap()
	}
	for _, e := range np.entries {
		if e.port != "" && e.port != port {
			continue
		}
		switch {
		case e.prefix.IsValid():
			if isAddr && e.prefix.Contains(addr) {
				return true
			}
		case e.addr.IsValid():
			if isAddr && e.addr == addr {
				return true
			}
		case e.name != "":
			if isAddr {
				continue
			}
			if !e.suffix && host == e.name {
				return true
			}
			if strings.HasSuffix(host, "."+e.name) {
				return true
			}
		}
	}
	return false
}

// alwaysDirect says host is never sent to a proxy, whatever the
// settings (D-PX-5): a loopback address, localhost and the names under
// it, an unspecified address, and the extra hosts (the cluster's nodes
// and the ClickHouse host).
func alwaysDirect(host string, extra []string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() {
			return true
		}
		for _, x := range extra {
			if xa, err := netip.ParseAddr(strings.Trim(x, "[]")); err == nil && xa.Unmap() == a {
				return true
			}
		}
		return false
	}
	for _, x := range extra {
		if strings.TrimSuffix(strings.ToLower(x), ".") == h {
			return true
		}
	}
	return false
}
