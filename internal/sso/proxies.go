// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
)

// The trusted proxies live in sso.json beside the public URL: both say
// how browsers reach the engine when something stands in front of it.
// A request from a trusted address carries the client's address in
// X-Forwarded-For (or X-Real-IP) and the scheme and host the browser
// used in X-Forwarded-Proto and X-Forwarded-Host; the engine believes
// those headers from a trusted peer and ignores them from anyone else.

// ParseProxies validates a list of addresses and networks and returns
// them normalized (an address becomes a /32 or /128) with the networks
// they denote. Empty entries are dropped.
func ParseProxies(raw []string) ([]string, []*net.IPNet, error) {
	var out []string
	var nets []*net.IPNet
	for _, e := range raw {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		var n *net.IPNet
		if strings.Contains(e, "/") {
			_, pn, err := net.ParseCIDR(e)
			if err != nil {
				return nil, nil, fmt.Errorf("%q is not an address or a network (10.0.0.5, 10.0.0.0/8, fd00::/8)", e)
			}
			n = pn
		} else {
			ip := net.ParseIP(e)
			if ip == nil {
				return nil, nil, fmt.Errorf("%q is not an address or a network (10.0.0.5, 10.0.0.0/8, fd00::/8)", e)
			}
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
		}
		s := n.String()
		if slices.Contains(out, s) {
			continue
		}
		out = append(out, s)
		nets = append(nets, n)
	}
	if len(out) > 64 {
		return nil, nil, errors.New("at most 64 trusted proxies")
	}
	return out, nets, nil
}

// TrustedProxies is the stored list, normalized; empty, never nil, so
// the API shows [] rather than null.
func (s *Store) TrustedProxies() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.set.TrustedProxies)
	if out == nil {
		out = []string{}
	}
	return out
}

// SetTrustedProxies stores the list; empty means no proxy is trusted and
// every request's own address is the client's.
func (s *Store) SetTrustedProxies(raw []string) error {
	clean, _, err := ParseProxies(raw)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.set.TrustedProxies
	s.set.TrustedProxies = clean
	if err := s.save(); err != nil {
		s.set.TrustedProxies = prev
		return err
	}
	return nil
}

// TrustedNets is the stored list as networks, parsed once per change.
func (s *Store) TrustedNets() []*net.IPNet {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.netsFor == nil || !slices.Equal(s.netsFor, s.set.TrustedProxies) {
		_, s.nets, _ = ParseProxies(s.set.TrustedProxies) // cannot fail: the list was validated when it was set or restored
		s.netsFor = slices.Clone(s.set.TrustedProxies)
		if s.netsFor == nil {
			s.netsFor = []string{}
		}
	}
	return s.nets
}

// Trusted reports whether an address is one of the trusted proxies.
func Trusted(nets []*net.IPNet, addr string) bool {
	ip := net.ParseIP(addr)
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
