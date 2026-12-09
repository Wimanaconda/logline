// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package geoip

import (
	"errors"
	"math/bits"
	"net/netip"
)

// Every address is held in its 16-byte form: an IPv4 address as the
// IPv4-mapped IPv6 address (::ffff:a.b.c.d), its networks with 96 added
// to their length, which is how the ip_trie dictionary is read too
// (toIPv6 of an IPv4 address gives the mapped form). One trie then
// serves both families.

// u128 is an address as a number, for walking a range.
type u128 struct{ hi, lo uint64 }

func toU128(a netip.Addr) u128 {
	b := a.As16()
	var n u128
	for i := 0; i < 8; i++ {
		n.hi = n.hi<<8 | uint64(b[i])
		n.lo = n.lo<<8 | uint64(b[i+8])
	}
	return n
}

func (n u128) addr() netip.Addr {
	var b [16]byte
	for i := 7; i >= 0; i-- {
		b[i] = byte(n.hi)
		b[i+8] = byte(n.lo)
		n.hi >>= 8
		n.lo >>= 8
	}
	return netip.AddrFrom16(b)
}

func (n u128) less(m u128) bool { return n.hi < m.hi || (n.hi == m.hi && n.lo < m.lo) }

func (n u128) sub(m u128) u128 {
	lo, borrow := bits.Sub64(n.lo, m.lo, 0)
	hi, _ := bits.Sub64(n.hi, m.hi, borrow)
	return u128{hi, lo}
}

// addPow adds 2^k; ok is false when the sum passes the last address.
func (n u128) addPow(k int) (u128, bool) {
	if k >= 128 {
		return u128{}, false
	}
	var p u128
	if k >= 64 {
		p.hi = 1 << (k - 64)
	} else {
		p.lo = 1 << k
	}
	lo, carry := bits.Add64(n.lo, p.lo, 0)
	hi, carry := bits.Add64(n.hi, p.hi, carry)
	return u128{hi, lo}, carry == 0
}

func (n u128) trailingZeros() int {
	if n.lo != 0 {
		return bits.TrailingZeros64(n.lo)
	}
	if n.hi != 0 {
		return 64 + bits.TrailingZeros64(n.hi)
	}
	return 128
}

// floorLog2Plus1 is the largest k with 2^k <= n+1: the size, as a
// power of two, of the largest block that fits in a span of n+1
// addresses.
func (n u128) floorLog2Plus1() int {
	if n.hi == ^uint64(0) && n.lo == ^uint64(0) {
		return 128
	}
	m, _ := n.addPow(0)
	if m.hi != 0 {
		return 64 + bits.Len64(m.hi) - 1
	}
	return bits.Len64(m.lo) - 1
}

// wide is an address in its 16-byte form.
func wide(a netip.Addr) netip.Addr { return netip.AddrFrom16(a.As16()) }

// widePrefix is a network in its 16-byte form.
func widePrefix(p netip.Prefix) netip.Prefix {
	p = p.Masked()
	if p.Addr().Is4() {
		return netip.PrefixFrom(wide(p.Addr()), p.Bits()+96)
	}
	return p
}

// RangePrefixes splits the range of addresses from first to last, both
// included and of one family, into the fewest networks that cover it
// exactly, in their 16-byte form.
func RangePrefixes(first, last netip.Addr) ([]netip.Prefix, error) {
	if !first.IsValid() || !last.IsValid() {
		return nil, errors.New("not an address")
	}
	if first.Unmap().Is4() != last.Unmap().Is4() {
		return nil, errors.New("the range's ends are of two families")
	}
	start, end := toU128(wide(first.WithZone(""))), toU128(wide(last.WithZone("")))
	if end.less(start) {
		return nil, errors.New("the range ends before it starts")
	}
	var out []netip.Prefix
	for {
		size := min(start.trailingZeros(), end.sub(start).floorLog2Plus1())
		out = append(out, netip.PrefixFrom(start.addr(), 128-size))
		next, ok := start.addPow(size)
		if !ok || end.less(next) {
			return out, nil
		}
		start = next
	}
}

// reserved are the networks no database places, in their 16-byte
// form: private, loopback, link-local, multicast, documentation and the
// other special-purpose blocks of IANA's registries. Each is a row of
// the table with no location, so an address in one gives empty fields
// whatever the database holds, and the database's own rows inside one
// are left out.
var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "100::/64", "2001::/23", "2001:db8::/32", "3fff::/20",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, widePrefix(netip.MustParsePrefix(s)))
	}
	return out
}()

// Reserved lists the reserved networks, in their 16-byte form.
func Reserved() []netip.Prefix { return append([]netip.Prefix(nil), reserved...) }

// isReserved says a network lies inside a reserved one.
func isReserved(p netip.Prefix) bool {
	for _, r := range reserved {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// mappedV4 is the IPv4-mapped block, which the IPv4 networks fill; an
// IPv6 file's networks in it are copies of the IPv4 file's.
var mappedV4 = netip.MustParsePrefix("::ffff:0.0.0.0/96")
