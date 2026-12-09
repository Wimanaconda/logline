// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package chsql

import (
	"errors"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// GeoIPDef is the GeoIP database as the compiler reads it
// (internal/geoip): two dictionaries in the search's database, Net an
// ip_trie from network to a location number, Loc the locations by
// number.
type GeoIPDef struct {
	Net string
	Loc string
}

// ErrNoGeoIP is what iplocation says when no GeoIP database is loaded.
var ErrNoGeoIP = errors.New("iplocation needs a GeoIP database, and none is loaded; an administrator loads one under Settings, Lookups, GeoIP (docs/LOOKUPS.md, GeoIP)")

// geoipColumns maps iplocation's field names to the columns of the
// locations dictionary.
var geoipColumns = map[string]string{
	"City": "city", "Region": "region", "Country": "country", "lat": "lat", "lon": "lon",
	"Continent": "continent", "CountryCode": "country_code", "Timezone": "timezone",
	"PostalCode": "postal", "MetroCode": "metro",
}

// iplocation compiles `iplocation [prefix=] [allfields=] field` as two
// dictionary reads: the address (trimmed; a multivalue field's first
// value) to a location number through the ip_trie, then each field from
// the locations. An address that does not parse reads as `::`, which
// the database holds as a reserved network, so it and private and
// reserved addresses give empty strings, as does a field the results
// do not have. Row by row, so on a cluster it stays on each shard,
// which keeps its own copy of the dictionaries (internal/geoip).
func (b *Builder) iplocation(cmd *spl.IplocationCmd) error {
	if b.opts.GeoIP == nil {
		return ErrNoGeoIP
	}
	def, err := b.opts.GeoIP()
	if err != nil {
		return err
	}
	dict := func(name string) string { return lit(b.opts.Database + "." + name) }
	addr := "''"
	if expr, kind, ok := b.ref(cmd.Field); ok {
		if kind == KArray {
			addr = "arrayElement(" + expr + ", 1)"
		} else {
			addr = "coalesce(" + strOf(expr, kind) + ", '')"
		}
	}
	key := "dictGet(" + dict(def.Net) + ", 'loc', tuple(ifNull(toIPv6OrNull(trimBoth(" + addr + ")), toIPv6('::'))))"
	inner := b.wrap("*, " + key + " AS `__geo`")
	b.commit(inner, b.schema)
	b.begin()
	names := spl.IplocationFields
	if cmd.AllFields {
		names = append(append([]string(nil), spl.IplocationFields...), spl.IplocationExtra...)
	}
	schema := b.schema.clone()
	except := []string{"`__geo`"}
	var sel []string
	for _, n := range names {
		out := cmd.Prefix + n
		if _, exists := b.schema.Lookup(out); exists {
			except = append(except, q(out))
		}
		sel = append(sel, "dictGet("+dict(def.Loc)+", "+lit(geoipColumns[n])+", "+b.column("__geo")+") AS "+q(out))
		schema.set(out, KString)
	}
	b.commit(b.wrap("* EXCEPT ("+strings.Join(except, ", ")+"), "+strings.Join(sel, ", ")), schema)
	return nil
}
