// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package geoip holds the GeoIP database `iplocation` reads
// (docs/LOOKUPS.md, "GeoIP"): a city database the administrator
// downloads under its own license (DB-IP's IP to City Lite CSV, or
// MaxMind's GeoLite2 or GeoIP2 City CSV zip) and loads from the
// Lookups page, the API or `logline geoip load`. Logline ships and
// downloads no GeoIP data.
//
// The rows go into one ClickHouse table, `geoip` in the events
// database, a partition per load (its version); on a cluster the table
// is replicated under one Keeper path on every data node, so each node
// holds a whole copy. Two dictionaries per version read it on each
// node: `geoip_v<N>_net`, an ip_trie from network to a location
// number, and `geoip_v<N>_loc`, the locations by number. A search
// names the version the state document geoip.json says is active, so
// a load that is replacing another is invisible until it is whole on
// every node, and the swap is that one document write.
package geoip

import (
	"hash/fnv"
	"strconv"
	"time"
)

// DocName is the state document that says which database is loaded.
const DocName = "geoip.json"

// Table is the ClickHouse table in the events database that holds every
// version's rows.
const Table = "geoip"

// The formats Open reads.
const (
	FormatDBIP     = "dbip-city-lite"
	FormatGeoLite2 = "geolite2-city"
	FormatGeoIP2   = "geoip2-city"
)

// Location is what iplocation gives for an address: every value as the
// database writes it (lat and lon as text), empty where it has none.
type Location struct {
	City, Region, Country, CountryCode, Continent string
	Timezone, Postal, Metro, Lat, Lon             string
}

func (l Location) empty() bool { return l == Location{} }

// id is the location's number in the locations dictionary: a hash of
// every value, so equal locations share one entry without a table of
// them in memory while loading. 0 is no location.
func (l Location) id() uint64 {
	if l.empty() {
		return 0
	}
	h := fnv.New64a()
	for _, v := range []string{l.City, l.Region, l.Country, l.CountryCode, l.Continent, l.Timezone, l.Postal, l.Metro, l.Lat, l.Lon} {
		h.Write([]byte(v)) // cannot fail: a hash
		h.Write([]byte{0}) // cannot fail: a hash
	}
	if n := h.Sum64(); n != 0 {
		return n
	}
	return 1
}

// License is what a format's license asks of whoever shows its data.
type License struct {
	// Title names the database ("DB-IP IP to City Lite").
	Title string `json:"title"`
	// Attribution is the text the license requires where the data is
	// shown; empty when it requires none.
	Attribution    string `json:"attribution,omitempty"`
	AttributionURL string `json:"attribution_url,omitempty"`
	License        string `json:"license"`
	LicenseURL     string `json:"license_url,omitempty"`
}

// LicenseOf is the license of a format's data.
func LicenseOf(format string) License {
	switch format {
	case FormatDBIP:
		return License{Title: "DB-IP IP to City Lite", Attribution: "IP Geolocation by DB-IP", AttributionURL: "https://db-ip.com",
			License: "Creative Commons Attribution 4.0 International (CC BY 4.0)", LicenseURL: "https://creativecommons.org/licenses/by/4.0/"}
	case FormatGeoLite2:
		return License{Title: "MaxMind GeoLite2 City", Attribution: "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.", AttributionURL: "https://www.maxmind.com",
			License: "MaxMind GeoLite2 End User License Agreement, under the administrator's own MaxMind account", LicenseURL: "https://www.maxmind.com/en/geolite2/eula"}
	case FormatGeoIP2:
		return License{Title: "MaxMind GeoIP2 City", License: "the administrator's MaxMind GeoIP2 license"}
	}
	return License{Title: format}
}

// Meta describes a loaded database, as geoip.json records it.
type Meta struct {
	Version int    `json:"version"`
	Format  string `json:"format"`
	License
	// File is the file's name as it was loaded, Date the database's
	// release when the file says it ("2026-11" for DB-IP, the day for
	// MaxMind), Bytes its size.
	File  string `json:"file,omitempty"`
	Date  string `json:"date,omitempty"`
	Bytes int64  `json:"bytes"`
	Counts
	LoadedAt time.Time `json:"loaded_at"`
	LoadedBy string    `json:"loaded_by,omitempty"`
}

// Counts are what a file holds and what a load wrote.
type Counts struct {
	// Rows are the file's rows of networks, IPv4 and IPv6 of them;
	// Skipped those with no location (DB-IP's ZZ rows), Reserved those
	// inside private or reserved networks, which never give a location.
	Rows     int64 `json:"rows"`
	IPv4     int64 `json:"ipv4"`
	IPv6     int64 `json:"ipv6"`
	Skipped  int64 `json:"skipped,omitempty"`
	Reserved int64 `json:"reserved,omitempty"`
	// Networks are the table's rows for the database, the reserved
	// networks included; Locations the distinct locations. Set by a
	// load.
	Networks  int64 `json:"networks,omitempty"`
	Locations int64 `json:"locations,omitempty"`
}

// Doc is geoip.json: the database searches read, and the next version
// number a load takes.
type Doc struct {
	Next   int   `json:"next"`
	Active *Meta `json:"active,omitempty"`
}

// NetDict and LocDict name a version's dictionaries.
func NetDict(version int) string { return "geoip_v" + strconv.Itoa(version) + "_net" }
func LocDict(version int) string { return "geoip_v" + strconv.Itoa(version) + "_loc" }
