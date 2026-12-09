// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package geoiptest writes small GeoIP files for tests, in the layouts
// of DB-IP's IP to City Lite CSV and MaxMind's GeoLite2 City CSV zip.
// The places are made up; no GeoIP data is copied from either.
package geoiptest

import (
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// DBIPRows are a DB-IP style file's lines: public networks in both
// families with made-up places, a reserved range (ZZ), and rows inside
// private and documentation networks that must never give a location.
const DBIPRows = `0.0.0.0,0.255.255.255,ZZ,ZZ,,,0,0
1.0.0.0,1.0.0.255,OC,AU,Example State,Testfield,-27.4705,153.0260
1.0.1.0,1.0.3.255,AS,CN,Sample Province,Samplecity,26.0614,119.3061
10.0.0.0,10.255.255.255,NA,US,Never Shown,Privateville,1.0,1.0
45.33.0.0,45.33.63.255,NA,US,California,Testville,37.5483,-121.9886
81.2.69.0,81.2.69.255,EU,GB,England,"Sampleton, Upper",51.5142,-0.0931
203.0.113.0,203.0.113.255,NA,US,Never Shown,Documentville,2.0,2.0
2001:200::,2001:200:ff:ffff:ffff:ffff:ffff:ffff,AS,JP,Tokyo,Demoville,35.6895,139.6917
2a02:c7c::,2a02:c7c:ffff:ffff:ffff:ffff:ffff:ffff,EU,GB,England,"Sampleton, Upper",51.5142,-0.0931
`

// DBIP writes DBIPRows as dbip-city-lite-2026-11.csv in dir, gzipped
// (.csv.gz, the name in the gzip header too) when gz is set, and
// returns the path.
func DBIP(t testing.TB, dir string, gz bool) string {
	t.Helper()
	name := "dbip-city-lite-2026-11.csv"
	if !gz {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(DBIPRows), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := filepath.Join(dir, name+".gz")
	f, err := os.Create(p) // #nosec G304 -- a fixture in the test's temporary directory
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Name = name
	if _, err := zw.Write([]byte(DBIPRows)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

// MaxMind files: the places by geoname_id, and the networks of each
// family. 1 is a city with every name, 2 a country alone (the networks
// that know only the country), 3 an IPv6 city.
const (
	MaxMindLocations = `geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,subdivision_1_iso_code,subdivision_1_name,subdivision_2_iso_code,subdivision_2_name,city_name,metro_code,time_zone,is_in_european_union
1,en,NA,"North America",US,"United States",CA,California,,,Testville,807,America/Los_Angeles,0
2,en,EU,Europe,DE,Germany,,,,,,,Europe/Berlin,1
3,en,AS,Asia,JP,Japan,13,Tokyo,,,Demoville,,Asia/Tokyo,0
`
	MaxMindBlocks4 = `network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider,postal_code,latitude,longitude,accuracy_radius,is_anycast
45.33.32.0/19,1,1,,0,0,94536,37.5483,-121.9886,20,0
5.9.0.0/16,,2,,0,0,,51.2993,9.4910,200,0
192.168.0.0/16,1,1,,0,0,00000,1.0,1.0,1,0
`
	MaxMindBlocks6 = `network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider,postal_code,latitude,longitude,accuracy_radius,is_anycast
2001:200::/40,3,3,,0,0,100-0001,35.6895,139.6917,50,0
::ffff:45.33.32.0/115,1,1,,0,0,94536,37.5483,-121.9886,20,0
`
)

// MaxMind writes a GeoLite2 City CSV zip as MaxMind lays it out
// (GeoLite2-City-CSV_20261110/...) in dir and returns the path.
func MaxMind(t testing.TB, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "GeoLite2-City-CSV_20261110.zip")
	f, err := os.Create(p) // #nosec G304 -- a fixture in the test's temporary directory
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range []struct{ name, body string }{
		{"GeoLite2-City-CSV_20261110/COPYRIGHT.txt", "Made up for a test.\n"},
		{"GeoLite2-City-CSV_20261110/GeoLite2-City-Blocks-IPv4.csv", MaxMindBlocks4},
		{"GeoLite2-City-CSV_20261110/GeoLite2-City-Blocks-IPv6.csv", MaxMindBlocks6},
		{"GeoLite2-City-CSV_20261110/GeoLite2-City-Locations-en.csv", MaxMindLocations},
		{"GeoLite2-City-CSV_20261110/GeoLite2-City-Locations-de.csv", MaxMindLocations},
	} {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}
