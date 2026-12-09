// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package geoip_test

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/geoip"
	"github.com/Wimanaconda/logline/internal/geoip/geoiptest"
)

func records(t *testing.T, s *geoip.Source) []geoip.Record {
	t.Helper()
	var out []geoip.Record
	if err := s.Each(func(r geoip.Record) error { out = append(out, r); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOpenDBIP(t *testing.T) {
	dir := t.TempDir()
	for _, gz := range []bool{false, true} {
		file := geoiptest.DBIP(t, dir, gz)
		// The date comes from the gzip header's name, or from the name
		// the person gave when the file has no header.
		name := "upload.bin"
		if !gz {
			name = "dbip-city-lite-2026-11.csv"
		}
		s, err := geoip.Open(file, name)
		if err != nil {
			t.Fatalf("gz=%v: %v", gz, err)
		}
		if s.Format != geoip.FormatDBIP || s.Date != "2026-11" {
			t.Errorf("gz=%v: format %q date %q", gz, s.Format, s.Date)
		}
		rv, err := s.Review(name)
		if err != nil {
			t.Fatal(err)
		}
		if rv.Rows != 9 || rv.IPv4 != 7 || rv.IPv6 != 2 || rv.Skipped != 1 {
			t.Errorf("gz=%v: review %+v", gz, rv.Counts)
		}
		if rv.Attribution != "IP Geolocation by DB-IP" || !strings.Contains(rv.License.License, "CC BY 4.0") {
			t.Errorf("license %+v", rv.License)
		}
		recs := records(t, s)
		au := recs[1]
		if au.Loc.City != "Testfield" || au.Loc.Country != "Australia" || au.Loc.CountryCode != "AU" || au.Loc.Continent != "Oceania" || au.Loc.Lat != "-27.4705" {
			t.Errorf("AU row: %+v", au.Loc)
		}
		if len(au.Prefixes) != 1 || au.Prefixes[0].String() != "::ffff:1.0.0.0/120" {
			t.Errorf("AU prefixes %v", au.Prefixes)
		}
		if cn := recs[2]; len(cn.Prefixes) != 2 {
			t.Errorf("1.0.1.0-1.0.3.255 gave %v", cn.Prefixes)
		}
		if gb := recs[5]; gb.Loc.City != "Sampleton, Upper" {
			t.Errorf("quoted city: %q", gb.Loc.City)
		}
		if jp := recs[7]; !jp.IPv6 || jp.Prefixes[0].String() != "2001:200::/40" || jp.Loc.Country != "Japan" {
			t.Errorf("IPv6 row: %+v", jp)
		}
		if recs[0].Loc != (geoip.Location{}) {
			t.Errorf("ZZ row has a location: %+v", recs[0].Loc)
		}
	}
}

func TestOpenMaxMind(t *testing.T) {
	file := geoiptest.MaxMind(t, t.TempDir())
	s, err := geoip.Open(file, "whatever.zip")
	if err != nil {
		t.Fatal(err)
	}
	if s.Format != geoip.FormatGeoLite2 || s.Date != "2026-11-10" {
		t.Errorf("format %q date %q", s.Format, s.Date)
	}
	rv, err := s.Review("GeoLite2-City-CSV_20261110.zip")
	if err != nil {
		t.Fatal(err)
	}
	// The IPv6 file's IPv4-mapped network is a copy of an IPv4 one and
	// is left out.
	if rv.Rows != 4 || rv.IPv4 != 3 || rv.IPv6 != 1 {
		t.Errorf("review %+v", rv.Counts)
	}
	if !strings.Contains(rv.Attribution, "GeoLite2 data created by MaxMind") {
		t.Errorf("attribution %q", rv.Attribution)
	}
	recs := records(t, s)
	us := recs[0].Loc
	if us.City != "Testville" || us.Region != "California" || us.Country != "United States" || us.Postal != "94536" || us.Timezone != "America/Los_Angeles" || us.Metro != "807" || us.Continent != "North America" {
		t.Errorf("US row: %+v", us)
	}
	// A network with no geoname_id takes its registered country.
	if de := recs[1].Loc; de.Country != "Germany" || de.City != "" || de.Lat != "51.2993" {
		t.Errorf("country-only row: %+v", de)
	}
	if jp := recs[3]; !jp.IPv6 || jp.Loc.City != "Demoville" || jp.Loc.Postal != "100-0001" {
		t.Errorf("IPv6 row: %+v", jp)
	}
}

func TestOpenRefuses(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	zipOf := func(name string, files ...string) string {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, f := range files {
			w, _ := zw.Create(f)
			w.Write([]byte("network,geoname_id\n"))
		}
		zw.Close()
		return write(name, buf.String())
	}
	for _, c := range []struct{ file, want string }{
		{write("country.csv", "1.0.0.0,1.0.0.255,AU\n"), "IP to Country"},
		{write("asn.csv", "1.0.0.0,1.0.0.255,13335,Example\n"), "IP to ASN"},
		{write("blocks.csv", geoiptest.MaxMindBlocks4), "load the whole zip"},
		{write("empty.csv", ""), "empty"},
		{write("notes.txt", "hello, world\n"), "not a GeoIP database"},
		{write("city.mmdb", "\xab\xcd\xefMaxMind.com"), ".mmdb"},
		{zipOf("country.zip", "GeoLite2-Country-CSV_20261110/GeoLite2-Country-Blocks-IPv4.csv", "GeoLite2-Country-CSV_20261110/GeoLite2-Country-Locations-en.csv"), "Country edition"},
		{zipOf("half.zip", "GeoLite2-City-CSV_20261110/GeoLite2-City-Blocks-IPv4.csv"), "City-Locations-en.csv"},
		{zipOf("other.zip", "readme.txt"), "holds no GeoIP database"},
	} {
		_, err := geoip.Open(c.file, filepath.Base(c.file))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", filepath.Base(c.file), err, c.want)
		}
	}
	// A bad line is refused with its number when the file is read.
	bad := write("dbip-bad.csv", "1.0.0.0,1.0.0.255,OC,AU,A,B,1,2\nnot,an,address,at,all,x,1,2\n")
	s, err := geoip.Open(bad, "dbip-bad.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Review("dbip-bad.csv"); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("bad line: %v", err)
	}
}
