// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package geoip

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCapReader(t *testing.T) {
	// Exactly the cap reads whole; one byte more fails.
	if b, err := io.ReadAll(capReader(strings.NewReader("abcd"), 4)); err != nil || string(b) != "abcd" {
		t.Errorf("at the cap: %q %v", b, err)
	}
	if _, err := io.ReadAll(capReader(strings.NewReader("abcde"), 4)); !errors.Is(err, errTooLarge) {
		t.Errorf("past the cap: %v", err)
	}
}

// A small gzip or zip that decompresses past the cap is refused, in the
// review and in the load, rather than read to its end.
func TestDecompressionCap(t *testing.T) {
	old := maxDecompressed
	maxDecompressed = 64 << 10
	defer func() { maxDecompressed = old }()
	dir := t.TempDir()
	line := "1.0.0.0,1.0.0.255,OC,AU,Queensland,Testfield,-27.4705,153.026\n"
	rows := strings.Repeat(line, int(maxDecompressed)/len(line)+10)

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte(rows)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "big.csv.gz")
	if err := os.WriteFile(file, gz.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(file, "dbip-city-lite-2026-11.csv.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Review("dbip-city-lite-2026-11.csv.gz"); !errors.Is(err, errTooLarge) {
		t.Errorf("gzip review: %v", err)
	}

	var zb bytes.Buffer
	z := zip.NewWriter(&zb)
	for name, body := range map[string]string{
		"GeoLite2-City-CSV_20261110/GeoLite2-City-Locations-en.csv": "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,subdivision_1_iso_code,subdivision_1_name,subdivision_2_iso_code,subdivision_2_name,city_name,metro_code,time_zone,is_in_european_union\n" + strings.Repeat("1,en,OC,Oceania,AU,Australia,,,,,Testfield,,,0\n", 3000),
		"GeoLite2-City-CSV_20261110/GeoLite2-City-Blocks-IPv4.csv":  "network,geoname_id\n1.0.0.0/24,1\n",
	} {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(dir, "big.zip")
	if err := os.WriteFile(file, zb.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = Open(file, "big.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Review("big.zip"); !errors.Is(err, errTooLarge) {
		t.Errorf("zip review: %v", err)
	}
}
