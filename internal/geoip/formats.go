// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package geoip

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"regexp"
	"strings"
)

// The formats are told apart by what the file holds, never by its name:
//
//   - DB-IP's IP to City Lite CSV (dbip-city-lite-YYYY-MM.csv.gz, CC BY
//     4.0), gzip or plain: no header, eight columns per line, a range of
//     addresses (first, last), continent and country codes, the state
//     or province, the city, latitude and longitude.
//   - MaxMind's GeoLite2 City CSV zip, or GeoIP2 City's: a directory
//     <edition>-CSV_YYYYMMDD with City-Blocks-IPv4.csv and
//     City-Blocks-IPv6.csv (a network per line, its location's
//     geoname_id, postal code, latitude, longitude) and
//     City-Locations-en.csv (each geoname_id's names); the columns are
//     read by their header, so added ones are fine.
//
// Anything else is refused with what it looks like and what to load
// instead.

// Record is one row of a file: the networks it covers, in their 16-byte
// form, and their location (empty when the row gives none).
type Record struct {
	Prefixes []netip.Prefix
	IPv6     bool
	Loc      Location
}

// Source is a file Open recognised.
type Source struct {
	Format string
	// Date is the database's release as the file says it, "" when it
	// does not.
	Date  string
	Bytes int64
	path  string
	gz    bool
	// zip entries of a MaxMind file
	blocks4, blocks6, locations string
}

var (
	gzipMagic = []byte{0x1f, 0x8b}
	zipMagic  = []byte("PK\x03\x04")
	monthRe   = regexp.MustCompile(`(20\d\d)-(0[1-9]|1[0-2])`)
	dayRe     = regexp.MustCompile(`_(20\d\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?:/|$)`)
)

// MaxDecompressed bounds what one gzip file, or one entry of a zip,
// may decompress to: the largest plain file an upload may be
// (MaxUpload), so a small compressed file cannot make the review and
// the load read more than a plain upload could hand them.
const MaxDecompressed = MaxUpload

// maxDecompressed is the cap in force; a test lowers it.
var maxDecompressed int64 = MaxDecompressed

// errTooLarge is what a capped read returns past the cap.
var errTooLarge = fmt.Errorf("the file decompresses to more than %d GiB, more than a GeoIP database is", MaxDecompressed>>30)

// capped reads r and fails, rather than ending quietly, once more than
// max bytes came out of it.
type capped struct {
	r    io.Reader
	left int64
}

func capReader(r io.Reader, max int64) io.Reader { return &capped{r: r, left: max} }

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		// One byte more tells a file of exactly max bytes from a larger one.
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			return 0, errTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

// Open recognises the file at path; name is the file's name as the
// person gave it (the upload's), which the date of a DB-IP file is read
// from when the gzip header does not carry one.
func Open(file, name string) (*Source, error) {
	f, err := os.Open(file) // #nosec G304 -- the GeoIP file root loads (logline geoip load), or the engine's upload named by a random id
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	head := make([]byte, 4)
	n, _ := io.ReadFull(f, head) // best effort: a short file fails below
	head = head[:n]
	s := &Source{path: file, Bytes: st.Size()}
	switch {
	case bytes.HasPrefix(head, zipMagic):
		return s, s.openZip()
	case bytes.HasPrefix(head, gzipMagic):
		s.gz = true
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		zr, err := gzip.NewReader(f) // nosemgrep: logline-unbounded-decompression -- read only through capReader (maxDecompressed) below
		if err != nil {
			return nil, fmt.Errorf("the file starts as gzip but does not read as gzip: %w", err)
		}
		defer zr.Close()
		if m := monthRe.FindStringSubmatch(zr.Name); m != nil {
			s.Date = m[1] + "-" + m[2]
		}
		if err := s.sniffText(capReader(zr, maxDecompressed), name); err != nil {
			return nil, err
		}
	default:
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		if err := s.sniffText(f, name); err != nil {
			return nil, err
		}
	}
	if s.Date == "" {
		if m := monthRe.FindStringSubmatch(path.Base(strings.ReplaceAll(name, "\\", "/"))); m != nil {
			s.Date = m[1] + "-" + m[2]
		}
	}
	return s, nil
}

// sniffText reads the first line of a text file and decides what it is.
func (s *Source) sniffText(r io.Reader, name string) error {
	br := bufio.NewReaderSize(r, 64<<10)
	peek, _ := br.Peek(512) // best effort: what there is
	if len(peek) >= 262 && string(peek[257:262]) == "ustar" {
		return errors.New("this is a tar archive, which is how MaxMind ships its .mmdb editions; Logline reads the CSV editions: download GeoLite2 City in CSV format (a .zip)")
	}
	if bytes.Contains(peek, []byte("MaxMind.com")) || strings.HasSuffix(strings.ToLower(name), ".mmdb") {
		return errors.New("this is a MaxMind .mmdb file; Logline reads the CSV editions: download GeoLite2 City in CSV format (a .zip)")
	}
	line, err := br.ReadString('\n')
	if err != nil && line == "" {
		return errors.New("the file is empty")
	}
	lr := csv.NewReader(strings.NewReader(strings.TrimPrefix(line, "\ufeff")))
	lr.LazyQuotes = true
	rec, err := lr.Read()
	if err != nil {
		return fmt.Errorf("the first line does not read as CSV: %w", err)
	}
	if len(rec) > 0 && strings.EqualFold(strings.TrimPrefix(rec[0], "\ufeff"), "network") {
		return errors.New("this is one file of a MaxMind CSV edition; load the whole zip as MaxMind gives it (GeoLite2-City-CSV_YYYYMMDD.zip), which carries the locations as well as the networks")
	}
	ipsFirst := len(rec) >= 2 && isAddr(rec[0]) && isAddr(rec[1])
	switch {
	case ipsFirst && len(rec) == 8:
		s.Format = FormatDBIP
		return nil
	case ipsFirst && len(rec) == 3:
		return errors.New("this looks like DB-IP's IP to Country file; iplocation needs the IP to City file (dbip-city-lite-YYYY-MM.csv.gz)")
	case ipsFirst && len(rec) == 4:
		return errors.New("this looks like DB-IP's IP to ASN file; iplocation needs the IP to City file (dbip-city-lite-YYYY-MM.csv.gz)")
	case ipsFirst:
		return fmt.Errorf("this file has ranges of addresses but %d columns; DB-IP's IP to City Lite file has 8 (first, last, continent, country, region, city, latitude, longitude)", len(rec))
	}
	return errors.New("this is not a GeoIP database Logline reads: load DB-IP's IP to City Lite CSV (dbip-city-lite-YYYY-MM.csv.gz) or MaxMind's GeoLite2 City CSV zip")
}

func isAddr(s string) bool {
	_, err := netip.ParseAddr(strings.TrimSpace(s))
	return err == nil
}

// openZip finds a MaxMind City CSV edition's files in the zip.
func (s *Source) openZip() error {
	zr, err := zip.OpenReader(s.path) // nosemgrep: logline-unbounded-decompression -- lists the entries; none is read here
	if err != nil {
		return fmt.Errorf("the file starts as a zip but does not read as one: %w", err)
	}
	defer zr.Close()
	var others []string
	for _, f := range zr.File {
		base := path.Base(f.Name)
		switch {
		case strings.HasSuffix(base, "-City-Blocks-IPv4.csv"):
			s.blocks4 = f.Name
		case strings.HasSuffix(base, "-City-Blocks-IPv6.csv"):
			s.blocks6 = f.Name
		case strings.HasSuffix(base, "-City-Locations-en.csv"):
			s.locations = f.Name
		default:
			others = append(others, base)
		}
		if m := dayRe.FindStringSubmatch(f.Name); m != nil && s.Date == "" {
			s.Date = m[1] + "-" + m[2] + "-" + m[3]
		}
	}
	all := strings.Join(others, " ")
	switch {
	case s.locations != "" && (s.blocks4 != "" || s.blocks6 != ""):
	case strings.Contains(all, "-Country-"):
		return errors.New("this is a MaxMind Country edition; iplocation needs the City edition (GeoLite2 City, CSV)")
	case strings.Contains(all, "-ASN-"):
		return errors.New("this is a MaxMind ASN edition; iplocation needs the City edition (GeoLite2 City, CSV)")
	case s.blocks4 != "" || s.blocks6 != "":
		return errors.New("the zip has MaxMind's City networks but not City-Locations-en.csv, which names their places; load the zip as MaxMind gives it")
	default:
		return errors.New("this zip holds no GeoIP database Logline reads: load MaxMind's GeoLite2 City CSV zip as it comes, or DB-IP's IP to City Lite CSV")
	}
	s.Format = FormatGeoLite2
	if strings.HasPrefix(path.Base(s.locations), "GeoIP2-") {
		s.Format = FormatGeoIP2
	}
	return nil
}

// Each reads the file and hands every row to fn, in the file's order.
// It reads as it goes: a file of any size takes the memory of a row,
// and for MaxMind the locations table (a few hundred thousand names).
func (s *Source) Each(fn func(Record) error) error {
	switch s.Format {
	case FormatDBIP:
		return s.eachDBIP(fn)
	case FormatGeoLite2, FormatGeoIP2:
		return s.eachMaxMind(fn)
	}
	return fmt.Errorf("unknown format %q", s.Format)
}

func (s *Source) eachDBIP(fn func(Record) error) error {
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = bufio.NewReaderSize(f, 1<<20)
	if s.gz {
		zr, err := gzip.NewReader(r) // nosemgrep: logline-unbounded-decompression -- read only through capReader (maxDecompressed) below
		if err != nil {
			return err
		}
		defer zr.Close()
		r = capReader(zr, maxDecompressed)
	}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	cr.LazyQuotes = true
	for line := 1; ; line++ {
		rec, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		if len(rec) != 8 {
			return fmt.Errorf("line %d: %d columns, where DB-IP's City file has 8", line, len(rec))
		}
		first, err1 := netip.ParseAddr(strings.TrimSpace(strings.TrimPrefix(rec[0], "\ufeff")))
		last, err2 := netip.ParseAddr(strings.TrimSpace(rec[1]))
		if err1 != nil || err2 != nil {
			return fmt.Errorf("line %d: %q to %q is not a range of addresses", line, rec[0], rec[1])
		}
		prefixes, err := RangePrefixes(first, last)
		if err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		r := Record{Prefixes: prefixes, IPv6: !first.Unmap().Is4()}
		if cc := strings.TrimSpace(rec[3]); cc != "" && cc != "ZZ" {
			r.Loc = Location{
				Continent: continentName(strings.TrimSpace(rec[2])), CountryCode: cc, Country: countryName(cc),
				Region: strings.TrimSpace(rec[4]), City: strings.TrimSpace(rec[5]),
				Lat: strings.TrimSpace(rec[6]), Lon: strings.TrimSpace(rec[7]),
			}
		}
		if err := fn(r); err != nil {
			return err
		}
	}
}

// header maps a MaxMind file's column names to their places.
type header map[string]int

func (h header) get(rec []string, name string) string {
	if i, ok := h[name]; ok && i < len(rec) {
		return strings.TrimSpace(rec[i])
	}
	return ""
}

func readHeader(cr *csv.Reader, file string, need ...string) (header, error) {
	rec, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	h := header{}
	for i, n := range rec {
		h[strings.TrimPrefix(strings.TrimSpace(n), "\ufeff")] = i
	}
	for _, n := range need {
		if _, ok := h[n]; !ok {
			return nil, fmt.Errorf("%s has no %s column", file, n)
		}
	}
	return h, nil
}

func (s *Source) eachMaxMind(fn func(Record) error) error {
	zr, err := zip.OpenReader(s.path) // nosemgrep: logline-unbounded-decompression -- each entry is read through capReader (maxDecompressed)
	if err != nil {
		return err
	}
	defer zr.Close()
	open := func(name string) (*csv.Reader, io.Closer, error) {
		f, err := zr.Open(name)
		if err != nil {
			return nil, nil, err
		}
		cr := csv.NewReader(bufio.NewReaderSize(capReader(f, maxDecompressed), 1<<20))
		cr.FieldsPerRecord = -1
		cr.ReuseRecord = true
		return cr, f, nil
	}
	// The places, by geoname_id: names only, the networks carry their
	// own coordinates and postal codes.
	places := map[string]Location{}
	cr, c, err := open(s.locations)
	if err != nil {
		return err
	}
	h, err := readHeader(cr, path.Base(s.locations), "geoname_id", "country_iso_code", "city_name")
	if err != nil {
		c.Close()
		return err
	}
	for line := 2; ; line++ {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			c.Close()
			return fmt.Errorf("%s line %d: %w", path.Base(s.locations), line, err)
		}
		places[h.get(rec, "geoname_id")] = Location{
			Continent: h.get(rec, "continent_name"), CountryCode: h.get(rec, "country_iso_code"), Country: h.get(rec, "country_name"),
			Region: h.get(rec, "subdivision_1_name"), City: h.get(rec, "city_name"), Timezone: h.get(rec, "time_zone"), Metro: h.get(rec, "metro_code"),
		}
	}
	c.Close()
	for _, file := range []string{s.blocks4, s.blocks6} {
		if file == "" {
			continue
		}
		if err := s.eachBlock(open, file, places, fn); err != nil {
			return err
		}
	}
	return nil
}

func (s *Source) eachBlock(open func(string) (*csv.Reader, io.Closer, error), file string, places map[string]Location, fn func(Record) error) error {
	cr, c, err := open(file)
	if err != nil {
		return err
	}
	defer c.Close()
	base := path.Base(file)
	h, err := readHeader(cr, base, "network", "geoname_id")
	if err != nil {
		return err
	}
	for line := 2; ; line++ {
		rec, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s line %d: %w", base, line, err)
		}
		p, err := netip.ParsePrefix(h.get(rec, "network"))
		if err != nil {
			return fmt.Errorf("%s line %d: %w", base, line, err)
		}
		v6 := !p.Addr().Is4()
		w := widePrefix(p)
		if v6 && mappedV4.Bits() <= w.Bits() && mappedV4.Contains(w.Addr()) {
			continue // a copy of an IPv4 network
		}
		r := Record{Prefixes: []netip.Prefix{w}, IPv6: v6}
		id := h.get(rec, "geoname_id")
		if id == "" {
			id = h.get(rec, "registered_country_geoname_id")
		}
		if loc, ok := places[id]; ok || h.get(rec, "latitude") != "" {
			loc.Postal, loc.Lat, loc.Lon = h.get(rec, "postal_code"), h.get(rec, "latitude"), h.get(rec, "longitude")
			r.Loc = loc
		}
		if err := fn(r); err != nil {
			return err
		}
	}
}

// Review is what a file holds, read whole before anything is loaded.
type Review struct {
	ID     string `json:"id,omitempty"`
	Format string `json:"format"`
	License
	File  string `json:"file,omitempty"`
	Date  string `json:"date,omitempty"`
	Bytes int64  `json:"bytes"`
	Counts
}

// Review reads the whole file and counts its rows. A row that does not
// read stops it with the line; so does a file with no networks.
func (s *Source) Review(name string) (*Review, error) {
	rv := &Review{Format: s.Format, License: LicenseOf(s.Format), File: path.Base(strings.ReplaceAll(name, "\\", "/")), Date: s.Date, Bytes: s.Bytes}
	err := s.Each(func(r Record) error {
		rv.Rows++
		if r.IPv6 {
			rv.IPv6++
		} else {
			rv.IPv4++
		}
		if r.Loc.empty() {
			rv.Skipped++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if rv.Rows == 0 {
		return nil, errors.New("the file has no networks")
	}
	return rv, nil
}
