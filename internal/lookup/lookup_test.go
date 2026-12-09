// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package lookup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	tab, err := Parse("Geo.csv", strings.NewReader("\xEF\xBB\xBFip,country,city\n10.0.0.1,DE,Berlin\n10.0.0.2,FR\n\n10.0.0.1,XX,Dup\n"))
	if err != nil {
		t.Fatal(err)
	}
	if tab.Name != "geo" || len(tab.Fields) != 3 || len(tab.Rows) != 3 || tab.Rows[1][2] != "" {
		t.Errorf("parsed: %+v", tab)
	}
	idx, err := tab.Index([]string{"ip"})
	if err != nil || len(idx) != 2 || idx["10.0.0.1"][1] != "DE" {
		t.Errorf("index: %v %v", idx, err)
	}
	if _, err := tab.Index([]string{"nope"}); err == nil {
		t.Error("an unknown key field was accepted")
	}
	for _, bad := range []struct{ name, csv string }{
		{"Bad Name", "a\n1\n"}, {"x", ""}, {"x", "a,b\n1,2,3\n"}, {"x", "a,a\n1,2\n"}, {"x", "a,\"b c\"\n1,2\n"},
	} {
		var ve *ValidationError
		if _, err := Parse(bad.name, strings.NewReader(bad.csv)); !errors.As(err, &ve) {
			t.Errorf("%q %q: %v", bad.name, bad.csv, err)
		}
	}
	if got := string(tab.CSV()); !strings.HasPrefix(got, "ip,country,city\n10.0.0.1,DE,Berlin\n") {
		t.Errorf("csv = %q", got)
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if all, err := s.List(); err != nil || len(all) != 0 {
		t.Fatalf("empty: %v %v", all, err)
	}
	tab, _ := Parse("geo", strings.NewReader("ip,country\n10.0.0.1,DE\n"))
	m, err := s.Put(tab, "where addresses are", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if m.Rows != 1 || m.Hash == "" || m.Description != "where addresses are" || m.UpdatedBy != "admin" {
		t.Errorf("meta: %+v", m)
	}
	if _, err := os.Stat(filepath.Join(dir, Dir, "geo.csv")); err != nil {
		t.Error(err)
	}
	back, err := s.Read("geo")
	if err != nil || len(back.Rows) != 1 || back.Rows[0][1] != "DE" {
		t.Errorf("read: %+v %v", back, err)
	}
	// A replace keeps the description and the creation time.
	tab2, _ := Parse("geo", strings.NewReader("ip,country\n10.0.0.1,DE\n10.0.0.2,FR\n"))
	m2, err := s.Put(tab2, "", "pat")
	if err != nil || m2.Rows != 2 || m2.Description != "where addresses are" || !m2.CreatedAt.Equal(m.CreatedAt) || m2.Hash == m.Hash {
		t.Errorf("replace: %+v %v", m2, err)
	}
	if _, err := s.Describe("geo", "new words", "pat"); err != nil {
		t.Error(err)
	}
	if got, _ := s.Get("geo"); got.Description != "new words" {
		t.Errorf("describe: %+v", got)
	}
	if b, err := s.Bytes("geo"); err != nil || !strings.HasPrefix(string(b), "ip,country\n") {
		t.Errorf("bytes: %q %v", b, err)
	}
	if err := s.Delete("geo"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("geo"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, Dir, "geo.csv")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the file stayed")
	}
}
