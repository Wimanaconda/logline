// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestBuild writes a package from a fake ELF binary and reads it back
// with ar and tar readers of this test's own, checking the layout dpkg
// expects: debian-binary first, the control fields, md5sums for every
// file, the executable postinst, and the binary at /usr/bin/logline.
func TestBuild(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "logline")
	os.WriteFile(bin, append([]byte("\x7fELF"), bytes.Repeat([]byte{1}, 100)...), 0o755)
	readme := filepath.Join(dir, "README.md")
	os.WriteFile(readme, []byte("# Logline\n"), 0o644)
	lic := filepath.Join(dir, "LICENSE")
	os.WriteFile(lic, []byte("Apache\n"), 0o644)
	if _, err := Build(readme, "amd64", "0.1.0", dir, readme, lic, time.Now()); err == nil || !strings.Contains(err.Error(), "not a Linux") {
		t.Errorf("a non-ELF binary: %v", err)
	}
	path, err := Build(bin, "arm64", "v0.1.0", filepath.Join(dir, "out"), readme, lic, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "logline_0.1.0_arm64.deb" {
		t.Errorf("name = %s", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	members := readAr(t, b)
	if len(members) != 3 || members[0].name != "debian-binary" || string(members[0].body) != "2.0\n" || members[1].name != "control.tar.gz" || members[2].name != "data.tar.gz" {
		names := []string{}
		for _, m := range members {
			names = append(names, m.name)
		}
		t.Fatalf("members = %v", names)
	}
	control := readTar(t, members[1].body)
	for _, want := range []string{"Package: logline\n", "Version: 0.1.0\n", "Architecture: arm64\n", "Depends: systemd\n", "Description: ", "Free and open source under the Apache License 2.0"} {
		if !strings.Contains(string(control["./control"].body), want) {
			t.Errorf("control lacks %q:\n%s", want, control["./control"].body)
		}
	}
	post := string(control["./postinst"].body)
	if control["./postinst"].mode&0o111 == 0 || !strings.Contains(post, "logline install") || !strings.Contains(post, "sudo logline upgrade --yes)") || !strings.Contains(post, "sudo logline install --yes)") {
		t.Errorf("postinst: %o %s", control["./postinst"].mode, post)
	}
	// Since 1.9.0 there is no agreement to accept.
	for _, gone := range []string{"accept", "agreement", "closed source"} {
		if strings.Contains(post, gone) || strings.Contains(string(control["./control"].body), gone) {
			t.Errorf("the package still says %q", gone)
		}
	}
	sums := string(control["./md5sums"].body)
	for _, want := range []string{"  usr/bin/logline\n", "  usr/share/doc/logline/README.md\n", "  usr/share/doc/logline/copyright\n"} {
		if !strings.Contains(sums, want) {
			t.Errorf("md5sums lacks %q:\n%s", want, sums)
		}
	}
	data := readTar(t, members[2].body)
	if e, ok := data["./usr/bin/logline"]; !ok || e.mode != 0o755 || len(e.body) != 104 {
		t.Errorf("usr/bin/logline: %+v", e)
	}
	if e, ok := data["./usr/share/doc/logline/copyright"]; !ok || string(e.body) != "Apache\n" {
		t.Errorf("copyright: %+v", e)
	}
	for _, d := range []string{"./usr/", "./usr/bin/", "./usr/share/doc/logline/"} {
		if e, ok := data[d]; !ok || !e.dir {
			t.Errorf("directory %s missing", d)
		}
	}
}

type member struct {
	name string
	body []byte
}

type entry struct {
	mode int64
	body []byte
	dir  bool
}

func readAr(t *testing.T, b []byte) []member {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
		t.Fatalf("not an ar archive: %q", b[:8])
	}
	b = b[8:]
	var out []member
	for len(b) > 0 {
		if len(b) < 60 {
			t.Fatalf("short header: %d bytes", len(b))
		}
		hdr := b[:60]
		if string(hdr[58:60]) != "`\n" {
			t.Fatalf("bad header end %q", hdr[58:60])
		}
		size, err := strconv.Atoi(strings.TrimSpace(string(hdr[48:58])))
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimSpace(string(hdr[0:16]))
		b = b[60:]
		out = append(out, member{name: name, body: b[:size]})
		b = b[size:]
		if size%2 == 1 {
			b = b[1:]
		}
	}
	return out
}

func readTar(t *testing.T, gz []byte) map[string]entry {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	out := map[string]entry{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		out[h.Name] = entry{mode: h.Mode, body: body, dir: h.Typeflag == tar.TypeDir}
	}
	return out
}
