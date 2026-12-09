// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// mkdeb builds the Debian package of a logline binary, for the people who
// prefer apt (DESIGN.md section 8): the binary at /usr/bin/logline, the
// README and the licence under /usr/share/doc/logline, and a postinst
// that says what to run next. The package installs nothing else: the
// services, ClickHouse and Vector come from `logline install`, which
// copies the binary to /usr/local/bin as it does from a download, so a
// host set up from the package upgrades with `logline upgrade` run from
// the newly installed /usr/bin/logline. The archive is written with the
// standard library alone (ar, tar, gzip), so no dpkg tooling is needed
// to build it.
//
//	go run ./cmd/mkdeb --binary dist/logline-linux-amd64 --arch amd64 --version 1.0.0 --out dist/
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5" // #nosec G501 -- the md5sums file Debian packages carry, not a security check
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	binary := flag.String("binary", "", "the logline binary to package (built for linux)")
	arch := flag.String("arch", "amd64", "Debian architecture: amd64 or arm64")
	version := flag.String("version", "", "package version (the engine's; a Debian revision may follow, 1.0.0-1)")
	out := flag.String("out", "dist", "directory for the .deb")
	readme := flag.String("readme", "README.md", "the README to ship under /usr/share/doc/logline")
	license := flag.String("license", "LICENSE", "the licence (the Apache License 2.0) to ship as /usr/share/doc/logline/copyright")
	flag.Parse()
	if *binary == "" || *version == "" {
		fmt.Fprintln(os.Stderr, "usage: mkdeb --binary PATH --version X.Y.Z [--arch amd64|arm64] [--out DIR]")
		os.Exit(2)
	}
	if *arch != "amd64" && *arch != "arm64" {
		fmt.Fprintf(os.Stderr, "mkdeb: architecture %q is not amd64 or arm64\n", *arch)
		os.Exit(2)
	}
	now, err := buildTime(os.Getenv("SOURCE_DATE_EPOCH"), time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkdeb:", err)
		os.Exit(2)
	}
	path, err := Build(*binary, *arch, *version, *out, *readme, *license, now)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkdeb:", err)
		os.Exit(1)
	}
	fmt.Println(path)
}

// buildTime is the time the package's files carry: SOURCE_DATE_EPOCH
// (seconds since 1970, the release tag's commit time in the release
// recipe), so two builds of a tag make the same bytes
// (scripts/release-check.sh); now when it is not set.
func buildTime(epoch string, now time.Time) (time.Time, error) {
	if epoch == "" {
		return now, nil
	}
	n, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || n < 0 {
		return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH %q is not a count of seconds", epoch)
	}
	return time.Unix(n, 0).UTC(), nil
}

// Build writes <out>/logline_<version>_<arch>.deb and returns its path.
func Build(binary, arch, version, out, readme, license string, now time.Time) (string, error) {
	bin, err := os.ReadFile(binary) // #nosec G304 -- the binary the release recipe names
	if err != nil {
		return "", err
	}
	if !bytes.HasPrefix(bin, []byte("\x7fELF")) {
		return "", fmt.Errorf("%s is not a Linux (ELF) binary; build with GOOS=linux", binary)
	}
	docs := map[string][]byte{}
	for name, src := range map[string]string{"README.md": readme, "copyright": license} {
		if src == "" {
			continue
		}
		b, err := os.ReadFile(src) // #nosec G304 -- the README and license the release recipe names
		if err != nil {
			return "", err
		}
		docs[name] = b
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return "", err
	}
	version = strings.ReplaceAll(strings.TrimPrefix(version, "v"), "_", "-")
	path := filepath.Join(out, fmt.Sprintf("logline_%s_%s.deb", version, arch))
	f, err := os.Create(path) // #nosec G304 -- the package in the output directory the release recipe names
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := write(f, bin, docs, arch, version, now); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// write lays the package out: the ar archive with debian-binary, the
// control tarball and the data tarball, in that order.
func write(w io.Writer, bin []byte, docs map[string][]byte, arch, version string, now time.Time) error {
	// data.tar.gz
	var data bytes.Buffer
	md5s := &strings.Builder{}
	dz := gzip.NewWriter(&data)
	dt := tar.NewWriter(dz)
	dirs := []string{"./usr/", "./usr/bin/", "./usr/share/", "./usr/share/doc/", "./usr/share/doc/logline/"}
	for _, d := range dirs {
		if err := dt.WriteHeader(&tar.Header{Name: d, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: now, Uname: "root", Gname: "root", Format: tar.FormatGNU}); err != nil {
			return err
		}
	}
	files := []struct {
		name string
		mode int64
		body []byte
	}{{"./usr/bin/logline", 0o755, bin}}
	for _, n := range []string{"README.md", "copyright"} {
		if b, ok := docs[n]; ok {
			files = append(files, struct {
				name string
				mode int64
				body []byte
			}{"./usr/share/doc/logline/" + n, 0o644, b})
		}
	}
	installed := int64(0)
	for _, fl := range files {
		if err := dt.WriteHeader(&tar.Header{Name: fl.name, Typeflag: tar.TypeReg, Mode: fl.mode, Size: int64(len(fl.body)), ModTime: now, Uname: "root", Gname: "root", Format: tar.FormatGNU}); err != nil {
			return err
		}
		if _, err := dt.Write(fl.body); err != nil {
			return err
		}
		fmt.Fprintf(md5s, "%x  %s\n", md5.Sum(fl.body), strings.TrimPrefix(fl.name, "./")) // #nosec G401 -- the md5sums file Debian packages carry, not a security check
		installed += int64(len(fl.body))
	}
	if err := dt.Close(); err != nil {
		return err
	}
	if err := dz.Close(); err != nil {
		return err
	}

	// control.tar.gz
	control := fmt.Sprintf(`Package: logline
Version: %s
Section: admin
Priority: optional
Architecture: %s
Maintainer: Logline <noreply@logline.cloud>
Installed-Size: %d
Depends: systemd
Homepage: https://logline.cloud
Description: single-host log search platform with an SPL-compatible query language
 Logline ingests logs with Vector into ClickHouse and searches them with
 SPL, from a web UI and a command line. This package ships the logline
 binary; on an Ubuntu host, 'sudo logline install' then sets up the
 services, ClickHouse and Vector (see /usr/share/doc/logline/README.md).
 Free and open source under the Apache License 2.0; the terms are in
 /usr/share/doc/logline/copyright.
`, version, arch, (installed+1023)/1024)
	postinst := `#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    if [ -f /etc/logline/install.json ]; then
        echo "logline: the host is installed; move it to this version with: sudo logline upgrade"
        echo "logline: (unattended: sudo logline upgrade --yes)"
    else
        echo "logline: to set this host up (ClickHouse, Vector, the services): sudo logline install"
        echo "logline: (unattended: sudo logline install --yes)"
    fi
fi
exit 0
`
	var ctrl bytes.Buffer
	cz := gzip.NewWriter(&ctrl)
	ct := tar.NewWriter(cz)
	if err := ct.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: now, Uname: "root", Gname: "root", Format: tar.FormatGNU}); err != nil {
		return err
	}
	for _, fl := range []struct {
		name string
		mode int64
		body string
	}{{"./control", 0o644, control}, {"./md5sums", 0o644, md5s.String()}, {"./postinst", 0o755, postinst}} {
		if err := ct.WriteHeader(&tar.Header{Name: fl.name, Typeflag: tar.TypeReg, Mode: fl.mode, Size: int64(len(fl.body)), ModTime: now, Uname: "root", Gname: "root", Format: tar.FormatGNU}); err != nil {
			return err
		}
		if _, err := io.WriteString(ct, fl.body); err != nil {
			return err
		}
	}
	if err := ct.Close(); err != nil {
		return err
	}
	if err := cz.Close(); err != nil {
		return err
	}

	// The ar archive: a global header, then each member with a 60-byte
	// header padded to an even size.
	if _, err := io.WriteString(w, "!<arch>\n"); err != nil {
		return err
	}
	for _, m := range []struct {
		name string
		body []byte
	}{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", ctrl.Bytes()}, {"data.tar.gz", data.Bytes()}} {
		if err := arMember(w, m.name, m.body, now); err != nil {
			return err
		}
	}
	return nil
}

func arMember(w io.Writer, name string, body []byte, now time.Time) error {
	hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, now.Unix(), 0, 0, "100644", len(body))
	if len(hdr) != 60 {
		return fmt.Errorf("ar header for %s is %d bytes", name, len(hdr))
	}
	if _, err := io.WriteString(w, hdr); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	if len(body)%2 == 1 {
		if _, err := io.WriteString(w, "\n"); err != nil {
			return err
		}
	}
	return nil
}
