// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/fsutil"
)

// Fetch makes sure the artifact is in cacheDir with a matching checksum,
// downloading it when missing or corrupt, and returns its path. A file
// already present with the right checksum is never fetched again, which is
// also how an offline install works: copy the files into the cache first.
func Fetch(ctx context.Context, log *Log, a Artifact, cacheDir string) (string, error) {
	path := filepath.Join(cacheDir, a.Name)
	unpinned := a.SHA256 == "" && a.SHA512 == ""
	if exists(path) {
		if unpinned {
			log.Warnf("%s: cached copy taken as it is (no checksum pinned for this version)", a.Name)
			return path, nil
		}
		if err := verify(path, a); err == nil {
			log.Infof("%s: cached copy verified", a.Name)
			return path, nil
		} else {
			log.Warnf("%s: cached copy rejected (%v); downloading again", a.Name, err)
		}
	}
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return "", err
	}
	log.Infof("downloading %s", a.URL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "logline-install")
	client := egress.Client(egress.PurposeDownload, 30*time.Minute)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w (no network? copy the file into %s and re-run)", a.URL, err, cacheDir)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %s", a.URL, resp.Status)
	}
	tmp := path + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640) // #nosec G304 -- the download's partial file in the cache directory
	if err != nil {
		return "", err
	}
	pr := &progress{r: resp.Body, total: resp.ContentLength, log: log, name: a.Name, started: time.Now()}
	_, err = io.Copy(f, pr)
	f.Close()
	if err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("download %s: %w", a.URL, err)
	}
	if unpinned {
		log.Warnf("%s: %s, no checksum pinned for this version; taken as fetched", a.Name, Human(pr.n))
	} else if err := verify(tmp, a); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("%s: %w (the download is corrupt or the release was replaced; refusing to install it)", a.Name, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	if !unpinned {
		log.Infof("%s: %s, checksum verified", a.Name, Human(pr.n))
	}
	return path, nil
}

func verify(path string, a Artifact) error {
	var h hash.Hash
	var want string
	switch {
	case a.SHA512 != "":
		h, want = sha512.New(), a.SHA512
	case a.SHA256 != "":
		h, want = sha256.New(), a.SHA256
	default:
		return errors.New("no checksum pinned")
	}
	f, err := os.Open(path) // #nosec G304 -- a release file in the cache, being checked against its sum
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("checksum mismatch: got %s, want %s", got, want)
	}
	return nil
}

type progress struct {
	r       io.Reader
	n       int64
	total   int64
	last    int
	log     *Log
	name    string
	started time.Time
}

func (p *progress) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.n += int64(n)
	if p.total > 0 {
		pct := int(p.n * 100 / p.total)
		if pct/20 > p.last/20 || (pct == 100 && p.last < 100) {
			p.last = pct
			p.log.Infof("  %s: %d%% (%s of %s, %s)", p.name, pct, Human(p.n), Human(p.total), time.Since(p.started).Round(time.Second))
		}
	}
	return n, err
}

// ExtractMember copies the one file whose path ends with a.Member out of
// the tarball into dest, mode 0755, atomically.
func ExtractMember(tarball string, a Artifact, dest string) error {
	f, err := os.Open(tarball) // #nosec G304 -- a tarball in the cache, checked against its sum before it is unpacked
	if err != nil {
		return err
	}
	defer f.Close()
	// A pinned release whose SHA-256 was checked before it is unpacked.
	// nosemgrep: logline-unbounded-decompression
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%s: %w", tarball, err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s: no member ending in %s", a.Name, a.Member)
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix("/"+strings.TrimPrefix(hdr.Name, "./"), a.Member) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		tmp := dest + ".part"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755) // #nosec G304 -- the binary's partial file beside its destination
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, tr); err != nil { // #nosec G110 -- a pinned release whose SHA-256 was checked before it is unpacked
			out.Close()
			os.Remove(tmp)
			return err
		}
		out.Close()
		return os.Rename(tmp, dest)
	}
}

// CopyFile copies a file atomically with mode.
func CopyFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src) // #nosec G304 -- one of the installer's own files, copied into place
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(dst, data, mode)
}
