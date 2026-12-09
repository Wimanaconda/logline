// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
)

// Every way of getting a release can fail, and each failure is said
// with what happened, what it left on the host and what to do next
// (docs/decisions/UPGRADE-NOTICES.md, D357-5): the page shows the
// command's words, so the words carry the remedy.

// ChecksumError is a file whose SHA-256 is not the one the signed
// manifest gives for it.
type ChecksumError struct {
	Version, Name string
	Got, Want     string
}

func (e *ChecksumError) Error() string {
	return fmt.Sprintf("the file is not release %s's %s: its SHA-256 is %s, the signed manifest says %s", e.Version, e.Name, e.Got, e.Want)
}

// SpaceError is a filesystem without room for a release.
type SpaceError struct {
	Dir        string
	Free, Need int64
}

func (e *SpaceError) Error() string {
	return fmt.Sprintf("%s has %s free and a release needs %s there while it is staged", e.Dir, human(e.Free), human(e.Need))
}

// Explained is a failure with what it left and what to do.
type Explained struct {
	Err error
	// Left says what the failure left on the host.
	Left string
	// Do says what to do next.
	Do string
}

func (e *Explained) Error() string {
	s := strings.TrimRight(e.Err.Error(), ". ")
	if e.Left != "" {
		s += ". " + e.Left
	}
	if e.Do != "" {
		s += ". " + e.Do
	}
	return s
}

func (e *Explained) Unwrap() error { return e.Err }

// The remedies, shared by the fetch, the stage and the engine's check.
const (
	nothingStaged = "Nothing was staged and nothing on the host changed"
	orUpload      = "or download the release in a browser and upload it with its manifest on Settings, Upgrade"
)

// Explain wraps a failure to fetch, verify or stage a release with what
// it left and what to do. An error it does not know is returned as it
// is; nil is nil.
func Explain(err error) error {
	if err == nil {
		return nil
	}
	var done *Explained
	if errors.As(err, &done) {
		return err
	}
	var (
		srv   *ServerError
		trunc *TruncatedError
		sum   *ChecksumError
		space *SpaceError
		uerr  *url.Error
		dns   *net.DNSError
		cert  *x509.UnknownAuthorityError
		host  x509.HostnameError
	)
	var (
		licOnly *LicenseSignedError
		minV    *MinVersionError
		down    *DowngradeError
	)
	switch {
	case errors.Is(err, ErrExpired):
		return &Explained{Err: err, Left: nothingStaged,
			Do: "Fetch the newest release instead (sudo logline upgrade fetch), or download a newer one on logline.cloud and upload it with its manifest on Settings, Upgrade"}
	case errors.As(err, &licOnly):
		return &Explained{Err: err, Left: nothingStaged,
			Do: "Fetch it again from logline.cloud, which serves the release key's manifest; a manifest that logline.cloud signed for a release after " + TransitionVersion + " is not one to install"}
	case errors.As(err, &minV):
		return &Explained{Err: err, Left: nothingStaged}
	case errors.As(err, &down):
		return &Explained{Err: err, Left: nothingStaged,
			Do: "A downgrade runs only from a shell on the host, as root: sudo logline upgrade --staged " + down.Version + " --force (the staged release), or the older binary's own sudo ./logline upgrade --force; a rollback of the last upgrade is sudo logline upgrade --rollback"}
	case errors.Is(err, ErrSignature):
		return &Explained{Err: err, Left: nothingStaged + ": an answer that does not carry the issuer's signature is never used",
			Do: "Ask again later. If it keeps failing, something between this host and logline.cloud changes the answer (a proxy that rewrites HTTPS, or " + ServerEnv + " pointing elsewhere): do not upgrade from it, and tell the maintainers at https://logline.cloud/security"}
	case errors.As(err, &sum):
		return &Explained{Err: err, Left: "It was not staged and the copy was removed; nothing on the host changed",
			Do: "Fetch it again. An upload must be the release's own " + sum.Name + ", as logline.cloud lists it, with that release's manifest"}
	case errors.As(err, &trunc):
		return &Explained{Err: err, Left: "The download was cut off: " + nothingStaged + ", and the partial file was removed",
			Do: "Fetch again; " + orUpload}
	case errors.As(err, &space), errors.Is(err, syscall.ENOSPC):
		return &Explained{Err: err, Left: nothingStaged + " (a partial file was removed)",
			Do: "Free space on the filesystem of /var/lib/logline (logline doctor's disk check says how much is free; older releases in /var/lib/logline/upgrades and old backups are the usual room), then fetch again"}
	case errors.As(err, &srv):
		switch {
		case srv.Status == http.StatusUnauthorized || srv.Status == http.StatusForbidden:
			return &Explained{Err: err, Left: nothingStaged,
				Do: "logline.cloud refused the download; try again later, " + orUpload}
		case srv.Status == http.StatusNotFound:
			return &Explained{Err: err, Left: nothingStaged, Do: "Check the version (logline.cloud lists the releases), or ask for the newest"}
		case srv.Status == http.StatusTooManyRequests:
			return &Explained{Err: err, Left: nothingStaged, Do: "logline.cloud was asked too often; wait a few minutes and try again"}
		case srv.Status >= 500:
			return &Explained{Err: err, Left: nothingStaged, Do: "logline.cloud had a problem answering; try again in a few minutes, " + orUpload}
		}
		return &Explained{Err: err, Left: nothingStaged}
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &dns), errors.As(err, &cert), errors.As(err, &host), errors.As(err, &uerr):
		return &Explained{Err: fmt.Errorf("logline.cloud did not answer: %w", err), Left: nothingStaged,
			Do: "Check that this host reaches https://logline.cloud on port 443 (through HTTPS_PROXY when it needs a proxy), then try again; " + orUpload}
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return &Explained{Err: fmt.Errorf("logline.cloud did not answer: %w", err), Left: nothingStaged,
			Do: "Check that this host reaches https://logline.cloud on port 443 (through HTTPS_PROXY when it needs a proxy), then try again; " + orUpload}
	}
	return err
}

// CheckRoom refuses a staging directory whose filesystem has less than
// need bytes free. free reports the free bytes of a path's filesystem
// (install.DiskFree); one that cannot tell lets the copy try.
func CheckRoom(dir string, need int64, free func(string) (int64, int64, error)) error {
	if free == nil || need <= 0 {
		return nil
	}
	f, _, err := free(dir)
	if err != nil {
		return nil
	}
	if f < need {
		return &SpaceError{Dir: dir, Free: f, Need: need}
	}
	return nil
}

// RoomFor is the space staging a release of size bytes takes at once:
// the download and the verified copy beside it, with a margin; a size
// the site did not give counts as the largest engine binary so far.
func RoomFor(size int64) int64 {
	const typical = 200 << 20
	if size <= 0 {
		size = typical
	}
	return 2*size + 64<<20
}

func human(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
