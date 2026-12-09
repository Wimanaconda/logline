// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package release

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"syscall"
	"testing"
)

// TestExplain: each failure of getting a release says what it left and
// what to do; what Explain does not know passes unchanged, and the
// cause stays reachable with errors.Is and errors.As.
func TestExplain(t *testing.T) {
	cases := []struct {
		err  error
		want []string
	}{
		{ErrSignature, []string{"signature does not verify", "never used", "do not upgrade from it"}},
		{&ChecksumError{Version: "1.4.1", Name: "logline-linux-amd64", Got: "aa", Want: "bb"}, []string{"is not release 1.4.1's", "copy was removed", "Fetch it again"}},
		{&TruncatedError{Name: "logline-linux-amd64", Got: 10, Want: 30}, []string{"10 of 30 bytes arrived", "cut off", "Fetch again"}},
		{&SpaceError{Dir: "/var/lib/logline/upgrades", Free: 1 << 20, Need: 464 << 20}, []string{"1.0 MiB free", "464.0 MiB", "Free space"}},
		{&fs.PathError{Op: "write", Path: "/var/lib/logline/upgrades/.incoming", Err: syscall.ENOSPC}, []string{"Free space"}},
		{&ServerError{Host: "logline.cloud", Status: http.StatusForbidden, Message: "revoked"}, []string{"answered 403: revoked", "refused the download", "upload it"}},
		{&ServerError{Host: "logline.cloud", Status: http.StatusNotFound, Message: "no such release"}, []string{"Check the version"}},
		{&ServerError{Host: "logline.cloud", Status: http.StatusTooManyRequests, Message: "slow down"}, []string{"wait a few minutes"}},
		{&ServerError{Host: "logline.cloud", Status: http.StatusBadGateway, Message: "Bad Gateway"}, []string{"had a problem answering"}},
		{fmt.Errorf("asking: %w", context.DeadlineExceeded), []string{"logline.cloud did not answer", "port 443"}},
	}
	for _, c := range cases {
		got := Explain(c.err)
		for _, w := range c.want {
			if !strings.Contains(got.Error(), w) {
				t.Errorf("%v: %q does not say %q", c.err, got, w)
			}
		}
		if !errors.Is(got, c.err) {
			t.Errorf("%v: the cause is lost", c.err)
		}
		if again := Explain(got); again.Error() != got.Error() {
			t.Errorf("explained twice: %q", again)
		}
	}
	plain := errors.New("something else")
	if Explain(plain) != plain || Explain(nil) != nil {
		t.Error("an unknown error is changed")
	}
}

// TestCheckRoom: a filesystem without twice the release and a margin
// free is refused before anything is written; one that cannot say lets
// the copy try.
func TestCheckRoom(t *testing.T) {
	free := func(n int64) func(string) (int64, int64, error) {
		return func(string) (int64, int64, error) { return n, 1 << 40, nil }
	}
	need := RoomFor(150 << 20)
	if need != 2*(150<<20)+64<<20 {
		t.Fatalf("room for 150 MiB: %d", need)
	}
	if err := CheckRoom("/x", need, free(need-1)); err == nil {
		t.Fatal("too little room was taken")
	} else if se := (*SpaceError)(nil); !errors.As(err, &se) || se.Need != need {
		t.Fatalf("not a SpaceError: %v", err)
	}
	if err := CheckRoom("/x", need, free(need)); err != nil {
		t.Fatalf("enough room refused: %v", err)
	}
	if err := CheckRoom("/x", need, func(string) (int64, int64, error) { return 0, 0, errors.New("unknown") }); err != nil {
		t.Fatalf("an unknown free space refused: %v", err)
	}
	if RoomFor(0) <= RoomFor(1) {
		t.Error("an unknown size counts as less than a known one")
	}
}
