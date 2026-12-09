// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

// fast keeps the tests quick; the format carries the parameters, so an
// object opens with whatever it was sealed with.
var fast = SealParams{Time: 1, MemoryKiB: 64, Threads: 1}

func seal(t *testing.T, s *Sealer, plain []byte) []byte {
	t.Helper()
	prefix, err := NoncePrefix()
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(s.Reader(bytes.NewReader(plain), prefix))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func open(o *Opener, sealed []byte) ([]byte, error) {
	r, err := o.Reader(bytes.NewReader(sealed))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestSealRoundTrip(t *testing.T) {
	s, err := newSealer([]byte("correct horse battery"), fast)
	if err != nil {
		t.Fatal(err)
	}
	o := NewOpener([]byte("correct horse battery"))
	for _, n := range []int{0, 1, SealChunk - 1, SealChunk, SealChunk + 1, 3 * SealChunk, 3*SealChunk + 5} {
		plain := make([]byte, n)
		rand.Read(plain)
		sealed := seal(t, s, plain)
		if int64(len(sealed)) != SealedSize(int64(n)) {
			t.Errorf("%d bytes: sealed %d, SealedSize says %d", n, len(sealed), SealedSize(int64(n)))
		}
		if !IsSealed(bufio.NewReader(bytes.NewReader(sealed))) {
			t.Errorf("%d bytes: not recognised as sealed", n)
		}
		if n > 64 && bytes.Contains(sealed, plain[:64]) {
			t.Errorf("%d bytes: the plaintext shows in the sealed object", n)
		}
		got, err := open(o, sealed)
		if err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%d bytes: round trip: %v, %d bytes back", n, err, len(got))
		}
	}
	if len(o.keys) != 1 {
		t.Errorf("one backup's objects derived %d keys, want 1", len(o.keys))
	}
}

func TestSealDeterministicPerPrefix(t *testing.T) {
	s, err := newSealer([]byte("passphrase one"), fast)
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("event line\n"), 20000)
	prefix, _ := NoncePrefix()
	a, _ := io.ReadAll(s.Reader(bytes.NewReader(plain), prefix))
	b, _ := io.ReadAll(s.Reader(bytes.NewReader(plain), prefix))
	if !bytes.Equal(a, b) {
		t.Error("the same prefix gave different bytes; a checksum pass would not match the upload")
	}
	other, _ := NoncePrefix()
	c, _ := io.ReadAll(s.Reader(bytes.NewReader(plain), other))
	if bytes.Equal(a, c) {
		t.Error("two prefixes gave the same bytes")
	}
}

func TestSealRefuses(t *testing.T) {
	s, err := newSealer([]byte("the right one"), fast)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, 3*SealChunk+100)
	rand.Read(plain)
	sealed := seal(t, s, plain)
	chunk := SealChunk + 16

	if _, err := open(NewOpener([]byte("the wrong one")), sealed); !errors.Is(err, ErrSealOpen) {
		t.Errorf("wrong passphrase: %v", err)
	}
	if _, err := open(NewOpener(nil), sealed); !errors.Is(err, ErrNoPassphrase) {
		t.Errorf("no passphrase: %v", err)
	}
	right := NewOpener([]byte("the right one"))
	// Cut off at a chunk boundary: the last chunk read was not sealed as
	// the last.
	if _, err := open(right, sealed[:sealHeaderLen+2*chunk]); !errors.Is(err, ErrSealOpen) {
		t.Errorf("cut at a chunk boundary: %v", err)
	}
	// Cut off inside a chunk, and after the header alone.
	if _, err := open(right, sealed[:len(sealed)-7]); !errors.Is(err, ErrSealOpen) {
		t.Errorf("cut inside a chunk: %v", err)
	}
	if _, err := open(right, sealed[:sealHeaderLen]); !errors.Is(err, ErrSealOpen) {
		t.Errorf("header alone: %v", err)
	}
	// A flipped byte, two chunks swapped.
	flipped := append([]byte(nil), sealed...)
	flipped[sealHeaderLen+chunk+10] ^= 1
	if _, err := open(right, flipped); !errors.Is(err, ErrSealOpen) {
		t.Errorf("flipped byte: %v", err)
	}
	swapped := append([]byte(nil), sealed[:sealHeaderLen]...)
	swapped = append(swapped, sealed[sealHeaderLen+chunk:sealHeaderLen+2*chunk]...)
	swapped = append(swapped, sealed[sealHeaderLen:sealHeaderLen+chunk]...)
	swapped = append(swapped, sealed[sealHeaderLen+2*chunk:]...)
	if _, err := open(right, swapped); !errors.Is(err, ErrSealOpen) {
		t.Errorf("swapped chunks: %v", err)
	}
	// Bytes after the last chunk.
	if _, err := open(right, append(append([]byte(nil), sealed...), 0)); !errors.Is(err, ErrSealOpen) {
		t.Errorf("trailing byte: %v", err)
	}
	if IsSealed(bufio.NewReader(bytes.NewReader([]byte("\x1f\x8b plain gzip")))) {
		t.Error("a gzip archive reads as sealed")
	}
}
