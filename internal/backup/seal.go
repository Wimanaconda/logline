// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Sealed objects (docs/BACKUP.md, "Encryption"): what a backup target
// holds when the host has a backup passphrase. Each object is the
// header, then the plaintext in chunks of SealChunk bytes, each sealed
// with XChaCha20-Poly1305 under a nonce made of the object's random
// prefix and the chunk's number, and with the chunk's last-or-not flag as
// its additional data, so chunks cannot be reordered, dropped or cut off
// without the object failing to open. The key is derived from the
// passphrase with Argon2id and the header's salt and parameters; one
// backup's objects share a salt, so the key is derived once a backup.
//
//	magic "LLSEAL1\n" | salt (16) | Argon2id time (4) | memory KiB (4) | threads (1) | nonce prefix (16) | chunks
const (
	sealMagic     = "LLSEAL1\n"
	sealHeaderLen = len(sealMagic) + 16 + 4 + 4 + 1 + 16
	// SealChunk is the plaintext in each sealed chunk.
	SealChunk = 64 << 10
)

// SealParams are Argon2id's costs; the header carries them, so an object
// opens with the costs it was sealed with.
type SealParams struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

// DefaultSealParams are the costs new backups are sealed with: about a
// tenth of a second and 64 MiB, once a backup.
var DefaultSealParams = SealParams{Time: 3, MemoryKiB: 64 << 10, Threads: 4}

// ErrNoPassphrase says an object is sealed and no passphrase was given.
var ErrNoPassphrase = errors.New("the backup is encrypted, and no backup passphrase was given")

// ErrSealOpen says a sealed object did not open: a wrong passphrase, or an
// object that was changed or cut short.
var ErrSealOpen = errors.New("the encrypted object does not open: a wrong backup passphrase, or the object was changed or cut short")

func deriveKey(passphrase []byte, salt []byte, p SealParams) (cipher.AEAD, error) {
	if len(passphrase) == 0 {
		return nil, ErrNoPassphrase
	}
	if p.Time == 0 || p.Threads == 0 || p.MemoryKiB < 8*uint32(p.Threads) || p.MemoryKiB > 4<<20 || p.Time > 64 {
		return nil, fmt.Errorf("the encrypted object's key parameters are out of range (time %d, memory %d KiB, threads %d)", p.Time, p.MemoryKiB, p.Threads)
	}
	key := argon2.IDKey(passphrase, salt, p.Time, p.MemoryKiB, p.Threads, chacha20poly1305.KeySize)
	return chacha20poly1305.NewX(key)
}

// Sealer seals one backup's objects: a key of its own from the passphrase
// and a fresh salt.
type Sealer struct {
	salt   [16]byte
	params SealParams
	aead   cipher.AEAD
}

// NewSealer derives a key from the passphrase under a new random salt.
func NewSealer(passphrase []byte) (*Sealer, error) {
	return newSealer(passphrase, DefaultSealParams)
}

func newSealer(passphrase []byte, p SealParams) (*Sealer, error) {
	s := &Sealer{params: p}
	if _, err := rand.Read(s.salt[:]); err != nil {
		return nil, err
	}
	aead, err := deriveKey(passphrase, s.salt[:], p)
	if err != nil {
		return nil, err
	}
	s.aead = aead
	return s, nil
}

// NoncePrefix is a new random prefix for one object.
func NoncePrefix() ([16]byte, error) {
	var p [16]byte
	_, err := rand.Read(p[:])
	return p, err
}

// SealedSize is the size of an object of n plaintext bytes once sealed.
func SealedSize(n int64) int64 {
	chunks := (n + SealChunk - 1) / SealChunk
	if chunks == 0 {
		chunks = 1
	}
	return int64(sealHeaderLen) + n + chunks*chacha20poly1305.Overhead
}

// Reader reads plain sealed under the nonce prefix. The same prefix over
// the same plaintext gives the same bytes, so a caller can read once for
// a checksum and again to send.
func (s *Sealer) Reader(plain io.Reader, prefix [16]byte) io.Reader {
	h := make([]byte, 0, sealHeaderLen)
	h = append(h, sealMagic...)
	h = append(h, s.salt[:]...)
	h = binary.BigEndian.AppendUint32(h, s.params.Time)
	h = binary.BigEndian.AppendUint32(h, s.params.MemoryKiB)
	h = append(h, s.params.Threads)
	h = append(h, prefix[:]...)
	return &sealReader{src: plain, aead: s.aead, prefix: prefix, out: h, cur: make([]byte, SealChunk), next: make([]byte, SealChunk), first: true}
}

type sealReader struct {
	src         io.Reader
	aead        cipher.AEAD
	prefix      [16]byte
	counter     uint64
	out         []byte // sealed bytes not yet returned
	cur, next   []byte
	curN        int
	curEOF      bool // the source ended with cur
	first, done bool
	err         error
}

// readChunk fills buf as far as the source goes: eof says it ended.
func readChunk(src io.Reader, buf []byte) (n int, eof bool, err error) {
	n, err = io.ReadFull(src, buf)
	switch {
	case err == nil:
		return n, false, nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return n, true, nil
	default:
		return n, false, err
	}
}

func nonce(prefix [16]byte, counter uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSizeX)
	copy(n, prefix[:])
	binary.BigEndian.PutUint64(n[16:], counter)
	return n
}

func finalFlag(final bool) []byte {
	if final {
		return []byte{1}
	}
	return []byte{0}
}

func (r *sealReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		r.err = r.seal()
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// seal seals the next chunk into out, reading one chunk ahead to know
// whether it is the last.
func (r *sealReader) seal() error {
	if r.first {
		r.first = false
		n, eof, err := readChunk(r.src, r.cur)
		if err != nil {
			return err
		}
		r.curN, r.curEOF = n, eof
	}
	final := r.curEOF
	var nextN int
	var nextEOF bool
	if !final {
		var err error
		if nextN, nextEOF, err = readChunk(r.src, r.next); err != nil {
			return err
		}
		final = nextN == 0 && nextEOF
	}
	r.out = r.aead.Seal(r.out[:0], nonce(r.prefix, r.counter), r.cur[:r.curN], finalFlag(final))
	r.counter++
	if final {
		r.done = true
		return nil
	}
	r.cur, r.next = r.next, r.cur
	r.curN, r.curEOF = nextN, nextEOF
	return nil
}

// IsSealed says whether the reader starts with a sealed object's magic;
// it does not consume anything.
func IsSealed(br *bufio.Reader) bool {
	b, err := br.Peek(len(sealMagic))
	return err == nil && bytes.Equal(b, []byte(sealMagic))
}

// Opener opens sealed objects with one passphrase, deriving the key of
// each salt once, so a backup's thousands of objects cost one derivation.
type Opener struct {
	passphrase []byte
	mu         sync.Mutex
	keys       map[string]cipher.AEAD
}

// NewOpener opens with the passphrase; nil opens nothing sealed.
func NewOpener(passphrase []byte) *Opener {
	return &Opener{passphrase: passphrase, keys: map[string]cipher.AEAD{}}
}

func (o *Opener) key(salt []byte, p SealParams) (cipher.AEAD, error) {
	if o == nil || len(o.passphrase) == 0 {
		return nil, ErrNoPassphrase
	}
	id := fmt.Sprintf("%x/%d/%d/%d", salt, p.Time, p.MemoryKiB, p.Threads)
	o.mu.Lock()
	defer o.mu.Unlock()
	if a, ok := o.keys[id]; ok {
		return a, nil
	}
	a, err := deriveKey(o.passphrase, salt, p)
	if err != nil {
		return nil, err
	}
	o.keys[id] = a
	return a, nil
}

// Reader reads the plaintext of the sealed object in r, which starts with
// the header. A chunk that does not open, a stream cut off before its
// last chunk, or bytes after it are ErrSealOpen.
func (o *Opener) Reader(r io.Reader) (io.Reader, error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, SealChunk+chacha20poly1305.Overhead+1)
	}
	h := make([]byte, sealHeaderLen)
	if _, err := io.ReadFull(br, h); err != nil {
		return nil, fmt.Errorf("reading the encrypted object's header: %w", err)
	}
	if string(h[:len(sealMagic)]) != sealMagic {
		return nil, errors.New("not an encrypted backup object")
	}
	at := len(sealMagic)
	salt := h[at : at+16]
	at += 16
	p := SealParams{Time: binary.BigEndian.Uint32(h[at:]), MemoryKiB: binary.BigEndian.Uint32(h[at+4:]), Threads: h[at+8]}
	at += 9
	var prefix [16]byte
	copy(prefix[:], h[at:at+16])
	aead, err := o.key(salt, p)
	if err != nil {
		return nil, err
	}
	return &openReader{src: br, aead: aead, prefix: prefix, buf: make([]byte, SealChunk+chacha20poly1305.Overhead)}, nil
}

type openReader struct {
	src     *bufio.Reader
	aead    cipher.AEAD
	prefix  [16]byte
	counter uint64
	buf     []byte
	out     []byte
	done    bool
	err     error
}

func (r *openReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		r.err = r.open()
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

func (r *openReader) open() error {
	n, eof, err := readChunk(r.src, r.buf)
	if err != nil {
		return err
	}
	if n < chacha20poly1305.Overhead {
		return ErrSealOpen // cut off: no chunk, or less than a tag
	}
	final := eof
	if !final {
		if _, perr := r.src.Peek(1); errors.Is(perr, io.EOF) {
			final = true
		} else if perr != nil {
			return perr
		}
	}
	plain, err := r.aead.Open(r.buf[:0], nonce(r.prefix, r.counter), r.buf[:n], finalFlag(final))
	if err != nil {
		return ErrSealOpen
	}
	r.counter++
	r.out = plain
	if final {
		r.done = true
	}
	return nil
}
