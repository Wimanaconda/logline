// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package wire is the SFTP version 3 packet encoding shared by the client
// in package sftp and the test server in package sftptest: the packet
// types, the status codes, the open and attribute flags, and a buffer
// and a reader for the fields (draft-ietf-secsh-filexfer-02, which is
// what OpenSSH's sftp-server speaks).
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Packet types.
const (
	Init     byte = 1
	Version  byte = 2
	Open     byte = 3
	Close    byte = 4
	Read     byte = 5
	Write    byte = 6
	Lstat    byte = 7
	Fstat    byte = 8
	Setstat  byte = 9
	Fsetstat byte = 10
	Opendir  byte = 11
	Readdir  byte = 12
	Remove   byte = 13
	Mkdir    byte = 14
	Rmdir    byte = 15
	Realpath byte = 16
	Stat     byte = 17
	Rename   byte = 18
	Readlink byte = 19
	Symlink  byte = 20
	Status   byte = 101
	Handle   byte = 102
	Data     byte = 103
	Name     byte = 104
	Attrs    byte = 105
	Extended byte = 200
)

// ProtocolVersion is the one version this code speaks.
const ProtocolVersion = 3

// Status codes.
const (
	OK               uint32 = 0
	EOF              uint32 = 1
	NoSuchFile       uint32 = 2
	PermissionDenied uint32 = 3
	Failure          uint32 = 4
	BadMessage       uint32 = 5
	NoConnection     uint32 = 6
	ConnectionLost   uint32 = 7
	OpUnsupported    uint32 = 8
)

// Open flags.
const (
	FlagRead   uint32 = 0x01
	FlagWrite  uint32 = 0x02
	FlagAppend uint32 = 0x04
	FlagCreat  uint32 = 0x08
	FlagTrunc  uint32 = 0x10
	FlagExcl   uint32 = 0x20
)

// Attribute flags.
const (
	AttrSize        uint32 = 0x01
	AttrUIDGID      uint32 = 0x02
	AttrPermissions uint32 = 0x04
	AttrACModTime   uint32 = 0x08
	AttrExtended    uint32 = 0x80000000
)

// MaxPacket bounds a packet either side accepts: OpenSSH's sftp-server
// takes 256 KiB, and a client asks for at most 64 KiB of data at once.
const MaxPacket = 1 << 20

// FileAttrs is the attribute block of a file.
type FileAttrs struct {
	Flags    uint32
	Size     uint64
	UID, GID uint32
	Perm     uint32 // st_mode: the type bits and the permission bits
	ATime    uint32
	MTime    uint32
	Extended [][2]string
}

// IsDir says the permissions, when present, mark a directory.
func (a FileAttrs) IsDir() bool {
	return a.Flags&AttrPermissions != 0 && a.Perm&0o170000 == 0o040000
}

// IsRegular says the permissions, when present, mark a regular file.
func (a FileAttrs) IsRegular() bool {
	return a.Flags&AttrPermissions != 0 && a.Perm&0o170000 == 0o100000
}

// Buffer builds a packet's fields.
type Buffer struct{ b []byte }

// Byte appends one byte.
func (b *Buffer) Byte(v byte) *Buffer { b.b = append(b.b, v); return b }

// Uint32 appends a big-endian uint32.
func (b *Buffer) Uint32(v uint32) *Buffer {
	b.b = binary.BigEndian.AppendUint32(b.b, v)
	return b
}

// Uint64 appends a big-endian uint64.
func (b *Buffer) Uint64(v uint64) *Buffer {
	b.b = binary.BigEndian.AppendUint64(b.b, v)
	return b
}

// String appends a length-prefixed string.
func (b *Buffer) String(s string) *Buffer {
	b.Uint32(uint32(len(s)))
	b.b = append(b.b, s...)
	return b
}

// Bytes appends a length-prefixed byte string.
func (b *Buffer) Bytes(p []byte) *Buffer {
	b.Uint32(uint32(len(p)))
	b.b = append(b.b, p...)
	return b
}

// Attrs appends an attribute block.
func (b *Buffer) Attrs(a FileAttrs) *Buffer {
	b.Uint32(a.Flags)
	if a.Flags&AttrSize != 0 {
		b.Uint64(a.Size)
	}
	if a.Flags&AttrUIDGID != 0 {
		b.Uint32(a.UID).Uint32(a.GID)
	}
	if a.Flags&AttrPermissions != 0 {
		b.Uint32(a.Perm)
	}
	if a.Flags&AttrACModTime != 0 {
		b.Uint32(a.ATime).Uint32(a.MTime)
	}
	if a.Flags&AttrExtended != 0 {
		b.Uint32(uint32(len(a.Extended)))
		for _, e := range a.Extended {
			b.String(e[0]).String(e[1])
		}
	}
	return b
}

// Payload is what was built.
func (b *Buffer) Payload() []byte { return b.b }

// Reader takes a packet's fields apart; the first error sticks and
// every later read returns zero values.
type Reader struct {
	b   []byte
	err error
}

// NewReader reads fields from a payload.
func NewReader(b []byte) *Reader { return &Reader{b: b} }

var errShort = errors.New("packet too short")

func (r *Reader) need(n int) bool {
	if r.err != nil {
		return false
	}
	if len(r.b) < n {
		r.err = errShort
		return false
	}
	return true
}

// Byte reads one byte.
func (r *Reader) Byte() byte {
	if !r.need(1) {
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

// Uint32 reads a big-endian uint32.
func (r *Reader) Uint32() uint32 {
	if !r.need(4) {
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

// Uint64 reads a big-endian uint64.
func (r *Reader) Uint64() uint64 {
	if !r.need(8) {
		return 0
	}
	v := binary.BigEndian.Uint64(r.b)
	r.b = r.b[8:]
	return v
}

// Bytes reads a length-prefixed byte string.
func (r *Reader) Bytes() []byte {
	n := r.Uint32()
	if r.err != nil || !r.need(int(n)) {
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// String reads a length-prefixed string.
func (r *Reader) String() string { return string(r.Bytes()) }

// Attrs reads an attribute block.
func (r *Reader) Attrs() FileAttrs {
	var a FileAttrs
	a.Flags = r.Uint32()
	if a.Flags&AttrSize != 0 {
		a.Size = r.Uint64()
	}
	if a.Flags&AttrUIDGID != 0 {
		a.UID, a.GID = r.Uint32(), r.Uint32()
	}
	if a.Flags&AttrPermissions != 0 {
		a.Perm = r.Uint32()
	}
	if a.Flags&AttrACModTime != 0 {
		a.ATime, a.MTime = r.Uint32(), r.Uint32()
	}
	if a.Flags&AttrExtended != 0 {
		n := r.Uint32()
		for i := uint32(0); i < n && r.err == nil; i++ {
			a.Extended = append(a.Extended, [2]string{r.String(), r.String()})
		}
	}
	return a
}

// Len is how many bytes are left.
func (r *Reader) Len() int { return len(r.b) }

// Err is the first error, if any field was short.
func (r *Reader) Err() error { return r.err }

// ReadPacket reads one framed packet: its type and its payload (the
// request id, when the type carries one, is the payload's first field).
func ReadPacket(r io.Reader) (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[:4])
	if n == 0 || n > MaxPacket {
		return 0, nil, fmt.Errorf("sftp: packet length %d is out of range", n)
	}
	payload := make([]byte, n-1)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return head[4], payload, nil
}

// WritePacket frames and writes one packet.
func WritePacket(w io.Writer, typ byte, payload []byte) error {
	if len(payload)+1 > MaxPacket {
		return fmt.Errorf("sftp: packet of %d bytes is too large", len(payload)+1)
	}
	frame := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint32(frame, uint32(len(payload)+1))
	frame[4] = typ
	copy(frame[5:], payload)
	_, err := w.Write(frame)
	return err
}
