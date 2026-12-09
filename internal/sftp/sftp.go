// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package sftp is a small SFTP (version 3) client for the backup copies
// to another host: open, read, write, stat, list, rename, remove, over
// golang.org/x/crypto/ssh, with nothing else. Requests are pipelined,
// so a ClickHouse part of thousands of small files and an archive of
// gigabytes both move at the link's speed rather than its latency, and
// the one connection serves the copy's parallel workers. The server's
// host key is pinned: a connection to a host presenting another key is
// refused before any secret is sent.
package sftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/sftp/wire"
)

// Config says which host, as whom, and which host key to expect.
type Config struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"` // 22 when 0
	User string `json:"user"`
	// PrivateKey is a PEM-encoded private key (OpenSSH, PKCS#1 or
	// PKCS#8, unencrypted); Password is the alternative. One is needed.
	PrivateKey string `json:"private_key,omitempty"`
	Password   string `json:"password,omitempty"`
	// HostKey is the server's public key in authorized_keys format
	// (`ssh-ed25519 AAAA...`), as ScanHostKey returns it. Dial refuses a
	// server presenting any other key, and refuses to connect at all
	// without one.
	HostKey string `json:"host_key"`
	// Timeout bounds the connection and the handshake; 30 seconds when 0.
	Timeout time.Duration `json:"-"`
}

// Validate checks the configuration without connecting.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return errors.New("a host is needed")
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("port %d is out of range", c.Port)
	}
	if c.User == "" {
		return errors.New("a user is needed")
	}
	if c.PrivateKey == "" && c.Password == "" {
		return errors.New("a private key or a password is needed")
	}
	if c.PrivateKey != "" {
		if _, err := ssh.ParsePrivateKey([]byte(c.PrivateKey)); err != nil {
			return fmt.Errorf("the private key: %w", err)
		}
	}
	if c.HostKey != "" {
		if _, err := ParseHostKey(c.HostKey); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) port() int {
	if c.Port == 0 {
		return 22
	}
	return c.Port
}

// Addr is host:port.
func (c Config) Addr() string { return net.JoinHostPort(c.Host, strconv.Itoa(c.port())) }

// dial connects to the server once the outbound allow-list and the
// address policy let it (docs/OUTBOUND.md).
func (c Config) dial(ctx context.Context) (net.Conn, error) {
	if err := egress.Check(egress.PurposeSFTP, c.Addr()); err != nil {
		return nil, err
	}
	return (&net.Dialer{Timeout: c.timeout()}).DialContext(ctx, "tcp", c.Addr())
}

func (c Config) timeout() time.Duration {
	if c.Timeout == 0 {
		return 30 * time.Second
	}
	return c.Timeout
}

func (c Config) auth() ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if c.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(c.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("the private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if c.Password != "" {
		methods = append(methods, ssh.Password(c.Password))
	}
	return methods, nil
}

// ParseHostKey parses a public key in authorized_keys format.
func ParseHostKey(s string) (ssh.PublicKey, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(s)))
	if err != nil {
		return nil, fmt.Errorf("the host key %q: %w", s, err)
	}
	return key, nil
}

// FormatHostKey renders a public key in authorized_keys format, one line
// without the newline.
func FormatHostKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// Fingerprint is the SHA256 fingerprint ssh prints for a key.
func Fingerprint(key ssh.PublicKey) string { return ssh.FingerprintSHA256(key) }

// preferredHostKeyAlgos is the order a scan asks a host for its key in:
// ed25519 first, as ssh itself prefers, so the fingerprint shown is the
// one people check on the host.
var preferredHostKeyAlgos = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA,
}

// algosFor lists the host key algorithms a pinned key can be presented
// with, so the host offers that key and not another of its keys.
func algosFor(key ssh.PublicKey) []string {
	switch key.Type() {
	case ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	default:
		return []string{key.Type()}
	}
}

// ScanHostKey connects to the host and returns the host key it presents,
// without authenticating; the caller shows its fingerprint and, once it
// is confirmed, pins it in the configuration. A host presents one key
// per connection, the first of its keys in the order asked for; the
// pinned connection then asks for that key's kind alone.
func ScanHostKey(ctx context.Context, c Config) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	scanned := errors.New("scanned")
	cfg := &ssh.ClientConfig{
		User:              "logline-host-key-scan",
		Timeout:           c.timeout(),
		HostKeyAlgorithms: preferredHostKeyAlgos,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return scanned
		},
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_, _, _, err = ssh.NewClientConn(conn, c.Addr(), cfg)
	if got != nil {
		return got, nil
	}
	if err == nil {
		return nil, fmt.Errorf("%s presented no host key", c.Addr())
	}
	return nil, fmt.Errorf("%s: %w", c.Addr(), err)
}

// Client is one SFTP session.
type Client struct {
	conn *ssh.Client
	sess *ssh.Session
	w    io.WriteCloser

	wmu    sync.Mutex // one packet at a time on the wire
	mu     sync.Mutex // pending and the id counter
	nextID uint32
	pend   map[uint32]chan response
	err    error // set when the reader stops; every later request fails with it
	done   chan struct{}
}

type response struct {
	typ     byte
	payload []byte
}

// Dial connects, authenticates, and starts the SFTP subsystem.
func Dial(ctx context.Context, c Config) (*Client, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.HostKey == "" {
		return nil, fmt.Errorf("no host key is pinned for %s", c.Addr())
	}
	hostKey, err := ParseHostKey(c.HostKey)
	if err != nil {
		return nil, err
	}
	methods, err := c.auth()
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: c.User, Auth: methods, HostKeyCallback: ssh.FixedHostKey(hostKey), HostKeyAlgorithms: algosFor(hostKey), Timeout: c.timeout()}
	nc, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	sc, chans, reqs, err := ssh.NewClientConn(nc, c.Addr(), cfg)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("%s: %w", c.Addr(), err)
	}
	conn := ssh.NewClient(sc, chans, reqs)
	sess, err := conn.NewSession()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%s: %w", c.Addr(), err)
	}
	w, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		conn.Close()
		return nil, err
	}
	r, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		conn.Close()
		return nil, err
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		sess.Close()
		conn.Close()
		return nil, fmt.Errorf("%s does not offer the sftp subsystem: %w", c.Addr(), err)
	}
	cl := &Client{conn: conn, sess: sess, w: w, pend: map[uint32]chan response{}, done: make(chan struct{})}
	if err := wire.WritePacket(w, wire.Init, new(wire.Buffer).Uint32(wire.ProtocolVersion).Payload()); err != nil {
		cl.Close()
		return nil, err
	}
	typ, payload, err := readWithTimeout(r, c.timeout())
	if err != nil {
		cl.Close()
		return nil, fmt.Errorf("%s: reading the sftp version: %w", c.Addr(), err)
	}
	if typ != wire.Version {
		cl.Close()
		return nil, fmt.Errorf("%s: expected an sftp version packet, got type %d", c.Addr(), typ)
	}
	if v := wire.NewReader(payload).Uint32(); v != wire.ProtocolVersion {
		cl.Close()
		return nil, fmt.Errorf("%s speaks sftp version %d, not %d", c.Addr(), v, wire.ProtocolVersion)
	}
	go cl.read(r)
	return cl, nil
}

// readWithTimeout reads the version packet, giving up after d.
func readWithTimeout(r io.Reader, d time.Duration) (byte, []byte, error) {
	type result struct {
		typ     byte
		payload []byte
		err     error
	}
	ch := make(chan result, 1)
	go func() {
		typ, payload, err := wire.ReadPacket(r)
		ch <- result{typ, payload, err}
	}()
	select {
	case res := <-ch:
		return res.typ, res.payload, res.err
	case <-time.After(d):
		return 0, nil, errors.New("timed out")
	}
}

// read delivers every reply to the request waiting for it, and on the
// first failure fails every request still waiting.
func (c *Client) read(r io.Reader) {
	defer close(c.done)
	for {
		typ, payload, err := wire.ReadPacket(r)
		if err != nil {
			c.mu.Lock()
			if c.err == nil {
				c.err = fmt.Errorf("sftp connection lost: %w", err)
			}
			for id, ch := range c.pend {
				close(ch)
				delete(c.pend, id)
			}
			c.mu.Unlock()
			return
		}
		if len(payload) < 4 {
			continue
		}
		id := wire.NewReader(payload[:4]).Uint32()
		c.mu.Lock()
		ch := c.pend[id]
		delete(c.pend, id)
		c.mu.Unlock()
		if ch != nil {
			ch <- response{typ, payload[4:]}
		}
	}
}

// Close ends the session and the connection.
func (c *Client) Close() error {
	c.w.Close()
	err := c.sess.Close()
	if cerr := c.conn.Close(); err == nil {
		err = cerr
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return err
}

// call is one pending request.
type call struct {
	id uint32
	ch chan response
}

// start sends a request and returns the handle to wait on; build writes
// the fields after the request id.
func (c *Client) start(typ byte, build func(b *wire.Buffer)) (*call, error) {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return nil, c.err
	}
	c.nextID++
	id := c.nextID
	ch := make(chan response, 1)
	c.pend[id] = ch
	c.mu.Unlock()
	b := new(wire.Buffer).Uint32(id)
	build(b)
	c.wmu.Lock()
	err := wire.WritePacket(c.w, typ, b.Payload())
	c.wmu.Unlock()
	if err != nil {
		c.mu.Lock()
		delete(c.pend, id)
		c.mu.Unlock()
		return nil, err
	}
	return &call{id: id, ch: ch}, nil
}

// wait returns a request's reply; a cancelled context ends the whole
// session, since the reply cannot be left on the wire.
func (c *Client) wait(ctx context.Context, cl *call) (byte, []byte, error) {
	select {
	case res, ok := <-cl.ch:
		if !ok {
			c.mu.Lock()
			err := c.err
			c.mu.Unlock()
			if err == nil {
				err = errors.New("sftp connection closed")
			}
			return 0, nil, err
		}
		return res.typ, res.payload, nil
	case <-ctx.Done():
		c.Close()
		return 0, nil, ctx.Err()
	}
}

// request sends and waits.
func (c *Client) request(ctx context.Context, typ byte, build func(b *wire.Buffer)) (byte, []byte, error) {
	cl, err := c.start(typ, build)
	if err != nil {
		return 0, nil, err
	}
	return c.wait(ctx, cl)
}

// Error is the server's refusal of a request.
type Error struct {
	Op      string
	Path    string
	Code    uint32
	Message string
}

func (e *Error) Error() string {
	msg := e.Message
	if msg == "" {
		msg = statusName(e.Code)
	}
	if e.Path != "" {
		return fmt.Sprintf("sftp %s %s: %s", e.Op, e.Path, msg)
	}
	return fmt.Sprintf("sftp %s: %s", e.Op, msg)
}

// Is makes a no-such-file status match ErrNotFound and an EOF match
// io.EOF.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrNotFound:
		return e.Code == wire.NoSuchFile
	case io.EOF:
		return e.Code == wire.EOF
	}
	return false
}

// ErrNotFound says the file or directory is not there.
var ErrNotFound = errors.New("not found")

func statusName(code uint32) string {
	switch code {
	case wire.OK:
		return "ok"
	case wire.EOF:
		return "end of file"
	case wire.NoSuchFile:
		return "no such file"
	case wire.PermissionDenied:
		return "permission denied"
	case wire.Failure:
		return "failure"
	case wire.BadMessage:
		return "bad message"
	case wire.OpUnsupported:
		return "operation unsupported"
	}
	return fmt.Sprintf("status %d", code)
}

// status turns a reply into an error: nil for an OK status, *Error for
// any other status, and an error for a reply of the wrong type.
func status(op, p string, typ byte, payload []byte) error {
	if typ != wire.Status {
		return fmt.Errorf("sftp %s %s: unexpected reply type %d", op, p, typ)
	}
	r := wire.NewReader(payload)
	code := r.Uint32()
	msg := ""
	if r.Len() > 0 {
		msg = r.String()
	}
	if code == wire.OK {
		return nil
	}
	return &Error{Op: op, Path: p, Code: code, Message: msg}
}

// Stat describes a path; ErrNotFound when there is nothing there.
func (c *Client) Stat(ctx context.Context, p string) (wire.FileAttrs, error) {
	typ, payload, err := c.request(ctx, wire.Stat, func(b *wire.Buffer) { b.String(p) })
	if err != nil {
		return wire.FileAttrs{}, err
	}
	if typ == wire.Attrs {
		r := wire.NewReader(payload)
		a := r.Attrs()
		return a, r.Err()
	}
	return wire.FileAttrs{}, status("stat", p, typ, payload)
}

// Mkdir makes one directory.
func (c *Client) Mkdir(ctx context.Context, p string) error {
	typ, payload, err := c.request(ctx, wire.Mkdir, func(b *wire.Buffer) { b.String(p).Attrs(wire.FileAttrs{}) })
	if err != nil {
		return err
	}
	return status("mkdir", p, typ, payload)
}

// MkdirAll makes a directory and the missing ones above it.
func (c *Client) MkdirAll(ctx context.Context, p string) error {
	if _, err := c.Stat(ctx, p); err == nil {
		return nil
	}
	parent := path.Dir(strings.TrimRight(p, "/"))
	if parent != "" && parent != "." && parent != "/" && parent != p {
		if err := c.MkdirAll(ctx, parent); err != nil {
			return err
		}
	}
	if err := c.Mkdir(ctx, p); err != nil {
		if a, serr := c.Stat(ctx, p); serr == nil && a.IsDir() {
			return nil // made by another worker meanwhile
		}
		return err
	}
	return nil
}

// Remove removes a file.
func (c *Client) Remove(ctx context.Context, p string) error {
	typ, payload, err := c.request(ctx, wire.Remove, func(b *wire.Buffer) { b.String(p) })
	if err != nil {
		return err
	}
	return status("remove", p, typ, payload)
}

// Rmdir removes an empty directory.
func (c *Client) Rmdir(ctx context.Context, p string) error {
	typ, payload, err := c.request(ctx, wire.Rmdir, func(b *wire.Buffer) { b.String(p) })
	if err != nil {
		return err
	}
	return status("rmdir", p, typ, payload)
}

// Rename renames a file; servers refuse when the destination exists.
func (c *Client) Rename(ctx context.Context, from, to string) error {
	typ, payload, err := c.request(ctx, wire.Rename, func(b *wire.Buffer) { b.String(from).String(to) })
	if err != nil {
		return err
	}
	return status("rename", from, typ, payload)
}

// Entry is one directory entry.
type Entry struct {
	Name  string
	Attrs wire.FileAttrs
}

// ReadDir lists a directory (without . and ..).
func (c *Client) ReadDir(ctx context.Context, p string) ([]Entry, error) {
	typ, payload, err := c.request(ctx, wire.Opendir, func(b *wire.Buffer) { b.String(p) })
	if err != nil {
		return nil, err
	}
	if typ != wire.Handle {
		return nil, status("opendir", p, typ, payload)
	}
	handle := wire.NewReader(payload).String()
	defer c.closeHandle(ctx, handle)
	var out []Entry
	for {
		typ, payload, err := c.request(ctx, wire.Readdir, func(b *wire.Buffer) { b.String(handle) })
		if err != nil {
			return nil, err
		}
		if typ == wire.Status {
			if err := status("readdir", p, typ, payload); errors.Is(err, io.EOF) {
				return out, nil
			} else if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("sftp readdir %s: an ok status instead of names", p)
		}
		if typ != wire.Name {
			return nil, fmt.Errorf("sftp readdir %s: unexpected reply type %d", p, typ)
		}
		r := wire.NewReader(payload)
		n := r.Uint32()
		for i := uint32(0); i < n && r.Err() == nil; i++ {
			name := r.String()
			_ = r.String() // the long name
			attrs := r.Attrs()
			if name == "." || name == ".." {
				continue
			}
			out = append(out, Entry{Name: name, Attrs: attrs})
		}
		if r.Err() != nil {
			return nil, fmt.Errorf("sftp readdir %s: %w", p, r.Err())
		}
	}
}

func (c *Client) closeHandle(ctx context.Context, handle string) error {
	typ, payload, err := c.request(ctx, wire.Close, func(b *wire.Buffer) { b.String(handle) })
	if err != nil {
		return err
	}
	return status("close", "", typ, payload)
}

// File is an open remote file.
type File struct {
	c      *Client
	ctx    context.Context
	path   string
	handle string
	off    int64

	// writes in flight
	writes []*call
	werr   error

	// reads in flight, each for readChunk bytes from its offset
	reads []pendingRead
	buf   []byte
	eof   bool
}

type pendingRead struct {
	call *call
	off  int64
	n    int
}

const (
	writeChunk = 32 << 10 // what OpenSSH's sftp client sends per packet
	readChunk  = 64 << 10
	inFlight   = 32 // packets outstanding per file: 1 MiB of writes, 2 MiB of reads
)

func (c *Client) open(ctx context.Context, p string, flags uint32) (*File, error) {
	typ, payload, err := c.request(ctx, wire.Open, func(b *wire.Buffer) { b.String(p).Uint32(flags).Attrs(wire.FileAttrs{}) })
	if err != nil {
		return nil, err
	}
	if typ != wire.Handle {
		return nil, status("open", p, typ, payload)
	}
	return &File{c: c, ctx: ctx, path: p, handle: wire.NewReader(payload).String()}, nil
}

// Create opens a file for writing, making or truncating it.
func (c *Client) Create(ctx context.Context, p string) (*File, error) {
	return c.open(ctx, p, wire.FlagWrite|wire.FlagCreat|wire.FlagTrunc)
}

// Open opens a file for reading.
func (c *Client) Open(ctx context.Context, p string) (*File, error) {
	return c.open(ctx, p, wire.FlagRead)
}

// Write sends the data in chunks, keeping several packets in flight;
// errors surface here or at Close.
func (f *File) Write(p []byte) (int, error) {
	if f.werr != nil {
		return 0, f.werr
	}
	n := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > writeChunk {
			chunk = chunk[:writeChunk]
		}
		off := f.off
		cl, err := f.c.start(wire.Write, func(b *wire.Buffer) { b.String(f.handle).Uint64(uint64(off)).Bytes(chunk) })
		if err != nil {
			f.werr = err
			return n, err
		}
		f.writes = append(f.writes, cl)
		f.off += int64(len(chunk))
		n += len(chunk)
		p = p[len(chunk):]
		if len(f.writes) >= inFlight {
			if err := f.drain(1); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// drain waits for the oldest n writes (all when n is 0).
func (f *File) drain(n int) error {
	if n == 0 || n > len(f.writes) {
		n = len(f.writes)
	}
	for i := 0; i < n; i++ {
		typ, payload, err := f.c.wait(f.ctx, f.writes[i])
		if err == nil {
			err = status("write", f.path, typ, payload)
		}
		if err != nil && f.werr == nil {
			f.werr = err
		}
	}
	f.writes = f.writes[n:]
	return f.werr
}

// Read returns the next bytes, reading ahead so the link stays busy.
func (f *File) Read(p []byte) (int, error) {
	for len(f.buf) == 0 {
		if f.eof {
			return 0, io.EOF
		}
		// Keep the window full, then take the oldest reply.
		for len(f.reads) < inFlight {
			off := f.off
			cl, err := f.c.start(wire.Read, func(b *wire.Buffer) { b.String(f.handle).Uint64(uint64(off)).Uint32(readChunk) })
			if err != nil {
				return 0, err
			}
			f.reads = append(f.reads, pendingRead{call: cl, off: off, n: readChunk})
			f.off += readChunk
		}
		pr := f.reads[0]
		f.reads = f.reads[1:]
		typ, payload, err := f.c.wait(f.ctx, pr.call)
		if err != nil {
			return 0, err
		}
		if typ == wire.Status {
			err := status("read", f.path, typ, payload)
			if errors.Is(err, io.EOF) {
				f.eof = true
				f.discardReads()
				continue
			}
			if err == nil {
				err = fmt.Errorf("sftp read %s: an ok status instead of data", f.path)
			}
			return 0, err
		}
		if typ != wire.Data {
			return 0, fmt.Errorf("sftp read %s: unexpected reply type %d", f.path, typ)
		}
		r := wire.NewReader(payload)
		data := r.Bytes()
		if r.Err() != nil {
			return 0, fmt.Errorf("sftp read %s: %w", f.path, r.Err())
		}
		f.buf = data
		if len(data) < pr.n {
			// A short read: the requests already in flight sit past a
			// gap. Drop them and continue from where this one ended.
			f.discardReads()
			f.off = pr.off + int64(len(data))
		}
	}
	n := copy(p, f.buf)
	f.buf = f.buf[n:]
	return n, nil
}

// discardReads waits out the reads in flight and forgets them.
func (f *File) discardReads() {
	for _, pr := range f.reads {
		f.c.wait(f.ctx, pr.call) // best effort: the replies are dropped either way
	}
	f.reads = nil
}

// Close finishes the writes in flight and closes the handle.
func (f *File) Close() error {
	err := f.drain(0)
	f.discardReads()
	if cerr := f.c.closeHandle(f.ctx, f.handle); err == nil {
		err = cerr
	}
	return err
}
