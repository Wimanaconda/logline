// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package sftptest is an SFTP server for tests: an SSH server on a
// loopback port with a generated host key, one user with a password and
// an optional authorized key, and an in-memory tree behind the handful
// of SFTP requests the client sends. It lists directories two entries
// at a time and refuses to rename onto an existing file, as OpenSSH's
// sftp-server does.
package sftptest

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Wimanaconda/logline/internal/sftp"
	"github.com/Wimanaconda/logline/internal/sftp/wire"
)

// Server is the fake host.
type Server struct {
	Host     string
	Port     int
	User     string
	Password string
	// HostKey is the host's public key in authorized_keys format.
	HostKey string

	// refuse, when set, makes every open for writing, mkdir, remove
	// and rename fail with permission denied (SetRefuse).
	refuse bool

	t        testing.TB
	config   *ssh.ServerConfig
	listener net.Listener
	mu       sync.Mutex
	nodes    map[string]*node
	handles  map[string]*handle
	nextH    int
	conns    int
}

type node struct {
	dir   bool
	data  []byte
	mtime time.Time
}

type handle struct {
	path    string
	dir     bool
	entries []string
	pos     int
}

// New starts a server for one user; authorized, when not nil, is a
// public key accepted for that user besides the password. It stops with
// the test.
func New(t testing.TB, user, password string, authorized ssh.PublicKey) *Server {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{User: user, Password: password, t: t, nodes: map[string]*node{"/": {dir: true, mtime: time.Now()}}, handles: map[string]*handle{}}
	s.HostKey = sftp.FormatHostKey(signer.PublicKey())
	s.config = &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if c.User() == user && string(pw) == password {
				return nil, nil
			}
			return nil, &authError{}
		},
	}
	if authorized != nil {
		s.config.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == user && string(key.Marshal()) == string(authorized.Marshal()) {
				return nil, nil
			}
			return nil, &authError{}
		}
	}
	s.config.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.listener = ln
	host, port, _ := net.SplitHostPort(ln.Addr().String()) // cannot fail: the listener's address is host:port
	s.Host = host
	s.Port, _ = strconv.Atoi(port) // cannot fail: the port of a listener is a number
	t.Cleanup(func() { ln.Close() })
	go s.accept()
	return s
}

type authError struct{}

func (*authError) Error() string { return "no" }

// Config is a client configuration for the server with the password.
func (s *Server) Config() sftp.Config {
	return sftp.Config{Host: s.Host, Port: s.Port, User: s.User, Password: s.Password, HostKey: s.HostKey, Timeout: 10 * time.Second}
}

// Files is a copy of every regular file, by absolute path.
func (s *Server) Files() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]byte{}
	for p, n := range s.nodes {
		if !n.dir {
			out[p] = append([]byte(nil), n.data...)
		}
	}
	return out
}

// Paths lists every regular file's path, sorted.
func (s *Server) Paths() []string {
	files := s.Files()
	out := make([]string, 0, len(files))
	for p := range files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Put stores a file, making the directories above it.
func (s *Server) Put(p string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p = clean(p)
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		if s.nodes[d] == nil {
			s.nodes[d] = &node{dir: true, mtime: time.Now()}
		}
	}
	s.nodes[p] = &node{data: append([]byte(nil), data...), mtime: time.Now()}
}

// SetRefuse turns the refusal of every write on or off.
func (s *Server) SetRefuse(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = on
}

// Connections is how many SSH connections were accepted.
func (s *Server) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func clean(p string) string {
	p = path.Clean("/" + p)
	return p
}

func (s *Server) accept() {
	for {
		nc, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.serveConn(nc)
	}
}

func (s *Server) serveConn(nc net.Conn) {
	defer nc.Close()
	conn, chans, reqs, err := ssh.NewServerConn(nc, s.config)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			newCh.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range requests {
				if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
					req.Reply(true, nil)
					go s.serveSFTP(ch)
					continue
				}
				req.Reply(false, nil)
			}
		}()
	}
}

func (s *Server) serveSFTP(ch ssh.Channel) {
	defer ch.Close()
	for {
		typ, payload, err := wire.ReadPacket(ch)
		if err != nil {
			return
		}
		if typ == wire.Init {
			wire.WritePacket(ch, wire.Version, new(wire.Buffer).Uint32(wire.ProtocolVersion).Payload())
			continue
		}
		r := wire.NewReader(payload)
		id := r.Uint32()
		rtyp, reply := s.handle(typ, r)
		if err := wire.WritePacket(ch, rtyp, append(new(wire.Buffer).Uint32(id).Payload(), reply...)); err != nil {
			return
		}
	}
}

func statusReply(code uint32, msg string) (byte, []byte) {
	return wire.Status, new(wire.Buffer).Uint32(code).String(msg).String("").Payload()
}

func (s *Server) attrs(n *node) wire.FileAttrs {
	a := wire.FileAttrs{Flags: wire.AttrSize | wire.AttrPermissions | wire.AttrACModTime, Size: uint64(len(n.data)), Perm: 0o100644, MTime: uint32(n.mtime.Unix()), ATime: uint32(n.mtime.Unix())}
	if n.dir {
		a.Perm = 0o040755
		a.Size = 4096
	}
	return a
}

// handle answers one request; the lock is held throughout, which keeps
// the tree consistent under the client's parallel workers.
func (s *Server) handle(typ byte, r *wire.Reader) (byte, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch typ {
	case wire.Realpath:
		p := clean(r.String())
		return wire.Name, new(wire.Buffer).Uint32(1).String(p).String(p).Attrs(wire.FileAttrs{}).Payload()
	case wire.Stat, wire.Lstat:
		p := clean(r.String())
		n := s.nodes[p]
		if n == nil {
			return statusReply(wire.NoSuchFile, "no such file")
		}
		return wire.Attrs, new(wire.Buffer).Attrs(s.attrs(n)).Payload()
	case wire.Fstat:
		h := s.handles[r.String()]
		if h == nil || s.nodes[h.path] == nil {
			return statusReply(wire.Failure, "bad handle")
		}
		return wire.Attrs, new(wire.Buffer).Attrs(s.attrs(s.nodes[h.path])).Payload()
	case wire.Setstat, wire.Fsetstat:
		return statusReply(wire.OK, "")
	case wire.Open:
		p := clean(r.String())
		flags := r.Uint32()
		r.Attrs()
		if flags&(wire.FlagWrite|wire.FlagCreat|wire.FlagTrunc|wire.FlagAppend) != 0 && s.refuse {
			return statusReply(wire.PermissionDenied, "permission denied")
		}
		n := s.nodes[p]
		switch {
		case n != nil && n.dir:
			return statusReply(wire.Failure, "is a directory")
		case n == nil && flags&wire.FlagCreat == 0:
			return statusReply(wire.NoSuchFile, "no such file")
		case n != nil && flags&wire.FlagExcl != 0:
			return statusReply(wire.Failure, "file exists")
		case n == nil:
			if s.nodes[path.Dir(p)] == nil || !s.nodes[path.Dir(p)].dir {
				return statusReply(wire.NoSuchFile, "no such directory")
			}
			n = &node{mtime: time.Now()}
			s.nodes[p] = n
		case flags&wire.FlagTrunc != 0:
			n.data = nil
		}
		return s.newHandle(p, false, nil)
	case wire.Opendir:
		p := clean(r.String())
		n := s.nodes[p]
		if n == nil {
			return statusReply(wire.NoSuchFile, "no such file")
		}
		if !n.dir {
			return statusReply(wire.Failure, "not a directory")
		}
		var entries []string
		for q := range s.nodes {
			if q != p && path.Dir(q) == p {
				entries = append(entries, path.Base(q))
			}
		}
		sort.Strings(entries)
		return s.newHandle(p, true, entries)
	case wire.Readdir:
		h := s.handles[r.String()]
		if h == nil || !h.dir {
			return statusReply(wire.Failure, "bad handle")
		}
		if h.pos >= len(h.entries) {
			return statusReply(wire.EOF, "end of file")
		}
		end := h.pos + 2
		if end > len(h.entries) {
			end = len(h.entries)
		}
		b := new(wire.Buffer).Uint32(uint32(end - h.pos))
		for _, name := range h.entries[h.pos:end] {
			n := s.nodes[path.Join(h.path, name)]
			a := wire.FileAttrs{}
			if n != nil {
				a = s.attrs(n)
			}
			b.String(name).String("---------- 1 u g 0 Jan  1 00:00 " + name).Attrs(a)
		}
		h.pos = end
		return wire.Name, b.Payload()
	case wire.Close:
		hid := r.String()
		if s.handles[hid] == nil {
			return statusReply(wire.Failure, "bad handle")
		}
		delete(s.handles, hid)
		return statusReply(wire.OK, "")
	case wire.Read:
		h := s.handles[r.String()]
		off := r.Uint64()
		n := r.Uint32()
		if h == nil || h.dir {
			return statusReply(wire.Failure, "bad handle")
		}
		data := s.nodes[h.path].data
		if off >= uint64(len(data)) {
			return statusReply(wire.EOF, "end of file")
		}
		end := off + uint64(n)
		if end > uint64(len(data)) {
			end = uint64(len(data))
		}
		return wire.Data, new(wire.Buffer).Bytes(data[off:end]).Payload()
	case wire.Write:
		h := s.handles[r.String()]
		off := r.Uint64()
		data := r.Bytes()
		if h == nil || h.dir {
			return statusReply(wire.Failure, "bad handle")
		}
		n := s.nodes[h.path]
		if need := int(off) + len(data); need > len(n.data) {
			n.data = append(n.data, make([]byte, need-len(n.data))...)
		}
		copy(n.data[off:], data)
		n.mtime = time.Now()
		return statusReply(wire.OK, "")
	case wire.Remove:
		p := clean(r.String())
		if s.refuse {
			return statusReply(wire.PermissionDenied, "permission denied")
		}
		n := s.nodes[p]
		if n == nil {
			return statusReply(wire.NoSuchFile, "no such file")
		}
		if n.dir {
			return statusReply(wire.Failure, "is a directory")
		}
		delete(s.nodes, p)
		return statusReply(wire.OK, "")
	case wire.Mkdir:
		p := clean(r.String())
		if s.refuse {
			return statusReply(wire.PermissionDenied, "permission denied")
		}
		if s.nodes[p] != nil {
			return statusReply(wire.Failure, "file exists")
		}
		if parent := s.nodes[path.Dir(p)]; parent == nil || !parent.dir {
			return statusReply(wire.NoSuchFile, "no such directory")
		}
		s.nodes[p] = &node{dir: true, mtime: time.Now()}
		return statusReply(wire.OK, "")
	case wire.Rmdir:
		p := clean(r.String())
		if s.refuse {
			return statusReply(wire.PermissionDenied, "permission denied")
		}
		n := s.nodes[p]
		if n == nil {
			return statusReply(wire.NoSuchFile, "no such file")
		}
		if !n.dir {
			return statusReply(wire.Failure, "not a directory")
		}
		for q := range s.nodes {
			if q != p && path.Dir(q) == p {
				return statusReply(wire.Failure, "directory not empty")
			}
		}
		delete(s.nodes, p)
		return statusReply(wire.OK, "")
	case wire.Rename:
		from, to := clean(r.String()), clean(r.String())
		if s.refuse {
			return statusReply(wire.PermissionDenied, "permission denied")
		}
		n := s.nodes[from]
		if n == nil {
			return statusReply(wire.NoSuchFile, "no such file")
		}
		if s.nodes[to] != nil {
			return statusReply(wire.Failure, "file exists")
		}
		if parent := s.nodes[path.Dir(to)]; parent == nil || !parent.dir {
			return statusReply(wire.NoSuchFile, "no such directory")
		}
		delete(s.nodes, from)
		s.nodes[to] = n
		return statusReply(wire.OK, "")
	}
	return statusReply(wire.OpUnsupported, "unsupported")
}

func (s *Server) newHandle(p string, dir bool, entries []string) (byte, []byte) {
	s.nextH++
	hid := "h" + strconv.Itoa(s.nextH)
	s.handles[hid] = &handle{path: p, dir: dir, entries: entries}
	return wire.Handle, new(wire.Buffer).String(hid).Payload()
}
