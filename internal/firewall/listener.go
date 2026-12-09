// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
)

// Listener wraps a listener for a scope ("" for the main listener,
// which carries two scopes and is judged per request): a connection
// whose peer is on an enforced deny list is closed as it is accepted,
// before any TLS handshake (D-FW-6); and when the scope has a
// connection limit, the connections past it are marked busy (Busy), so
// the server answers them 503 and closes them (D-FW-9). A nil guard
// returns ln as it is.
func (g *Guard) Listener(ln net.Listener, scope string) net.Listener {
	if g == nil {
		return ln
	}
	return &listener{Listener: ln, g: g, scope: scope}
}

type listener struct {
	net.Listener
	g     *Guard
	scope string
	open  atomic.Int64
}

func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if l.g.RefuseAtAccept(l.scope, AddrOf(c.RemoteAddr().String())) {
			c.Close() // best effort: the peer is refused either way
			continue
		}
		limit := 0
		if l.scope != "" {
			limit = l.g.MaxConnections(l.scope)
		}
		if limit > 0 && l.open.Load() >= int64(limit) {
			return &conn{Conn: c, busy: true}, nil
		}
		l.open.Add(1)
		return &conn{Conn: c, release: func() { l.open.Add(-1) }}, nil
	}
}

// Open is how many connections the listener holds that count against
// its limit.
func (l *listener) Open() int64 { return l.open.Load() }

type conn struct {
	net.Conn
	busy    bool
	release func()
	once    sync.Once
}

func (c *conn) Close() error {
	c.once.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return c.Conn.Close()
}

// Busy says a connection came past its listener's limit. It sees
// through TLS.
func Busy(c net.Conn) bool {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	fc, ok := c.(*conn)
	return ok && fc.busy
}

type busyKey struct{}

// ConnContext is an http.Server's ConnContext that marks the requests
// of a busy connection (BusyRequest).
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if Busy(c) {
		return context.WithValue(ctx, busyKey{}, true)
	}
	return ctx
}

// BusyRequest says the request came on a connection past the limit.
func BusyRequest(ctx context.Context) bool {
	b, _ := ctx.Value(busyKey{}).(bool)
	return b
}
