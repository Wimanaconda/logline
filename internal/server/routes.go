// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"strings"
	"sync"
)

// The route table (#412). Every route the server answers goes through
// routeMux, which records it: the guard require built for it, or the
// reason it is open without a sign-in. HandleFunc takes only what
// require returns, so a route cannot be registered without a guard or
// an explicit public mark with its reason; routes_test.go walks the
// table (the public routes are an allow-list there, and the matrix in
// docs/AUTH.md is generated from it).

// guarded is what require returns: the wrapped handler and the guard it
// asks, so the mux can record the guard with the route.
type guarded struct {
	g     guard
	h     http.HandlerFunc
	inner http.HandlerFunc // the handler require wraps, for the audit test
}

func (g *guarded) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.h(w, r) }

// route is one entry of the table.
type route struct {
	// Pattern is the mux pattern, "METHOD /path" (or "/path" for every
	// method).
	Pattern string
	// Guard is what the route asks of its caller; nil for a public one.
	Guard *guard
	// Public is why the route needs no sign-in; "" for a guarded one.
	Public string
	// handler is the function behind the route, for the audit test.
	handler any
}

// Method is the pattern's method, "" for every method.
func (r route) Method() string {
	if m, _, ok := strings.Cut(r.Pattern, " "); ok {
		return m
	}
	return ""
}

// Path is the pattern's path.
func (r route) Path() string {
	if _, p, ok := strings.Cut(r.Pattern, " "); ok {
		return p
	}
	return r.Pattern
}

// routeMux is the server's mux with the table beside it.
type routeMux struct {
	mux    *http.ServeMux
	mu     sync.Mutex
	routes []route
}

func newRouteMux() *routeMux { return &routeMux{mux: http.NewServeMux()} }

// HandleFunc registers a guarded route: h comes from Server.require.
func (m *routeMux) HandleFunc(pattern string, h *guarded) {
	g := h.g
	m.add(route{Pattern: pattern, Guard: &g, handler: h.inner}, h)
}

// public registers a route that answers without a sign-in, with the
// reason; the route table test holds the list of them.
func (m *routeMux) public(pattern, reason string, h http.Handler) {
	if strings.TrimSpace(reason) == "" {
		panic("public route " + pattern + " without a reason")
	}
	m.add(route{Pattern: pattern, Public: reason, handler: h}, h)
}

func (m *routeMux) add(rt route, h http.Handler) {
	m.mu.Lock()
	m.routes = append(m.routes, rt)
	m.mu.Unlock()
	// Every route arrives here through s.require (a guard) or public (a
	// reason); TestRouteTable holds both lists.
	m.mux.Handle(rt.Pattern, h) // nosemgrep: logline-route-without-guard
}

func (m *routeMux) ServeHTTP(w http.ResponseWriter, r *http.Request) { m.mux.ServeHTTP(w, r) }

// table is a copy of the routes in the order they were registered.
func (m *routeMux) table() []route {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]route(nil), m.routes...)
}

// public registers an unauthenticated route on the server's mux.
func (s *Server) public(pattern, reason string, h http.HandlerFunc) {
	s.mux.public(pattern, reason, h)
}
