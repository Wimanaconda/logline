// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Test cases for routes.yml (`semgrep --test`). Not built: the go tool
// skips directories that begin with a dot.
package server

import "net/http"

func (s *Server) routes() {
	// ok: logline-route-without-guard, logline-route-open-handler-reviewed
	s.mux.HandleFunc("GET /api/macros", s.require(search, s.handleMacros))
	// ok: logline-route-without-guard, logline-route-open-handler-reviewed
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	// ok: logline-route-without-guard, logline-route-open-handler-reviewed
	s.mux.HandleFunc("GET /embed/{token}", s.handleEmbed)
	// ok: logline-route-without-guard
	s.mux.Handle("GET /static/", http.StripPrefix("/static/", fileServer))
	// ruleid: logline-route-open-handler-reviewed
	s.mux.HandleFunc("GET /api/users", s.handleUsers)
	// ruleid: logline-route-without-guard
	s.mux.HandleFunc("POST /api/export", func(w http.ResponseWriter, r *http.Request) {})
	// ruleid: logline-route-without-guard
	s.mux.Handle("GET /api/files/", http.FileServer(http.Dir("/var/lib/logline")))
}
