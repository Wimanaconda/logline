// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"

	"github.com/Wimanaconda/logline"
	"github.com/Wimanaconda/logline/internal/install"
)

// Logline is open source under the Apache License 2.0 since 1.9.0 and
// needs no license, lease, check-in or agreement. The endpoints the
// License page and the first-run agreement page called stay until 2.0
// (docs/VERSIONING.md): each answers 200 with the fields it had, holding
// values that mean "nothing to do", changes nothing, and says it is
// deprecated with the Deprecation and Link headers.

// deprecationLink is the Link header a deprecated license endpoint sends.
const deprecationLink = `<https://logline.cloud/docs/licensing>; rel="deprecation"`

// licenseSummary is the one line that stands where the license's status
// was shown.
const licenseSummary = "open source under the Apache License 2.0; no license is needed"

// openLicense is the license status every answer that carried one keeps:
// /api/health's license, /api/settings' engine.license, the license
// endpoints' status and `logline license show --json`.
func openLicense() map[string]any {
	return map[string]any{"mode": "licensed", "required": false, "license": "Apache-2.0", "summary": licenseSummary}
}

// deprecated marks the answer of an endpoint that goes away in 2.0.
func deprecated(w http.ResponseWriter) {
	w.Header().Set("Deprecation", "true")
	w.Header().Set("Link", deprecationLink)
}

// noLicense is the answer of the endpoints that installed or renewed a
// license: ok, nothing done.
func noLicense(w http.ResponseWriter, extra map[string]any) {
	deprecated(w)
	out := map[string]any{"ok": true, "required": false, "message": install.NoLicenseNote, "status": openLicense()}
	for k, v := range extra {
		out[k] = v
	}
	writeJSON(w, http.StatusOK, out)
}

// handleLicenseBeacon is GET /api/license/beacon: there is no check-in
// and no beacon; the body keeps the check-in's top-level fields, empty.
func (s *Server) handleLicenseBeacon(w http.ResponseWriter, r *http.Request) {
	deprecated(w)
	writeJSON(w, http.StatusOK, map[string]any{"license": "", "host": "", "version": s.cfg.Version, "mode": "licensed", "events_24h": 0, "bytes_24h": 0,
		"required": false, "message": install.NoLicenseNote})
}

// handlePutLicense is PUT /api/license: nothing is verified or written.
func (s *Server) handlePutLicense(w http.ResponseWriter, r *http.Request) {
	noLicense(w, nil)
}

// handlePutLease is PUT /api/license/lease: nothing is verified or
// written.
func (s *Server) handlePutLease(w http.ResponseWriter, r *http.Request) {
	noLicense(w, nil)
}

// handleLicenseCheckin is POST /api/license/check-in: nothing is sent.
func (s *Server) handleLicenseCheckin(w http.ResponseWriter, r *http.Request) {
	noLicense(w, map[string]any{"checkin": map[string]any{"ok": true, "server": "", "message": install.NoLicenseNote}})
}

// agreementView is GET /api/license/agreement's answer: the license
// Logline is released under, which asks for no acceptance, so the host
// counts as having accepted it.
func agreementView(withText bool) map[string]any {
	v := map[string]any{"title": "the Apache License 2.0", "version": "2.0", "date": "January 2004", "url": "https://www.apache.org/licenses/LICENSE-2.0",
		"accepted": true, "current": true, "recordable": true, "required": false, "message": install.NoLicenseNote}
	if withText {
		v["text"] = logline.License
	}
	return v
}

// handleAgreement is GET /api/license/agreement, with the text on
// ?text=1.
func (s *Server) handleAgreement(w http.ResponseWriter, r *http.Request) {
	deprecated(w)
	writeJSON(w, http.StatusOK, agreementView(r.URL.Query().Get("text") == "1"))
}

// handleAcceptAgreement is POST /api/license/agreement: there is nothing
// to accept and nothing is recorded.
func (s *Server) handleAcceptAgreement(w http.ResponseWriter, r *http.Request) {
	deprecated(w)
	writeJSON(w, http.StatusOK, agreementView(false))
}
