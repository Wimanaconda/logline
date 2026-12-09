// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"time"
)

// settingsDoc holds the agents' settings that are not a group's: whether
// the engine issues and checks client certificates (docs/AGENT.md,
// "Encryption").
const settingsDoc = "agent-settings.json"

// The client certificate modes.
const (
	// CertsOn: the engine issues every agent a client certificate, checks
	// the one an agent presents, and refuses an agent without one when a
	// group requires it. The default.
	CertsOn = "on"
	// CertsOff: TLS ends at a proxy in front of the engine, which never
	// sees the agents' certificates; agents carry their secret alone, no
	// certificate is issued or checked, and a group's requirement is not
	// enforced (the page says so).
	CertsOff = "off"
)

// Settings are the agents' engine-wide settings.
type Settings struct {
	ClientCerts string    `json:"client_certs"`
	Updated     time.Time `json:"updated,omitzero"`
	UpdatedBy   string    `json:"updated_by,omitempty"`
}

// WithDefaults fills the zero fields.
func (s Settings) WithDefaults() Settings {
	if s.ClientCerts == "" {
		s.ClientCerts = CertsOn
	}
	return s
}

// Settings reads the agents' settings.
func (r *Registry) Settings() (Settings, error) {
	s, err := cached[Settings](r, settingsDoc)
	return s.WithDefaults(), err
}

// SetSettings writes them, checked.
func (r *Registry) SetSettings(s Settings, by string) (Settings, error) {
	s = s.WithDefaults()
	if s.ClientCerts != CertsOn && s.ClientCerts != CertsOff {
		return s, invalid("client_certs is %q or %q", CertsOn, CertsOff)
	}
	s.Updated, s.UpdatedBy = r.Now().UTC().Truncate(time.Second), by
	r.mu.Lock()
	defer r.mu.Unlock()
	return s, r.put(settingsDoc, s)
}
