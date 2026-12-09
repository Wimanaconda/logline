// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"fmt"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/state"
)

// appliedDoc is the record of the last apply on a cluster: which versions
// of the inputs and sourcetypes documents went to Vector, on which node,
// when. The other nodes' engines follow it and apply the same documents
// to their own Vector (docs/CLUSTER.md, "Ingest on every node"). A
// single host never writes it.
const appliedDoc = "vector/applied.json"

// Applied is the record of the last apply.
type Applied struct {
	Node        string    `json:"node"`
	At          time.Time `json:"at"`
	Inputs      string    `json:"inputs"`      // the inputs document's version at the apply
	Sourcetypes string    `json:"sourcetypes"` // the sourcetypes document's version at the apply
	// Firewall is firewall.json's version at the apply ("" when there
	// was none), and FirewallRules the rules the apply gave Vector's
	// inputs (FirewallDigest: NoRules for none). A record from before
	// the firewall has neither, and means the current rules.
	Firewall      string `json:"firewall,omitempty"`
	FirewallRules string `json:"firewall_rules,omitempty"`
}

// FirewallVersion is firewall.json's version, cheap to poll; "" when
// there is none.
func (s *Store) FirewallVersion() (string, error) {
	st := s.store()
	if st == nil {
		return "", fmt.Errorf("the data directory %s cannot be opened", s.Dir)
	}
	return st.Stat(firewall.Doc) // state.Absent is ""
}

// Versions returns the inputs and sourcetypes documents' versions, cheap
// to poll; state.Absent for a document that does not exist yet.
func (s *Store) Versions() (inputs, sourcetypes string, err error) {
	st := s.store()
	if st == nil {
		return "", "", fmt.Errorf("the data directory %s cannot be opened", s.Dir)
	}
	if inputs, err = st.Stat(inputsDoc); err != nil {
		return "", "", err
	}
	if sourcetypes, err = st.Stat(sourcetypesDoc); err != nil {
		return "", "", err
	}
	return inputs, sourcetypes, nil
}

// Applied returns the record of the last apply, its version and whether
// there is one.
func (s *Store) Applied() (a Applied, version string, ok bool, err error) {
	st := s.store()
	if st == nil {
		return Applied{}, "", false, fmt.Errorf("the data directory %s cannot be opened", s.Dir)
	}
	version, err = state.ReadJSON(st, appliedDoc, &a)
	if err != nil {
		return Applied{}, "", false, err
	}
	return a, version, version != state.Absent, nil
}

// AppliedVersion is the record's version alone, for a poll.
func (s *Store) AppliedVersion() (string, error) {
	st := s.store()
	if st == nil {
		return "", fmt.Errorf("the data directory %s cannot be opened", s.Dir)
	}
	return st.Stat(appliedDoc)
}

func (s *Store) recordApplied(a Applied) error {
	return s.writeJSON(appliedDoc, a)
}
