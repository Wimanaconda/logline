// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agent

// Managing an agent from the engine (docs/AGENT.md, "Managing collectors";
// D310-2): the capabilities an agent reports, the actions a check-in's
// answer carries and the results the agent sends back with its next
// check-in. Everything here is new in 1.3: an agent of an older version
// reports no capabilities and ignores the fields it does not know, so the
// engine offers it none of these actions and the page says so.

import (
	"slices"
	"time"
)

// Capabilities an agent reports in its facts: what it can do beyond what
// every agent since 1.2 does (enroll, check in, run a configuration and
// take an upgrade from the engine).
const (
	CapActions      = "actions"      // takes Actions and answers Results
	CapRestart      = "restart"      // restarts under its service manager; an installed agent only
	CapCollection   = "collection"   // stops and starts reading on request
	CapConfigTrial  = "config-trial" // tries a new configuration and goes back to the one before when an input of it fails
	CapRotateKey    = "rotate-key"   // makes a new key pair for its client certificate on request
	CapRollback     = "rollback"     // goes back to its previous build on request; an installed agent only
	CapDecommission = "decommission" // stops for good and forgets its identity on request
	CapEncoding     = "encoding"     // reads a file input's encoding option
)

// Has says whether the facts report a capability.
func (f Facts) Has(c string) bool { return slices.Contains(f.Capabilities, c) }

// The actions an engine asks of an agent.
const (
	ActionRestart         = "restart"          // save the positions and exit for the service manager to start the agent again
	ActionStopCollection  = "stop_collection"  // stop every input, keep checking in, and stay stopped across restarts
	ActionStartCollection = "start_collection" // start the inputs again
	ActionRotateKey       = "rotate_key"       // make a new key pair and check in at once for a certificate for it
	ActionRollback        = "rollback_upgrade" // go back to the build that ran before the last upgrade
	ActionDecommission    = "decommission"     // stop for good: forget the identity and the certificate, never enroll again
)

// ActionCaps is the capability each action needs.
var ActionCaps = map[string]string{
	ActionRestart:         CapRestart,
	ActionStopCollection:  CapCollection,
	ActionStartCollection: CapCollection,
	ActionRotateKey:       CapRotateKey,
	ActionRollback:        CapRollback,
	ActionDecommission:    CapDecommission,
}

// Action is one request in a check-in's answer. ID is the engine's job:
// the agent does an action once, however many answers carry it, and
// sends its result until a check-in has taken it.
type Action struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

// The states of an action's result.
const (
	ResultDone    = "done"
	ResultFailed  = "failed"
	ResultRunning = "running" // started; the end comes later (a restart, a rollback to an older build)
)

// ActionResult is what the agent says of an action, with the check-in
// after it.
type ActionResult struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	State   string    `json:"state"`
	Message string    `json:"message,omitempty"`
	At      time.Time `json:"at"`
}

// DefaultConfigTrialS is how long an agent watches a new configuration
// before it counts as taken (D310-4): an input of it that fails in that
// time sends the agent back to the configuration it ran before.
const DefaultConfigTrialS = 30

// The encodings a file input reads (CapEncoding). Empty is the default:
// UTF-8, or UTF-16 when the file starts with a byte-order mark.
const (
	EncodingUTF8    = "utf-8"
	EncodingUTF16LE = "utf-16le"
	EncodingUTF16BE = "utf-16be"
	EncodingLatin1  = "latin-1"
)

// Encodings are the values Input.Encoding takes, the default first.
var Encodings = []string{"", EncodingUTF8, EncodingUTF16LE, EncodingUTF16BE, EncodingLatin1}
