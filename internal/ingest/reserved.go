// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import "slices"

// The platform's own indexes (#416, D-SEC-4, D416-18): the ones the
// engine writes itself, _internal (its log through the journal input,
// the agents' and the leader's own lines), _audit (the audit log),
// _metrics (the self-monitoring samples) and _alerts (a saved search's
// index action). A sender may not write them, unless what it sends
// under says so by name:
//
//   - a HEC token without an index list: an event naming a platform
//     index lands in the token's default index (else the input's, else
//     main) with the name it asked for in fields.index_denied, as a
//     token's own list does; a list that names the index, or "_*",
//     allows it;
//   - an agent group without an index list: the same in the forwarder
//     (internal/deploy), the group's default index; a list that names
//     the index allows it (agents check the names in a list, so "_*" is
//     not a pattern there);
//   - a TCP, UDP or HTTP input that decodes JSON, whose sender may name
//     its event's index: the input's index.
//
// Any other index, one whose name starts with "_" included (an
// operator's own _staging), is an ordinary one: a sender without a list
// writes it as it did before 1.6.0.
//
// The agents' own HEC input (AgentsInputID) is exempt: the forwarder
// has applied the agent group's rule before the event reaches it.

// PlatformIndexes are the platform's own indexes, sorted. A test holds
// it to the names the engine's writers use (internal/server).
var PlatformIndexes = []string{"_alerts", "_audit", "_internal", "_metrics"}

// ReservedIndex says an index is one of the platform's own.
func ReservedIndex(name string) bool { return slices.Contains(PlatformIndexes, name) }

// AllReserved is the pattern a HEC token's index list names to allow
// every index whose name starts with "_", the platform's included.
const AllReserved = "_*"

// AgentsInputID is the loopback HEC input the engine forwards the
// agents' events to (internal/deploy's InputID).
const AgentsInputID = "logline-agents"

// reservedVRL is the condition that a VRL path names a platform index.
func reservedVRL(path string) string {
	return `includes(` + vrlStringList(PlatformIndexes) + `, to_string(` + path + `) ?? "")`
}

// underscoreVRL is the condition that a VRL path names an index the
// pattern AllReserved covers.
func underscoreVRL(path string) string {
	return `starts_with(to_string(` + path + `) ?? "", "_")`
}
