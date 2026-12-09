// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"strings"

	"github.com/Wimanaconda/logline/internal/firewall"
	"github.com/Wimanaconda/logline/internal/state"
)

// minAlwaysAllowedVersion is the first engine that reads allow entries
// on the firewall's all scope ("always allowed", #463). An older one
// refuses the whole document and its cached copy, and starts with no
// rules: every address gets in.
const minAlwaysAllowedVersion = "1.8.0"

// rollbackFirewallRefusal is the rollback's side of the always-allowed
// list (RELEASE-1.8.md, D4): going back to an engine that refuses a
// document holding them would leave the node with no rules at all. It
// names what is wrong and the fix, or "" when nothing is.
func rollbackFirewallRefusal(doc *firewall.Document, to string) (msg, fix string) {
	if doc == nil || to == "" || versionAtLeast(to, minAlwaysAllowedVersion) {
		return "", ""
	}
	all, ok := doc.Scopes[firewall.ScopeAll]
	if !ok || len(all.Allow) == 0 {
		return "", ""
	}
	var cmds []string
	for _, e := range all.Allow {
		cmds = append(cmds, "sudo logline firewall remove all "+e.Match)
	}
	msg = fmt.Sprintf("the firewall's Everything scope has %d always-allowed %s, which %s does not read: it would refuse the whole firewall and start with no rules, letting every address in",
		len(all.Allow), map[bool]string{true: "entry", false: "entries"}[len(all.Allow) == 1], to)
	return msg, "take them out first (" + strings.Join(cmds, "; ") + "), then roll back"
}

// rollbackFirewallCheck reads the firewall from the state store and adds
// the refusal above to r. A store that cannot be read adds nothing: the
// rollback's other checks say what is wrong with the host.
func rollbackFirewallCheck(ctx context.Context, p Paths, to string, add func(name, msg, fix string)) {
	if to == "" || versionAtLeast(to, minAlwaysAllowedVersion) {
		return
	}
	c, err := installedClient(p)
	if err != nil {
		return
	}
	var st state.Store
	if st, _, err = OpenState(ctx, p, c); err != nil {
		return
	}
	defer st.Close()
	doc, _, err := firewall.Read(st)
	if err != nil {
		return
	}
	if msg, fix := rollbackFirewallRefusal(doc, to); msg != "" {
		add("firewall", msg, fix)
	}
}
