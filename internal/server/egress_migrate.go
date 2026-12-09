// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/health"
)

// The outbound address policy refuses loopback to webhooks, chat and
// paging destinations and connectors (#416, D416-3). A setup made before
// it may post an alert to a relay on this host; the first start of
// 1.6.0 keeps those working, in the open (D416-15): every destination of
// those kinds the configuration names that the policy refuses only for
// loopback becomes an internal service at its own host and port, marked
// kept, audited (egress.migrate, so the configuration history has it)
// and shown on the Outbound page and the Health page for an
// administrator to review. Destinations added afterwards meet the rule.
// What no exception allows (metadata, link-local, unspecified,
// multicast, this deployment's own ports) cannot be kept: the start
// audits those and Health names them while they are configured.

// loopbackGuarded are the purposes the loopback rule applies to.
var loopbackGuarded = map[string]bool{egress.PurposeWebhook: true, egress.PurposeDestinations: true, egress.PurposeConnectors: true}

// keptNoteMax bounds the note of a kept entry (egress.MaxAllowNote).
const keptNoteMax = egress.MaxAllowNote

// policyRefusals judges every webhook, destination and connector the
// configuration names, each name looked up at once (each lookup bounded
// by the policy's own wait), and answers those the policy refuses now.
func (s *Server) policyRefusals(ctx context.Context) []egressDest {
	m := s.egressManager()
	all := s.egressDestinations()
	var mu sync.Mutex
	var out []egressDest
	var wg sync.WaitGroup
	for i := range all {
		d := all[i]
		if d.Through != "" || !loopbackGuarded[d.Purpose] {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := m.Judge(ctx, d.Purpose, d.Host, d.Internal)
			if v.Result != "refused" {
				return
			}
			d.Policy = &v
			mu.Lock()
			out = append(out, d)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Feature != out[j].Feature {
			return out[i].Feature < out[j].Feature
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// keptNote is a kept entry's note: what it was kept for.
func keptNote(d egressDest) string {
	note := egress.KeptNote + ": " + strings.TrimSpace(d.Feature+" "+d.Name)
	note = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, note)
	for len(note) > keptNoteMax {
		_, size := utf8.DecodeLastRuneInString(note)
		note = note[:len(note)-size]
	}
	return note
}

// migrateEgress makes the policy's one-time change of an upgrade
// (D416-15). A setting that cannot be read, or a write another engine
// made first, leaves it to the next start.
func (s *Server) migrateEgress() {
	if s.cfg.Egress == nil {
		return
	}
	if done, err := s.cfg.Egress.Migrated(egress.MigrationLoopbackKept); err == nil && done {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var keep []egress.AllowEntry
	var refused []string
	for _, d := range s.policyRefusals(ctx) {
		if d.Policy.Rule == egress.RuleLoopback {
			keep = append(keep, egress.AllowEntry{Match: d.Host, Note: keptNote(d)})
			continue
		}
		refused = append(refused, fmt.Sprintf("%s %s: %s (%s)", d.Feature, d.Name, d.Host, d.Policy.Rule))
	}
	added, done, err := s.cfg.Egress.Migrate(egress.MigrationLoopbackKept, keep, "logline")
	if err != nil {
		s.cfg.Logger.Warn("egress: the destinations on loopback were not kept as internal services yet; the next start tries again", "err", egress.Redact(err.Error()))
		return
	}
	if !done {
		return
	}
	s.egressManager().Refresh()
	if len(added) == 0 && len(refused) == 0 {
		return
	}
	details := map[string]any{"because": "1.6.0 refuses loopback to webhooks, destinations and connectors unless the host is an internal service; these were configured before it"}
	if len(added) > 0 {
		details["kept"] = added
		s.cfg.Logger.Warn("egress: destinations on loopback configured before 1.6.0 were kept as internal services; review them under Settings, Outbound and proxy", "kept", strings.Join(added, ", "))
	}
	if len(refused) > 0 {
		details["refused"] = refused
		s.cfg.Logger.Warn("egress: destinations configured before 1.6.0 reach an address no outbound call may and are refused", "refused", strings.Join(refused, "; "))
	}
	s.auditAs(actor{user: "logline", via: "system"}, "egress.migrate", "", nil, details)
}

// policyCheck is the Health page's "outbound destinations" line: the
// webhooks, destinations and connectors configured now that the address
// policy refuses, called yet or not, so an upgrade does not stop one
// silently (the doctor's "outbound internal services" line names the
// entries kept from before 1.6). ok is false when there is none.
func (s *Server) policyCheck(ctx context.Context) (health.Check, bool) {
	if s.cfg.Egress == nil {
		return health.Check{}, false
	}
	var refused []string
	for _, d := range s.policyRefusals(ctx) {
		refused = append(refused, fmt.Sprintf("%s %q at %s (%s)", d.Feature, d.Name, d.Host, d.Policy.Rule))
	}
	if len(refused) == 0 {
		return health.Check{}, false
	}
	return health.Check{Name: "outbound destinations", Status: health.Warn,
		Message: fmt.Sprintf("%d configured webhooks, destinations or connectors the address policy refuses: %s", len(refused), joinSome(refused)),
		Fix:     "point it elsewhere, or name its host (and port) as an internal service under Settings, Outbound and proxy, Address policy; metadata, link-local, 0.0.0.0 and this deployment's own ports have no exception"}, true
}

// joinSome joins at most five items and says how many more.
func joinSome(items []string) string {
	if len(items) <= 5 {
		return strings.Join(items, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(items[:5], "; "), len(items)-5)
}
