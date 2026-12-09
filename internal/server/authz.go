// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ops"
)

// Authorization integrity (#412): who an object acts as, and what a
// change by someone else may do to that.
//
// Saved searches, dashboard reports and embed links, summaries and
// baselines run as their owner. Two rules keep that from widening
// anyone's reach (D-SEC-2):
//
//   - A change by an account other than the owner, to what the object
//     runs or where its results go, needs the editor's access to cover
//     the owner's of now (coversOwner); otherwise it is refused with
//     kind "owner_access".
//   - When the owner is deleted, disabled, loses the capability the
//     object needs, or may read no index, the object stops acting as
//     them (ownerIssue): the run fails with the reason, the object's
//     page shows it, and the Health page counts it.

// errOwnerAccess is the refusal of a change the editor's access does
// not cover.
var errOwnerAccess = errors.New("your access does not cover the owner's; ask the owner, or an admin who holds it")

// coversOwner reports whether the principal may change what an object
// owned by owner runs: it is the owner, or its indexes cover the
// owner's of now and it holds every capability in caps (what the
// object's features need). The object of an owner that no longer
// exists does not run (ownerIssue), but would again as an account made
// later under that name, so only an editor who reads every index
// changes it.
func (s *Server) coversOwner(p principal, owner string, caps ...auth.Capability) bool {
	if owner == p.User.Name {
		return true
	}
	for _, c := range caps {
		if !p.can(c) {
			return false
		}
	}
	a, err := s.cfg.Auth.Access(owner)
	if err != nil {
		return auth.AllIndexes(p.Access.Indexes)
	}
	return auth.IndexesCover(p.Access.Indexes, a.Indexes)
}

// writeOwnerAccess answers the refusal.
func writeOwnerAccess(w http.ResponseWriter, owner string) {
	writeJSON(w, http.StatusForbidden, map[string]any{"error": errOwnerAccess.Error(), "kind": "owner_access", "owner": owner})
}

// ownerCovered is coversOwner for a handler: it refuses, audits the
// refusal under event and answers 403 owner_access when the principal's
// access does not cover the owner's, and returns false then.
func (s *Server) ownerCovered(w http.ResponseWriter, r *http.Request, p principal, owner, event, target string, caps ...auth.Capability) bool {
	if s.coversOwner(p, owner, caps...) {
		return true
	}
	s.audit(r, event, target, errOwnerAccess, map[string]any{"owner": owner})
	writeOwnerAccess(w, owner)
	return false
}

// ownerProblem is why an object cannot act as its owner now.
type ownerProblem struct {
	// Kind is deleted, disabled, capability or indexes.
	Kind    string `json:"kind"`
	Owner   string `json:"owner"`
	Message string `json:"message"`
}

func (o *ownerProblem) Error() string { return o.Message }

// ownerIssue says whether owner may still have an object act as them:
// nil when it may. caps are the capabilities the object exercises (a
// search needs search).
func (s *Server) ownerIssue(owner string, caps ...auth.Capability) *ownerProblem {
	u, err := s.cfg.Auth.User(owner)
	if err != nil {
		return &ownerProblem{Kind: "deleted", Owner: owner, Message: fmt.Sprintf("the owner %q is no longer an account, so this does not run as them; an admin can delete it, or make a copy of their own", owner)}
	}
	if u.Disabled {
		return &ownerProblem{Kind: "disabled", Owner: owner, Message: fmt.Sprintf("the owner %q is disabled, so this does not run as them until the account is enabled again", owner)}
	}
	a, err := s.cfg.Auth.Access(owner)
	if err != nil {
		return &ownerProblem{Kind: "deleted", Owner: owner, Message: fmt.Sprintf("the owner %q cannot be read: %v", owner, err)}
	}
	var missing []string
	for _, c := range caps {
		if !a.Can(c) {
			missing = append(missing, string(c))
		}
	}
	if len(missing) > 0 {
		return &ownerProblem{Kind: "capability", Owner: owner, Message: fmt.Sprintf("the owner %q no longer holds %s, so this does not run as them", owner, strings.Join(missing, " and "))}
	}
	if len(a.Indexes) == 0 {
		return &ownerProblem{Kind: "indexes", Owner: owner, Message: fmt.Sprintf("the owner %q may read no index now, so this does not run as them", owner)}
	}
	return nil
}

// opCapability is what starting a helper step needs: the upgrade steps
// upgrades.run, the rest operations.run (D-SEC-3).
func opCapability(op ops.Op) auth.Capability {
	if op.Release || strings.HasPrefix(op.Name, "upgrade") {
		return auth.CapUpgradesRun
	}
	return auth.CapOperationsRun
}

// migrateRoles makes the one-time role changes of an upgrade and
// audits each (role.migrate), so the configuration history has them.
func (s *Server) migrateRoles() {
	if s.cfg.Auth == nil {
		return
	}
	done, err := s.cfg.Auth.MigrateCapabilities("logline")
	if err != nil {
		s.cfg.Logger.Warn("the roles that hold services.control were not given operations.run and upgrades.run yet; the next start tries again", "err", err.Error())
		return
	}
	for _, m := range done {
		details := map[string]any{"kind": m.Kind, "added": m.Added, "because": "services.control was split into services.control, operations.run and upgrades.run"}
		if m.User != "" {
			details["user"] = m.User
		}
		event := "role.migrate"
		if m.Kind == "token" {
			event = "token.migrate"
		}
		s.auditAs(actor{user: "logline", via: "system"}, event, m.Name, nil, details)
	}
}

// refusals keeps the audit of refused requests to one line per
// account, route and minute, so a client retrying in a loop cannot fill
// the audit index.
type refusals struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// allow reports whether a refusal with this key is audited now.
func (f *refusals) allow(key string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.last == nil {
		f.last = map[string]time.Time{}
	}
	if t, ok := f.last[key]; ok && now.Sub(t) < time.Minute {
		return false
	}
	if len(f.last) > 10000 {
		for k, t := range f.last {
			if now.Sub(t) >= time.Minute {
				delete(f.last, k)
			}
		}
	}
	f.last[key] = now
	return true
}

// auditRefusal records a refused request: auth.forbidden for a 403 the
// guard gave, auth.disabled for a token of a disabled account. One line
// per account, route and minute.
func (s *Server) auditRefusal(r *http.Request, event, user, via, reason string) {
	pattern := r.Pattern
	if pattern == "" {
		pattern = r.Method + " " + r.URL.Path
	}
	if !s.refused.allow(event+"\x00"+user+"\x00"+pattern, time.Now()) {
		return
	}
	a := actor{user: user, via: via, ip: clientIP(r), reqID: RequestID(r.Context())}
	s.auditAs(a, event, pattern, errors.New(reason), map[string]any{"method": r.Method, "path": r.URL.Path})
}

// ---- lookups and shared results (F-AZ-6, F-AZ-8) --------------------------------

// stampOutputLookup records on a lookup outputlookup just wrote the
// indexes its search could read, and returns the search's message about
// it: lookups are read by every account that can search, whatever
// indexes the rows came from.
func (s *Server) stampOutputLookup(name string, indexes []string) string {
	if s.cfg.Lookups != nil {
		if _, err := s.cfg.Lookups.SetWrittenFrom(name, indexes); err != nil {
			s.cfg.Logger.Warn("the lookup's source indexes were not recorded", "lookup", name, "err", err.Error())
		}
	}
	from := strings.Join(indexes, ", ")
	if auth.AllIndexes(indexes) {
		from = "every index"
	}
	return fmt.Sprintf("outputlookup wrote %s from a search over %s; every account that can search reads lookups, whatever indexes it may search", name, from)
}

// searchersOutside counts the enabled accounts that may search but
// whose indexes do not cover these: the readers a shared result reaches
// beyond its indexes.
func (s *Server) searchersOutside(indexes []string) int {
	n := 0
	for _, u := range s.cfg.Auth.Users() {
		if u.Disabled {
			continue
		}
		a, err := s.cfg.Auth.Access(u.Name)
		if err != nil || !a.Can(auth.CapSearch) {
			continue
		}
		if !auth.IndexesCover(a.Indexes, indexes) {
			n++
		}
	}
	return n
}

// runAsCheck is the "run-as owners" health check (#412): the scheduled
// saved searches, dashboard reports and embed links, and summaries
// whose owner is gone, disabled, without the capability or without an
// index, which therefore no longer run as them. ok is false when there
// is nothing that runs as an owner to check.
func (s *Server) runAsCheck() (health.Check, bool) {
	var stuck []string
	seen := 0
	if s.cfg.Saved != nil {
		if all, err := s.cfg.Saved.List(); err == nil {
			for _, sv := range all {
				if sv.Builtin || !sv.Scheduled() {
					continue
				}
				seen++
				if prob := s.ownerIssue(sv.Owner, auth.CapSearch); prob != nil {
					stuck = append(stuck, fmt.Sprintf("saved search %q (%s)", sv.Title, prob.Kind+": "+sv.Owner))
				}
			}
		}
	}
	if s.cfg.Dashboards != nil {
		if all, err := s.cfg.Dashboards.List(); err == nil {
			for _, d := range all {
				if len(d.Reports) == 0 && !s.hasEmbeds(d.ID) {
					continue
				}
				seen++
				if prob := s.ownerIssue(d.Owner, dashboardOwnerCaps...); prob != nil {
					stuck = append(stuck, fmt.Sprintf("dashboard %q (%s)", d.Title, prob.Kind+": "+d.Owner))
				}
			}
		}
	}
	if s.cfg.Summaries != nil {
		if all, err := s.cfg.Summaries.List(); err == nil {
			for _, sm := range all {
				seen++
				if prob := s.ownerIssue(sm.Owner, auth.CapSearch); prob != nil {
					stuck = append(stuck, fmt.Sprintf("summary %q (%s)", sm.Name, prob.Kind+": "+sm.Owner))
				}
			}
		}
	}
	if seen == 0 {
		return health.Check{}, false
	}
	if len(stuck) == 0 {
		return health.Check{Name: "run-as owners", Status: health.OK, Message: fmt.Sprintf("the %d scheduled searches, reported or embedded dashboards and summaries run as owners who may", seen)}, true
	}
	sort.Strings(stuck)
	msg := strings.Join(stuck, "; ")
	if len(stuck) > 5 {
		msg = strings.Join(stuck[:5], "; ") + fmt.Sprintf("; and %d more", len(stuck)-5)
	}
	return health.Check{Name: "run-as owners", Status: health.Warn,
		Message: fmt.Sprintf("%d no longer run as their owner: %s", len(stuck), msg),
		Fix:     "enable the owner again or give their role back what it needs; otherwise delete the object, or make a copy of your own"}, true
}
