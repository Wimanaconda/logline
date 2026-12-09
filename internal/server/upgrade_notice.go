// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/ops"
	"github.com/Wimanaconda/logline/internal/release"
	"github.com/Wimanaconda/logline/internal/state"
)

// What the UI says about upgrades outside the Upgrade page
// (docs/decisions/UPGRADE-NOTICES.md, #357):
//
//   - the update check: the engine (the leader alone on a cluster) asks
//     logline.cloud for the newest release on start and every twelve
//     hours, verifies the signed answer and keeps it in the state store;
//     an administrator who may upgrade sees "1.4.1 is available" until
//     they dismiss that version;
//   - the upgrade notice: when an upgrade or a rollback starts from the
//     UI, every session on every engine of the cluster is told, the
//     engine that follows the job says when it ends, and a notice whose
//     job nobody hears from expires by itself.
//
// Both are documents in the engine's state store, shared by every
// engine of a cluster.

const (
	updateLatestDoc  = "upgrade/latest.json"
	updateSettingDoc = "upgrade/check.json"
	updateDismissDoc = "upgrade/dismissed.json"
	upgradeNoticeDoc = "upgrade/notice.json"

	// UpdateCheckEnv turns the update check off for a host that must not
	// call out, whatever the page says: LOGLINE_UPDATE_CHECK=off in
	// engine.env.
	UpdateCheckEnv = "LOGLINE_UPDATE_CHECK"

	// updateEvery is how often the newest release is asked for;
	// updateRetry the first wait after a failure, doubled after each
	// further one up to updateEvery; updateStartGap keeps a restart loop
	// from asking more often than that.
	updateEvery    = 12 * time.Hour
	updateRetry    = time.Hour
	updateStartGap = 15 * time.Minute
	updateTick     = time.Minute
	updateFirst    = 30 * time.Second

	// A running notice nobody has refreshed for noticeStale names a job
	// that is lost, and none lives past noticeMax; an ended one is shown
	// for noticeShown, then gone. The engine that follows the job looks
	// every noticePoll and writes at most every noticeBeat while it runs.
	noticeStale = 5 * time.Minute
	noticeMax   = time.Hour
	noticeShown = 2 * time.Minute
	noticePoll  = 3 * time.Second
	noticeBeat  = 15 * time.Second
	// noticeCacheFor is how long an engine reuses what it read for the
	// sessions' polls.
	noticeCacheFor = 2 * time.Second
)

// updateCheck is upgrade/latest.json: the newest release as last asked.
type updateCheck struct {
	// Manifest is the last answer that verified; a failure leaves it.
	Manifest *release.Manifest `json:"manifest,omitempty"`
	Checked  time.Time         `json:"checked"`
	// Error is the last ask's failure, with what to do; Failures counts
	// them in a row.
	Error    string `json:"error,omitempty"`
	Failures int    `json:"failures,omitempty"`
	Node     string `json:"node,omitempty"`
	Engine   string `json:"engine,omitempty"`
}

// updateSetting is upgrade/check.json: the page's switch.
type updateSetting struct {
	Check *bool     `json:"check,omitempty"` // nil: the default
	By    string    `json:"by,omitempty"`
	At    time.Time `json:"at,omitzero"`
}

// upgradeNotice is upgrade/notice.json: an upgrade or a rollback that
// runs, or just ended, for every session.
type upgradeNotice struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`    // upgrade or rollback
	Version string `json:"version"` // the version it goes to
	From    string `json:"from,omitempty"`
	// Node is the cluster node it runs on, "" on one host; Witness says
	// that node is the witness, which serves no searches.
	Node    string `json:"node,omitempty"`
	Witness bool   `json:"witness,omitempty"`
	// Role is what the node does, for the banner's words (#361):
	// witness, data (holds events), ingest (takes events in, holds
	// none); "" on one host or when unknown.
	Role string `json:"role,omitempty"`
	// Watcher is the node whose engine follows it ("" on one host): the
	// node itself, or the one that relays to the witness.
	Watcher string     `json:"watcher,omitempty"`
	Job     string     `json:"job,omitempty"`     // the helper's job, once known
	Request string     `json:"request,omitempty"` // a cluster request
	Actor   string     `json:"actor"`
	State   string     `json:"state"` // running, done, failed, lost
	Error   string     `json:"error,omitempty"`
	Started time.Time  `json:"started"`
	Updated time.Time  `json:"updated"`
	Ended   *time.Time `json:"ended,omitempty"`
}

// view is the notice as a session sees it at now: a running notice
// nobody refreshed is lost, an ended one is shown for a while; nil when
// there is nothing to show. admin sees a lost job; others do not.
func (n *upgradeNotice) view(now time.Time, admin bool) *upgradeNotice {
	if n == nil {
		return nil
	}
	v := *n
	if v.State == "running" {
		switch {
		case now.Sub(v.Updated) > noticeStale:
			at := v.Updated.Add(noticeStale)
			v.State, v.Ended = "lost", &at
			v.Error = fmt.Sprintf("nothing has heard from the job since %s", v.Updated.UTC().Format(time.RFC3339))
		case now.Sub(v.Started) > noticeMax:
			at := v.Started.Add(noticeMax)
			v.State, v.Ended = "lost", &at
			v.Error = fmt.Sprintf("it started more than %s ago and has not ended", noticeMax)
		default:
			return &v
		}
	}
	if v.Ended == nil || now.Sub(*v.Ended) > noticeShown {
		return nil
	}
	if v.State == "lost" && !admin {
		return nil
	}
	return &v
}

// noticeCache is what an engine read last for the sessions' polls.
type noticeCache struct {
	mu      sync.Mutex
	at      time.Time
	notice  *upgradeNotice
	latest  *updateCheck
	setting updateSetting
	dismiss map[string]string
	// offset is how far the followed job's output was read.
	offset    int64
	offsetJob string
}

func (c *noticeCache) drop() {
	c.mu.Lock()
	c.at = time.Time{}
	c.mu.Unlock()
}

// noticeState reads the documents, or answers what was read in the
// last noticeCacheFor.
func (s *Server) noticeState(now time.Time) (*upgradeNotice, *updateCheck, updateSetting, map[string]string) {
	c := &s.notices
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && now.Sub(c.at) < noticeCacheFor {
		return c.notice, c.latest, c.setting, c.dismiss
	}
	st := s.cfg.State
	c.notice, c.latest, c.setting, c.dismiss = nil, nil, updateSetting{}, nil
	if st != nil {
		c.notice, _ = readDoc[upgradeNotice](st, upgradeNoticeDoc)              // best effort: an unreadable notice shows as none
		c.latest, _ = readDoc[updateCheck](st, updateLatestDoc)                 // best effort: as above
		if set, _ := readDoc[updateSetting](st, updateSettingDoc); set != nil { // best effort: an unreadable switch is the default
			c.setting = *set
		}
		if d, _ := readDoc[map[string]string](st, updateDismissDoc); d != nil { // best effort: an unreadable list dismisses nothing
			c.dismiss = *d
		}
	}
	c.at = now
	return c.notice, c.latest, c.setting, c.dismiss
}

// envOff says LOGLINE_UPDATE_CHECK turns the check off.
func (s *Server) envOff() bool {
	switch strings.ToLower(strings.TrimSpace(s.cfg.UpdateCheck)) {
	case "off", "false", "no", "0":
		return true
	}
	return false
}

// turnedOff says someone chose that the engine must not call out: the
// environment, or the switch on the page. The Upgrade page then does
// not ask for the newest release when it is opened either, only when
// asked to.
func (s *Server) turnedOff(set updateSetting) bool {
	return s.envOff() || (set.Check != nil && !*set.Check)
}

// updatePolicy says whether the update check runs, and why.
func (s *Server) updatePolicy(set updateSetting) (bool, string) {
	if s.envOff() {
		return false, UpdateCheckEnv + "=off in the engine's environment (engine.env); the page cannot turn it on"
	}
	if set.Check != nil {
		if *set.Check {
			return true, "turned on" + byWhom(set)
		}
		return false, "turned off" + byWhom(set)
	}
	if offlineLicense(s.paths().License()) {
		return false, "off by default on a host that ran under an offline license, which runs without reaching logline.cloud; turn it on to ask anyway"
	}
	return true, "on by default"
}

// offlineLicense says file is the license a host before 1.9.0 ran under
// and that it was an offline one (lease_days 0): such a host was set up
// not to reach logline.cloud, so the update check stays off by default
// there. Logline needs no license since 1.9.0; the file is only read for
// this, its claims base64-decoded and its signature not checked (it
// decides a default, nothing more). A missing or unreadable file, or one
// that does not parse, is false.
func offlineLicense(file string) bool {
	f, err := os.Open(file) // #nosec G304 -- the host's license file under /etc/logline
	if err != nil {
		return false
	}
	defer f.Close() // best effort: read-only
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return false
	}
	const begin, end = "-----BEGIN LOGLINE LICENSE-----", "-----END LOGLINE LICENSE-----"
	text := string(b)
	i := strings.Index(text, begin)
	if i < 0 {
		return false
	}
	rest := text[i+len(begin):]
	j := strings.Index(rest, end)
	if j < 0 {
		return false
	}
	body := strings.Join(strings.Fields(rest[:j]), "")
	payload, _, ok := strings.Cut(body, ".")
	if !ok {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return false
	}
	var c struct {
		Kind      string `json:"kind"`
		LeaseDays int    `json:"lease_days"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return false
	}
	return c.Kind == "license" && c.LeaseDays == 0
}

func byWhom(set updateSetting) string {
	if set.By == "" {
		return ""
	}
	return fmt.Sprintf(" by %s on %s", set.By, set.At.UTC().Format("2006-01-02"))
}

// verified is the stored answer's manifest when its signature still
// verifies: the store is not trusted more than the network.
func (u *updateCheck) verified() *release.Manifest {
	if u == nil || u.Manifest == nil || u.Manifest.Verify() != nil {
		return nil
	}
	return u.Manifest
}

// RunUpdateCheck asks for the newest release on start and on its
// schedule until ctx ends; on a cluster the leader alone asks.
func (s *Server) RunUpdateCheck(ctx context.Context) {
	t := time.NewTimer(updateFirst)
	defer t.Stop()
	start := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.updateTick(ctx, start, time.Now().UTC())
		start = false
		t.Reset(updateTick)
	}
}

// updateTick asks when the check is on, this engine leads and the last
// answer is old enough; it says whether it asked.
func (s *Server) updateTick(ctx context.Context, start bool, now time.Time) bool {
	if s.cfg.State == nil || (s.cfg.Leader != nil && !s.cfg.Leader()) {
		return false
	}
	_, last, set, _ := s.noticeState(now)
	if on, _ := s.updatePolicy(set); !on {
		return false
	}
	if last != nil && !last.Checked.IsZero() {
		wait := updateEvery
		if last.Failures > 0 {
			wait = updateRetry << min(last.Failures-1, 4)
			if wait > updateEvery {
				wait = updateEvery
			}
		}
		age := now.Sub(last.Checked)
		if age < wait && !(start && age >= updateStartGap && last.Failures == 0) {
			return false
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	m, err := s.releaseClient().Manifest(cctx, "latest")
	if err := s.storeLatest(m, err, now); err != nil {
		s.cfg.Logger.Warn("update check: the answer was not kept", "err", err.Error())
	}
	return true
}

// storeLatest keeps an answer, or a failure beside the last good answer.
// A host that does not reach logline.cloud stays quiet: one line in the
// log on the first failure, nothing on the page but the Upgrade page's.
func (s *Server) storeLatest(m *release.Manifest, askErr error, now time.Time) error {
	st := s.cfg.State
	if st == nil {
		return nil
	}
	var failures int
	err := state.Update(st, updateLatestDoc, func(data []byte) ([]byte, error) {
		var u updateCheck
		if data != nil {
			_ = json.Unmarshal(data, &u) // a broken document is replaced
		}
		u.Checked, u.Node, u.Engine = now, s.cfg.Node, s.cfg.Version
		if askErr != nil {
			u.Error = release.Explain(askErr).Error()
			u.Failures++
		} else {
			u.Manifest, u.Error, u.Failures = m, "", 0
		}
		failures = u.Failures
		return state.Marshal(u)
	})
	s.notices.drop()
	switch {
	case askErr == nil:
		s.latestMu.Lock()
		s.latest, s.latestErr, s.latestAt = m, "", now
		s.latestMu.Unlock()
		s.cfg.Logger.Info("update check", "newest", m.Version, "running", s.cfg.Version, "newer", release.Less(s.cfg.Version, m.Version))
	case failures == 1:
		s.cfg.Logger.Info("update check: logline.cloud did not answer; asked again later", "err", askErr.Error())
	}
	return err
}

// ---- the notice of a running upgrade ------------------------------------------

// startNotice records an upgrade or a rollback that starts.
func (s *Server) startNotice(n upgradeNotice) {
	st := s.cfg.State
	if st == nil {
		return
	}
	now := time.Now().UTC()
	n.State, n.Started, n.Updated = "running", now, now
	if err := state.Put(st, upgradeNoticeDoc, n); err != nil {
		s.cfg.Logger.Warn("the upgrade notice for the signed-in users was not written", "err", err.Error())
	}
	s.notices.drop()
}

// updateNotice changes the notice id names, when it is still the one in
// the store.
func (s *Server) updateNotice(id string, fn func(n *upgradeNotice)) error {
	st := s.cfg.State
	if st == nil {
		return nil
	}
	err := state.Update(st, upgradeNoticeDoc, func(data []byte) ([]byte, error) {
		if data == nil {
			return nil, nil
		}
		var n upgradeNotice
		if err := json.Unmarshal(data, &n); err != nil || n.ID != id {
			return data, nil
		}
		fn(&n)
		return state.Marshal(n)
	})
	s.notices.drop()
	return err
}

func (s *Server) endNotice(n *upgradeNotice, st, msg string, now time.Time) error {
	return s.updateNotice(n.ID, func(x *upgradeNotice) {
		x.State, x.Error, x.Updated, x.Ended = st, msg, now, &now
	})
}

// RunUpgradeNotices follows the notice this engine is the watcher of
// until ctx ends.
func (s *Server) RunUpgradeNotices(ctx context.Context) {
	if s.cfg.State == nil {
		return
	}
	t := time.NewTicker(noticePoll)
	defer t.Stop()
	for {
		if err := s.noticeTick(ctx, time.Now().UTC()); err != nil {
			s.cfg.Logger.Warn("upgrade notice", "err", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// noticeTick looks once at the job of the notice this engine follows:
// it says when the job ends, ok or failed, or is gone, and that it
// still runs.
func (s *Server) noticeTick(ctx context.Context, now time.Time) error {
	st := s.cfg.State
	n, err := readDoc[upgradeNotice](st, upgradeNoticeDoc)
	if err != nil || n == nil || n.State != "running" || n.Watcher != s.cfg.Node {
		return err
	}
	beat := func() error {
		if now.Sub(n.Updated) < noticeBeat {
			return nil
		}
		return s.updateNotice(n.ID, func(x *upgradeNotice) { x.Updated = now })
	}
	if n.Request != "" {
		// A cluster node's request: its status in the store says.
		cur, err := readDoc[nodeUpgradeStatus](st, upgradeStatusPrefix+n.Node+".json")
		if err != nil {
			return err
		}
		if cur == nil || cur.Request != n.Request {
			if now.Sub(n.Started) > upgradeRequestTTL+time.Minute {
				return s.endNotice(n, "lost", fmt.Sprintf("%s did not take the request", n.Node), now)
			}
			return beat()
		}
		switch cur.State {
		case "running":
			if len(cur.Jobs) > 0 && n.Job != cur.Jobs[len(cur.Jobs)-1].ID {
				job := cur.Jobs[len(cur.Jobs)-1].ID
				return s.updateNotice(n.ID, func(x *upgradeNotice) { x.Job, x.Updated = job, now })
			}
			return beat()
		case "done":
			return s.endNotice(n, "done", "", now)
		default:
			return s.endNotice(n, "failed", cur.Error, now)
		}
	}
	if n.Job == "" {
		return beat()
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s.notices.mu.Lock()
	offset := s.notices.offset
	if s.notices.offsetJob != n.Job {
		offset = 0
	}
	s.notices.mu.Unlock()
	j, err := s.opsClient().Status(tctx, n.Job, offset)
	var ref *ops.Refusal
	switch {
	case errors.As(err, &ref) && ref.Message == "no such job":
		return s.endNotice(n, "lost", "the job is gone from the helper's list", now)
	case err != nil:
		// The helper restarting under the upgrade: the next look.
		return nil
	}
	s.notices.mu.Lock()
	s.notices.offset, s.notices.offsetJob = j.Offset, n.Job
	s.notices.mu.Unlock()
	switch j.State {
	case "running":
		return beat()
	case "done":
		return s.endNotice(n, "done", "", now)
	default:
		return s.endNotice(n, "failed", j.Error, now)
	}
}

// ---- the API -----------------------------------------------------------------

// handleUpgradeNotice is GET /api/upgrade/notice, which every session
// polls: this engine's version and node, the upgrade that runs or just
// ended, and for an administrator who may upgrade, the newer release
// when there is one they have not dismissed.
func (s *Server) handleUpgradeNotice(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	p, _ := principalFrom(r.Context())
	admin := p.can(auth.CapUpgradesRun)
	n, latest, set, dismissed := s.noticeState(now)
	out := map[string]any{"version": s.cfg.Version, "node": s.cfg.Node}
	if v := n.view(now, admin); v != nil {
		out["running"] = v
	}
	if admin {
		if on, _ := s.updatePolicy(set); on {
			if m := latest.verified(); m != nil && release.Less(s.cfg.Version, m.Version) && dismissed[p.User.Name] != m.Version {
				out["available"] = map[string]any{"version": m.Version, "released": m.Released, "notes_url": m.NotesURL, "checked": latest.Checked}
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleDismissUpdate is POST /api/upgrade/notice/dismiss {"version"}:
// the account no longer sees that version's notice; a newer one shows
// again.
func (s *Server) handleDismissUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version string `json:"version"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !release.ValidVersion(req.Version) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not a release version", req.Version))
		return
	}
	if s.cfg.State == nil {
		writeError(w, http.StatusNotFound, "the engine has no state store")
		return
	}
	user := actorOf(r).user
	err := state.Update(s.cfg.State, updateDismissDoc, func(data []byte) ([]byte, error) {
		m := map[string]string{}
		if data != nil {
			_ = json.Unmarshal(data, &m) // a broken document is replaced
		}
		m[user] = req.Version
		return state.Marshal(m)
	})
	s.notices.drop()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dismissed": req.Version})
}

// handlePutUpdateCheck is PUT /api/upgrade/check {"check": true|false|null}:
// the switch on the Upgrade page; null goes back to the default.
func (s *Server) handlePutUpdateCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Check *bool `json:"check"`
	}
	if !decode(w, r, &req) {
		return
	}
	if s.cfg.State == nil {
		writeError(w, http.StatusNotFound, "the engine has no state store")
		return
	}
	set := updateSetting{Check: req.Check, By: actorOf(r).user, At: time.Now().UTC()}
	err := state.Put(s.cfg.State, updateSettingDoc, set)
	s.notices.drop()
	s.audit(r, "upgrade.check", "", err, map[string]any{"check": req.Check})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	on, why := s.updatePolicy(set)
	writeJSON(w, http.StatusOK, map[string]any{"on": on, "why": why})
}

// checkView is the update check as the Upgrade page shows it.
func (s *Server) checkView(now time.Time) map[string]any {
	_, latest, set, _ := s.noticeState(now)
	on, why := s.updatePolicy(set)
	out := map[string]any{"on": on, "why": why, "every_hours": int(updateEvery / time.Hour), "setting": set.Check}
	if latest != nil {
		out["checked"], out["error"], out["node"] = latest.Checked, latest.Error, latest.Node
	}
	return out
}

// noticeForOp records the notice of an upgrade or a rollback started on
// this host through POST /api/ops.
func (s *Server) noticeForOp(op string, params ops.Params, job *ops.Job, a actor) {
	kind := map[string]string{"upgrade": "upgrade", "upgrade-rollback": "rollback"}[op]
	if kind == "" || job == nil {
		return
	}
	n := upgradeNotice{ID: job.ID, Kind: kind, Version: params["version"], From: s.cfg.Version, Node: s.cfg.Node, Watcher: s.cfg.Node, Job: job.ID, Actor: a.user}
	if s.cfg.Node != "" {
		if loc, ok, err := install.LoadCluster(s.paths()); err == nil && ok {
			if node := loc.Node(s.cfg.Node); node != nil {
				n.Role = nodeRole(*node)
			}
		}
	}
	s.startNotice(n)
}

// nodeRole is the role a notice names a node by: the witness, a data
// node (it holds events), or an ingest node (it takes them in and holds
// none), as the upgrade order classes them.
func nodeRole(n cluster.Node) string {
	switch {
	case n.Has(cluster.RoleWitness) && !n.Has(cluster.RoleEngine):
		return "witness"
	case n.Has(cluster.RoleData):
		return "data"
	case n.Has(cluster.RoleIngest):
		return "ingest"
	}
	return ""
}

// noticeForRequest records the notice of a node's upgrade or rollback
// asked from the Cluster page.
func (s *Server) noticeForRequest(nr nodeUpgradeRequest, loc cluster.Local, witness bool, from string) {
	kind := map[string]string{stepUpgrade: "upgrade", stepRollback: "rollback"}[nr.Step]
	if kind == "" {
		return
	}
	watcher := nr.Node
	if witness {
		watcher = loc.This
	}
	n := upgradeNotice{ID: nr.ID, Kind: kind, Version: nr.Version, From: from, Node: nr.Node, Witness: witness, Watcher: watcher, Request: nr.ID, Actor: nr.Actor}
	if node := loc.Node(nr.Node); node != nil {
		n.Role = nodeRole(*node)
	}
	s.startNotice(n)
}
