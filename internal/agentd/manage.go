// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

// What an operator asks of the agent from the engine's Agents page
// (docs/AGENT.md, "Managing collectors"; D310-2 to D310-5): restart, stop and
// start reading, a new key pair for its certificate, going back to the
// previous build, and decommissioning; and the trial of every new
// configuration, which sends the agent back to the one it ran before when
// an input of the new one fails. The agent reports what it can do
// (capabilities), does each action once, and sends its result with its
// check-ins until one has taken it, so a lost answer loses nothing.

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// The state files of this file's work.
const (
	actionsFile        = "actions.json"         // results not taken yet, and the actions done
	collectionFile     = "collection.json"      // reading stopped by an operator
	configRejectedFile = "config-rejected.json" // the configuration a trial went back from
	decommissionedFile = "decommissioned.json"  // the agent was decommissioned: it never enrolls again
	clientKeyNextFile  = "client.key.next"      // a new key pair waiting for its certificate
	actionsKeepDone    = 48 * time.Hour         // how long an action's id is remembered
	rotateGiveUpAfter  = 5                      // check-ins without a certificate for the new key
)

// actionsDoc is actions.json.
type actionsDoc struct {
	Unsent []agent.ActionResult `json:"unsent,omitempty"`
	Done   map[string]time.Time `json:"done,omitempty"`
}

type collectionDoc struct {
	Stopped bool      `json:"stopped"`
	At      time.Time `json:"at"`
	ByJob   string    `json:"job,omitempty"`
}

type rejectedDoc struct {
	Hash string    `json:"hash"`
	Why  string    `json:"why"`
	At   time.Time `json:"at"`
}

type decommissionedDoc struct {
	At   time.Time `json:"at"`
	ID   string    `json:"id"`
	Name string    `json:"name"`
	Job  string    `json:"job,omitempty"`
}

// capabilities are what this agent reports in its facts: everything this
// build does, but a restart and a rollback only when it runs as an
// installed service, which a service manager starts again.
func (a *Agent) capabilities() []string {
	c := []string{agent.CapActions, agent.CapCollection, agent.CapConfigTrial, agent.CapRotateKey, agent.CapDecommission, agent.CapEncoding, agent.CapProxy}
	if a.Layout != nil {
		c = append(c, agent.CapRestart, agent.CapRollback)
	}
	sort.Strings(c)
	return c
}

// loadManaged reads the state of this file's work at start: the results
// still to send (a restart's is done now that the agent runs again),
// whether reading was stopped, and the configuration it went back from.
func (a *Agent) loadManaged() {
	a.actMu.Lock()
	if _, err := a.state.readJSON(actionsFile, &a.acts); err != nil {
		a.Log.Warn("actions.json does not read; starting a new one", "err", err.Error())
		a.acts = actionsDoc{}
	}
	if a.acts.Done == nil {
		a.acts.Done = map[string]time.Time{}
	}
	changed := false
	for i := range a.acts.Unsent {
		r := &a.acts.Unsent[i]
		if r.Kind == agent.ActionRestart && r.State == agent.ResultRunning {
			r.State, r.Message, r.At = agent.ResultDone, "restarted: this run started "+a.started.UTC().Format(time.RFC3339), time.Now().UTC()
			changed = true
		}
	}
	if changed {
		a.saveActionsLocked()
	}
	a.actMu.Unlock()
	var c collectionDoc
	if ok, err := a.state.readJSON(collectionFile, &c); err == nil && ok && c.Stopped {
		a.stopped.Store(true)
		a.Log.Warn("reading is stopped, as an operator asked; the Agents page starts it again", "since", c.At.Format(time.RFC3339))
	}
	var rj rejectedDoc
	if ok, err := a.state.readJSON(configRejectedFile, &rj); err == nil && ok {
		a.mu.Lock()
		a.rejected = rj
		a.mu.Unlock()
	}
}

func (a *Agent) saveActionsLocked() {
	for id, t := range a.acts.Done {
		if time.Since(t) > actionsKeepDone {
			delete(a.acts.Done, id)
		}
	}
	if err := a.state.writeJSON(actionsFile, &a.acts, 0o600); err != nil {
		a.Log.Warn("actions.json not written", "err", err.Error())
	}
}

// result records what an action came to, to send with the next check-ins
// until one takes it. A later result of the same action replaces the
// earlier one.
func (a *Agent) result(act agent.Action, state, format string, args ...any) {
	r := agent.ActionResult{ID: act.ID, Kind: act.Kind, State: state, Message: fmt.Sprintf(format, args...), At: time.Now().UTC()}
	a.actMu.Lock()
	defer a.actMu.Unlock()
	kept := a.acts.Unsent[:0]
	for _, x := range a.acts.Unsent {
		if x.ID != act.ID {
			kept = append(kept, x)
		}
	}
	a.acts.Unsent = append(kept, r)
	a.acts.Done[act.ID] = time.Now().UTC()
	a.saveActionsLocked()
}

// pendingResults are the results to send with a check-in.
func (a *Agent) pendingResults() []agent.ActionResult {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	return append([]agent.ActionResult(nil), a.acts.Unsent...)
}

// resultsTaken drops the results a check-in carried, unless a later
// result of the same action came meanwhile.
func (a *Agent) resultsTaken(sent []agent.ActionResult) {
	if len(sent) == 0 {
		return
	}
	a.actMu.Lock()
	defer a.actMu.Unlock()
	kept := a.acts.Unsent[:0]
	for _, x := range a.acts.Unsent {
		taken := false
		for _, s := range sent {
			if s.ID == x.ID && s.State == x.State && s.At.Equal(x.At) {
				taken = true
			}
		}
		if !taken {
			kept = append(kept, x)
		}
	}
	a.acts.Unsent = kept
	a.saveActionsLocked()
}

// handleActions does the actions of a check-in's answer it has not done.
func (a *Agent) handleActions(ctx context.Context, acts []agent.Action) {
	for _, act := range acts {
		a.actMu.Lock()
		_, done := a.acts.Done[act.ID]
		a.actMu.Unlock()
		if done || act.ID == "" {
			continue
		}
		a.Log.Info("the engine asks for an action", "action", act.Kind, "job", act.ID)
		switch act.Kind {
		case agent.ActionRestart:
			if a.Layout == nil {
				a.result(act, agent.ResultFailed, "this agent is not run as an installed service, so nothing would start it again")
				continue
			}
			a.result(act, agent.ResultRunning, "restarting")
			a.Log.Info("restarting, as an operator asked")
			a.stopAll()
			if err := a.state.Flush(0, true); err != nil {
				a.Log.Warn("positions not saved", "err", err.Error())
			}
			a.Exit(upgradeExitCode)
			return
		case agent.ActionStopCollection:
			n := a.setCollection(ctx, true, act.ID)
			a.result(act, agent.ResultDone, "reading stopped (%d inputs); the agent keeps checking in", n)
		case agent.ActionStartCollection:
			n := a.setCollection(ctx, false, act.ID)
			a.result(act, agent.ResultDone, "reading started again (%d inputs)", n)
		case agent.ActionRotateKey:
			a.rotateKey(act)
		case agent.ActionRollback:
			if err := a.rollbackUpgrade(ctx, "an operator asked for the previous build"); err != nil {
				a.result(act, agent.ResultFailed, "%v", err)
			} else {
				a.result(act, agent.ResultRunning, "going back to the previous build")
			}
		case agent.ActionDecommission:
			a.decommission(act)
		default:
			a.result(act, agent.ResultFailed, "this agent (%s) does not know the action %q", a.Version, act.Kind)
		}
	}
}

// setCollection stops or starts reading and keeps the choice across
// restarts. It answers the number of inputs stopped or started.
func (a *Agent) setCollection(ctx context.Context, stop bool, job string) int {
	if stop {
		if err := a.state.writeJSON(collectionFile, collectionDoc{Stopped: true, At: time.Now().UTC(), ByJob: job}, 0o600); err != nil {
			a.Log.Warn("collection.json not written; reading starts again at a restart", "err", err.Error())
		}
		a.stopped.Store(true)
		a.mu.Lock()
		n := len(a.running)
		a.mu.Unlock()
		a.stopAll()
		a.Log.Warn("reading stopped, as an operator asked")
		return n
	}
	os.Remove(filepath.Join(a.state.Dir, collectionFile)) // best effort: a missing file reads as running
	a.stopped.Store(false)
	a.mu.Lock()
	cfg := a.cfg
	a.mu.Unlock()
	if !a.revoked.Load() {
		s := cfg.Settings.WithDefaults()
		for _, in := range cfg.Inputs {
			a.mu.Lock()
			_, ok := a.running[in.ID]
			a.mu.Unlock()
			if !ok {
				a.start(ctx, in, s)
			}
		}
	}
	a.Log.Info("reading started again, as an operator asked")
	return len(cfg.Inputs)
}

// rotateKey makes a new key pair; the next check-in sends its public key,
// and the certificate the engine answers for it replaces the old pair
// (takeCert).
func (a *Agent) rotateKey(act agent.Action) {
	key, pub, err := newKeyPair()
	if err != nil {
		a.result(act, agent.ResultFailed, "making a key pair: %v", err)
		return
	}
	if err := a.state.saveKey(clientKeyNextFile, key); err != nil {
		a.result(act, agent.ResultFailed, "keeping the new key: %v", err)
		return
	}
	a.mu.Lock()
	a.nextKey, a.nextPub, a.rotateAct, a.rotateTries = key, pub, act, 0
	a.mu.Unlock()
	a.result(act, agent.ResultRunning, "a new key pair is made; waiting for its certificate")
	a.askCheckin()
}

// publicKeyToSend is the public key a check-in carries: the new one while
// a rotation waits for its certificate.
func (a *Agent) publicKeyToSend() string {
	a.mu.Lock()
	if a.nextPub == "" {
		defer a.mu.Unlock()
		return a.publicKey
	}
	a.rotateTries++
	if a.rotateTries <= rotateGiveUpAfter {
		defer a.mu.Unlock()
		return a.nextPub
	}
	act, pub := a.rotateAct, a.publicKey
	a.nextKey, a.nextPub = nil, ""
	a.mu.Unlock()
	os.Remove(filepath.Join(a.state.Dir, clientKeyNextFile)) // best effort: an unused key
	a.result(act, agent.ResultFailed, "the engine issued no certificate for the new key in %d check-ins (are client certificates off?); the old pair stays", rotateGiveUpAfter)
	return pub
}

// takeRotated keeps a certificate for the new key pair, when it is one,
// and answers whether it was.
func (a *Agent) takeRotated(certPEM string) bool {
	a.mu.Lock()
	next, pub, act := a.nextKey, a.nextPub, a.rotateAct
	a.mu.Unlock()
	if next == nil {
		return false
	}
	c, err := pairCert([]byte(certPEM), next)
	if err != nil || c == nil {
		return false
	}
	// The certificate first, then the key moved into place: a stop in
	// between leaves client.key.next beside a certificate for it, which
	// loadCert takes.
	if err := writeFile(filepath.Join(a.state.Dir, clientCertFile), []byte(certPEM), 0o600); err != nil {
		a.result(act, agent.ResultFailed, "keeping the new certificate: %v", err)
		return true
	}
	if err := os.Rename(filepath.Join(a.state.Dir, clientKeyNextFile), filepath.Join(a.state.Dir, clientKeyFile)); err != nil {
		a.result(act, agent.ResultFailed, "moving the new key into place: %v", err)
		return true
	}
	a.mu.Lock()
	a.key, a.publicKey, a.nextKey, a.nextPub = next, pub, nil, ""
	a.mu.Unlock()
	a.client.SetCertificate(c)
	a.Log.Info("client certificate issued for a new key pair", "expires", certExpires(c))
	a.result(act, agent.ResultDone, "a new key pair and its certificate, which expires %s", certExpires(c))
	return true
}

// decommission stops the agent for good: reading stops, the result goes
// to the engine with the next check-in, and then the identity, the key
// and the configuration are forgotten (finishDecommission). The service
// stays installed and idle until it is uninstalled on the host.
func (a *Agent) decommission(act agent.Action) {
	a.stopAll()
	a.pipe.Block(true)
	id := a.identity
	doc := decommissionedDoc{At: time.Now().UTC(), Job: act.ID}
	if id != nil {
		doc.ID, doc.Name = id.ID, id.Name
	}
	if err := a.state.writeJSON(decommissionedFile, doc, 0o600); err != nil {
		a.Log.Warn("decommissioned.json not written", "err", err.Error())
	}
	a.decommissioning.Store(true)
	a.result(act, agent.ResultDone, "decommissioned: reading stopped, and the agent forgets its identity once the engine has this")
	a.Log.Warn("decommissioned by an operator: reading stops and the agent forgets its identity; uninstall it with logline-agent uninstall")
	a.askCheckin()
}

// finishDecommission forgets what made the agent this engine's agent.
func (a *Agent) finishDecommission() {
	for _, f := range []string{"identity.json", clientKeyFile, clientCertFile, clientKeyNextFile, "config.json", "positions.json", actionsFile, collectionFile, configRejectedFile} {
		os.Remove(filepath.Join(a.state.Dir, f)) // best effort: a file that is not there is forgotten already
	}
	a.client.SetCertificate(nil)
	a.decommissioned.Store(true)
	a.Log.Warn("decommissioned: the identity is forgotten; this agent does nothing until it is uninstalled (logline-agent uninstall)")
}

// wasDecommissioned says whether decommissioned.json is there: the agent
// then finishes forgetting and idles.
func (a *Agent) wasDecommissioned() bool {
	var d decommissionedDoc
	ok, err := a.state.readJSON(decommissionedFile, &d)
	return err == nil && ok
}

// applyEngine runs a configuration from the engine. With a trial, the
// inputs it adds or changes are watched for that long, and one that fails
// sends the agent back to the configuration it ran before (D310-4). A
// configuration it went back from is not tried again until the engine
// sends another.
func (a *Agent) applyEngine(ctx context.Context, cfg *agent.Config, trialS int) {
	hash := cfg.Hash()
	a.mu.Lock()
	rejected := a.rejected.Hash
	prev := a.cfg
	prevKeys := map[string]string{}
	for _, in := range prev.Inputs {
		prevKeys[in.ID] = specKey(in)
	}
	a.mu.Unlock()
	if hash == rejected {
		return
	}
	if !a.apply(ctx, cfg) {
		return
	}
	if rejected != "" {
		a.mu.Lock()
		a.rejected = rejectedDoc{}
		a.mu.Unlock()
		os.Remove(filepath.Join(a.state.Dir, configRejectedFile)) // best effort: a new configuration was taken
	}
	var changed []string
	for _, in := range cfg.Inputs {
		if prevKeys[in.ID] != specKey(in) {
			changed = append(changed, in.ID)
		}
	}
	gen := a.trialGen.Add(1)
	if trialS <= 0 || len(changed) == 0 || a.stopped.Load() {
		return
	}
	go a.watchTrial(ctx, gen, hash, prev, changed, time.Duration(trialS)*time.Second)
}

// watchTrial watches a new configuration's changed inputs and goes back
// to prev when one fails.
func (a *Agent) watchTrial(ctx context.Context, gen int64, hash string, prev agent.Config, changed []string, d time.Duration) {
	defer a.recoverLog("configuration trial")
	end := time.Now().Add(d)
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for time.Now().Before(end) {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if a.trialGen.Load() != gen || a.stopped.Load() {
			return // another configuration came, or reading stopped
		}
		why := a.failingOf(changed)
		if why == "" {
			continue
		}
		a.Log.Error("an input of the new configuration failed; going back to the configuration before", "hash", hash[:12], "why", why)
		a.trialGen.Add(1)
		if !a.apply(ctx, &prev) {
			return
		}
		rj := rejectedDoc{Hash: hash, Why: "went back to the configuration before: " + why, At: time.Now().UTC()}
		a.mu.Lock()
		a.rejected = rj
		a.cfgErr = rj.Why
		a.mu.Unlock()
		if err := a.state.writeJSON(configRejectedFile, rj, 0o600); err != nil {
			a.Log.Warn("config-rejected.json not written", "err", err.Error())
		}
		a.askCheckin()
		return
	}
	if a.trialGen.Load() == gen {
		a.Log.Info("the new configuration passed its trial", "hash", hash[:12], "s", int(d.Seconds()))
	}
}

// failingOf says why the first of these inputs fails, or "".
func (a *Agent) failingOf(ids []string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range ids {
		sv, ok := a.running[id]
		if !ok {
			continue
		}
		f, _ := sv.failed.Load().(string)
		switch {
		case sv.runner == nil:
			return "input " + id + " cannot run: " + f
		case f != "":
			return "input " + id + " failed: " + f
		}
		if st := sv.runner.Status(); st.State == "failed" {
			why := strings.TrimSpace(st.Error)
			if why == "" {
				why = st.Note
			}
			return "input " + id + " failed: " + why
		}
	}
	return ""
}

// newKeyPair makes a key pair for a client certificate.
func newKeyPair() (*ecdsa.PrivateKey, string, error) {
	key, err := generateKey()
	if err != nil {
		return nil, "", err
	}
	pub, err := publicPEM(key)
	return key, pub, err
}
