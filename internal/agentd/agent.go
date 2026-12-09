// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// inputRunner is a running input.
type inputRunner interface {
	committer
	// Run reads until ctx ends (nil) or it cannot go on (an error, after
	// which the supervisor starts it again with backoff).
	Run(ctx context.Context) error
	Status() agent.InputStatus
}

// Agent is the program: it enrolls, checks in, runs the inputs the
// engine configures and the pipeline that sends what they read.
type Agent struct {
	Local   *Local
	Version string
	Log     *slog.Logger
	// Exit is called when the agent must stop for its service manager to
	// restart it (memory stuck over the ceiling, a new build switched to);
	// os.Exit by default.
	Exit func(code int)
	// Layout is how the agent is installed, for upgrades from the engine;
	// nil leaves upgrades to a new download (upgrade.go).
	Layout *Layout
	// LogTail takes the lines of the agent's own log since it was last
	// called (LogFile.TakeTail), sent with each check-in for the live
	// tail on the Agents page; nil sends none.
	LogTail func() []string

	state   *State
	client  *Client
	gov     *Governor
	pipe    *Pipeline
	started time.Time

	mu      sync.Mutex
	cfg     agent.Config
	cfgHash string
	cfgErr  string
	running map[string]*supervised
	revoked atomic.Bool
	// certRefused is set while the engine refuses the agent's client
	// certificate (or its lack of one): sending waits.
	certRefused atomic.Bool
	restarts    atomic.Int64
	identity    *Identity
	checkinIn   time.Duration

	upgrading      atomic.Bool
	upgradeState   atomic.Value // string
	pendingUpgrade *upgradeMarker

	// The client certificate's key and the PEM of its public key
	// (certs.go); checkinNow asks for a check-in before the interval
	// (the engine refused the certificate on a send).
	key        *ecdsa.PrivateKey
	publicKey  string
	checkinNow chan struct{}

	// firewallLogged is when the engine's firewall's refusal was last
	// logged (unix seconds): once an hour.
	firewallLogged atomic.Int64

	// What an operator asked from the engine (manage.go): the results to
	// send and the actions done, reading stopped, the configuration a
	// trial went back from (under mu), a new key pair waiting for its
	// certificate (under mu), and a decommission in progress or done.
	actMu           sync.Mutex
	acts            actionsDoc
	stopped         atomic.Bool
	trialGen        atomic.Int64
	rejected        rejectedDoc
	nextKey         *ecdsa.PrivateKey
	nextPub         string
	rotateAct       agent.Action
	rotateTries     int
	decommissioning atomic.Bool
	decommissioned  atomic.Bool
}

// supervised is an input under its supervisor.
type supervised struct {
	spec   agent.Input
	key    string // the spec's JSON, to tell a change
	runner inputRunner
	cancel context.CancelFunc
	done   chan struct{}
	failed atomic.Value // string, the last failure
}

// New prepares an agent from its local file.
func New(l *Local, version string, log *slog.Logger) (*Agent, error) {
	st, err := OpenState(l.StateDir)
	if err != nil && st == nil {
		return nil, err
	}
	if err != nil {
		log.Warn(err.Error())
	}
	c, err := NewClient(l, version)
	if err != nil {
		return nil, err
	}
	c.setProxy(newProxyCtl(l.Proxy, st.Dir, log))
	a := &Agent{Local: l, Version: version, Log: log, state: st, client: c, running: map[string]*supervised{}, Exit: os.Exit, checkinNow: make(chan struct{}, 1)}
	a.gov = NewGovernor(agent.DefaultCPUPercent, agent.DefaultMemoryMB)
	a.gov.OnStuck = func(mb float64) {
		a.Log.Error("memory stayed over the ceiling for a minute; exiting for the service manager to restart the agent", "memory_mb", int(mb))
		a.state.Flush(0, true) // best effort: the positions are acknowledged ones
		a.Exit(3)
	}
	a.pipe = NewPipeline(log, c, a.gov, agent.Settings{})
	a.pipe.OnCertRefused = a.askCheckin
	return a, nil
}

// askCheckin has the check-in loop check in now.
func (a *Agent) askCheckin() {
	select {
	case a.checkinNow <- struct{}{}:
	default:
	}
}

// loadCert readies the client certificate: the key pair (made the first
// time) and the certificate the engine issued for it, when there is one.
// An agent that cannot keep a key goes on without a certificate, which
// the engine accepts unless a group requires one.
func (a *Agent) loadCert() {
	key, pub, err := a.state.ClientKey()
	if err != nil {
		a.Log.Error("no key pair for a client certificate; the agent goes on without one", "err", err.Error())
		return
	}
	a.key, a.publicKey = key, pub
	cert, err := a.state.ClientCert(key)
	if err != nil {
		a.Log.Warn("client.crt does not read; the engine issues a new one at a check-in", "err", err.Error())
	}
	if cert != nil {
		a.client.SetCertificate(cert)
	}
}

// takeCert keeps and uses a certificate the engine answered.
func (a *Agent) takeCert(certPEM, why string) {
	if certPEM == "" || a.key == nil {
		return
	}
	cert, err := a.state.SaveClientCert(certPEM, a.key)
	if err != nil {
		a.Log.Error("the engine's client certificate was not kept", "err", err.Error())
		return
	}
	a.client.SetCertificate(cert)
	a.Log.Info("client certificate "+why, "expires", certExpires(cert))
}

// Run is the agent's life: until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	a.started = time.Now()
	LimitRuntime()
	if err := LowerPriority(); err != nil {
		a.Log.Warn("could not lower the agent's priority", "err", err.Error())
	}
	// A switch to a new build that did not take is undone here
	// (upgrade.go).
	if a.checkUpgrade() {
		a.Exit(upgradeExitCode)
		return errors.New("switched back to the previous build")
	}
	// A decommissioned agent forgets the rest of what it held and idles
	// until it is uninstalled: exiting would have its service manager
	// start it again and again (manage.go).
	if a.wasDecommissioned() {
		a.finishDecommission()
		<-ctx.Done()
		return nil
	}
	a.loadManaged()
	id, err := a.state.Identity()
	if err != nil {
		return fmt.Errorf("identity.json: %w", err)
	}
	a.loadCert()
	if id == nil {
		if id, err = a.enroll(ctx); err != nil {
			return err
		}
	}
	a.identity = id
	a.client.SetIdentity(id)
	a.Log.Info("agent starting", "version", a.Version, "id", id.ID, "name", id.Name, "state", a.state.Dir)

	// The last configuration the engine gave, so the agent reads while the
	// engine is out of reach.
	if cfg, err := a.state.Config(); err != nil {
		a.Log.Warn("config.json did not read; waiting for the engine's", "err", err.Error())
	} else if cfg != nil {
		a.apply(ctx, cfg)
	}

	var wg sync.WaitGroup
	run := func(f func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer a.recoverLog("background task")
			f(ctx)
		}()
	}
	run(a.gov.Run)
	run(a.pipe.Run)
	run(a.checkinLoop)
	run(a.flushLoop)
	run(a.proxyLoop)
	<-ctx.Done()
	a.stopAll()
	wg.Wait()
	if err := a.state.Flush(0, true); err != nil {
		a.Log.Warn("positions not saved at stop", "err", err.Error())
	}
	a.Log.Info("agent stopped")
	return nil
}

func (a *Agent) recoverLog(what string) {
	if r := recover(); r != nil {
		a.Log.Error("recovered from a panic", "in", what, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
	}
}

// enroll trades the key for an identity, retrying with backoff until it
// works or ctx ends; a refused key is final.
func (a *Agent) enroll(ctx context.Context) (*Identity, error) {
	if a.Local.EnrollKey == "" {
		return nil, errors.New("not enrolled and agent.json has no enroll_key: download the agent again from the Agents page")
	}
	backoff := 5 * time.Second
	for {
		res, err := a.client.Enroll(ctx, agent.EnrollRequest{Key: a.Local.EnrollKey, Name: a.Local.Name, Facts: a.facts(), PublicKey: a.publicKey})
		if err == nil {
			id := &Identity{ID: res.ID, Secret: res.Secret, Name: res.Name}
			if err := a.state.SaveIdentity(id); err != nil {
				return nil, fmt.Errorf("saving identity.json: %w", err)
			}
			a.Log.Info("enrolled", "id", id.ID, "name", id.Name)
			a.state.DropClientCert() // a certificate of an earlier enrollment is not this identity's
			a.client.SetCertificate(nil)
			a.takeCert(res.Certificate, "issued at enrollment")
			return id, nil
		}
		wait := backoff
		var se *SendError
		if IsFirewall(err) {
			// The engine's firewall refuses this address: no proxy
			// setting changes that, so no fast retries.
			a.logFirewall(err)
			wait = max(backoff, agent.DefaultCheckinSeconds*time.Second)
			backoff = min(backoff*2, 5*time.Minute)
		} else if errors.As(err, &se) && (se.Kind == "revoked" || se.Kind == "invalid") {
			// A refused key (expired, revoked, used up, wrong) is not
			// retried soon: exiting would have the service manager start
			// the agent again every few seconds. It waits an hour, so a
			// key the engine takes again (a longer one put in agent.json,
			// then a restart) is the way out.
			wait = time.Hour
			a.Log.Error("the engine refused the enrollment key; download the agent again from the Agents page, or put a valid enroll_key in agent.json and restart the service; trying again in an hour", "err", err.Error())
		} else {
			a.Log.Warn("enrollment failed; retrying", "in", backoff.String(), "err", err.Error())
			backoff = min(backoff*2, 5*time.Minute)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// facts describes the host.
func (a *Agent) facts() agent.Facts {
	host, _ := os.Hostname() // best effort: an empty name makes the engine use the address
	f := agent.Facts{Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH, Version: a.Version, Tags: a.Local.Tags, CPUs: runtime.NumCPU(), Capabilities: a.capabilities()}
	f.OSVersion, f.Kernel, f.MemoryMB = hostInfo()
	f.Proxy = a.client.proxy.report(a.server())
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, ad := range addrs {
			if ip, ok := ad.(*net.IPNet); ok && !ip.IP.IsLoopback() && !ip.IP.IsLinkLocalUnicast() {
				f.Addresses = append(f.Addresses, ip.IP.String())
				if len(f.Addresses) >= 8 {
					break
				}
			}
		}
	}
	return f
}

// checkinLoop checks in at the interval, with jitter so a fleet does not
// arrive at once.
func (a *Agent) checkinLoop(ctx context.Context) {
	for {
		wait := a.checkin(ctx)
		if a.decommissioned.Load() {
			return
		}
		jitter := time.Duration(rand.Int64N(int64(wait/5) + 1))
		t := time.NewTimer(wait - wait/10 + jitter)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-a.checkinNow:
			t.Stop()
		}
	}
}

// checkin reports, takes what the engine sends, and returns the wait
// before the next one.
func (a *Agent) checkin(ctx context.Context) time.Duration {
	interval := time.Duration(a.settings().CheckinSeconds) * time.Second
	st := a.Status()
	if err := a.state.SaveStatus(&st, a.client.proxy.report(a.server())); err != nil {
		a.Log.Warn("status.json not written", "err", err.Error())
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	a.mu.Lock()
	hash := a.cfgHash
	a.mu.Unlock()
	req := agent.CheckinRequest{Facts: a.facts(), Status: st, ConfigHash: hash, PublicKey: a.publicKeyToSend(), Results: a.pendingResults()}
	if a.LogTail != nil {
		req.LogTail = a.LogTail()
	}
	res, err := a.client.Checkin(cctx, req)
	if err != nil && a.decommissioning.Load() && IsRevoked(err) {
		// The engine took the decommission and refuses the agent now.
		a.finishDecommission()
		return time.Hour
	}
	if err != nil {
		if ctx.Err() != nil {
			return interval
		}
		if IsCertRefused(err) {
			// A check-in renews an expired certificate, so a refusal here
			// is one the engine does not take at all (revoked, rotated
			// away) or the lack of one a group requires: the certificate
			// goes, reading stops, and the agent asks again every minute
			// in case an operator allows it a new one.
			if a.client.Certificate() != nil {
				a.state.DropClientCert()
				a.client.SetCertificate(nil)
			}
			// Sending waits, and the inputs with it as the queue fills;
			// they are not stopped, so what waits is sent once, when the
			// engine takes the agent again.
			if !a.certRefused.Swap(true) {
				a.Log.Error("the engine refuses this agent's client certificate; sending stops until it takes the agent again (the Agents page can allow a new certificate)", "err", err.Error())
				a.pipe.Block(true)
			}
			return time.Minute
		}
		if IsFirewall(err) {
			// The engine's firewall refuses this address. It is the
			// engine's answer, so the route works and no proxy setting
			// would help: the agent waits its interval and tries again,
			// and the engine's firewall page lists the refusal.
			a.logFirewall(err)
			a.upgradeCheckedIn(false)
			return interval
		}
		if IsRevoked(err) {
			if !a.revoked.Swap(true) {
				a.Log.Error("the engine refuses this agent's credential (it was removed from the Agents page); reading stops, and the agent checks in every ten minutes", "err", err.Error())
				a.stopAll()
				a.pipe.Block(true)
			}
			return 10 * time.Minute
		}
		a.Log.Warn("check-in failed", "err", err.Error())
		a.upgradeCheckedIn(false)
		return min(interval, time.Minute)
	}
	a.upgradeCheckedIn(true)
	a.resultsTaken(req.Results)
	if a.decommissioning.Load() {
		for _, r := range req.Results {
			if r.Kind == agent.ActionDecommission {
				a.finishDecommission()
				return time.Hour
			}
		}
		return time.Minute
	}
	if a.revoked.Swap(false) {
		a.Log.Info("the engine accepts this agent again")
		a.pipe.Block(false)
		// The inputs stopped at the refusal start again with the
		// configuration the agent runs.
		a.mu.Lock()
		cfg := a.cfg
		a.mu.Unlock()
		if len(cfg.Inputs) > 0 {
			a.apply(ctx, &cfg)
		}
	}
	if res.Certificate != "" && !a.takeRotated(res.Certificate) {
		why := "renewed"
		if a.client.Certificate() == nil {
			why = "issued"
		}
		a.takeCert(res.Certificate, why)
	}
	if a.certRefused.Swap(false) {
		a.Log.Info("the engine accepts this agent again")
		if !a.revoked.Load() {
			a.pipe.Block(false)
		}
	}
	a.pipe.Kick()
	if res.Name != "" && res.Name != a.identity.Name {
		a.identity.Name = res.Name
		if err := a.state.SaveIdentity(a.identity); err != nil {
			a.Log.Warn("identity.json not written", "err", err.Error())
		}
	}
	if len(res.Servers) > 0 {
		a.client.SetServers(res.Servers)
	}
	if res.Config != nil {
		a.applyEngine(ctx, res.Config, res.ConfigTrialS)
	}
	if len(res.Actions) > 0 {
		a.handleActions(ctx, res.Actions)
		if a.decommissioning.Load() {
			return time.Second
		}
	}
	for _, c := range res.Commands {
		switch c {
		case agent.CommandResetBackoff:
			a.pipe.Kick()
		case agent.CommandRollback:
			if err := a.rollbackUpgrade(ctx, "the engine's group upgrade found this build unhealthy"); err != nil {
				a.Log.Warn("the rollback the group upgrade asked for was not done", "err", err.Error())
			}
		}
	}
	if res.Upgrade != nil {
		a.upgrade(ctx, res.Upgrade)
	}
	next := time.Duration(a.settings().CheckinSeconds) * time.Second
	if res.Pause != nil {
		// The engine's resource protection holds new events back: sending
		// waits, the inputs with it once the queue is full, and nothing
		// read is lost (the positions move only with what was sent). The
		// check-ins come every RetryS to learn when to go on.
		if a.pipe.Pause(res.Pause.Reason) {
			a.Log.Warn("the engine asks this agent to wait: sending is paused, events wait here and in their sources", "reason", res.Pause.Reason)
		}
		next = min(next, time.Duration(max(res.Pause.RetryS, 5))*time.Second)
	} else if a.pipe.Pause("") {
		a.Log.Info("the engine takes events again: sending goes on")
	}
	if res.TailSeconds > 0 {
		// Watched on the Agents page: check in often, so the log keeps
		// coming, until the answers stop asking.
		return time.Duration(max(res.TailSeconds, 2)) * time.Second
	}
	return next
}

// server is the engine URL in use.
func (a *Agent) server() string {
	_, s := a.client.Servers()
	return s
}

// logFirewall logs the engine's firewall's refusal, at most once an hour.
func (a *Agent) logFirewall(err error) {
	now := time.Now().Unix()
	last := a.firewallLogged.Load()
	if now-last < 3600 || !a.firewallLogged.CompareAndSwap(last, now) {
		return
	}
	var se *SendError
	addr := "this host's address"
	if errors.As(err, &se) && se.Address != "" {
		addr = se.Address
	}
	a.Log.Error("the engine's firewall refuses this agent's address; the agent tries again at its check-in interval. An administrator allows the address under Settings, Firewall (this is logged once an hour)", "address", addr, "err", err.Error())
}

// proxyLoop does what the proxy setting needs on time: the retry of a
// setting it fell back from, and reading a system proxy again.
func (a *Agent) proxyLoop(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.client.proxy.tick()
		}
	}
}

func (a *Agent) settings() agent.Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.Settings.WithDefaults()
}

// apply runs a configuration: checked first, the old one kept when it is
// wrong; inputs whose spec changed are restarted, the others left alone.
func (a *Agent) apply(ctx context.Context, cfg *agent.Config) bool {
	if err := cfg.Validate(); err != nil {
		a.mu.Lock()
		a.cfgErr = err.Error()
		a.mu.Unlock()
		a.Log.Error("the configuration from the engine is not valid; the agent keeps the one it runs", "err", err.Error())
		return false
	}
	s := cfg.Settings.WithDefaults()
	a.gov.SetBudgets(s.CPUPercent, s.MemoryMB)
	a.pipe.SetBudgets(s)
	a.client.proxy.setGroup(cfg.Settings.Proxy)
	a.mu.Lock()
	a.cfg, a.cfgHash, a.cfgErr = *cfg, cfg.Hash(), ""
	want := map[string]agent.Input{}
	for _, in := range cfg.Inputs {
		want[in.ID] = in
	}
	var stop []*supervised
	for id, sv := range a.running {
		in, ok := want[id]
		if !ok || specKey(in) != sv.key {
			stop = append(stop, sv)
			delete(a.running, id)
		}
	}
	a.mu.Unlock()
	for _, sv := range stop {
		sv.cancel()
		<-sv.done
	}
	keep := map[string]bool{}
	for id := range want {
		keep[id] = true
	}
	a.state.KeepInputs(keep)
	for _, in := range cfg.Inputs {
		a.mu.Lock()
		_, ok := a.running[in.ID]
		a.mu.Unlock()
		if !ok && !a.revoked.Load() && !a.stopped.Load() && !a.decommissioning.Load() {
			a.start(ctx, in, s)
		}
	}
	if err := a.state.SaveConfig(cfg); err != nil {
		a.Log.Warn("config.json not written", "err", err.Error())
	}
	a.Log.Info("configuration applied", "inputs", len(cfg.Inputs), "hash", a.cfgHash[:12])
	return true
}

func specKey(in agent.Input) string {
	b, _ := json.Marshal(in) // cannot fail: plain data
	return string(b)
}

// start runs an input under a supervisor: a panic or an error is
// recorded and the input started again after a backoff that grows from a
// second to five minutes.
func (a *Agent) start(parent context.Context, spec agent.Input, s agent.Settings) {
	ctx, cancel := context.WithCancel(parent)
	sv := &supervised{spec: spec, key: specKey(spec), cancel: cancel, done: make(chan struct{})}
	sv.failed.Store("")
	e := &env{log: a.Log, pipe: a.pipe, gov: a.gov, state: a.state, settings: s}
	runner, err := newInput(spec, e)
	if err != nil {
		sv.failed.Store(err.Error())
		close(sv.done)
		a.mu.Lock()
		a.running[spec.ID] = sv
		a.mu.Unlock()
		a.Log.Error("input cannot run", "input", spec.ID, "err", err.Error())
		return
	}
	sv.runner = runner
	a.mu.Lock()
	a.running[spec.ID] = sv
	a.mu.Unlock()
	go func() {
		defer close(sv.done)
		backoff := time.Second
		for {
			err := a.runOnce(ctx, sv)
			if ctx.Err() != nil {
				return
			}
			a.restarts.Add(1)
			msg := "stopped"
			if err != nil {
				msg = err.Error()
			}
			sv.failed.Store(msg)
			a.Log.Error("input failed; starting it again", "input", spec.ID, "in", backoff.String(), "err", msg)
			t := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			backoff = min(backoff*2, 5*time.Minute)
			// A fresh runner: the old one's state may be what failed.
			if r, err := newInput(spec, &env{log: a.Log, pipe: a.pipe, gov: a.gov, state: a.state, settings: s}); err == nil {
				a.mu.Lock()
				sv.runner = r
				a.mu.Unlock()
			}
		}
	}()
}

// runOnce runs the input, turning a panic into an error.
func (a *Agent) runOnce(ctx context.Context, sv *supervised) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
			a.Log.Error("input panicked", "input", sv.spec.ID, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	a.mu.Lock()
	r := sv.runner
	a.mu.Unlock()
	return r.Run(ctx)
}

func (a *Agent) stopAll() {
	a.mu.Lock()
	all := make([]*supervised, 0, len(a.running))
	for id, sv := range a.running {
		all = append(all, sv)
		delete(a.running, id)
	}
	a.mu.Unlock()
	for _, sv := range all {
		sv.cancel()
	}
	for _, sv := range all {
		<-sv.done
	}
}

// flushLoop writes the acknowledged positions every two seconds at most.
func (a *Agent) flushLoop(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	var statusAt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if err := a.state.Flush(2*time.Second, false); err != nil {
				a.Log.Warn("positions not saved", "err", err.Error())
			}
			// status.json, which `logline-agent status` reads, every
			// fifteen seconds rather than only at check-ins.
			if now.Sub(statusAt) >= 15*time.Second {
				statusAt = now
				st := a.Status()
				if err := a.state.SaveStatus(&st, a.client.proxy.report(a.server())); err != nil {
					a.Log.Warn("status.json not written", "err", err.Error())
				}
			}
		}
	}
}

// Status is the agent's state now.
func (a *Agent) Status() agent.Status {
	sent, bytes, batches, errs, dropped, lastErr := a.pipe.Counters()
	cpu, mem := a.gov.Last()
	st := agent.Status{Started: a.started, UptimeS: int64(time.Since(a.started).Seconds()), EventsSent: sent, BytesSent: bytes, Batches: batches,
		SendErrors: errs, LastSendErr: lastErr, CPUPercent: round1(cpu), MemoryMB: round1(mem), Throttled: a.gov.Throttled(), Dropped: dropped,
		Restarts: a.restarts.Load()}
	st.UpgradeState, _ = a.upgradeState.Load().(string)
	st.UpgradeTrust = a.upgradeTrust()
	if a.gov.MemoryOver() {
		st.Paused = "memory over the ceiling"
	}
	if a.stopped.Load() {
		st.Collection, st.Paused = "stopped", "reading stopped by an operator"
	}
	if a.revoked.Load() {
		st.Paused = "the engine refuses this agent's credential"
	}
	if why := a.pipe.Paused(); why != "" && st.Paused == "" {
		st.Paused = "the engine asked it to wait: " + why
	}
	a.mu.Lock()
	st.ConfigError = a.cfgErr
	st.ConfigRolledBack = a.rejected.Hash
	if a.rejected.Hash != "" && st.ConfigError == "" {
		st.ConfigError = a.rejected.Why
	}
	for _, sv := range a.running {
		var is agent.InputStatus
		if sv.runner != nil {
			is = sv.runner.Status()
		} else {
			is = agent.InputStatus{ID: sv.spec.ID, Type: sv.spec.Type, State: "failed"}
		}
		if f, _ := sv.failed.Load().(string); f != "" {
			if sv.runner == nil {
				is.State = "failed"
			}
			is.Error = f
		}
		st.Dropped += is.Dropped
		st.Inputs = append(st.Inputs, is)
	}
	a.mu.Unlock()
	sort.Slice(st.Inputs, func(i, j int) bool { return st.Inputs[i].ID < st.Inputs[j].ID })
	return st
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

// newInput makes the runner for a spec.
func newInput(spec agent.Input, e *env) (inputRunner, error) {
	switch spec.Type {
	case agent.InputFile:
		return newFileInput(spec, e)
	case agent.InputJournald:
		return newJournaldInput(spec, e)
	case agent.InputWinEventLog:
		return newWinEventLogInput(spec, e)
	}
	return nil, fmt.Errorf("unknown input type %q", spec.Type)
}

// SelfTest loads what a start would and reports what is wrong, for an
// upgrade's check and for the operator: the local file, the state, the
// configuration, and that each configured input can be made.
func SelfTest(l *Local) []string {
	var problems []string
	st, err := OpenState(l.StateDir)
	if err != nil {
		problems = append(problems, err.Error())
	}
	if st == nil {
		return problems
	}
	if _, err := st.Identity(); err != nil {
		problems = append(problems, "identity.json: "+err.Error())
	}
	cfg, err := st.Config()
	if err != nil {
		problems = append(problems, "config.json: "+err.Error())
	}
	if cfg != nil {
		if err := cfg.Validate(); err != nil {
			problems = append(problems, "config.json: "+err.Error())
		}
		for _, in := range cfg.Inputs {
			if _, err := newInput(in, &env{log: slog.Default(), settings: cfg.Settings.WithDefaults()}); err != nil {
				problems = append(problems, "input "+in.ID+": "+err.Error())
			}
		}
	}
	if _, err := NewClient(l, "self-test"); err != nil {
		problems = append(problems, "client: "+err.Error())
	}
	return problems
}
