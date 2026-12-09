// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

// Connector inputs (docs/APPS.md, D117-4): the engine runs every enabled
// connector input on the cluster's leader, one goroutine each, and sends
// its events through a loopback HEC input, logline-connectors, the way
// the agents' events go, so a window's page is committed only once
// Vector has it on disk. The checkpoints are documents in the state
// store (connectors/<id>.json), so another engine that takes the lead
// goes on from them.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/connector"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/state"
)

// The connectors' loopback input.
const (
	ConnectorsInput = "logline-connectors"
	connectorsToken = "connectors"
	connectorsPort  = 18090
)

// ConnectorStatus is how a connector input is doing, for its card.
type ConnectorStatus struct {
	State     string     `json:"state"` // starting, polling, waiting, failed, standby
	Since     time.Time  `json:"since"`
	LastPoll  *time.Time `json:"last_poll,omitempty"`
	NextPoll  *time.Time `json:"next_poll,omitempty"`
	Events    int64      `json:"events"` // since the engine started it
	LastCount int        `json:"last_count"`
	Requests  int64      `json:"requests"`
	Committed *time.Time `json:"committed,omitempty"` // read up to here
	Error     string     `json:"error,omitempty"`
	ErrorAt   *time.Time `json:"error_at,omitempty"`
	App       string     `json:"app,omitempty"`
	Version   string     `json:"version,omitempty"`
}

type connectorRun struct {
	key    string
	cancel context.CancelFunc
	done   chan struct{}
}

type connectorState struct {
	mu     sync.Mutex
	runs   map[string]*connectorRun
	status map[string]*ConnectorStatus
	fwd    *deploy.Forwarder
	up     deploy.Upstream
	upAt   time.Time
	upErr  error
}

func (s *Server) connectors() *connectorState {
	s.connOnce.Do(func() {
		s.connSt = &connectorState{runs: map[string]*connectorRun{}, status: map[string]*ConnectorStatus{}}
		s.connSt.fwd = deploy.NewForwarder(s.connectorsUpstream)
	})
	return s.connSt
}

// connectorsUpstream is the loopback input's source and token, read
// again every 30 s.
func (s *Server) connectorsUpstream() (deploy.Upstream, error) {
	st := s.connSt
	st.mu.Lock()
	defer st.mu.Unlock()
	if time.Since(st.upAt) < 30*time.Second {
		return st.up, st.upErr
	}
	st.upAt = time.Now()
	st.up, st.upErr = deploy.Upstream{}, deploy.ErrNotReady
	if s.cfg.Store == nil {
		return st.up, st.upErr
	}
	in, err := s.cfg.Store.Input(ConnectorsInput)
	if err != nil || !in.Enabled {
		return st.up, st.upErr
	}
	for _, t := range in.Tokens {
		if t.Name == connectorsToken && t.Enabled && t.Secret != "" {
			st.up, st.upErr = deploy.Upstream{Addr: in.HECUpstream(), Token: t.Secret}, nil
		}
	}
	return st.up, st.upErr
}

// ensureLoopbackInput makes a loopback HEC input with one token the
// engine forwards to, unless it is there; created says it was made, and
// Vector has to be applied for it to listen.
func ensureLoopbackInput(store *ingest.Store, id, token string, port int) (created bool, err error) {
	if _, err := store.Input(id); err == nil {
		return false, nil
	}
	secret := make([]byte, 16)
	rand.Read(secret) // cannot fail: crypto/rand panics rather than return short
	tok := hex.EncodeToString(secret)
	in := ingest.Input{ID: id, Type: ingest.InputHEC, Enabled: true, Bind: "127.0.0.1", Port: port,
		Tokens: []ingest.HECToken{{Name: token, Enabled: true, Secret: tok[0:8] + "-" + tok[8:12] + "-" + tok[12:16] + "-" + tok[16:20] + "-" + tok[20:32], Created: time.Now().UTC()}}}
	if err := store.AddInput(in); err != nil {
		return false, err
	}
	return true, nil
}

// ConnectorStatuses are the connector inputs' states, by id.
func (s *Server) ConnectorStatuses() map[string]ConnectorStatus {
	st := s.connectors()
	st.mu.Lock()
	defer st.mu.Unlock()
	out := map[string]ConnectorStatus{}
	for id, x := range st.status {
		out[id] = *x
	}
	return out
}

func (st *connectorState) update(id string, f func(x *ConnectorStatus)) {
	st.mu.Lock()
	defer st.mu.Unlock()
	x, ok := st.status[id]
	if !ok {
		x = &ConnectorStatus{State: "starting", Since: time.Now().UTC()}
		st.status[id] = x
	}
	f(x)
}

// RunConnectors runs the connector inputs until ctx ends: every 15 s it
// starts the new ones, restarts the changed ones and stops the removed
// ones, and on an engine that does not lead the cluster it runs none.
func (s *Server) RunConnectors(ctx context.Context) {
	if s.cfg.Store == nil || s.cfg.Apps == nil {
		return
	}
	st := s.connectors()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		s.reconcileConnectors(ctx)
		select {
		case <-ctx.Done():
			st.mu.Lock()
			for id, r := range st.runs {
				r.cancel()
				<-r.done
				delete(st.runs, id)
			}
			st.mu.Unlock()
			return
		case <-t.C:
		}
	}
}

func (s *Server) reconcileConnectors(ctx context.Context) {
	st := s.connectors()
	inputs, err := s.cfg.Store.Inputs()
	if err != nil {
		s.cfg.Logger.Warn("connector inputs not read", "err", err.Error())
		return
	}
	lead := s.cfg.Leader == nil || s.cfg.Leader()
	want := map[string]ingest.Input{}
	// Resource protection's halt stops the polls; a connector resumes
	// from its own cursor when they start again.
	if halted, _ := s.ingestHalted(); halted {
		lead = false
	}
	if lead {
		for _, in := range inputs {
			if in.Type == ingest.InputConnector && in.Enabled {
				want[in.ID] = in
			}
		}
	}
	installed, _ := s.cfg.Apps.List() // best effort: an app that does not read fails its input below
	versions := map[string]string{}
	for _, a := range installed {
		versions[a.Name] = a.Version
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for id, r := range st.runs {
		in, ok := want[id]
		if ok && r.key == connectorKey(in, versions) {
			continue
		}
		r.cancel()
		<-r.done
		delete(st.runs, id)
	}
	for id := range st.status {
		if _, ok := want[id]; !ok {
			if !lead {
				st.status[id].State = "standby"
			} else {
				delete(st.status, id)
			}
		}
	}
	for id, in := range want {
		if _, ok := st.runs[id]; ok {
			continue
		}
		rctx, cancel := context.WithCancel(ctx)
		r := &connectorRun{key: connectorKey(in, versions), cancel: cancel, done: make(chan struct{})}
		st.runs[id] = r
		if _, ok := st.status[id]; !ok {
			st.status[id] = &ConnectorStatus{State: "starting", Since: time.Now().UTC()}
		}
		go func(in ingest.Input) {
			defer close(r.done)
			s.runConnector(rctx, in)
		}(in)
	}
}

// connectorKey changes when the input or its app's version does, which
// restarts the runner.
func connectorKey(in ingest.Input, versions map[string]string) string {
	b, _ := json.Marshal(in) // cannot fail: plain data
	app, _, _ := cutRef(in.Connector)
	sum := sha256.Sum256(append(b, versions[app]...))
	return hex.EncodeToString(sum[:])
}

func cutRef(ref string) (app, name string, ok bool) {
	for i := 0; i < len(ref); i++ {
		if ref[i] == '/' {
			return ref[:i], ref[i+1:], true
		}
	}
	return ref, "", false
}

// checkpointDoc is where a connector input's checkpoint is kept.
func checkpointDoc(id string) string { return "connectors/" + id + ".json" }

// runConnector polls one input until ctx ends.
func (s *Server) runConnector(ctx context.Context, in ingest.Input) {
	st := s.connectors()
	fail := func(err error) {
		now := time.Now().UTC()
		st.update(in.ID, func(x *ConnectorStatus) { x.State, x.Error, x.ErrorAt = "failed", err.Error(), &now })
	}
	a, i, err := s.cfg.Apps.Connector(in.Connector)
	if err != nil {
		fail(fmt.Errorf("%w; install the app, or change the input", err))
		s.sleepOrDone(ctx, 5*time.Minute)
		return
	}
	spec := a.Connectors[i]
	settings := map[string]string{}
	for k, v := range in.Settings {
		settings[k] = v
	}
	for k, v := range in.Secrets {
		settings[k] = v
	}
	clean, err := spec.CleanSettings(settings)
	if err != nil {
		fail(fmt.Errorf("the input's settings: %w", err))
		s.sleepOrDone(ctx, 5*time.Minute)
		return
	}
	opts := s.connectorOptions()
	if inst, _, gerr := s.cfg.Apps.Get(a.Name); gerr == nil && inst.Source.InternalEndpoints {
		// Installed with its internal endpoints acknowledged (#416).
		opts.Internal = true
	}
	conn, err := connector.New(&spec, clean, opts)
	if err != nil {
		fail(err)
		s.sleepOrDone(ctx, 5*time.Minute)
		return
	}
	st.update(in.ID, func(x *ConnectorStatus) { x.App, x.Version = a.Name, a.Version })
	backoff := 30 * time.Second
	for ctx.Err() == nil {
		var cp connector.Checkpoint
		if err := state.Get(s.cfg.Apps.St, checkpointDoc(in.ID), &cp); err != nil && !errors.Is(err, state.ErrNotFound) {
			fail(fmt.Errorf("the checkpoint: %w", err))
			s.sleepOrDone(ctx, time.Minute)
			continue
		}
		st.update(in.ID, func(x *ConnectorStatus) { x.State = "polling" })
		sink := func(ctx context.Context, evs []connector.Event) error {
			batch := make([]deploy.HECEvent, 0, len(evs))
			for _, ev := range evs {
				batch = append(batch, deploy.HECEvent{Time: float64(ev.Time.UnixMilli()) / 1000, Host: ev.Host, Source: ev.Source,
					Sourcetype: ev.Sourcetype, Index: connectorIndex(in), Event: ev.Raw, Fields: map[string]any{"connector": in.ID}})
				if len(batch) == 1000 {
					if err := st.fwd.Send(ctx, batch); err != nil {
						return err
					}
					batch = batch[:0]
				}
			}
			if len(batch) > 0 {
				return st.fwd.Send(ctx, batch)
			}
			return nil
		}
		commit := func(c connector.Checkpoint) error { return state.Put(s.cfg.Apps.St, checkpointDoc(in.ID), c) }
		cp, stats, err := conn.Poll(ctx, cp, sink, commit)
		now := time.Now().UTC()
		wait := spec.Interval.D()
		st.update(in.ID, func(x *ConnectorStatus) {
			x.LastPoll = &now
			x.Events += int64(stats.Events)
			x.LastCount = stats.Events
			x.Requests += int64(stats.Requests)
			if !cp.Committed.IsZero() {
				c := cp.Committed
				x.Committed = &c
			}
		})
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			backoff = 30 * time.Second
			st.update(in.ID, func(x *ConnectorStatus) { x.State, x.Error, x.ErrorAt = "waiting", "", nil })
		case errors.Is(err, deploy.ErrNotReady):
			fail(errors.New("the connectors' input is not listening yet: apply the inputs (Inputs, Apply)"))
			wait = 30 * time.Second
		case errors.Is(err, connector.ErrAuth):
			fail(err)
			wait = 5 * time.Minute
		default:
			fail(err)
			wait = backoff
			backoff = min(backoff*2, 15*time.Minute)
		}
		// A little jitter, so connectors started together drift apart.
		j, _ := rand.Int(rand.Reader, big.NewInt(int64(wait/10)+1)) // cannot fail: crypto/rand
		wait += time.Duration(j.Int64())
		next := time.Now().UTC().Add(wait)
		st.update(in.ID, func(x *ConnectorStatus) { x.NextPoll = &next })
		s.sleepOrDone(ctx, wait)
	}
}

func connectorIndex(in ingest.Input) string {
	if in.Index != "" {
		return in.Index
	}
	return "main"
}

func (s *Server) sleepOrDone(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// connectorOptions are the connectors' transport options; tests set
// connectorTestOptions.
func (s *Server) connectorOptions() connector.Options {
	if s.connectorTestOptions != nil {
		return *s.connectorTestOptions
	}
	return connector.Options{}
}
