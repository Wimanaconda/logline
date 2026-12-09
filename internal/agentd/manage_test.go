// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// mgmtEngine is a stub of the engine's management side: a configuration
// with a trial, actions to hand out once each until a result comes, and
// the requests it saw.
type mgmtEngine struct {
	mu       sync.Mutex
	cfg      agent.Config
	trialS   int
	actions  []agent.Action
	results  []agent.ActionResult
	last     agent.CheckinRequest
	checkins int
	enrolls  int
	refuse   bool
	// loseAnswer keeps the results of a check-in and never answers it,
	// as when the connection drops after the engine took them.
	loseAnswer bool
}

func (e *mgmtEngine) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agent.PathPrefix+"/enroll", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.enrolls++
		e.mu.Unlock()
		json.NewEncoder(w).Encode(agent.EnrollResponse{ID: "ag1", Secret: "s", Name: "host"})
	})
	mux.HandleFunc("POST "+agent.PathPrefix+"/checkin", func(w http.ResponseWriter, r *http.Request) {
		var req agent.CheckinRequest
		json.NewDecoder(r.Body).Decode(&req)
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.refuse {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(agent.Error{Error: "decommissioned", Kind: "revoked"})
			return
		}
		e.checkins++
		e.last = req
		e.results = append(e.results, req.Results...)
		if e.loseAnswer && len(req.Results) > 0 {
			e.mu.Unlock()
			<-r.Context().Done()
			e.mu.Lock() // for the deferred unlock
			return
		}
		// An action is handed out until a final result of it comes.
		var keep []agent.Action
		for _, a := range e.actions {
			final := false
			for _, r := range req.Results {
				final = final || (r.ID == a.ID && r.State != agent.ResultRunning)
			}
			if !final {
				keep = append(keep, a)
			}
		}
		e.actions = keep
		res := agent.CheckinResponse{Name: "host", ConfigHash: e.cfg.Hash(), Actions: keep}
		if req.ConfigHash != res.ConfigHash {
			c := e.cfg
			res.Config, res.ConfigTrialS = &c, e.trialS
		}
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("POST "+agent.PathPrefix+"/events", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(agent.EventsResponse{})
	})
	return mux
}

func (e *mgmtEngine) lastReq() agent.CheckinRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.last
}

func (e *mgmtEngine) result(id string) (agent.ActionResult, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out agent.ActionResult
	found := false
	for _, r := range e.results {
		if r.ID == id {
			out, found = r, true
		}
	}
	return out, found
}

// actionDone says whether the agent did the action (its result may have
// gone to the engine already).
func actionDone(a *Agent, id string) bool {
	a.actMu.Lock()
	defer a.actMu.Unlock()
	_, ok := a.acts.Done[id]
	return ok
}

func (e *mgmtEngine) ask(a agent.Action) {
	e.mu.Lock()
	e.actions = append(e.actions, a)
	e.mu.Unlock()
}

// startAgent runs an agent against the stub until the test ends or the
// returned stop is called.
func startAgent(t *testing.T, srv *httptest.Server, dir string, setup func(*Agent)) (*Agent, func()) {
	t.Helper()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	local := &Local{Servers: []string{srv.URL}, CA: caPEM, EnrollKey: "key-1", StateDir: filepath.Join(dir, "state")}
	if err := local.Validate(); err != nil {
		t.Fatal(err)
	}
	a, err := New(local, "1.3.0", quiet)
	if err != nil {
		t.Fatal(err)
	}
	a.Exit = func(int) {}
	if setup != nil {
		setup(a)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
		}
	}
	t.Cleanup(stop)
	return a, stop
}

// failingInput is an input that cannot run on this system.
func failingInput(id string) agent.Input {
	if runtime.GOOS == "windows" {
		return agent.Input{ID: id, Type: agent.InputJournald}
	}
	return agent.Input{ID: id, Type: agent.InputWinEventLog, Channels: []string{"Security"}}
}

// TestConfigTrial: a configuration whose new input fails is taken back
// within its trial, reported, and not tried again; another one is taken.
func TestConfigTrial(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	appendFile(t, logPath, "")
	good := agent.Config{Inputs: []agent.Input{{ID: "app", Type: agent.InputFile, Paths: []string{logPath}}}, Settings: agent.Settings{CheckinSeconds: 10}}
	eng := &mgmtEngine{cfg: good, trialS: 5}
	srv := httptest.NewTLSServer(eng.handler())
	defer srv.Close()
	a, _ := startAgent(t, srv, dir, nil)
	waitFor(t, "the good configuration", func() bool { return eng.lastReq().ConfigHash == good.Hash() })
	if !slices.Contains(eng.lastReq().Facts.Capabilities, agent.CapConfigTrial) || slices.Contains(eng.lastReq().Facts.Capabilities, agent.CapRestart) {
		t.Errorf("capabilities: %v", eng.lastReq().Facts.Capabilities)
	}

	bad := good
	bad.Inputs = append(slices.Clone(good.Inputs), failingInput("broken"))
	eng.mu.Lock()
	eng.cfg = bad
	eng.mu.Unlock()
	a.askCheckin()
	waitFor(t, "rolled back", func() bool {
		st := eng.lastReq().Status
		return st.ConfigRolledBack == bad.Hash() && eng.lastReq().ConfigHash == good.Hash()
	})
	st := eng.lastReq().Status
	if !strings.Contains(st.ConfigError, "went back to the configuration before") || !strings.Contains(st.ConfigError, "broken") {
		t.Errorf("why: %q", st.ConfigError)
	}
	if len(st.Inputs) != 1 || st.Inputs[0].ID != "app" {
		t.Errorf("inputs after the rollback: %+v", st.Inputs)
	}
	// Offered again, it is not tried again.
	for i := 0; i < 3; i++ {
		a.askCheckin()
		time.Sleep(200 * time.Millisecond)
	}
	if h := eng.lastReq().ConfigHash; h != good.Hash() {
		t.Errorf("the rolled-back configuration was tried again: %s", h)
	}
	// Another configuration is taken, and the rollback forgotten.
	next := good
	next.Inputs = []agent.Input{{ID: "app", Type: agent.InputFile, Paths: []string{logPath}, Sourcetype: "app"}}
	eng.mu.Lock()
	eng.cfg = next
	eng.mu.Unlock()
	a.askCheckin()
	waitFor(t, "the next configuration", func() bool {
		r := eng.lastReq()
		return r.ConfigHash == next.Hash() && r.Status.ConfigRolledBack == "" && r.Status.ConfigError == ""
	})
}

// TestCollectionActions: stopping reading holds across a restart and is
// reported; starting it again runs the inputs. An action is done once.
func TestCollectionActions(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	appendFile(t, logPath, "")
	cfg := agent.Config{Inputs: []agent.Input{{ID: "app", Type: agent.InputFile, Paths: []string{logPath}}}, Settings: agent.Settings{CheckinSeconds: 10}}
	eng := &mgmtEngine{cfg: cfg}
	srv := httptest.NewTLSServer(eng.handler())
	defer srv.Close()
	a, stop := startAgent(t, srv, dir, nil)
	// The inputs show in the check-in after the one that brought the
	// configuration; ask for it rather than wait out the interval.
	waitFor(t, "the configuration taken", func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.cfgHash == cfg.Hash() })
	a.askCheckin()
	waitFor(t, "configured", func() bool { return len(eng.lastReq().Status.Inputs) == 1 })
	eng.ask(agent.Action{ID: "job1", Kind: agent.ActionStopCollection})
	a.askCheckin()
	// The result goes with the next check-in; ask for it rather than
	// wait out the interval.
	waitFor(t, "job1 done", func() bool { return actionDone(a, "job1") })
	a.askCheckin()
	waitFor(t, "stopped", func() bool {
		r, ok := eng.result("job1")
		return ok && r.State == agent.ResultDone && eng.lastReq().Status.Collection == "stopped"
	})
	if n := len(eng.lastReq().Status.Inputs); n != 0 {
		t.Errorf("inputs while stopped: %d", n)
	}
	// The engine has the result once the agent heard its answer; stopped
	// before that, the agent sends it again from its next run
	// (TestResultSentAgainAfterALostAnswer), and job1 would show two.
	waitFor(t, "job1's result taken", func() bool { return len(a.pendingResults()) == 0 })
	stop()
	// A restart keeps it stopped.
	eng.mu.Lock()
	before := eng.checkins
	eng.mu.Unlock()
	b, stop2 := startAgent(t, srv, dir, nil)
	waitFor(t, "still stopped", func() bool {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		return eng.checkins > before && eng.last.Status.Collection == "stopped" && len(eng.last.Status.Inputs) == 0
	})
	// The same job again is not done again: no second result.
	eng.ask(agent.Action{ID: "job1", Kind: agent.ActionStopCollection})
	eng.ask(agent.Action{ID: "job2", Kind: agent.ActionStartCollection})
	b.askCheckin()
	waitFor(t, "job2 done", func() bool { return actionDone(b, "job2") })
	b.askCheckin()
	waitFor(t, "started", func() bool {
		r, ok := eng.result("job2")
		return ok && r.State == agent.ResultDone && eng.lastReq().Status.Collection == "" && len(eng.lastReq().Status.Inputs) == 1
	})
	n := 0
	eng.mu.Lock()
	for _, r := range eng.results {
		if r.ID == "job1" {
			n++
		}
	}
	eng.mu.Unlock()
	if n != 1 {
		t.Errorf("job1 has %d results", n)
	}
	stop2()
	if _, err := os.Stat(filepath.Join(dir, "state", collectionFile)); !os.IsNotExist(err) {
		t.Errorf("collection.json after a start: %v", err)
	}
}

// TestResultSentAgainAfterALostAnswer: a result the engine took but whose
// answer never came is sent again, unchanged, by the agent's next run,
// and the action is not done again. The engine settles an action once,
// so the repeat changes nothing there.
func TestResultSentAgainAfterALostAnswer(t *testing.T) {
	dir := t.TempDir()
	eng := &mgmtEngine{cfg: agent.Config{Settings: agent.Settings{CheckinSeconds: 10}}}
	srv := httptest.NewTLSServer(eng.handler())
	defer srv.Close()
	a, stop := startAgent(t, srv, dir, nil)
	waitFor(t, "checked in", func() bool { return eng.lastReq().Facts.Hostname != "" })
	eng.mu.Lock()
	eng.loseAnswer = true
	eng.mu.Unlock()
	eng.ask(agent.Action{ID: "job1", Kind: agent.ActionStopCollection})
	a.askCheckin()
	waitFor(t, "job1 done", func() bool { return actionDone(a, "job1") })
	a.askCheckin()
	waitFor(t, "the result sent", func() bool { _, ok := eng.result("job1"); return ok })
	stop()
	eng.mu.Lock()
	eng.loseAnswer = false
	eng.mu.Unlock()

	b, _ := startAgent(t, srv, dir, nil)
	waitFor(t, "sent again", func() bool { eng.mu.Lock(); defer eng.mu.Unlock(); return len(eng.results) >= 2 })
	waitFor(t, "taken", func() bool { return len(b.pendingResults()) == 0 })
	eng.mu.Lock()
	got := append([]agent.ActionResult(nil), eng.results...)
	eng.mu.Unlock()
	if len(got) != 2 || got[0].ID != "job1" || got[1].ID != "job1" || got[0].Message != got[1].Message || !got[0].At.Equal(got[1].At) {
		t.Fatalf("results: %+v", got)
	}
}

// TestRestartAction: an installed agent saves its state, exits, and says
// so at the first check-in of its next run; an agent run by hand refuses.
func TestRestartAction(t *testing.T) {
	dir := t.TempDir()
	eng := &mgmtEngine{cfg: agent.Config{Settings: agent.Settings{CheckinSeconds: 10}}}
	srv := httptest.NewTLSServer(eng.handler())
	defer srv.Close()
	byHand, stop := startAgent(t, srv, dir, nil)
	waitFor(t, "checked in", func() bool { return eng.lastReq().Facts.Hostname != "" })
	eng.ask(agent.Action{ID: "r0", Kind: agent.ActionRestart})
	byHand.askCheckin()
	waitFor(t, "refused", func() bool { r, ok := eng.result("r0"); return ok && r.State == agent.ResultFailed })
	stop()

	exited := make(chan int, 1)
	a, stop := startAgent(t, srv, dir, func(a *Agent) {
		a.Layout = &Layout{Program: filepath.Join(dir, "logline-agent")}
		a.Exit = func(code int) { exited <- code }
	})
	waitFor(t, "capabilities", func() bool { return slices.Contains(eng.lastReq().Facts.Capabilities, agent.CapRestart) })
	eng.ask(agent.Action{ID: "r1", Kind: agent.ActionRestart})
	a.askCheckin()
	select {
	case code := <-exited:
		if code != upgradeExitCode {
			t.Errorf("exit %d", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("no exit")
	}
	stop()
	startAgent(t, srv, dir, func(a *Agent) { a.Layout = &Layout{Program: filepath.Join(dir, "logline-agent")} })
	waitFor(t, "restarted", func() bool {
		r, ok := eng.result("r1")
		return ok && r.State == agent.ResultDone && strings.HasPrefix(r.Message, "restarted")
	})
}

// TestDecommission: the agent stops, tells the engine, forgets its
// identity and never enrolls again.
func TestDecommission(t *testing.T) {
	dir := t.TempDir()
	eng := &mgmtEngine{cfg: agent.Config{Settings: agent.Settings{CheckinSeconds: 10}}}
	srv := httptest.NewTLSServer(eng.handler())
	defer srv.Close()
	a, stop := startAgent(t, srv, dir, nil)
	waitFor(t, "checked in", func() bool { return eng.lastReq().Facts.Hostname != "" })
	eng.ask(agent.Action{ID: "d1", Kind: agent.ActionDecommission})
	a.askCheckin()
	waitFor(t, "decommissioned", func() bool {
		_, err := os.Stat(filepath.Join(dir, "state", "identity.json"))
		r, ok := eng.result("d1")
		return ok && r.State == agent.ResultDone && os.IsNotExist(err) && a.decommissioned.Load()
	})
	stop()
	eng.mu.Lock()
	enrolls := eng.enrolls
	eng.mu.Unlock()
	startAgent(t, srv, dir, nil)
	time.Sleep(1500 * time.Millisecond)
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if eng.enrolls != enrolls {
		t.Errorf("a decommissioned agent enrolled again")
	}
}

// TestRotateKey: the new key's public half goes with the check-ins, and a
// certificate for it replaces the pair; one for the old key does not.
func TestRotateKey(t *testing.T) {
	dir := t.TempDir()
	eng := &mgmtEngine{cfg: agent.Config{Settings: agent.Settings{CheckinSeconds: 10}}}
	srv := httptest.NewTLSServer(eng.handler())
	defer srv.Close()
	a, _ := startAgent(t, srv, dir, nil)
	waitFor(t, "checked in", func() bool { return eng.lastReq().PublicKey != "" })
	old := eng.lastReq().PublicKey
	a.rotateKey(agent.Action{ID: "k1", Kind: agent.ActionRotateKey})
	waitFor(t, "the new key sent", func() bool { p := eng.lastReq().PublicKey; return p != "" && p != old })
	a.mu.Lock()
	next := a.nextKey
	a.mu.Unlock()
	if a.takeRotated(certFor(t, &mustKey(t).PublicKey)) {
		t.Error("a certificate for another key was taken")
	}
	if !a.takeRotated(certFor(t, &next.PublicKey)) {
		t.Fatal("the certificate for the new key was not taken")
	}
	key, pub, err := a.state.ClientKey()
	if err != nil || !key.Equal(next) || pub == old {
		t.Errorf("client.key: %v", err)
	}
	if r, ok := eng.result("k1"); ok && r.State == agent.ResultDone {
		t.Log("already reported")
	}
	waitFor(t, "reported", func() bool { a.askCheckin(); r, ok := eng.result("k1"); return ok && r.State == agent.ResultDone })
}

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// certFor is a certificate for a public key, signed by a throwaway CA.
func certFor(t *testing.T, pub *ecdsa.PublicKey) string {
	ca := mustKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "ag1"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, ca)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
