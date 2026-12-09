// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package cluster

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// tlsCluster is two data nodes and a witness, the lab's shape, every
// node at level.
func tlsCluster(level TLSLevel) Membership {
	m := Membership{ID: "c1", Name: "logline"}
	for _, n := range []Node{
		{Name: "a", Addr: "10.0.0.11", Roles: FullNode, KeeperID: 1, Shard: 1, TLS: level},
		{Name: "b", Addr: "10.0.0.12", Roles: FullNode, KeeperID: 2, Shard: 1, TLS: level},
		{Name: "w", Addr: "10.0.0.13", Roles: []Role{RoleWitness}, KeeperID: 3, TLS: level},
	} {
		if err := m.Add(n); err != nil {
			panic(err)
		}
	}
	return m
}

func phaseNodes(ps []TLSPhase) [][]string {
	var out [][]string
	for _, p := range ps {
		out = append(out, p.Nodes)
	}
	return out
}

func flips(ps []TLSPhase) []bool {
	var out []bool
	for _, p := range ps {
		out = append(out, p.Flip)
	}
	return out
}

// The flip comes once, with a majority restarted together: the witness
// first and a data node that is not the leader; the leader goes last.
func TestFlipPhasesThreeKeepers(t *testing.T) {
	m := tlsCluster(TLSCerts)
	ps := FlipPhases(m, TLSKeeper, "a")
	if got, want := phaseNodes(ps), [][]string{{"w", "b"}, {"a"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("phases %v, want %v", got, want)
	}
	if got, want := flips(ps), []bool{true, false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("flips %v, want %v", got, want)
	}
	// The leader being b puts a in the flip.
	ps = FlipPhases(m, TLSKeeper, "b")
	if got, want := phaseNodes(ps), [][]string{{"w", "a"}, {"b"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("leader b: phases %v, want %v", got, want)
	}
	// And back the same way.
	back := FlipPhases(tlsCluster(TLSKeeper), TLSCerts, "a")
	if got, want := phaseNodes(back), [][]string{{"w", "b"}, {"a"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("back: phases %v, want %v", got, want)
	}
}

// Four Keepers (the lab: two shards and a witness) need three restarted
// together at the flip.
func TestFlipPhasesFourKeepers(t *testing.T) {
	m := tlsCluster(TLSCerts)
	if err := m.Add(Node{Name: "c", Addr: "10.0.0.14", Roles: FullNode, KeeperID: 4, Shard: 2, TLS: TLSCerts}); err != nil {
		t.Fatal(err)
	}
	ps := FlipPhases(m, TLSKeeper, "a")
	if got, want := phaseNodes(ps), [][]string{{"w", "b", "c"}, {"a"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("phases %v, want %v", got, want)
	}
	if got, want := flips(ps), []bool{true, false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("flips %v", got)
	}
}

// A step that stopped after the flip goes on with the rest alone; one
// that stopped with a Keeper of the new kind short of a majority flips
// the fewest that make one.
func TestFlipPhasesResume(t *testing.T) {
	m := tlsCluster(TLSCerts)
	m.Node("b").TLS, m.Node("w").TLS = TLSKeeper, TLSKeeper
	ps := FlipPhases(m, TLSKeeper, "a")
	if got, want := phaseNodes(ps), [][]string{{"a"}}; !reflect.DeepEqual(got, want) || ps[0].Flip {
		t.Fatalf("after the flip: %v (flip %v)", got, flips(ps))
	}
	m = tlsCluster(TLSCerts)
	m.Node("b").TLS = TLSKeeper
	ps = FlipPhases(m, TLSKeeper, "a")
	if got, want := phaseNodes(ps), [][]string{{"w"}, {"a"}}; !reflect.DeepEqual(got, want) || !ps[0].Flip {
		t.Fatalf("one short of a majority: %v (flip %v)", got, flips(ps))
	}
	// Two Keepers: both at once, the flip.
	two := Membership{ID: "c2"}
	_ = two.Add(Node{Name: "a", Addr: "10.0.0.1", Roles: FullNode, KeeperID: 1, TLS: TLSCerts})
	_ = two.Add(Node{Name: "b", Addr: "10.0.0.2", Roles: FullNode, KeeperID: 2, TLS: TLSCerts})
	ps = FlipPhases(two, TLSKeeper, "")
	if got, want := phaseNodes(ps), [][]string{{"a", "b"}}; !reflect.DeepEqual(got, want) || !ps[0].Flip {
		t.Fatalf("two Keepers: %v", got)
	}
}

// At the flip the clients keep no session on the Keepers left behind.
func TestClientKeepers(t *testing.T) {
	m := tlsCluster(TLSCerts)
	if got := len(m.ClientKeepers()); got != 3 {
		t.Fatalf("%d client Keepers", got)
	}
	m.TLS = &TLSState{Step: &TLSStep{Name: StepKeeper, Batch: []string{"w", "b"}, Avoid: []string{"a"}}}
	ks := m.ClientKeepers()
	if len(ks) != 2 || ks[0].Name != "b" || ks[1].Name != "w" {
		t.Fatalf("client Keepers %v", ks)
	}
	m.TLS.Step.Avoid = []string{"a", "b", "w"}
	if got := len(m.ClientKeepers()); got != 3 {
		t.Fatalf("avoiding every Keeper left %d", got)
	}
}

func TestTLSSummaryStages(t *testing.T) {
	cases := []struct {
		level         TLSLevel
		clients       bool
		stage         TLSStage
		next, back    string
		encrypted, ok bool
	}{
		{TLSPlain, false, StagePlain, StepCerts, "", false, false},
		{TLSCerts, false, StageCerts, StepKeeper, StepCertsOff, false, false},
		{TLSKeeper, false, StageKeeper, StepClients, StepKeeperOff, false, false},
		{TLSKeeper, true, StageClients, StepStrict, StepClientsOff, true, false},
		{TLSStrict, true, StageStrict, "", StepStrictOff, true, true},
	}
	for _, c := range cases {
		m := tlsCluster(c.level)
		if c.clients {
			m.TLS = &TLSState{Clients: true}
		}
		s := m.TLSSummary()
		if s.Stage != c.stage || s.Next != c.next || s.Back != c.back || s.Encrypted != c.encrypted || s.Authenticated != c.ok || s.Mixed {
			t.Errorf("level %d clients %v: %+v", c.level, c.clients, s)
		}
		lvl, ok := m.JoinLevel()
		if !ok || (c.level == TLSKeeper) != (lvl == TLSKeeper) {
			t.Errorf("level %d: a join takes %d (%v)", c.level, lvl, ok)
		}
	}
	// A witness waiting for its certificate leaves the cluster mixed, and
	// a join waits.
	m := tlsCluster(TLSCerts)
	m.Node("w").TLS = TLSPlain
	s := m.TLSSummary()
	if s.Stage != StagePlain || !s.Mixed || s.Next != StepCerts {
		t.Fatalf("witness behind: %+v", s)
	}
	if _, ok := m.JoinLevel(); ok {
		t.Fatal("a join during a step was let through")
	}
}

// A membership from before 1.6.0 reads as plain, and one written with
// the fields keeps them.
func TestTLSFieldsRoundTrip(t *testing.T) {
	old := `{"id":"c1","name":"logline","created":"2026-11-01T00:00:00Z","interserver":"x","nodes":[{"name":"a","addr":"10.0.0.1","roles":["data","engine","ingest"],"keeper_id":1,"added":"2026-11-01T00:00:00Z"}]}`
	m, err := Parse([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	if m.TLSSummary().Stage != StagePlain || m.TLSClients() || m.Nodes[0].TLS != TLSPlain {
		t.Fatalf("an old membership is not plain: %+v", m.TLSSummary())
	}
	data, _ := m.Marshal()
	if strings.Contains(string(data), `"tls"`) {
		t.Fatalf("a plain membership writes the fields: %s", data)
	}
	m.Nodes[0].TLS = TLSStrict
	m.TLS = &TLSState{Clients: true, Rotated: time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)}
	data, _ = m.Marshal()
	back, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if back.Nodes[0].TLS != TLSStrict || !back.TLSClients() || !back.TLSRotated().Equal(m.TLS.Rotated) {
		t.Fatalf("round trip lost the fields: %s", data)
	}
	if got := back.KeeperClientAddr(back.Nodes[0]); got != "10.0.0.1:9281" {
		t.Fatalf("Keeper client address %s", got)
	}
}

// facts for a healthy cluster at its levels.
func healthyFacts(m Membership) TLSFacts {
	f := TLSFacts{Membership: m, This: "a", Keepers: map[string]TLSKeeperFact{}, Replicas: map[string]ReplicaFact{}, Versions: map[string]string{}, Certs: map[string]CertFact{}, ClientCerts: map[string]bool{}, Now: time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)}
	for _, n := range m.Nodes {
		f.Versions[n.Name] = "1.6.0-dev"
		f.Certs[n.Name] = CertFact{Client: true, NotAfter: f.Now.AddDate(2, 0, 0)}
		f.ClientCerts[n.Name] = true
		if n.KeeperID != 0 {
			f.Keepers[n.Name] = TLSKeeperFact{InQuorum: true, Reachable: true, Leader: n.Name == "a", State: "follower", Secure: n.TLS >= TLSKeeper}
		}
		if n.Has(RoleEngine) {
			f.Replicas[n.Name] = ReplicaFact{Answering: true}
		}
	}
	return f
}

func TestPlanTLSRefusals(t *testing.T) {
	m := tlsCluster(TLSPlain)
	f := healthyFacts(m)
	if p := PlanTLS(f, true); p.Refused() || p.Step != StepCerts {
		t.Fatalf("a healthy cluster: %+v", p.Refuse)
	}
	// A node on an older engine, a Keeper down, a replica down, a join
	// pending: each refuses.
	for name, change := range map[string]func(f *TLSFacts){
		"old engine":   func(f *TLSFacts) { f.Versions["b"] = "1.5.2" },
		"no record":    func(f *TLSFacts) { delete(f.Versions, "w") },
		"keeper down":  func(f *TLSFacts) { f.Keepers["w"] = TLSKeeperFact{Error: "connection refused"} },
		"replica down": func(f *TLSFacts) { f.Replicas["b"] = ReplicaFact{Error: "timeout"} },
		"read-only":    func(f *TLSFacts) { f.Replicas["b"] = ReplicaFact{Answering: true, ReadOnly: true} },
		"join pending": func(f *TLSFacts) { f.Membership.Joins = []Join{{Addr: "10.0.0.20"}} },
		"upgrade":      func(f *TLSFacts) { f.Round = &UpgradeRound{Target: "1.6.1"} },
		"another step": func(f *TLSFacts) {
			f.Membership.TLS = &TLSState{Step: &TLSStep{Name: StepKeeper, By: "b", Started: f.Now.Add(-time.Minute)}}
		},
	} {
		f := healthyFacts(tlsCluster(TLSPlain))
		change(&f)
		if p := PlanTLS(f, true); !p.Refused() {
			t.Errorf("%s: not refused", name)
		}
	}
	// A step of another node's that stopped long ago is taken over.
	f = healthyFacts(tlsCluster(TLSPlain))
	f.Membership.TLS = &TLSState{Step: &TLSStep{Name: StepCerts, By: "b", Started: f.Now.Add(-time.Hour)}}
	if p := PlanTLS(f, true); p.Refused() || len(p.Warn) == 0 {
		t.Fatalf("a stale step: refused %v, warnings %v", p.Refuse, p.Warn)
	}
}

// The certificates step writes a witness's file and leaves it plain; the
// keeper step refuses until its certificate is installed.
func TestPlanTLSWitnessCertificate(t *testing.T) {
	f := healthyFacts(tlsCluster(TLSPlain))
	delete(f.Certs, "w")
	p := PlanTLS(f, true)
	if p.Step != StepCerts || !reflect.DeepEqual(p.Bundles, []string{"w"}) {
		t.Fatalf("bundles %v", p.Bundles)
	}
	if got := phaseNodes(p.Phases); !reflect.DeepEqual(got, [][]string{{"a", "b"}}) {
		t.Fatalf("phases %v", got)
	}
	m := tlsCluster(TLSCerts)
	m.Node("w").TLS = TLSPlain
	f = healthyFacts(m)
	p = PlanTLS(f, true)
	if p.Step != StepCerts || len(p.Bundles) != 0 || !reflect.DeepEqual(phaseNodes(p.Phases), [][]string{{"w"}}) {
		t.Fatalf("installed witness: step %s bundles %v phases %v", p.Step, p.Bundles, phaseNodes(p.Phases))
	}
}

// The strict step waits for every engine's client certificate and puts
// the Keeper leader's node last, after the ingest nodes.
func TestPlanTLSStrict(t *testing.T) {
	m := tlsCluster(TLSKeeper)
	m.TLS = &TLSState{Clients: true}
	if err := m.Add(Node{Name: "i", Addr: "10.0.0.20", Roles: []Role{RoleEngine, RoleIngest}, TLS: TLSKeeper}); err != nil {
		t.Fatal(err)
	}
	f := healthyFacts(m)
	p := PlanTLS(f, true)
	if p.Step != StepStrict || p.Refused() {
		t.Fatalf("step %s refusals %v", p.Step, p.Refuse)
	}
	if got, want := phaseNodes(p.Phases), [][]string{{"i"}, {"b"}, {"w"}, {"a"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("phases %v, want %v", got, want)
	}
	f.ClientCerts["b"] = false
	if p := PlanTLS(f, true); !p.Refused() {
		t.Fatal("an engine without its client certificate was let through")
	}
	f = healthyFacts(m)
	f.Certs["w"] = CertFact{Client: false, NotAfter: f.Now.AddDate(1, 0, 0)}
	if p := PlanTLS(f, true); !p.Refused() {
		t.Fatal("a certificate with the server purpose alone was let through")
	}
	// Plan JSON carries what the page draws.
	data, _ := json.Marshal(p)
	for _, k := range []string{`"step"`, `"phases"`, `"pause"`, `"says"`} {
		if !strings.Contains(string(data), k) {
			t.Errorf("plan JSON has no %s: %s", k, data)
		}
	}
}

// The keeper step's flip says how long writes pause, and a Keeper on
// the other side of a flip that stopped is no refusal.
func TestPlanTLSKeeperFlip(t *testing.T) {
	f := healthyFacts(tlsCluster(TLSCerts))
	p := PlanTLS(f, true)
	if p.Step != StepKeeper || p.Refused() {
		t.Fatalf("step %s refusals %v", p.Step, p.Refuse)
	}
	if !strings.Contains(p.Pause, "10 to 30 s") || !strings.Contains(p.Pause, "w and b") {
		t.Fatalf("pause %q", p.Pause)
	}
	m := tlsCluster(TLSCerts)
	m.Node("b").TLS = TLSKeeper
	f = healthyFacts(m)
	f.Keepers["b"] = TLSKeeperFact{Reachable: true, Secure: true, Error: "not serving yet"}
	if p := PlanTLS(f, true); p.Refused() {
		t.Fatalf("an isolated Keeper of a stopped step refused it: %v", p.Refuse)
	}
	f.Keepers["w"] = TLSKeeperFact{Reachable: true}
	if p := PlanTLS(f, true); !p.Refused() {
		t.Fatal("a Keeper of the quorum's own side out of it was let through")
	}
}
