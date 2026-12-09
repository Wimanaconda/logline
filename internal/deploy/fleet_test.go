// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package deploy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/agent"
)

// TestConfigVersions: a save that changes the inputs is a new version,
// one that does not is not; a stale save is refused; a configuration a
// group runs cannot be deleted; problems name their input and field.
func TestConfigVersions(t *testing.T) {
	r := newRegistry(t)
	in := []agent.Input{{ID: "app", Type: agent.InputFile, Paths: []string{"/var/log/app/*.log"}}}
	c, v, err := r.SaveConfig("web-logs", "the web tier", in, "first", 0, "pat")
	if err != nil || v.Version != 1 || len(c.Versions) != 1 {
		t.Fatalf("first save: %+v %v", c, err)
	}
	if _, _, err := r.SaveConfig("web-logs", "", in, "", 0, "pat"); !errors.Is(err, ErrStale) {
		t.Errorf("a save from no version: %v", err)
	}
	if _, v, _ := r.SaveConfig("web-logs", "again", in, "", 1, "pat"); v.Version != 1 {
		t.Errorf("the same inputs made version %d", v.Version)
	}
	in2 := append(in, agent.Input{ID: "err", Type: agent.InputFile, Paths: []string{"/var/log/app/err.log"}, Encoding: agent.EncodingLatin1})
	if _, v, err := r.SaveConfig("web-logs", "", in2, "errors too", 1, "sam"); err != nil || v.Version != 2 || v.By != "sam" {
		t.Errorf("second version: %+v %v", v, err)
	}
	ps := CheckInputs([]agent.Input{{ID: "a/b", Type: agent.InputFile, Paths: []string{"/x"}}, {ID: "ok", Type: agent.InputFile}, {ID: "ok", Type: agent.InputFile, Paths: []string{"/y"}}})
	fields := []string{}
	for _, p := range ps {
		fields = append(fields, string(rune('0'+p.Input))+":"+p.Field)
	}
	if strings.Join(fields, " ") != "0:id 1:paths 2:id" {
		t.Errorf("problems: %v", ps)
	}
	if _, _, err := r.SaveConfig("web-logs", "", []agent.Input{{ID: "x", Type: "tcp"}}, "", 2, "pat"); err == nil || !strings.Contains(err.Error(), "input 1 (x)") {
		t.Errorf("a bad input saved: %v", err)
	}
	if _, err := r.PutGroup(Group{Name: "web-logs"}, "t"); err == nil {
		t.Error("a group named as a configuration")
	}
	if _, err := r.PutGroup(Group{Name: "web", Configs: []ConfigRef{{Name: "web-logs", Version: 9}}}, "t"); err == nil {
		t.Error("a group with a version that is not there")
	}
	if _, err := r.PutGroup(Group{Name: "web", Configs: []ConfigRef{{Name: "web-logs", Version: 2}}}, "t"); err != nil {
		t.Fatal(err)
	}
	// Saved again without its configurations (the group editor), it
	// keeps them.
	if g, err := r.PutGroup(Group{Name: "web", Description: "edited"}, "t"); err != nil || len(g.Configs) != 1 {
		t.Errorf("configurations dropped: %+v %v", g, err)
	}
	if err := r.DeleteConfig("web-logs"); err == nil {
		t.Error("deleted while a group runs it")
	}
	// An agent of the group runs it, behind the configuration's name.
	a := enrolled(t, r, "web-01")
	cfg, ex, err := r.Explain(&a)
	if err != nil || len(cfg.Inputs) != 2 || cfg.Inputs[0].ID != "web-logs/app" || len(ex.Configs) != 1 || ex.Configs[0].Version != 2 || ex.Groups[0].Why != "every agent" {
		t.Errorf("config: %+v %+v %v", cfg.Inputs, ex, err)
	}
}

// TestMovedAgent: a moved agent takes its group first and the groups
// that match every agent, not the ones its rules would match.
func TestMovedAgent(t *testing.T) {
	r := newRegistry(t)
	for _, g := range []Group{
		{Name: "all", Settings: agent.Settings{RequireCert: true}},
		{Name: "linux", Match: Match{OS: []string{"linux"}}, Inputs: []agent.Input{{ID: "sys", Type: agent.InputFile, Paths: []string{"/var/log/syslog"}}}},
		{Name: "quarantine", Match: Match{Tags: []string{"nobody"}}, Settings: agent.Settings{CheckinSeconds: 600}},
	} {
		if _, err := r.PutGroup(g, "t"); err != nil {
			t.Fatal(err)
		}
	}
	a := enrolled(t, r, "web-01")
	if _, names, _ := r.ConfigFor(&a); strings.Join(names, ",") != "all,linux" {
		t.Errorf("by the rules: %v", names)
	}
	j, err := r.StartJob(JobMove, map[string]string{"group": "quarantine"}, []string{a.ID}, "web-01", JobEnv{}, "pat")
	if err != nil || j.Agents[0].State != JADone {
		t.Fatalf("move: %+v %v", j, err)
	}
	a = *agentByID(t, r, a.ID)
	cfg, names, _ := r.ConfigFor(&a)
	if strings.Join(names, ",") != "quarantine,all" || cfg.Settings.CheckinSeconds != 600 || !cfg.Settings.RequireCert || len(cfg.Inputs) != 0 {
		t.Errorf("moved: %v %+v", names, cfg)
	}
	if err := r.DeleteGroup("quarantine"); err != nil {
		t.Fatal(err)
	}
	if a := agentByID(t, r, a.ID); a.Group != "" {
		t.Errorf("still moved to a deleted group: %q", a.Group)
	}
}

// TestJobs: each kind of job on agents of every vintage: what an old
// agent cannot do is unsupported, the engine's own actions are done at
// once, the agent's go out at its check-in and settle with its result.
func TestJobs(t *testing.T) {
	r := newRegistry(t)
	c := &clock{t: time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)}
	r.Now = c.now
	old := enrolled(t, r, "old-01")
	r.UpdateFacts(old.ID, agent.Facts{Hostname: "old-01", OS: "linux", Arch: "amd64", Version: "1.2.0"})
	caps := []string{agent.CapActions, agent.CapCollection, agent.CapRestart, agent.CapRollback, agent.CapRotateKey, agent.CapDecommission}
	cur := enrolled(t, r, "new-01")
	r.UpdateFacts(cur.ID, agent.Facts{Hostname: "new-01", OS: "linux", Arch: "amd64", Version: "1.3.0", Capabilities: caps})
	env := JobEnv{Build: func(goos, arch string) (string, bool) { return "1.3.0", goos == "linux" }}
	ids := []string{old.ID, cur.ID, "nope"}

	counts, notable, err := r.PreviewJob(JobRestart, nil, ids, env)
	if err != nil || counts[JAUnsupported] != 1 || counts[JAQueued] != 1 || counts[JASkipped] != 1 || len(notable) != 1 || !strings.Contains(notable[0].Message, "1.3 or later") {
		t.Fatalf("preview: %v %v %v", counts, notable, err)
	}
	j, err := r.StartJob(JobRestart, nil, ids, "3 agents", env, "pat")
	if err != nil || j.Counts[JAQueued] != 1 || j.State != "running" {
		t.Fatalf("restart: %+v %v", j, err)
	}
	// The old agent's check-in sends nothing; the new one's sends the
	// restart, once until its answer is due again.
	if acts, _ := r.CheckinActions(old.ID, nil, agent.Facts{Version: "1.2.0"}); len(acts) != 0 {
		t.Errorf("sent to an old agent: %v", acts)
	}
	acts, err := r.CheckinActions(cur.ID, nil, agent.Facts{Version: "1.3.0"})
	if err != nil || len(acts) != 1 || acts[0].Kind != agent.ActionRestart || acts[0].ID != j.ID {
		t.Fatalf("sent: %v %v", acts, err)
	}
	if acts, _ := r.CheckinActions(cur.ID, nil, agent.Facts{Version: "1.3.0"}); len(acts) != 0 {
		t.Errorf("sent again at once: %v", acts)
	}
	if got, _ := r.Job(j.ID); got.Agents[1].State != JASent {
		t.Errorf("after the send: %+v", got.Agents[1])
	}
	r.CheckinActions(cur.ID, []agent.ActionResult{{ID: j.ID, Kind: agent.ActionRestart, State: agent.ResultDone, Message: "restarted"}}, agent.Facts{Version: "1.3.0"})
	got, _ := r.Job(j.ID)
	if got.State != "done" || got.Agents[1].State != JADone || got.Agents[1].Message != "restarted" {
		t.Errorf("settled: %+v", got)
	}
	if a := agentByID(t, r, cur.ID); len(a.Actions) != 0 || a.LastAction == nil || a.LastAction.Kind != JobRestart {
		t.Errorf("record: %+v", a)
	}

	// An upgrade waits for the version; a pinned agent is skipped.
	if _, err := r.StartJob(JobPin, nil, []string{cur.ID}, "", env, "pat"); err != nil {
		t.Fatal(err)
	}
	up, _ := r.StartJob(JobUpgrade, nil, []string{old.ID, cur.ID}, "", env, "pat")
	if up.Agents[0].State != JAWaiting || up.Agents[1].State != JASkipped || !strings.Contains(up.Agents[1].Message, "pinned to 1.3.0") {
		t.Errorf("upgrade: %+v", up.Agents)
	}
	if a := agentByID(t, r, old.ID); a.Upgrade != "1.3.0" {
		t.Errorf("not asked: %+v", a)
	}
	r.CheckinActions(old.ID, nil, agent.Facts{Version: "1.3.0"})
	if got, _ := r.Job(up.ID); got.Agents[0].State != JADone {
		t.Errorf("upgraded: %+v", got.Agents[0])
	}

	// Engine-side actions at once; tags, revoke, forget.
	tag, _ := r.StartJob(JobTag, map[string]string{"tags": "prod, eu"}, []string{cur.ID}, "", env, "pat")
	if tag.Agents[0].State != JADone || !strings.Contains(strings.Join(agentByID(t, r, cur.ID).Tags, ","), "prod,eu") {
		t.Errorf("tag: %+v", tag.Agents)
	}
	if _, err := r.StartJob(JobTag, map[string]string{"tags": "bad tag!"}, []string{cur.ID}, "", env, "pat"); err == nil {
		t.Error("a bad tag")
	}
	r.StartJob(JobRevoke, nil, []string{cur.ID}, "", env, "pat")
	if a := agentByID(t, r, cur.ID); !a.Refused() {
		t.Error("not revoked")
	}
	if j, _ := r.StartJob(JobStop, nil, []string{cur.ID}, "", env, "pat"); j.Agents[0].State != JASkipped {
		t.Errorf("an action on a revoked agent: %+v", j.Agents[0])
	}
	r.StartJob(JobReinstate, nil, []string{cur.ID}, "", env, "pat")

	// Stop: recorded on the agent, a failure settles the entry.
	stop, _ := r.StartJob(JobStop, nil, []string{cur.ID}, "", env, "pat")
	if a := agentByID(t, r, cur.ID); a.Collection != "stopped" {
		t.Errorf("collection: %q", a.Collection)
	}
	r.CheckinActions(cur.ID, nil, agent.Facts{Version: "1.3.0"})
	// Fifteen minutes without an answer fail it.
	c.add(16 * time.Minute)
	if got, _ := r.Job(stop.ID); got.Agents[0].State != JAFailed || got.State != "done" {
		t.Errorf("timeout: %+v", got)
	}

	// Decommission: the agent's result refuses it from then on.
	dec, _ := r.StartJob(JobDecommission, nil, []string{cur.ID}, "", env, "pat")
	r.CheckinActions(cur.ID, nil, agent.Facts{Version: "1.3.0"})
	r.CheckinActions(cur.ID, []agent.ActionResult{{ID: dec.ID, Kind: agent.ActionDecommission, State: agent.ResultDone}}, agent.Facts{Version: "1.3.0"})
	if a := agentByID(t, r, cur.ID); a.Decommissioned.IsZero() || !a.Refused() {
		t.Errorf("decommissioned: %+v", a)
	}
	h, err := r.History(cur.ID)
	if err != nil || len(h) < 5 || h[0].What == "" {
		t.Errorf("history: %v %v", h, err)
	}
	// Forget removes the record.
	r.StartJob(JobForget, nil, []string{cur.ID}, "", env, "pat")
	if _, err := r.Agent(cur.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("forgotten: %v", err)
	}
	jobs, err := r.Jobs()
	if err != nil || len(jobs) < 8 || jobs[0].Kind != JobForget {
		t.Errorf("jobs: %d %v", len(jobs), err)
	}
}

// TestCancelJob: what is queued is not sent after a cancel.
func TestCancelJob(t *testing.T) {
	r := newRegistry(t)
	a := enrolled(t, r, "web-01")
	r.UpdateFacts(a.ID, agent.Facts{Hostname: "web-01", OS: "linux", Version: "1.3.0", Capabilities: []string{agent.CapActions, agent.CapCollection}})
	j, _ := r.StartJob(JobStop, nil, []string{a.ID}, "", JobEnv{}, "pat")
	if got, err := r.CancelJob(j.ID, "pat"); err != nil || got.State != "cancelled" || got.Agents[0].State != JACancelled {
		t.Fatalf("cancel: %+v %v", got, err)
	}
	if acts, _ := r.CheckinActions(a.ID, nil, agent.Facts{Version: "1.3.0"}); len(acts) != 0 {
		t.Errorf("sent after the cancel: %v", acts)
	}
}

// TestConfigRollout: canaries first, then the rest; a failure past the
// allowance halts the rollout and every agent goes back; one that ends
// well deploys the version to the group.
func TestConfigRollout(t *testing.T) {
	r := newRegistry(t)
	c := &clock{t: time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)}
	r.Now = c.now
	v1 := []agent.Input{{ID: "app", Type: agent.InputFile, Paths: []string{"/a"}}}
	v2 := []agent.Input{{ID: "app", Type: agent.InputFile, Paths: []string{"/b"}}}
	r.SaveConfig("app", "", v1, "", 0, "t")
	r.SaveConfig("app", "", v2, "", 1, "t")
	if _, err := r.PutGroup(Group{Name: "web", Configs: []ConfigRef{{Name: "app", Version: 1}}}, "t"); err != nil {
		t.Fatal(err)
	}
	var agents []Agent
	var plan []ConfigRolloutAgent
	for _, h := range []string{"web-01", "web-02", "web-03", "web-04"} {
		a := enrolled(t, r, h)
		agents = append(agents, a)
		plan = append(plan, ConfigRolloutAgent{ID: a.ID, Name: a.Name})
	}
	plan = append(plan, ConfigRolloutAgent{ID: "gone", Name: "web-05", State: CSSkipped, Why: "silent"})
	report := func(i int, failing ...string) ConfigReport {
		a := agents[i]
		cfg, _, _ := r.ConfigFor(&a)
		return ConfigReport{Hash: cfg.Hash(), Expected: cfg.Hash(), Failing: failing}
	}
	expect := func(i int) string { a := agents[i]; cfg, _, _ := r.ConfigFor(&a); return cfg.Hash() }
	ro, err := r.StartConfigRollout("web", "app", 2, plan, ConfigRolloutOptions{CanaryPercent: 25, HealthS: 30, WaitS: 10}, "pat")
	if err != nil || ro.Agents[0].State != CSOffered || ro.Agents[1].State != CSPending || ro.Stages() != 2 {
		t.Fatalf("start: %+v %v", ro, err)
	}
	if _, err := r.StartConfigRollout("web", "app", 2, plan, ConfigRolloutOptions{}, "pat"); err == nil {
		t.Error("two at once")
	}
	// The canary gets version 2; the others keep version 1.
	a0, a1 := agents[0], agents[1]
	c0, _, _ := r.ConfigFor(&a0)
	c1, _, _ := r.ConfigFor(&a1)
	if c0.Inputs[0].Paths[0] != "/b" || c1.Inputs[0].Paths[0] != "/a" {
		t.Fatalf("versions: %v %v", c0.Inputs, c1.Inputs)
	}
	r.ConfigRolloutCheckin(agents[0].ID, report(0)) // takes the hash and sees it applied
	c.add(31 * time.Second)
	r.ConfigRolloutCheckin(agents[0].ID, report(0))
	got, _, _ := r.ConfigRollouts()
	if got[0].Agents[0].State != CSHealthy || got[0].Stage != 1 {
		t.Fatalf("canary: %+v", got[0])
	}
	c.add(11 * time.Second)
	got, _, _ = r.ConfigRollouts()
	if got[0].Stage != 2 || got[0].Agents[1].State != CSOffered {
		t.Fatalf("stage two: %+v", got[0])
	}
	// web-02 goes back from it on its own: the rollout halts and every
	// agent goes back to version 1.
	bad := expect(1)
	r.ConfigRolloutCheckin(agents[1].ID, ConfigReport{Hash: "old", Expected: bad, RolledBack: bad, ConfigErr: "went back: input app/app failed"})
	got, _, _ = r.ConfigRollouts()
	if got[0].State != CRHalted || got[0].Agents[1].State != CSFailed || got[0].Agents[0].State != CSRollingBack || !strings.Contains(got[0].Why, "web-02") {
		t.Fatalf("halt: %+v", got[0])
	}
	if c0, _, _ := r.ConfigFor(&a0); c0.Inputs[0].Paths[0] != "/a" {
		t.Errorf("not rolled back: %v", c0.Inputs)
	}
	r.ConfigRolloutCheckin(agents[0].ID, report(0))
	if got, _, _ = r.ConfigRollouts(); got[0].Agents[0].State != CSRolledBack {
		t.Errorf("rolled back: %+v", got[0].Agents[0])
	}
	g, _ := r.Groups()
	if g[0].Configs[0].Version != 1 {
		t.Errorf("the group moved: %+v", g[0].Configs)
	}

	// Again, with a pause after the canaries and a failure allowed.
	ro, err = r.StartConfigRollout("web", "app", 2, plan, ConfigRolloutOptions{Canary: []string{agents[3].ID}, Pause: true, MaxFailures: 1, HealthS: 30}, "pat")
	if err != nil || ro.Agents[3].Stage != 1 || ro.Agents[3].State != CSOffered {
		t.Fatalf("restart: %+v %v", ro, err)
	}
	r.ConfigRolloutCheckin(agents[3].ID, report(3))
	c.add(31 * time.Second)
	r.ConfigRolloutCheckin(agents[3].ID, report(3))
	if got, _, _ = r.ConfigRollouts(); got[0].State != CRPaused {
		t.Fatalf("paused: %+v", got[0])
	}
	if _, err := r.StopConfigRollout(ro.ID, "continue", "pat"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		r.ConfigRolloutCheckin(agents[i].ID, report(i))
	}
	// web-03 fails an input of the configuration: one failure is allowed.
	r.ConfigRolloutCheckin(agents[2].ID, ConfigReport{Hash: expect(2), Expected: expect(2), Failing: []string{"app/app"}})
	c.add(31 * time.Second)
	for i := 0; i < 2; i++ {
		r.ConfigRolloutCheckin(agents[i].ID, report(i))
	}
	got, _, _ = r.ConfigRollouts()
	if got[0].State != CRDone || got[0].Failures != 1 {
		t.Fatalf("done: %+v", got[0])
	}
	if g, _ := r.Groups(); g[0].Configs[0].Version != 2 {
		t.Errorf("not deployed: %+v", g[0].Configs)
	}
}

// TestCacheSeesWrites: the cached readers see the registry's writes and
// a document rewritten under them.
func TestCacheSeesWrites(t *testing.T) {
	r := newRegistry(t)
	a := enrolled(t, r, "web-01")
	if _, err := r.Agent(a.ID); err != nil {
		t.Fatal(err)
	}
	r.UpdateAgent(a.ID, ptr("renamed"), nil)
	if got, _ := r.Agent(a.ID); got.Name != "renamed" {
		t.Errorf("cache missed a write: %s", got.Name)
	}
	other := New(r.st)
	other.UpdateAgent(a.ID, ptr("by-another"), nil)
	time.Sleep(20 * time.Millisecond)
	if got, _ := r.Agent(a.ID); got.Name != "by-another" {
		t.Errorf("cache missed another writer: %s", got.Name)
	}
}

func ptr[T any](v T) *T { return &v }
