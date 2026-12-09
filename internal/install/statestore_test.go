// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/state/statetest"
)

// stateRoot is an installed root with engine.env naming the files
// backend, an install.json, and a few documents in the data directory.
func stateRoot(t *testing.T) (Paths, *Sys) {
	t.Helper()
	p := Paths{Root: t.TempDir()}
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	for _, d := range []string{filepath.Dir(p.EngineEnv()), p.EngineData(), filepath.Dir(p.State()), filepath.Dir(p.InstallLog())} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	env := "# engine\nLOGLINE_CH_DSN=http://127.0.0.1:1/\n" + storeEnvComment() + "\n" + StoreEnv + "=files\nLOGLINE_ADDR=:443\n"
	if err := os.WriteFile(p.EngineEnv(), []byte(env), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.State(), []byte("{\n  \"engine_version\": \"test\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := state.OpenFiles(p.EngineData())
	if err != nil {
		t.Fatal(err)
	}
	for n, d := range map[string]string{
		"users.json":         "[\n  {\n    \"name\": \"alice\"\n  }\n]\n",
		"inputs.json":        "[]\n",
		"history/alice.json": "[1]\n",
		"lookups/hosts.csv":  "host,site\na,b\n",
	} {
		if _, err := files.Write(n, []byte(d), state.Absent); err != nil {
			t.Fatal(err)
		}
	}
	// Local to the host, never a document.
	os.MkdirAll(filepath.Join(p.EngineData(), "audit"), 0o750)
	os.WriteFile(filepath.Join(p.EngineData(), "audit", "2026-11.jsonl"), []byte("{}\n"), 0o640)
	return p, sys
}

// TestStoreMigrateRoundTrip: files to clickhouse switches engine.env and
// install.json once the copy is verified; a second migrate the same way
// is refused; back to files restores the same documents, with a stale
// file the ClickHouse side no longer has removed.
func TestStoreMigrateRoundTrip(t *testing.T) {
	ctx := context.Background()
	p, sys := stateRoot(t)
	_, client := statetest.Serve(t)
	opt := StoreMigrateOptions{Client: client, Actor: "root"}

	dry, err := StoreMigrate(ctx, p, sys, "clickhouse", StoreMigrateOptions{Client: client, DryRun: true})
	if err != nil || !dry.DryRun || len(dry.Written) != 4 || len(dry.Removed) != 0 {
		t.Fatalf("dry run: %+v %v", dry, err)
	}
	if env, _ := ReadEnv(p.EngineEnv()); StoreBackend(env) != "files" {
		t.Fatalf("a dry run switched engine.env: %v", env)
	}

	res, err := StoreMigrate(ctx, p, sys, "clickhouse", opt)
	if err != nil {
		t.Fatal(err)
	}
	if res.From != "files" || res.To != "clickhouse" || res.Documents != 4 || len(res.Written) != 4 {
		t.Fatalf("result: %+v", res)
	}
	env, err := ReadEnv(p.EngineEnv())
	if err != nil || StoreBackend(env) != "clickhouse" || env["LOGLINE_ADDR"] != ":443" {
		t.Fatalf("engine.env after: %v %v", env, err)
	}
	if raw, _ := os.ReadFile(p.EngineEnv()); strings.Count(string(raw), StoreEnv+"=") != 1 {
		t.Fatalf("engine.env has the line more than once:\n%s", raw)
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil || st.Store != "clickhouse" || st.EngineVersion != "test" {
		t.Fatalf("install.json after: %+v %v", st, err)
	}
	chs, err := state.OpenClickHouse(ctx, client, state.MetaDatabase, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer chs.Close()
	if data, _, err := chs.Read("lookups/hosts.csv"); err != nil || string(data) != "host,site\na,b\n" {
		t.Fatalf("in ClickHouse: %q %v", data, err)
	}
	if _, err := StoreMigrate(ctx, p, sys, "clickhouse", opt); err == nil || !strings.Contains(err.Error(), "already on clickhouse") {
		t.Fatalf("same backend: %v", err)
	}
	if _, err := StoreMigrate(ctx, p, sys, "s3", opt); err == nil || !strings.Contains(err.Error(), "not a backend") {
		t.Fatalf("unknown backend: %v", err)
	}

	// The engines change state while on ClickHouse; the files are stale.
	if _, err := chs.Write("users.json", []byte("[]\n"), state.Any); err != nil {
		t.Fatal(err)
	}
	if err := chs.Remove("history/alice.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := chs.Write("dashboards.json", []byte("[]\n"), state.Absent); err != nil {
		t.Fatal(err)
	}
	back, err := StoreMigrate(ctx, p, sys, "files", opt)
	if err != nil {
		t.Fatal(err)
	}
	if back.Documents != 4 || len(back.Removed) != 1 || back.Removed[0] != "history/alice.json" {
		t.Fatalf("back to files: %+v", back)
	}
	if env, _ := ReadEnv(p.EngineEnv()); StoreBackend(env) != "files" {
		t.Fatalf("engine.env after the way back: %v", env)
	}
	files, _ := state.OpenFiles(p.EngineData())
	if data, _, err := files.Read("users.json"); err != nil || string(data) != "[]\n" {
		t.Fatalf("users.json back on files: %q %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(p.EngineData(), "history", "alice.json")); !os.IsNotExist(err) {
		t.Fatalf("stale history file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(p.EngineData(), "audit", "2026-11.jsonl")); err != nil {
		t.Fatalf("the audit log is local and must survive: %v", err)
	}
	if diff, err := state.Differences(files, chs); err != nil || len(diff) != 0 {
		t.Fatalf("the two backends differ after the round trip: %v %v", diff, err)
	}
	if audit := readAuditLog(t, p); !strings.Contains(audit, "\"event\":\"store.migrate\"") {
		t.Errorf("no audit event: %s", audit)
	}
}

// readAuditLog is the whole of the engine's audit directory.
func readAuditLog(t *testing.T, p Paths) string {
	t.Helper()
	var b strings.Builder
	filepath.Walk(filepath.Join(p.EngineData(), "audit"), func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			data, _ := os.ReadFile(path)
			b.Write(data)
		}
		return nil
	})
	return b.String()
}

// TestStoreMigrateVerifies: a destination that drops writes is caught
// before anything is switched.
func TestStoreMigrateVerifies(t *testing.T) {
	ctx := context.Background()
	p, sys := stateRoot(t)
	fake, client := statetest.Serve(t)
	fake.SetFail(true)
	if _, err := StoreMigrate(ctx, p, sys, "clickhouse", StoreMigrateOptions{Client: client}); err == nil {
		t.Fatal("a failing ClickHouse was accepted")
	}
	if env, _ := ReadEnv(p.EngineEnv()); StoreBackend(env) != "files" {
		t.Fatalf("switched despite the failure: %v", env)
	}
}

// TestSetStoreEnv replaces the one LOGLINE_STORE line and leaves the
// rest of engine.env as it was; a file without the line gets it.
func TestSetStoreEnv(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	os.MkdirAll(filepath.Dir(p.EngineEnv()), 0o750)
	before := "LOGLINE_ADDR=:443\n" + storeEnvComment() + "\n" + StoreEnv + "=clickhouse\nLOGLINE_TLS_CERT=/x\n"
	os.WriteFile(p.EngineEnv(), []byte(before), 0o640)
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	if err := SetStoreEnv(p, sys, "files"); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(p.EngineEnv())
	if string(after) != strings.Replace(before, "=clickhouse", "=files", 1) {
		t.Fatalf("after:\n%s", after)
	}
	os.WriteFile(p.EngineEnv(), []byte("LOGLINE_ADDR=:443\n"), 0o640)
	if err := SetStoreEnv(p, sys, "clickhouse"); err != nil {
		t.Fatal(err)
	}
	after, _ = os.ReadFile(p.EngineEnv())
	if string(after) != "LOGLINE_ADDR=:443\n"+storeEnvComment()+"\n"+StoreEnv+"=clickhouse\n" {
		t.Fatalf("appended:\n%s", after)
	}
}

// TestDoctorStateStore: the check names the backend and counts the
// documents, and fails when ClickHouse is not there for the clickhouse
// backend.
func TestDoctorStateStore(t *testing.T) {
	p, sys := stateRoot(t)
	ctx := context.Background()
	find := func(c *checker) health.Check {
		for _, x := range c.r {
			if x.Name == "state store" {
				return x
			}
		}
		t.Fatalf("no state store check in %+v", c.r)
		return health.Check{}
	}
	c := &checker{p: p, sys: sys}
	c.stateStore(ctx, map[string]string{})
	if ck := find(c); ck.Status != health.OK || !strings.Contains(ck.Message, "files: 4 documents") {
		t.Errorf("files: %+v", ck)
	}
	c = &checker{p: p, sys: sys}
	c.stateStore(ctx, map[string]string{StoreEnv: "clickhouse"})
	if ck := find(c); ck.Status != health.Fail {
		t.Errorf("clickhouse without a client: %+v", ck)
	}
	_, client := statetest.Serve(t)
	chs, err := state.OpenClickHouse(ctx, client, state.MetaDatabase, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer chs.Close()
	chs.Write("users.json", []byte("[]\n"), state.Any)
	chs.Write("gone.json", []byte("[]\n"), state.Any)
	chs.Remove("gone.json")
	c = &checker{p: p, sys: sys, client: client}
	c.stateStore(ctx, map[string]string{StoreEnv: "clickhouse"})
	if ck := find(c); ck.Status != health.OK || !strings.Contains(ck.Message, "clickhouse: 1 documents") {
		t.Errorf("clickhouse: %+v", ck)
	}
	c = &checker{p: p, sys: sys}
	c.stateStore(ctx, map[string]string{StoreEnv: "s3"})
	if ck := find(c); ck.Status != health.Fail {
		t.Errorf("unknown: %+v", ck)
	}
}
