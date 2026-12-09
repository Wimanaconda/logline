// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package support

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/logx"
)

// The helper's action builds the bundle under the engine's data
// directory with the window and parts asked for, and answers with the
// path and the manifest; ViaHelper reads the answer back over the
// socket. In a rehearsal root the chown is skipped.
func TestHelperAction(t *testing.T) {
	p, _, _ := rehearsal(t)
	fn := HelperFunc(p)
	out, err := fn(context.Background(), `{"since":"6h","parts":["doctor","config"],"version":"t"}`, logx.Discard())
	if err != nil {
		t.Fatal(err)
	}
	var res Result
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(res.Path) != Dir(p) || !res.Manifest.Has("doctor.json") || !res.Manifest.Has("config/engine.env") || res.Manifest.Has("engine/inputs.json") || res.Manifest.Since != "6h0m0s" || res.Manifest.EngineVersion != "t" {
		t.Errorf("%+v", res)
	}
	for _, bad := range []string{`{"since":"never"}`, `{"parts":["x"]}`, `nope`, `{"since":"1s"}`} {
		if _, err := fn(context.Background(), bad, logx.Discard()); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}

	install.RegisterHelperAction(HelperAction, HelperTimeout, fn)
	sock := filepath.Join(t.TempDir(), "h.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = install.ServeHelper(ctx, sock, logx.Discard()) }()
	hc := install.HelperClient{SocketPath: sock}
	deadline := time.Now().Add(5 * time.Second)
	for hc.Ping(context.Background()) != nil {
		if time.Now().After(deadline) {
			t.Skip("the helper socket did not come up here")
		}
		time.Sleep(20 * time.Millisecond)
	}
	got, err := ViaHelper(context.Background(), hc, 2*time.Hour, []string{PartDoctor}, "v")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got.Path, Dir(p)) || !got.Manifest.Has("facts.json") || got.Manifest.Has("config/engine.env") {
		t.Errorf("%+v", got)
	}
	if _, err := ViaHelper(context.Background(), hc, time.Hour, []string{"x"}, "v"); err == nil || !strings.Contains(err.Error(), "unknown part") {
		t.Errorf("the helper's refusal is the error: %v", err)
	}
}

func TestParseSince(t *testing.T) {
	for in, want := range map[string]time.Duration{"": time.Hour, "6h": 6 * time.Hour, "168h": 7 * 24 * time.Hour, "90m": 90 * time.Minute} {
		if got, err := ParseSince(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"x", "1s", "1000h", "-1h"} {
		if _, err := ParseSince(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
