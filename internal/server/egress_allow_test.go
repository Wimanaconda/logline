// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// The release server of these tests is a name that never resolves, so
// it is outside the deployment (loopback is never checked) and the
// save's test fails at once.
const allowReleaseURL = "https://releases.logline.invalid/api/releases"

func allowTestEnv(t *testing.T) (*testEnv, *egress.Manager) {
	t.Helper()
	m := &egress.Manager{Getenv: func(string) string { return "" }}
	env := newTest(t, func(w http.ResponseWriter, r *http.Request) {}, func(c *Config) {
		st, err := state.OpenFiles(c.Root)
		if err != nil {
			t.Fatal(err)
		}
		store := egress.OpenStore(st, secrets.Generate())
		if err := m.Use(store); err != nil {
			t.Fatal(err)
		}
		c.Egress, c.EgressManager, c.ReleaseServer = store, m, allowReleaseURL
	})
	return env, m
}

func putAllow(t *testing.T, env *testEnv, version string, allow map[string]any, confirm []string) (int, map[string]any) {
	t.Helper()
	req := map[string]any{"mode": "environment", "version": version, "allow": allow}
	if confirm != nil {
		req["confirm_blocked"] = confirm
	}
	b, _ := json.Marshal(req) // cannot fail: plain values
	return call(t, env.admin, env.srv, "PUT", "/api/egress", string(b))
}

func blockedHosts(body map[string]any) ([]string, map[string]any) {
	var hosts []string
	byHost := map[string]any{}
	for _, d := range body["destinations"].([]any) {
		m := d.(map[string]any)
		hosts = append(hosts, m["host"].(string))
		byHost[m["host"].(string)] = m
	}
	return hosts, byHost
}

// TestEgressAllowAPI: a first list is saved in monitor; enforcing a list
// that blocks configured destinations is refused with them listed until
// the request names exactly those hosts; the destinations list says what the list allows; the
// cold tier's bucket is listed as ClickHouse's and never blocks a save.
func TestEgressAllowAPI(t *testing.T) {
	env, m := allowTestEnv(t)
	// A cold tier in a bucket on this host.
	p := install.Paths{Root: env.server.cfg.Root}
	if err := os.MkdirAll(p.Etc(), 0o755); err != nil {
		t.Fatal(err)
	}
	st := install.Storage{Tiers: []install.StorageTier{{Name: "cold", Kind: install.TierS3, S3: &install.TierBucket{Endpoint: "https://minio.corp.example:9000", Bucket: "logs"}}}}
	b, _ := json.Marshal(st) // cannot fail: plain values
	if err := os.WriteFile(p.StorageState(), b, 0o644); err != nil {
		t.Fatal(err)
	}

	code, body := putAllow(t, env, "", map[string]any{"hosts": []map[string]string{{"match": "logline.cloud", "note": "license and releases"}}}, nil)
	if code != 200 {
		t.Fatalf("first list: %d %v", code, body)
	}
	al := body["egress"].(map[string]any)["allow"].(map[string]any)
	if al["mode"] != egress.AllowMonitor || len(al["hosts"].([]any)) != 1 {
		t.Fatalf("a first list is in monitor: %v", al)
	}
	v := body["egress"].(map[string]any)["version"].(string)

	enforce := map[string]any{"mode": "enforce", "hosts": []map[string]string{{"match": "logline.cloud"}}}
	code, body = putAllow(t, env, v, enforce, nil)
	if code != 409 || body["kind"] != "would_block" {
		t.Fatalf("enforce: %d %v", code, body)
	}
	hosts, byHost := blockedHosts(body)
	rel, ok := byHost["releases.logline.invalid"].(map[string]any)
	if !ok {
		t.Fatalf("the release server is not listed: %v", body["destinations"])
	}
	if _, ok := rel["note"]; ok {
		t.Fatalf("a blocked host carries a note: %v", rel)
	}
	if _, ok := byHost["minio.corp.example"]; ok {
		t.Fatal("the cold tier, ClickHouse's call, blocks a save")
	}
	if _, ok := byHost["logline.cloud"]; ok {
		t.Fatal("a listed host is in would_block")
	}
	// confirm_blocked must name exactly those hosts.
	if code, body := putAllow(t, env, v, enforce, append(hosts, "extra.example")); code != 409 || body["kind"] != "would_block" {
		t.Fatalf("a confirm with one more: %d %v", code, body)
	}
	if len(hosts) > 1 {
		if code, _ := putAllow(t, env, v, enforce, hosts[1:]); code != 409 {
			t.Fatalf("a confirm with one fewer: %d", code)
		}
	}
	code, body = putAllow(t, env, v, enforce, hosts)
	if code != 200 || body["egress"].(map[string]any)["allow"].(map[string]any)["mode"] != egress.AllowEnforce {
		t.Fatalf("confirmed: %d %v", code, body)
	}
	if tr := body["test"].(map[string]any); tr["ok"] != false || !strings.Contains(tr["error"].(string), "allow-list") {
		t.Fatalf("the save's test meets the list: %v", tr)
	}
	if err := m.Check(egress.PurposeRelease, "releases.logline.invalid"); !egress.IsBlocked(err) {
		t.Fatalf("the manager did not take the list: %v", err)
	}
	v = body["egress"].(map[string]any)["version"].(string)

	// A bad entry is refused.
	if code, body := putAllow(t, env, v, map[string]any{"hosts": []map[string]string{{"match": "https://x.example/"}}}, nil); code != 400 {
		t.Fatalf("bad entry: %d %v", code, body)
	}
	// A save without allow keeps the list and asks nothing.
	b, _ = json.Marshal(map[string]any{"mode": "off", "version": v}) // cannot fail: plain values
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/egress", string(b)); code != 200 || body["egress"].(map[string]any)["allow"].(map[string]any)["mode"] != egress.AllowEnforce {
		t.Fatalf("a save without allow: %d %v", code, body)
	}

	code, body = call(t, env.admin, env.srv, "GET", "/api/egress/destinations", "")
	if code != 200 || body["allow_mode"] != egress.AllowEnforce {
		t.Fatalf("destinations: %d %v", code, body)
	}
	var sawRelease, sawTier bool
	for _, d := range body["destinations"].([]any) {
		dm := d.(map[string]any)
		switch dm["feature"] {
		case "License":
			t.Fatalf("a License destination: %v", dm)
		case "Upgrade":
			sawRelease = true
			if dm["allowed"] != false {
				t.Fatalf("the release host is not listed: %v", dm)
			}
		case "Cold tier":
			sawTier = true
			if dm["through"] != "clickhouse" || dm["url"] != "https://minio.corp.example:9000" {
				t.Fatalf("cold tier: %v", dm)
			}
		}
	}
	if !sawRelease || !sawTier {
		t.Fatalf("destinations: %v", body["destinations"])
	}
	audit := readAll(t, env.dir, "audit")
	if !strings.Contains(audit, `"confirm_blocked"`) || !strings.Contains(audit, `"would_block"`) {
		t.Fatalf("audit: %s", audit)
	}
}

// TestEgressClickHouseStatus: with a cold tier in a bucket and a manual
// proxy, the page says ClickHouse does not use the setting yet; the
// apply needs services.control and the root helper.
func TestEgressClickHouseStatus(t *testing.T) {
	env, _ := allowTestEnv(t)
	p := install.Paths{Root: env.server.cfg.Root}
	for path, data := range map[string]string{
		p.StorageState(): `{"disks":[],"tiers":[{"name":"cold","kind":"s3","s3":{"endpoint":"https://minio.corp.example:9000","bucket":"logs","access_key":"a","secret_key":"s"}}]}`,
		filepath.Join(p.Root, "etc", "ssl", "certs", "ca-certificates.crt"): "-----BEGIN CERTIFICATE-----\nU1lTVEVNIFJPT1RT\n-----END CERTIFICATE-----\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(map[string]any{"mode": "manual", "url": "http://proxy.corp.example:3128", "version": ""}) // cannot fail: plain values
	code, body := call(t, env.admin, env.srv, "PUT", "/api/egress", string(b))
	if code != 200 {
		t.Fatalf("put: %d %v", code, body)
	}
	ch, ok := body["clickhouse"].(map[string]any)
	if !ok || ch["applies"] != true || ch["current"] != false {
		t.Fatalf("clickhouse: %v", body["clickhouse"])
	}
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "POST", "/api/egress/clickhouse", "{}"); code != 403 {
		t.Fatalf("a viewer applies: %d", code)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/egress/clickhouse", "{}"); code != 503 || !strings.Contains(body["error"].(string), "logline egress clickhouse apply") {
		t.Fatalf("no helper: %d %v", code, body)
	}
}
