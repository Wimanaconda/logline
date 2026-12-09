// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build integration

package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/install"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vuln"
)

const vulnMetaDB = "logline_vulns_it_meta"

// TestVulnerabilitiesOnClickHouse runs the page's flow end to end with
// a real ClickHouse: the state in the tenant's ClickHouse store, as on a
// cluster; the ClickHouse component read from the server itself; a
// check against a fake OSV with an advisory written for the server's
// own version; a decision; and a second engine on the same store that
// sees the findings and the decision, and whose doctor checks warn
// about the accepted risk.
func TestVulnerabilitiesOnClickHouse(t *testing.T) {
	dsn := os.Getenv("LOGLINE_CH_DSN")
	if dsn == "" {
		t.Skip("LOGLINE_CH_DSN not set")
	}
	admin, err := ch.Open(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := admin.Exec(ctx, "DROP DATABASE IF EXISTS `"+vulnMetaDB+"` SYNC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS `"+vulnMetaDB+"` SYNC") }) // best effort: a leftover test database
	chVersion, err := admin.Ping(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tag := vuln.ClickHouse(chVersion, "", nil).Version
	recs := vulnAdvisories()
	recs["GHSA-test-ch00-0001"] = vuln.OSV{ID: "GHSA-test-ch00-0001", Modified: time.Date(2099, 1, 2, 0, 0, 0, 0, time.UTC), Summary: "Made-up flaw in the ClickHouse server for tests",
		Severity: []vuln.Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}},
		Affected: []vuln.Affected{{Package: vuln.Package{Ecosystem: "GIT", Name: vuln.ClickHouseRepo}, Versions: []string{tag}}}}
	osv := &osvFake{recs: recs}
	osvSrv := httptest.NewServer(osv)
	t.Cleanup(osvSrv.Close)

	open := func() state.Store {
		st, err := state.OpenClickHouse(ctx, admin, vulnMetaDB, 200*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() }) // best effort: the poll stops with the test
		return st
	}
	st := open()
	env := newTest(t, lookupCH, func(c *Config) {
		writeHostFiles(t, c.Root)
		c.Client = admin
		c.SearchClient = admin
		c.Vulns = &vuln.Manager{State: st, HTTP: osvSrv.Client()}
		c.ReleaseServer = osvSrv.URL + "/releases"
	})
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/vulns/settings", fmt.Sprintf(`{"every_hours":24,"osv_url":%q,"inbox":false,"alert_min":"high","stale_days":7}`, osvSrv.URL)); code != 200 {
		t.Fatalf("settings: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/vulns/check", ""); code != 202 {
		t.Fatalf("check: %d %v", code, body)
	}
	waitFor(t, "the check", func() bool {
		_, b := call(t, env.admin, env.srv, "GET", "/api/vulns/progress", "")
		p, _ := b["progress"].(map[string]any)
		return p != nil && p["state"] != "running"
	})
	code, body := call(t, env.admin, env.srv, "GET", "/api/vulns", "")
	if code != 200 || body["check"].(map[string]any)["state"] != "current" {
		t.Fatalf("after the check: %d %v", code, body["check"])
	}
	var chKey string
	for _, f := range body["findings"].([]any) {
		m := f.(map[string]any)
		if m["advisory"] == "GHSA-test-ch00-0001" {
			chKey = m["key"].(string)
			c := m["component"].(map[string]any)
			if c["version"] != tag || !strings.Contains(fmt.Sprint(c["used_by"]), "clickhouse local") {
				t.Errorf("the ClickHouse component: %v", c)
			}
			if p := m["patch"].(map[string]any); p["kind"] != "wait" || !strings.Contains(p["text"].(string), "pinned") {
				t.Errorf("ClickHouse's patch: %v", p)
			}
		}
	}
	if chKey == "" {
		t.Fatalf("no finding on the server's own version %s: %v", chVersion, body["findings"])
	}
	exp := time.Now().UTC().AddDate(0, 0, 20).Format("2006-01-02")
	if code, body := call(t, env.admin, env.srv, "POST", "/api/vulns/decision", fmt.Sprintf(`{"key":%q,"kind":"accept","reason":"The server listens on loopback only; no account but the engine's reaches it.","owner":"admin","expires":%q}`, chKey, exp)); code != 200 {
		t.Fatalf("accept: %d %v", code, body)
	}

	// A second engine on the same store sees it all.
	other := &vuln.Manager{State: open()}
	waitFor(t, "the other engine to see the decision", func() bool {
		d, err := other.Decisions()
		return err == nil && d[chKey].Kind == "accept"
	})
	rep, err := other.Report()
	if err != nil || len(rep.Findings) < 4 {
		t.Fatalf("the other engine's report: %d %v", len(rep.Findings), err)
	}
	var warned bool
	for _, c := range install.VulnChecks(other.State, time.Now().UTC()) {
		if c.Name == "accepted risks" && strings.Contains(c.Message, "GHSA-test-ch00-0001") {
			warned = true
		}
	}
	if !warned {
		t.Error("the accepted risk is not a warning on the other engine's health checks")
	}
}
