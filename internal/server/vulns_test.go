// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/destinations"
	"github.com/Wimanaconda/logline/internal/inbox"
	"github.com/Wimanaconda/logline/internal/state"
	"github.com/Wimanaconda/logline/internal/vuln"
)

// osvFake answers as OSV.dev does, from advisories written for these
// tests; no test reaches the real service.
type osvFake struct {
	mu   sync.Mutex
	recs map[string]vuln.OSV
	asks int
}

func (f *osvFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/querybatch":
		f.asks++
		var q struct {
			Queries []struct {
				Package struct{ Ecosystem, Name string }
				Version string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var results []map[string]any
		for _, qq := range q.Queries {
			var hits []map[string]any
			for _, o := range f.recs {
				for _, a := range o.Affected {
					if a.Package.Ecosystem == qq.Package.Ecosystem && a.Package.Name == qq.Package.Name {
						hits = append(hits, map[string]any{"id": o.ID, "modified": o.Modified})
					}
				}
			}
			results = append(results, map[string]any{"vulns": hits})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results}) // a test server's answer
	case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		o, ok := f.recs[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(o) // a test server's answer
	default:
		http.NotFound(w, r)
	}
}

func vulnAdvisories() map[string]vuln.OSV {
	at := time.Date(2099, 1, 2, 0, 0, 0, 0, time.UTC)
	return map[string]vuln.OSV{
		"GO-2099-0100": {ID: "GO-2099-0100", Modified: at, Aliases: []string{"CVE-2099-0100"}, Summary: "Made-up flaw in fmt for tests",
			Severity: []vuln.Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			Affected: []vuln.Affected{{Package: vuln.Package{Ecosystem: "Go", Name: "stdlib"}, Ranges: []vuln.Range{{Type: "SEMVER", Events: []vuln.Event{{Introduced: "0"}, {Fixed: "99.0.0"}}}},
				EcosystemSpecific: json.RawMessage(`{"imports":[{"path":"fmt","symbols":["Sprintf"]}]}`)}}},
		"GHSA-test-0000-0001": {ID: "GHSA-test-0000-0001", Modified: at, Summary: "Made-up flaw in the chart library", DatabaseSpecific: json.RawMessage(`{"severity":"MODERATE"}`),
			Affected: []vuln.Affected{{Package: vuln.Package{Ecosystem: "npm", Name: "echarts"}, Ranges: []vuln.Range{{Type: "SEMVER", Events: []vuln.Event{{Introduced: "0"}, {Fixed: "99.0.0"}}}}}}},
		"UBUNTU-CVE-2099-0200": {ID: "UBUNTU-CVE-2099-0200", Modified: at, Summary: "Made-up flaw in git", Severity: []vuln.Score{{Type: "Ubuntu", Score: "high"}},
			Affected: []vuln.Affected{{Package: vuln.Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "git"}, Ranges: []vuln.Range{{Type: "ECOSYSTEM", Events: []vuln.Event{{Introduced: "0"}, {Fixed: "1:2.43.0-1ubuntu7.9"}}}}}}},
	}
}

func writeHostFiles(t *testing.T, root string) {
	t.Helper()
	for path, body := range map[string]string{
		"etc/os-release":                "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\n",
		"var/lib/dpkg/status":           "Package: git\nStatus: install ok installed\nVersion: 1:2.43.0-1ubuntu7.1\n\nPackage: systemd\nStatus: install ok installed\nVersion: 255.4-1ubuntu8.4\n",
		"opt/logline/bin/versions.json": `{"clickhouse":"26.8.34.13","vector":"0.61.0"}`,
	} {
		p := filepath.Join(root, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func getRaw(t *testing.T, c *http.Client, url string) (int, http.Header, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set(ClientHeader, "web")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, b
}

// TestVulnerabilities: who may see the page, the components read from
// the binary and the host, a check against a fake OSV with its progress,
// the findings filed in the inbox and posted to chat, a decision
// previewed then recorded, the exports, the SBOM, an uploaded file, and
// the Health page's warnings.
func TestVulnerabilities(t *testing.T) {
	osv := &osvFake{recs: vulnAdvisories()}
	osvSrv := httptest.NewServer(osv)
	t.Cleanup(osvSrv.Close)
	chat := newProductFake(t)
	var st state.Store
	var in *inbox.Store
	var dests *destinations.Store
	env := newTest(t, lookupCH, func(c *Config) {
		writeHostFiles(t, c.Root)
		var err error
		st, err = state.OpenFiles(filepath.Join(c.Root, "data"))
		if err != nil {
			t.Fatal(err)
		}
		in, dests = inbox.Open(st), destinations.Open(st, nil)
		c.Inbox, c.Destinations = in, dests
		c.Vulns = &vuln.Manager{State: st, HTTP: osvSrv.Client()}
		// The newest release is asked of a local server that has none.
		c.ReleaseServer = osvSrv.URL + "/releases"
		if err := c.SSO.SetPublicURL("https://logline.example.com"); err != nil {
			t.Fatal(err)
		}
	})
	viewer := env.login(t, "viewer", testPassword)
	if code, _ := call(t, viewer, env.srv, "GET", "/api/vulns", ""); code != 403 {
		t.Fatalf("a viewer sees the page: %d", code)
	}
	code, body := call(t, env.admin, env.srv, "GET", "/api/vulns", "")
	if code != 200 || body["check"].(map[string]any)["state"] != "never" {
		t.Fatalf("before a check: %d %v", code, body["check"])
	}

	// The components: the test binary's modules, the UI's libraries,
	// ClickHouse as the stub answers, Vector from versions.json, git and
	// systemd from dpkg.
	code, body = call(t, env.admin, env.srv, "GET", "/api/vulns/components", "")
	if code != 200 {
		t.Fatalf("components: %d %v", code, body)
	}
	have := map[string]string{}
	for _, c := range body["components"].([]any) {
		m := c.(map[string]any)
		have[m["part"].(string)+" "+m["name"].(string)] = m["version"].(string)
	}
	for k, v := range map[string]string{"engine stdlib": strings.TrimPrefix(runtime.Version(), "go"), "ui echarts": "6.1.0", "clickhouse " + vuln.ClickHouseRepo: "v26.8-lts",
		"vector " + vuln.VectorRepo: "v0.61.0", "os git": "1:2.43.0-1ubuntu7.1", "os systemd": "255.4-1ubuntu8.4"} {
		if have[k] != v {
			t.Errorf("component %s: %q, want %q", k, have[k], v)
		}
	}

	slack := ""
	if d, err := dests.Create(destinations.Destination{Name: "SOC chat", Type: destinations.TypeChat, URL: chat.srv.URL + "/chat/v1/spaces/X/messages", Format: "text"}, "admin"); err != nil {
		t.Fatal(err)
	} else {
		slack = d.ID
	}
	settings := fmt.Sprintf(`{"every_hours":24,"osv_url":%q,"inbox":true,"alert_min":"high","destination":%q,"stale_days":7}`, osvSrv.URL, slack)
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/vulns/settings", `{"every_hours":24,"destination":"nope"}`); code != 400 {
		t.Errorf("a missing destination: %d %v", code, body)
	}
	if code, body := call(t, env.admin, env.srv, "PUT", "/api/vulns/settings", settings); code != 200 {
		t.Fatalf("settings: %d %v", code, body)
	}

	// Check now: a job with progress.
	if code, body := call(t, env.admin, env.srv, "POST", "/api/vulns/check", ""); code != 202 {
		t.Fatalf("check: %d %v", code, body)
	}
	waitFor(t, "the check", func() bool {
		_, b := call(t, env.admin, env.srv, "GET", "/api/vulns/progress", "")
		p, _ := b["progress"].(map[string]any)
		return p != nil && p["state"] == "done"
	})
	code, body = call(t, env.admin, env.srv, "GET", "/api/vulns", "")
	if code != 200 || body["check"].(map[string]any)["state"] != "current" {
		t.Fatalf("after the check: %d %v", code, body["check"])
	}
	findings := map[string]map[string]any{}
	for _, f := range body["findings"].([]any) {
		m := f.(map[string]any)
		findings[m["advisory"].(string)] = m
	}
	std, git := findings["GO-2099-0100"], findings["UBUNTU-CVE-2099-0200"]
	if std == nil || std["severity"] != "critical" || std["fixed"] != "99.0.0" || git == nil || git["severity"] != "high" || findings["GHSA-test-0000-0001"]["severity"] != "medium" {
		t.Fatalf("findings: %v", findings)
	}
	if p := git["patch"].(map[string]any); p["kind"] != "package" || !strings.Contains(p["command"].(string), "--only-upgrade git") {
		t.Errorf("git's patch: %v", p)
	}
	sum := body["summary"].(map[string]any)
	if sum["unaddressed"].(float64) != 3 || sum["open"].(map[string]any)["critical"].(float64) != 1 {
		t.Errorf("summary: %v", sum)
	}

	// The critical and the high one are in the inbox and in chat; the
	// medium one is not.
	items, err := in.Items()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Source != SourcePlatform || items[0].Rule != VulnRule {
		t.Fatalf("inbox items: %+v", items)
	}
	waitFor(t, "the chat message", func() bool { return len(chat.of("chat")) == 1 })
	msg, _ := json.Marshal(chat.of("chat")[0])
	if !strings.Contains(string(msg), "GO-2099-0100") || strings.Contains(string(msg), "GHSA-test-0000-0001") {
		t.Errorf("the chat message: %s", msg)
	}
	if std["inbox"] == nil {
		_, body = call(t, env.admin, env.srv, "GET", "/api/vulns", "")
		for _, f := range body["findings"].([]any) {
			if m := f.(map[string]any); m["advisory"] == "GO-2099-0100" && m["inbox"] == nil {
				t.Error("the finding does not name its inbox item")
			}
		}
	}

	// A decision: previewed, refused for an owner who is not an account,
	// then recorded and audited.
	key := std["key"].(string)
	exp := time.Now().UTC().AddDate(0, 1, 0).Format("2006-01-02")
	req := func(owner string, preview bool) string {
		return fmt.Sprintf(`{"key":%q,"kind":"accept","reason":"Not reachable: the engine never formats input from outside.","owner":%q,"expires":%q,"preview":%v}`, key, owner, exp, preview)
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/vulns/decision", req("nobody", false)); code != 400 {
		t.Errorf("an owner who is not an account: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "POST", "/api/vulns/decision", req("admin", true))
	if code != 200 || len(body["preview"].([]any)) < 3 {
		t.Fatalf("preview: %d %v", code, body)
	}
	if dec, _ := (&vuln.Manager{State: st}).Decisions(); len(dec) != 0 {
		t.Fatal("a preview recorded the decision")
	}
	if code, body := call(t, env.admin, env.srv, "POST", "/api/vulns/decision", req("admin", false)); code != 200 {
		t.Fatalf("accept: %d %v", code, body)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/vulns/finding?key="+key, "")
	if code != 200 || body["finding"].(map[string]any)["status"] != "accepted" || len(body["timeline"].([]any)) < 2 {
		t.Fatalf("the finding: %d %v", code, body)
	}

	// Exports and the SBOM.
	code, hdr, data := getRaw(t, env.admin, env.srv.URL+"/api/vulns/export?format=csv&severity=critical,high")
	if code != 200 || !strings.Contains(string(data), "GO-2099-0100") || strings.Contains(string(data), "GHSA-test") || !strings.Contains(hdr.Get("Content-Disposition"), ".csv") {
		t.Errorf("csv: %d %s", code, data)
	}
	if code, _, data := getRaw(t, env.admin, env.srv.URL+"/api/vulns/export?format=pdf"); code != 200 || !bytes.HasPrefix(data, []byte("%PDF")) {
		t.Errorf("pdf: %d", code)
	}
	code, _, data = getRaw(t, env.admin, env.srv.URL+"/api/vulns/sbom?format=cyclonedx")
	if _, _, comps, err := vuln.ParseCycloneDX(data); code != 200 || err != nil || len(comps) < 6 {
		t.Errorf("the SBOM: %d %v %d", code, err, len(comps))
	}
	if code, _, data := getRaw(t, env.admin, env.srv.URL+"/api/vulns/sbom?format=spdx"); code != 200 || !strings.Contains(string(data), "SPDX-2.3") {
		t.Errorf("spdx: %d", code)
	}

	// The Health page: the critical one is accepted, so it warns about
	// the open high one and about the accepted risk.
	rep := env.server.statusReport(context.Background())
	var names []string
	for _, c := range rep.Checks {
		if c.Name == "platform vulnerabilities" || c.Name == "accepted risks" {
			names = append(names, c.Name+": "+c.Message)
		}
	}
	if len(names) != 2 || !strings.Contains(names[1], "GO-2099-0100") {
		t.Errorf("health: %v", names)
	}

	// An upload on a host that cannot reach OSV: the git advisory alone,
	// so the rest is fixed as far as the file says.
	list, _ := json.Marshal([]vuln.OSV{vulnAdvisories()["UBUNTU-CVE-2099-0200"]})
	up, _ := http.NewRequest("POST", env.srv.URL+"/api/vulns/upload?name=ubuntu.json", bytes.NewReader(list))
	up.Header.Set(ClientHeader, "web")
	res, err := env.admin.Do(up)
	if err != nil {
		t.Fatal(err)
	}
	var ub map[string]any
	_ = json.NewDecoder(res.Body).Decode(&ub) // the status says enough when it does not decode
	res.Body.Close()
	if res.StatusCode != 200 || ub["kind"] != "osv" {
		t.Fatalf("upload: %d %v", res.StatusCode, ub)
	}
	_, body = call(t, env.admin, env.srv, "GET", "/api/vulns", "")
	if c := body["check"].(map[string]any); c["source"] != "upload" {
		t.Errorf("after the upload: %v", c)
	}
	code, body = call(t, env.admin, env.srv, "GET", "/api/vulns/history", "")
	if code != 200 || len(body["runs"].([]any)) != 2 {
		t.Errorf("history: %d %v", code, body)
	}
	if code, _ := call(t, env.admin, env.srv, "POST", "/api/vulns/reopen", fmt.Sprintf(`{"key":%q}`, key)); code != 200 {
		t.Errorf("reopen: %d", code)
	}
}
