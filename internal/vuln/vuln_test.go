// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/state"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		eco, a, b string
		want      int
	}{
		{"Go", "v0.58.0", "0.59.0", -1},
		{"Go", "1.27.3", "1.27.10", -1},
		{"Go", "1.2.0-rc.1", "1.2.0", -1},
		{"Go", "v0.0.0-20240101000000-abcdef", "0.0.1", -1},
		{"npm", "6.1.0", "6.1.0", 0},
		{"GIT", "v26.8.34.13-lts", "v26.8.34.2-lts", 1},
		{"Ubuntu:24.04:LTS", "1:2.43.0-1ubuntu7.1", "1:2.43.0-1ubuntu7.3", -1},
		{"Ubuntu:24.04:LTS", "1:2.43.0-1ubuntu7", "2.50.0-1", 1},
		{"Debian:12", "1.0~rc1-1", "1.0-1", -1},
		{"Debian:12", "255.4-1ubuntu8", "255.4-1ubuntu8.4", -1},
		{"Debian:12", "9.6p1-3ubuntu13.5", "9.6p1-3ubuntu13.14", -1},
	} {
		if got := Compare(c.eco, c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %s, %s) = %d, want %d", c.eco, c.a, c.b, got, c.want)
		}
		if got := Compare(c.eco, c.b, c.a); got != -c.want {
			t.Errorf("Compare(%s, %s, %s) = %d, want %d", c.eco, c.b, c.a, got, -c.want)
		}
	}
}

func TestCVSS3(t *testing.T) {
	for v, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N": 3.3,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 7.5,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N": 5.4,
	} {
		got, ok := CVSS3(v)
		if !ok || got != want {
			t.Errorf("CVSS3(%s) = %v %v, want %v", v, got, ok, want)
		}
	}
	if _, ok := CVSS3("CVSS:4.0/AV:N"); ok {
		t.Error("a CVSS 4 vector read as 3")
	}
}

func TestRanges(t *testing.T) {
	a := Affected{Package: Package{Ecosystem: "Go", Name: "example.com/m"}, Ranges: []Range{{Type: "SEMVER", Events: []Event{
		{Introduced: "0"}, {Fixed: "1.5.0"}, {Introduced: "2.0.0"}, {Fixed: "2.3.1"}}}}}
	for v, want := range map[string]string{"v1.2.0": "1.5.0", "v1.5.0": "-", "v2.1.0": "2.3.1", "v2.3.1": "-", "v0.1.0": "1.5.0"} {
		hit, fixed, known := a.affects(v)
		if !known {
			t.Fatal("a semver range is known")
		}
		if want == "-" && hit || want != "-" && (!hit || fixed != want) {
			t.Errorf("%s: hit %v fixed %q, want %q", v, hit, fixed, want)
		}
	}
	la := Affected{Package: Package{Ecosystem: "npm", Name: "x"}, Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "1.0.0"}, {LastAffected: "1.4.0"}}}}}
	if hit, _, _ := la.affects("1.4.0"); !hit {
		t.Error("last_affected is affected")
	}
	if hit, _, _ := la.affects("1.4.1"); hit {
		t.Error("past last_affected is not affected")
	}
	g := Affected{Package: Package{Ecosystem: "GIT", Name: ClickHouseRepo}, Ranges: []Range{{Type: "GIT", Events: []Event{{Introduced: "abc"}}}}, Versions: []string{"v26.8.34.13-lts"}}
	if hit, _, known := g.affects("v26.8.34.13-lts"); !hit || !known {
		t.Error("a version listed is affected")
	}
}

func TestVendorTable(t *testing.T) {
	dir := filepath.Join("..", "server", "ui", "vendor")
	readme, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	comps := FromVendorTable(readme)
	names := map[string]Component{}
	for _, c := range comps {
		names[c.Name] = c
	}
	for _, n := range []string{"echarts", "gridstack", "world-atlas"} {
		c, ok := names[n]
		if !ok {
			t.Fatalf("%s is not in the vendored components: %+v", n, comps)
		}
		if c.Ecosystem != "npm" || c.Version == "" || c.SHA256 == "" {
			t.Errorf("%s: %+v", n, c)
		}
	}
	// The table's sums are the files' own: the SBOM's hashes are true.
	for file, comp := range map[string]string{"echarts.min.js": "echarts", "gridstack-all.js": "gridstack", "world-110m.json": "world-atlas"} {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != names[comp].SHA256 {
			t.Errorf("%s: the README's SHA-256 is not the file's", file)
		}
	}
}

func TestFuncs(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// LOGLINE_TEST_BINARY reads another test binary of this package
	// instead, such as a stripped build for another system.
	if b := os.Getenv("LOGLINE_TEST_BINARY"); b != "" {
		exe = b
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	funcs, err := ReadFuncs(f)
	if err != nil {
		t.Skip("this test binary's line table does not read here: " + err.Error())
	}
	if found, ok := funcs.Present("testing", []string{"T.Run"}); !ok || len(found) != 1 {
		t.Errorf("testing.T.Run is not in the test binary: %v", found)
	}
	if _, ok := funcs.Present("testing", []string{"T.NoSuchMethod"}); ok {
		t.Error("a method that does not exist was found")
	}
	if _, ok := funcs.Present("net/smtp", nil); ok {
		t.Error("net/smtp is not linked into the test binary, yet was found")
	}
	if normFunc("golang.org/x/net/http2.(*Framer).ReadFrame") != "golang.org/x/net/http2.Framer.ReadFrame" || normFunc("gopkg.in/yaml%2ev3.Unmarshal") != "gopkg.in/yaml.v3.Unmarshal" {
		t.Error("normFunc")
	}
}

const dpkgStatus = `Package: git
Status: install ok installed
Version: 1:2.43.0-1ubuntu7.1
Description: fast, scalable, distributed revision control system
 with a long description line

Package: openssh-client
Status: install ok installed
Source: openssh (1:9.6p1-3ubuntu13)
Version: 1:9.6p1-3ubuntu13.5

Package: systemd
Status: deinstall ok config-files
Version: 255.4-1ubuntu8

Package: curl
Status: install ok installed
Version: 8.5.0-2ubuntu10
`

func TestDpkg(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "var", "lib", "dpkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "os-release"), []byte("NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nID=ubuntu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "var", "lib", "dpkg", "status"), []byte(dpkgStatus), 0o644); err != nil {
		t.Fatal(err)
	}
	comps, err := FromDpkg(root, OSPackages)
	if err != nil {
		t.Fatal(err)
	}
	if len(comps) != 2 {
		t.Fatalf("want git and openssh (systemd is not installed): %+v", comps)
	}
	if comps[0].Name != "git" || comps[0].Ecosystem != "Ubuntu:24.04:LTS" || comps[0].Version != "1:2.43.0-1ubuntu7.1" {
		t.Errorf("git: %+v", comps[0])
	}
	if comps[1].Name != "openssh" || comps[1].Package != "openssh-client" {
		t.Errorf("openssh: %+v", comps[1])
	}
	if c, _ := FromDpkg(t.TempDir(), OSPackages); c != nil {
		t.Error("a root without dpkg lists packages")
	}
}

// ---- a fake OSV.dev with advisories written for these tests ------------------------------

type fakeOSV struct {
	mu      sync.Mutex
	recs    map[string]OSV
	queries int
	gets    int
	bodies  []string
	down    bool
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
		f.queries++
		var q struct {
			Queries []struct {
				Package struct{ Ecosystem, Name string }
				Version string
			}
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		f.bodies = append(f.bodies, buf.String())
		if err := json.Unmarshal(buf.Bytes(), &q); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		type hit struct {
			ID       string    `json:"id"`
			Modified time.Time `json:"modified"`
		}
		var results []map[string]any
		for _, qq := range q.Queries {
			var vulns []hit
			for _, o := range f.recs {
				for _, a := range o.Affected {
					if a.Package.Ecosystem == qq.Package.Ecosystem && a.Package.Name == qq.Package.Name {
						if h, _, _ := a.affects(qq.Version); h {
							vulns = append(vulns, hit{o.ID, o.Modified})
						}
					}
				}
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		f.gets++
		o, ok := f.recs[strings.TrimPrefix(r.URL.Path, "/v1/vulns/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(o)
	case r.URL.Path == "/kev.json":
		_, _ = w.Write([]byte(`{"title":"test catalog","catalogVersion":"2026.11.17","dateReleased":"2026-11-17T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2099-1001"}]}`))
	case strings.HasPrefix(r.URL.Path, "/epss"):
		_, _ = w.Write([]byte(`{"data":[{"cve":"CVE-2099-1001","epss":"0.912","percentile":"0.998"}]}`))
	default:
		http.NotFound(w, r)
	}
}

var day0 = time.Date(2099, 3, 1, 12, 0, 0, 0, time.UTC)

// testAdvisories are made up for these tests: a module with a critical
// advisory whose symbols are linked, the standard library with one that
// is not, an unrated Go advisory rated by its GitHub alias, and an OS
// package.
func testAdvisories() map[string]OSV {
	return map[string]OSV{
		"GO-2099-0001": {ID: "GO-2099-0001", Modified: day0, Published: day0, Aliases: []string{"CVE-2099-1001", "GHSA-aaaa-bbbb-cccc"}, Summary: "Request smuggling in example.com/web",
			Affected: []Affected{{Package: Package{Ecosystem: "Go", Name: "example.com/web"}, Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Fixed: "1.4.2"}}}},
				EcosystemSpecific: json.RawMessage(`{"imports":[{"path":"example.com/web","symbols":["Server.Serve"]}]}`)}}},
		"GHSA-aaaa-bbbb-cccc": {ID: "GHSA-aaaa-bbbb-cccc", Modified: day0, Aliases: []string{"CVE-2099-1001", "GO-2099-0001"}, Summary: "Request smuggling",
			Severity: []Score{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			Affected: []Affected{{Package: Package{Ecosystem: "Go", Name: "example.com/web"}, Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "1.4.2"}}}}}}},
		"GO-2099-0002": {ID: "GO-2099-0002", Modified: day0, Summary: "Panic parsing a crafted header in net/textproto",
			Affected: []Affected{{Package: Package{Ecosystem: "Go", Name: "stdlib"}, Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Fixed: "1.99.1"}}}},
				EcosystemSpecific: json.RawMessage(`{"imports":[{"path":"net/textproto","symbols":["Reader.ReadMIMEHeader"]}]}`)}}},
		"GO-2099-0003": {ID: "GO-2099-0003", Modified: day0, Aliases: []string{"GHSA-dddd-eeee-ffff"}, Summary: "Weak check in example.com/auth",
			Affected: []Affected{{Package: Package{Ecosystem: "Go", Name: "example.com/auth"}, Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "1.0.0"}, {Fixed: "1.1.0"}}}}}}},
		"GHSA-dddd-eeee-ffff": {ID: "GHSA-dddd-eeee-ffff", Modified: day0, DatabaseSpecific: json.RawMessage(`{"severity":"MODERATE"}`)},
		"UBUNTU-CVE-2099-2002": {ID: "UBUNTU-CVE-2099-2002", Modified: day0, Summary: "git mishandles a path", Severity: []Score{{Type: "Ubuntu", Score: "medium"}},
			Affected: []Affected{{Package: Package{Ecosystem: "Ubuntu:24.04:LTS", Name: "git"}, Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "1:2.43.0-1ubuntu7.3"}}}}}}},
		"GO-2099-0009": {ID: "GO-2099-0009", Modified: day0, Summary: "Fixed long ago",
			Affected: []Affected{{Package: Package{Ecosystem: "Go", Name: "example.com/web"}, Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Fixed: "0.9.0"}}}}}}},
	}
}

func testComponents() []Component {
	return []Component{
		{Part: PartEngine, Kind: "application", Name: "logline", Version: "1.4.0", Source: "build info", UsedBy: []string{"engine"}},
		{Part: PartEngine, Kind: "library", Name: "stdlib", Version: "1.99.0", Ecosystem: "Go", Source: "build info", UsedBy: []string{"engine"}},
		{Part: PartEngine, Kind: "library", Name: "example.com/web", Version: "v1.4.1", Ecosystem: "Go", Source: "build info", UsedBy: []string{"engine"}},
		{Part: PartEngine, Kind: "library", Name: "example.com/auth", Version: "v1.0.5", Ecosystem: "Go", Source: "build info", UsedBy: []string{"engine"}},
		{Part: PartUI, Kind: "library", Name: "echarts", Version: "6.1.0", Ecosystem: "npm", Source: "vendored", UsedBy: []string{"engine"}},
		{Part: PartOS, Kind: "os-package", Name: "git", Version: "1:2.43.0-1ubuntu7.1", Ecosystem: "Ubuntu:24.04:LTS", Source: "dpkg", UsedBy: []string{"host"}},
	}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func setup(t *testing.T) (*Manager, *fakeOSV, *httptest.Server, *clock, *[][]Finding) {
	t.Helper()
	st, err := state.OpenFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeOSV{recs: testAdvisories()}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	c := &clock{t: day0.Add(24 * time.Hour)}
	comps := testComponents()
	var found [][]Finding
	m := &Manager{State: st, Now: c.now, HTTP: srv.Client(), Agent: "logline/test",
		Components: func(context.Context) ([]Component, []string) { return comps, nil },
		Funcs: func() map[string]Funcs {
			return map[string]Funcs{"engine": {"example.com/web.Server.Serve": true, "net/http.Server.Serve": true}}
		},
		Found: func(_ context.Context, _ Run, fresh []Finding) { found = append(found, fresh) },
	}
	set := DefaultSettings()
	set.OSV, set.KEV, set.KEVURL, set.EPSS, set.EPSSURL = srv.URL, true, srv.URL+"/kev.json", true, srv.URL+"/epss"
	if _, err := m.SetSettings(set, "admin"); err != nil {
		t.Fatal(err)
	}
	return m, fake, srv, c, &found
}

func byKey(t *testing.T, m *Manager, now time.Time) map[string]View {
	t.Helper()
	rep, err := m.Report()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := m.Decisions()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]View{}
	for _, v := range Views(rep, dec, nil, now) {
		out[v.Advisory] = v
	}
	return out
}

func TestCheckFindsAndDecides(t *testing.T) {
	m, fake, _, c, found := setup(t)
	ctx := context.Background()
	// Nothing checked yet is "not checked", never "no vulnerabilities".
	rep, _ := m.Report()
	set, _ := m.Settings()
	if cs := CheckState(rep, nil, set, c.now()); cs.State != "never" || !strings.Contains(cs.Text, "Not checked") {
		t.Fatalf("before a check: %+v", cs)
	}
	run, err := m.Check(ctx, "manual", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !run.OK || run.Checked != 5 || len(run.New) != 4 {
		t.Fatalf("run: %+v", run)
	}
	// Only ecosystems, names and versions were sent.
	for _, b := range fake.bodies {
		if strings.Contains(b, "logline") || strings.Contains(b, "host") {
			t.Errorf("the query carries more than packages: %s", b)
		}
	}
	v := byKey(t, m, c.now())
	web := v["GO-2099-0001"]
	if web.Severity != "critical" || web.Score != 9.8 || web.Fixed != "1.4.2" || web.Reach != "linked" || !web.KEV || web.EPSS != 0.912 {
		t.Errorf("the module's finding: %+v", web.Finding)
	}
	if _, ok := v["GHSA-aaaa-bbbb-cccc"]; ok {
		t.Error("the GitHub alias is a second finding")
	}
	if std := v["GO-2099-0002"]; std.Reach != "not-linked" || std.Severity != "unknown" || std.Fixed != "1.99.1" {
		t.Errorf("the standard library's finding: %+v", std.Finding)
	}
	if auth := v["GO-2099-0003"]; auth.Severity != "medium" || auth.ScoreSource != "GHSA-dddd-eeee-ffff" {
		t.Errorf("the alias's rating: %+v", auth.Finding)
	}
	g := v["UBUNTU-CVE-2099-2002"]
	if g.Severity != "medium" || g.Patch.Kind != "package" || !strings.Contains(g.Patch.Command, "--only-upgrade git") {
		t.Errorf("the OS package: %+v %+v", g.Finding, g.Patch)
	}
	if !strings.Contains(web.Plain, "exploited in the wild") || !strings.Contains(web.Plain, "is in the binary") {
		t.Errorf("plain: %s", web.Plain)
	}
	if len(*found) != 1 || len((*found)[0]) != 4 {
		t.Errorf("the new findings were not reported once: %d", len(*found))
	}

	// A second check fetches nothing new and reports nothing new.
	gets := fake.gets
	if run, err = m.Check(ctx, "schedule", ""); err != nil || len(run.New) != 0 {
		t.Fatalf("second run: %+v %v", run, err)
	}
	if fake.gets != gets {
		t.Errorf("unchanged advisories were fetched again: %d gets", fake.gets-gets)
	}

	// Accept the risk, then mitigate another.
	if _, err := m.Decide(Decision{Key: web.Key, Kind: "accept", Reason: "short", Owner: "alice", Expires: c.now().Add(48 * time.Hour)}, "admin"); err == nil {
		t.Error("a one-word reason was accepted")
	}
	if _, err := m.Decide(Decision{Key: web.Key, Kind: "accept", Reason: "The proxy in front strips the smuggled header.", Owner: "alice"}, "admin"); err == nil {
		t.Error("an accepted risk without an expiry was taken")
	}
	if _, err := m.Decide(Decision{Key: web.Key, Kind: "accept", Reason: "The proxy in front strips the smuggled header.", Owner: "alice", Expires: c.now().Add(400 * 24 * time.Hour)}, "admin"); err == nil {
		t.Error("an acceptance past a year was taken")
	}
	if _, err := m.Decide(Decision{Key: web.Key, Kind: "accept", Reason: "The proxy in front strips the smuggled header.", Owner: "alice", Expires: c.now().Add(48 * time.Hour)}, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Decide(Decision{Key: g.Key, Kind: "mitigate", Reason: "git runs only for the configuration history, never on input.", Owner: "bob", Recheck: c.now().Add(24 * time.Hour)}, "admin"); err != nil {
		t.Fatal(err)
	}
	v = byKey(t, m, c.now())
	if v["GO-2099-0001"].Status != StatusAccepted || v["UBUNTU-CVE-2099-2002"].Status != StatusMitigated {
		t.Fatalf("statuses: %s %s", v["GO-2099-0001"].Status, v["UBUNTU-CVE-2099-2002"].Status)
	}
	views := make([]View, 0, len(v))
	for _, x := range v {
		views = append(views, x)
	}
	if s := Summarize(views); s.Accepted != 1 || s.Mitigated != 1 || s.Unaddr != 2 || s.NextExpiry == nil {
		t.Errorf("summary: %+v", s)
	}

	// The re-check date passes, then the acceptance expires: each is
	// swept once, and the finding is back.
	c.add(25 * time.Hour)
	due, err := m.Sweep()
	if err != nil || len(due) != 1 || due[0].Kind != "mitigate" {
		t.Fatalf("sweep: %+v %v", due, err)
	}
	if v = byKey(t, m, c.now()); v["UBUNTU-CVE-2099-2002"].Status != StatusRecheck {
		t.Errorf("a mitigation past its re-check: %s", v["UBUNTU-CVE-2099-2002"].Status)
	}
	c.add(24 * time.Hour)
	if due, _ = m.Sweep(); len(due) != 1 || due[0].Kind != "accept" {
		t.Fatalf("second sweep: %+v", due)
	}
	if due, _ = m.Sweep(); len(due) != 0 {
		t.Error("an expiry was swept twice")
	}
	if x := byKey(t, m, c.now())["GO-2099-0001"]; x.Status != StatusOpen || !x.Returned {
		t.Errorf("an expired acceptance: %s %v", x.Status, x.Returned)
	}
	if _, err := m.Reopen(g.Key, "admin"); err != nil {
		t.Fatal(err)
	}

	// The module is upgraded: its finding is fixed and kept as such.
	m.Components = func(context.Context) ([]Component, []string) {
		cs := testComponents()
		cs[2].Version = "v1.4.2"
		return cs, nil
	}
	run, err = m.Check(ctx, "manual", "admin")
	if err != nil || len(run.Resolved) != 1 {
		t.Fatalf("after the upgrade: %+v %v", run, err)
	}
	if x := byKey(t, m, c.now())["GO-2099-0001"]; x.Status != StatusFixed {
		t.Errorf("the upgraded module's finding: %s", x.Status)
	}
	log, _ := m.Log()
	acts := map[string]int{}
	for _, e := range log {
		acts[e.Action]++
	}
	for _, a := range []string{"found", "accept", "mitigate", "recheck", "expired", "reopen", "fixed"} {
		if acts[a] == 0 {
			t.Errorf("the timeline has no %s entry: %v", a, acts)
		}
	}

	// OSV down: the run fails, the findings stay, the state says so.
	fake.mu.Lock()
	fake.down = true
	fake.mu.Unlock()
	if _, err := m.Check(ctx, "schedule", ""); err == nil {
		t.Fatal("a check against a server that is down passed")
	}
	rep, _ = m.Report()
	hist, _ := m.History()
	set, _ = m.Settings()
	if cs := CheckState(rep, hist, set, c.now()); cs.State != "failed" || len(rep.Findings) == 0 {
		t.Errorf("after a failed check: %+v", cs)
	}

	// Exports.
	all := Views(rep, nil, nil, c.now())
	if csv := string(CSV(Export{Views: all})); !strings.Contains(csv, "GO-2099-0002") || !strings.HasPrefix(csv, "advisory,cve") {
		t.Errorf("csv: %s", csv)
	}
	if pdf := PDF(Export{Host: "h", Version: "1.4.0", By: "admin", At: c.now(), Views: all, Summary: Summarize(all), Runs: hist}); !bytes.HasPrefix(pdf, []byte("%PDF")) {
		t.Error("the PDF is not a PDF")
	}
}

func TestOfflineImport(t *testing.T) {
	m, fake, _, c, _ := setup(t)
	set, _ := m.Settings()
	set.Offline = true
	if _, err := m.SetSettings(set, "admin"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := m.Check(ctx, "manual", "admin"); err == nil {
		t.Fatal("an offline host asked OSV")
	}
	if fake.queries != 0 {
		t.Fatal("an offline host sent a query")
	}
	rep, _ := m.Report()
	hist, _ := m.History()
	if cs := CheckState(rep, hist, set, c.now()); cs.State != "failed" || !strings.Contains(cs.Text, "Not checked") {
		t.Errorf("offline, nothing uploaded: %+v", cs)
	}
	// An export as osv.dev writes it: a zip of records, one per file.
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for id, o := range testAdvisories() {
		w, err := zw.Create(id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if err := json.NewEncoder(w).Encode(o); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	comps, _ := m.ComponentsNow(ctx)
	p, err := ParseFile("Go-all.zip", bytes.NewReader(zb.Bytes()), int64(zb.Len()), Keep(comps))
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != "osv" || p.Files != 7 {
		t.Fatalf("parsed: %+v", p)
	}
	run, err := m.Import(ctx, p, "Go-all.zip", "upload", "admin")
	if err != nil {
		t.Fatal(err)
	}
	v := byKey(t, m, c.now())
	if len(v) != 4 || v["GO-2099-0001"].Matched != "local" || v["GO-2099-0001"].Fixed != "1.4.2" || v["GO-2099-0009"].Key != "" {
		t.Errorf("imported findings: %d %+v", len(v), run)
	}
	if v["GO-2099-0001"].Severity != "critical" {
		t.Errorf("the alias's rating in the same file: %s", v["GO-2099-0001"].Severity)
	}
	rep, _ = m.Report()
	hist, _ = m.History()
	if cs := CheckState(rep, hist, set, c.now()); cs.State != "current" || !strings.Contains(cs.Text, "uploaded") {
		t.Errorf("after the upload: %+v", cs)
	}
	// CISA's catalog on its own refreshes the flags.
	kev := []byte(`{"catalogVersion":"x","dateReleased":"2099-03-01T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2099-1001"}]}`)
	p, err = ParseFile("kev.json", bytes.NewReader(kev), int64(len(kev)), nil)
	if err != nil || p.Kind != "kev" {
		t.Fatalf("kev: %+v %v", p, err)
	}
	if _, err := m.Import(ctx, p, "kev.json", "upload", "admin"); err != nil {
		t.Fatal(err)
	}
	if !byKey(t, m, c.now())["GO-2099-0001"].KEV {
		t.Error("the uploaded catalog did not flag the finding")
	}
	// FIRST's EPSS CSV, gzipped as FIRST publishes it, refreshes the
	// scores of an offline host (#349); the flags stay.
	csv := "#model_version:v2025.03.14,score_date:2099-03-02T12:55:00+0000\ncve,epss,percentile\nCVE-2099-1001,0.42000,0.97100\nCVE-1999-0001,0.01,0.2\nCVE-2099-9,bad,0.1\n"
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	gw.Write([]byte(csv))
	gw.Close()
	p, err = ParseFile("epss_scores-2099-03-02.csv.gz", bytes.NewReader(gz.Bytes()), int64(gz.Len()), nil)
	if err != nil || p.Kind != "epss" || len(p.EPSS) != 2 || p.Model != "v2025.03.14" || p.AsOf.Format("2006-01-02") != "2099-03-02" {
		t.Fatalf("epss: %+v %v", p, err)
	}
	if _, err := m.Import(ctx, p, "epss_scores-2099-03-02.csv.gz", "upload", "admin"); err != nil {
		t.Fatal(err)
	}
	if f := byKey(t, m, c.now())["GO-2099-0001"]; f.EPSS != 0.42 || f.EPSSPercentile != 0.971 || f.EPSSDate != "2099-03-02" || !f.KEV {
		t.Errorf("after the EPSS file: epss %v percentile %v date %q kev %v", f.EPSS, f.EPSSPercentile, f.EPSSDate, f.KEV)
	}
	if plain, err := ParseFile("epss.csv", strings.NewReader(csv[strings.Index(csv, "cve,"):]), int64(len(csv)-strings.Index(csv, "cve,")), nil); err != nil || len(plain.EPSS) != 2 {
		t.Errorf("the CSV not gzipped: %+v %v", plain, err)
	}
	var notEPSS bytes.Buffer
	gw = gzip.NewWriter(&notEPSS)
	gw.Write([]byte(`{"id":"GO-1"}`))
	gw.Close()
	if _, err := ParseFile("x.gz", bytes.NewReader(notEPSS.Bytes()), int64(notEPSS.Len()), nil); err == nil {
		t.Error("a gzip file that is not EPSS was read")
	}
	// A result file from a connected host.
	res := Result{Format: ResultFormat, FetchedAt: day0, Source: "https://api.osv.dev", Advisories: []OSV{testAdvisories()["UBUNTU-CVE-2099-2002"]}}
	rb, _ := json.Marshal(res)
	p, err = ParseFile("result.json", bytes.NewReader(rb), int64(len(rb)), Keep(comps))
	if err != nil || p.Kind != "result" || len(p.Advisories) != 1 {
		t.Fatalf("result: %+v %v", p, err)
	}
	if _, err := m.Import(ctx, p, "result.json", "upload", "admin"); err != nil {
		t.Fatal(err)
	}
	if v := byKey(t, m, c.now()); v["GO-2099-0001"].Status != StatusFixed || v["UBUNTU-CVE-2099-2002"].Status != StatusOpen {
		t.Errorf("after the result file: %v", v)
	}
	if _, err := ParseFile("x.json", bytes.NewReader([]byte(`{"format":"other/9"}`)), 20, nil); err == nil {
		t.Error("an unknown format was read")
	}
}

func TestSBOMFormats(t *testing.T) {
	bi := &debug.BuildInfo{GoVersion: "go1.27.3", Main: debug.Module{Path: "github.com/Wimanaconda/logline"},
		Deps: []*debug.Module{{Path: "golang.org/x/crypto", Version: "v0.58.0"}, {Path: "example.com/old", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/new", Version: "v1.1.0"}}}}
	comps := FromBuildInfo(bi, "logline", "1.4.0", "engine")
	comps = append(comps, FromBuildInfo(bi, "logline-agent", "1.4.0", "agent linux/amd64")...)
	comps = append(comps, Pinned("26.8.34.13", "0.61.0")...)
	comps = Merge(comps)
	var std *Component
	for i := range comps {
		if comps[i].Name == "stdlib" {
			std = &comps[i]
		}
	}
	if std == nil || std.Version != "1.27.3" || len(std.UsedBy) != 2 {
		t.Fatalf("the standard library, merged: %+v", std)
	}
	s := SBOM{Name: "logline", Version: "1.4.0", Created: day0, Components: comps}
	cdx, err := s.CycloneDX()
	if err != nil {
		t.Fatal(err)
	}
	_, ver, back, err := ParseCycloneDX(cdx)
	if err != nil || ver != "1.4.0" || len(back) != len(comps) {
		t.Fatalf("round trip: %s %d %v", ver, len(back), err)
	}
	for _, c := range back {
		if c.Name == "example.com/new" && (c.Version != "v1.1.0" || c.Ecosystem != "Go") {
			t.Errorf("a replaced module: %+v", c)
		}
		if c.Name == ClickHouseRepo && (c.Ecosystem != "GIT" || c.Version != "v26.8.34.13-lts") {
			t.Errorf("ClickHouse: %+v", c)
		}
	}
	spdx, err := s.SPDX()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SPDXVersion string           `json:"spdxVersion"`
		Packages    []map[string]any `json:"packages"`
	}
	if err := json.Unmarshal(spdx, &doc); err != nil || doc.SPDXVersion != "SPDX-2.3" || len(doc.Packages) != len(comps)+1 {
		t.Errorf("spdx: %v %d", err, len(doc.Packages))
	}
	ids := map[string]bool{}
	for _, p := range doc.Packages {
		id := p["SPDXID"].(string)
		if ids[id] {
			t.Errorf("SPDXID %s twice", id)
		}
		ids[id] = true
	}
	if !strings.Contains(string(s.Text()), "Go standard library") {
		t.Error("text")
	}
}

func TestPatch(t *testing.T) {
	f := Finding{Component: Component{Part: PartEngine, Name: "golang.org/x/net", Version: "v0.60.0", Ecosystem: "Go"}, Fixed: "0.61.0"}
	if p := PatchFor(f, nil); p.Kind != "wait" {
		t.Errorf("no release: %+v", p)
	}
	rel := &Release{Running: "1.4.0", Latest: "1.4.1", Newer: true}
	if p := PatchFor(f, rel); p.Kind != "release" {
		t.Errorf("a newer release without an SBOM: %+v", p)
	}
	rel.Components = []Component{{Name: "golang.org/x/net", Version: "v0.61.0", Ecosystem: "Go"}}
	if p := PatchFor(f, rel); p.Kind != "upgrade" || p.Version != "1.4.1" {
		t.Errorf("a release with the fix: %+v", p)
	}
	rel.Components[0].Version = "v0.60.0"
	if p := PatchFor(f, rel); p.Kind != "wait" || !strings.Contains(p.Text, "still carries") {
		t.Errorf("a release without the fix: %+v", p)
	}
	f.Fixed = ""
	if p := PatchFor(f, rel); p.Kind != "none" {
		t.Errorf("no fixed version: %+v", p)
	}
}

// An Ubuntu advisory is rated by Ubuntu's priority for the build it
// ships, not by the upstream CVSS score, which stays shown: a fresh 24.04
// had git and systemd issues rated high by CVSS that Ubuntu rates low or
// medium, and they filled the inbox (#456). Without a priority the CVSS
// score decides, as before.
func TestUbuntuPriorityRatesUbuntuPackages(t *testing.T) {
	cvss := Score{Type: "CVSS_V3", Score: "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}
	for _, c := range []struct {
		name   string
		scores []Score
		want   string
		source string
	}{
		{"low beats a CVSS 8.8", []Score{cvss, {Type: "Ubuntu", Score: "low"}}, "low", "CVSS 3.0"},
		{"negligible reads low", []Score{cvss, {Type: "Ubuntu", Score: "negligible"}}, "low", "CVSS 3.0"},
		{"medium", []Score{cvss, {Type: "Ubuntu", Score: "medium"}}, "medium", "CVSS 3.0"},
		{"no priority: CVSS", []Score{cvss}, "high", "CVSS 3.0"},
		{"priority alone", []Score{{Type: "Ubuntu", Score: "high"}}, "high", "Ubuntu priority"},
		{"an unknown word is ignored", []Score{cvss, {Type: "Ubuntu", Score: "untriaged"}}, "high", "CVSS 3.0"},
	} {
		r := OSV{Severity: c.scores}.rate(nil)
		if r.severity != c.want || r.source != c.source {
			t.Errorf("%s: severity %q from %q, want %q from %q", c.name, r.severity, r.source, c.want, c.source)
		}
		if len(c.scores) > 1 && c.scores[0].Type == "CVSS_V3" && r.score != 8.8 {
			t.Errorf("%s: the CVSS score is kept, got %v", c.name, r.score)
		}
	}
}
