// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/schema"
	mkey "github.com/Wimanaconda/logline/internal/secrets"
)

func TestTune(t *testing.T) {
	small := Tune(4*gib, 2, "auto")
	if small.Name != "small" || small.CHMaxServerMemory > 3*gib || small.CHMaxServerMemory < 2*gib {
		t.Fatalf("small: %+v", small)
	}
	large := Tune(64*gib, 32, "")
	if large.Name != "large" || large.CHMaxServerMemory != 32*gib || large.CHBackgroundPool != 32 {
		t.Fatalf("large: %+v", large)
	}
	// ClickHouse refuses to start with a background pool under 13 (its
	// merge tree sanity check), so a small host keeps the default 16.
	if small.CHBackgroundPool != 16 {
		t.Fatalf("small pool = %d", small.CHBackgroundPool)
	}
	forced := Tune(64*gib, 8, "small")
	if forced.Name != "small" {
		t.Fatalf("forced: %+v", forced)
	}
	tiny := Tune(1*gib, 1, "")
	if tiny.CHMaxServerMemory < 768*mib {
		t.Fatalf("tiny floor: %+v", tiny)
	}

	// Search limits come from the same function: a quarter of
	// ClickHouse's memory per search (512 MiB floor), half the cores,
	// and caps that grow with the profile.
	cases := []struct {
		prof                          Profile
		conc, perUser, perAdmin, rows int
		mem                           int64
		threads, events               int
	}{
		{tiny, 3, 2, 3, 50_000, 512 * mib, 1, 5000},
		{small, 3, 2, 3, 50_000, small.CHMaxServerMemory / 4, 1, 5000},
		{Tune(16*gib, 8, ""), 8, 3, 6, 100_000, 2 * gib, 4, 10000},
		{large, 16, 4, 8, 200_000, 8 * gib, 16, 20000},
	}
	for _, c := range cases {
		s := c.prof.Search
		if s.Concurrency != c.conc || s.PerUser != c.perUser || s.PerAdmin != c.perAdmin || s.TableRows != c.rows ||
			s.MaxMemory != c.mem || s.MaxThreads != c.threads || s.Events != c.events || s.Timeout != 2*time.Minute {
			t.Errorf("%s (%s RAM): search limits %+v", c.prof.Name, Human(c.prof.RAM), s)
		}
		if s.PerAdmin < s.PerUser || s.PerAdmin > s.Concurrency || s.MaxMemory > c.prof.CHMaxServerMemory {
			t.Errorf("%s: inconsistent search limits %+v", c.prof.Name, s)
		}
	}
}

func TestClickHouseUsersXML(t *testing.T) {
	prof := Tune(16*gib, 8, "")
	out := ClickHouseUsers("main-secret", "search-secret", prof, prof.Search)
	if strings.Contains(out, "main-secret") || strings.Contains(out, "search-secret") {
		t.Fatal("users.xml must carry hashes, not passwords")
	}
	// Well-formed, and shaped the way ClickHouse reads it.
	var doc struct {
		Profiles struct {
			Search struct {
				Readonly    string `xml:"readonly"`
				MaxExec     string `xml:"max_execution_time"`
				MaxMemory   string `xml:"max_memory_usage"`
				Overflow    string `xml:"result_overflow_mode"`
				Constraints struct {
					Items []struct {
						XMLName xml.Name
						Const   *struct{} `xml:"const"`
					} `xml:",any"`
				} `xml:"constraints"`
			} `xml:"logline_search"`
		} `xml:"profiles"`
		Users struct {
			Main struct {
				Profile string `xml:"profile"`
				Hash    string `xml:"password_sha256_hex"`
			} `xml:"logline"`
			Search struct {
				Profile string   `xml:"profile"`
				Hash    string   `xml:"password_sha256_hex"`
				IPs     []string `xml:"networks>ip"`
				Grants  []string `xml:"grants>query"`
				Access  string   `xml:"access_management"`
			} `xml:"logline_search"`
		} `xml:"users"`
	}
	if err := xml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("users.xml does not parse: %v\n%s", err, out)
	}
	sp, su := doc.Profiles.Search, doc.Users.Search
	if sp.Readonly != "2" || sp.MaxExec != "120" || sp.MaxMemory != fmt.Sprint(2*gib) || sp.Overflow != "throw" {
		t.Errorf("search profile: %+v", sp)
	}
	pinned := map[string]bool{}
	for _, c := range sp.Constraints.Items {
		if c.Const == nil {
			t.Errorf("constraint %s is not const", c.XMLName.Local)
		}
		pinned[c.XMLName.Local] = true
	}
	for _, name := range []string{"max_execution_time", "max_memory_usage", "max_rows_to_read", "max_bytes_to_read", "max_result_rows", "max_result_bytes", "result_overflow_mode", "max_threads"} {
		if !pinned[name] {
			t.Errorf("no constraint pins %s", name)
		}
	}
	if su.Profile != ClickHouseSearchProfile || len(su.Hash) != 64 || su.Access != "" ||
		len(su.Grants) != 2 || su.Grants[0] != "GRANT SELECT ON logline.*" || su.Grants[1] != "GRANT dictGet ON logline.*" || len(su.IPs) != 2 {
		t.Errorf("search user: %+v", su)
	}
	if doc.Users.Main.Profile != "default" || doc.Users.Main.Hash == su.Hash {
		t.Errorf("main user: %+v", doc.Users.Main)
	}
}

// config.xml closes the system tables and information_schema to an
// account without a grant, the search account (D411-7).
func TestClickHouseConfigSystemTablesNeedGrant(t *testing.T) {
	cfg := ClickHouseConfig(Paths{Root: "/"}, Tune(4*gib, 2, ""))
	var doc struct {
		ACI struct {
			System string `xml:"select_from_system_db_requires_grant"`
			Schema string `xml:"select_from_information_schema_requires_grant"`
		} `xml:"access_control_improvements"`
	}
	if err := xml.Unmarshal([]byte(cfg), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ACI.System != "true" || doc.ACI.Schema != "true" {
		t.Errorf("access_control_improvements: %+v", doc.ACI)
	}
}

func TestRehearsalInstall(t *testing.T) {
	root := t.TempDir()
	var printed bytes.Buffer
	run := func() *Installer {
		inst := New(Options{Root: root, Yes: true, Names: []string{"logs.example.test"}, Out: io.MultiWriter(&printed, testWriter{t}), Profile: "small"}, "test")
		if err := inst.Run(context.Background()); err != nil {
			t.Fatalf("install: %v", err)
		}
		return inst
	}
	inst := run()
	p := inst.Paths()

	for _, f := range []string{p.State(), p.EngineEnv(), p.ClickHouseConfig(), p.ClickHouseUsers(), p.CACert(), p.CAKey(),
		p.ServerCert(), p.ServerKey(), p.Unit(EngineUnit), p.Unit(VectorUnit), p.Unit(ClickHouseUnit),
		filepath.Join(p.VectorConfig(), "vector.yaml"), filepath.Join(p.VectorConfig(), "secrets.json"),
		filepath.Join(p.EngineData(), "inputs.json"), filepath.Join(p.EngineData(), "users.json"), p.InstallLog()} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		t.Fatal(err)
	}
	pw := env["LOGLINE_CH_PASSWORD"]
	if len(pw) != 32 || !strings.Contains(env["LOGLINE_CH_DSN"], pw) {
		t.Fatalf("engine.env: %v", env)
	}
	users, _ := os.ReadFile(p.ClickHouseUsers())
	if strings.Contains(string(users), pw) || !strings.Contains(string(users), "<password_sha256_hex>") {
		t.Fatalf("users.xml must carry a hash, not the password")
	}
	// The files on disk hold the passwords and tokens encrypted with the
	// master key; ReadEnv decrypted them above.
	key1, err := os.ReadFile(p.MasterKey())
	if err != nil || len(strings.TrimSpace(string(key1))) != 64 {
		t.Fatalf("master key: %v %q", err, key1)
	}
	rawEnv, _ := os.ReadFile(p.EngineEnv())
	if strings.Contains(string(rawEnv), pw) || !strings.Contains(string(rawEnv), "\nLOGLINE_CH_PASSWORD=enc:v1:") || !strings.Contains(string(rawEnv), "\nLOGLINE_CH_SEARCH_PASSWORD=enc:v1:") || !strings.Contains(string(rawEnv), "LOGLINE_CH_DSN=http://logline:enc%3Av1%3A") {
		t.Fatalf("engine.env must hold the passwords encrypted:\n%s", rawEnv)
	}
	rawState, _ := os.ReadFile(p.State())
	if strings.Contains(string(rawState), pw) || !strings.Contains(string(rawState), `"clickhouse_password": "enc:v1:`) {
		t.Fatalf("install.json must hold the password encrypted:\n%s", rawState)
	}
	rawInputs, _ := os.ReadFile(filepath.Join(p.EngineData(), "inputs.json"))
	if !strings.Contains(string(rawInputs), `"secret": "enc:v1:`) || strings.Contains(string(rawInputs), `"token":`) {
		t.Fatalf("inputs.json must hold the HEC token encrypted:\n%s", rawInputs)
	}
	if env["LOGLINE_CH_DSN"] != "http://logline:"+pw+"@127.0.0.1:8123" {
		t.Fatalf("ReadEnv must decrypt the DSN, got %s", env["LOGLINE_CH_DSN"])
	}
	// Searches run as their own account, bounded by its profile.
	spw := env["LOGLINE_CH_SEARCH_PASSWORD"]
	if env["LOGLINE_CH_SEARCH_USER"] != ClickHouseSearchUser || len(spw) != 32 || spw == pw || strings.Contains(string(users), spw) {
		t.Fatalf("engine.env search account: user %q, password length %d", env["LOGLINE_CH_SEARCH_USER"], len(spw))
	}
	for _, want := range []string{"<logline_search>", "<profile>logline_search</profile>", "<readonly>2</readonly>",
		"<max_execution_time>120</max_execution_time>", "<constraints>", "<const/>", "GRANT SELECT ON logline.*"} {
		if !strings.Contains(string(users), want) {
			t.Errorf("users.xml lacks %s", want)
		}
	}
	for _, want := range []string{"LOGLINE_SEARCH_TIMEOUT", "LOGLINE_SEARCH_CONCURRENCY", "LOGLINE_SEARCH_TABLE_ROWS", "LOGLINE_MAX_EVENTS"} {
		if env[want] == "" {
			t.Errorf("engine.env lacks %s", want)
		}
	}
	cfg, _ := os.ReadFile(p.ClickHouseConfig())
	if !strings.Contains(string(cfg), "<listen_host>127.0.0.1</listen_host>") || !strings.Contains(string(cfg), "<max_server_memory_usage>") {
		t.Fatalf("config.xml: %s", cfg)
	}
	for _, want := range []string{"<allowed_disk>backups</allowed_disk>", "<path>" + p.Host(p.ClickHouseBackups()) + "/</path>"} {
		if !strings.Contains(string(cfg), want) {
			t.Errorf("config.xml lacks %s", want)
		}
	}
	chunit, _ := os.ReadFile(p.Unit(ClickHouseUnit))
	if !strings.Contains(string(chunit), p.Host(p.ClickHouseBackups())) {
		t.Error("the ClickHouse unit cannot write its backups disk")
	}
	bunit, _ := os.ReadFile(p.Unit(BackupUnit))
	timer, _ := os.ReadFile(p.Unit(BackupTimer))
	if !strings.Contains(string(bunit), "backup --scheduled --keep 7") || !strings.Contains(string(bunit), "Type=oneshot") || !strings.Contains(string(timer), "OnCalendar=") || !strings.Contains(string(timer), "Persistent=true") {
		t.Errorf("backup units:\n%s\n%s", bunit, timer)
	}
	if st, err := os.Stat(p.Backups()); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o700) {
		t.Errorf("backups directory: %v %v", st, err)
	}
	names, _, _, err := CertInfo(p.ServerCert())
	if err != nil || !covers(names, []string{"logs.example.test", "localhost"}) {
		t.Fatalf("cert names %v: %v", names, err)
	}
	// ACME: refused without a public name, on with one; the env lines
	// follow and the choice is kept by a re-run without the flag.
	noName := New(Options{Root: t.TempDir(), Yes: true, ACMEEmail: "ops@example.test", Out: io.Discard, Profile: "small"}, "test")
	if err := noName.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "preflight failed") {
		t.Errorf("ACME without a name: %v", err)
	}
	acme := New(Options{Root: root, Yes: true, Names: []string{"logs.example.test"}, ACMEEmail: "ops@example.test", Out: io.Discard, Profile: "small"}, "test")
	if err := acme.Run(context.Background()); err != nil {
		t.Fatalf("install with ACME: %v", err)
	}
	for _, re := range []bool{false, true} {
		if re {
			if err := New(Options{Root: root, Yes: true, Out: io.Discard, Profile: "small"}, "test").Run(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		env, _ = ReadEnv(p.EngineEnv())
		if env["LOGLINE_ACME_DOMAINS"] != "logs.example.test" || env["LOGLINE_ACME_EMAIL"] != "ops@example.test" || env["LOGLINE_ACME_DIR"] != p.Host(p.ACME()) || env["LOGLINE_ACME_HTTP"] != "0.0.0.0:80" || env["LOGLINE_TLS_CERT"] != p.Host(p.ServerCert()) {
			t.Errorf("ACME env (re-run %v): %v", re, env)
		}
	}
	var acmeState State
	readJSON(p.State(), &acmeState)
	if acmeState.ACMEEmail != "ops@example.test" {
		t.Errorf("state: %+v", acmeState)
	}
	secrets, _ := os.ReadFile(filepath.Join(p.VectorConfig(), "secrets.json"))
	if !strings.Contains(string(secrets), pw) || !strings.Contains(string(secrets), "hec_hec") {
		t.Fatalf("secrets.json: %s", secrets)
	}
	yaml, _ := os.ReadFile(filepath.Join(p.VectorConfig(), "vector.yaml"))
	if strings.Contains(string(yaml), pw) || !strings.Contains(string(yaml), "SECRET[logline.ch_password]") {
		t.Fatalf("vector.yaml leaks the password or lacks the secret reference")
	}
	// The HEC source sits on loopback behind the engine's front.
	if !strings.Contains(string(yaml), `address: "0.0.0.0:514"`) || !strings.Contains(string(yaml), `address: "127.0.0.1:28088"`) {
		t.Fatalf("vector.yaml default inputs:\n%s", yaml)
	}
	inputsJSON, _ := os.ReadFile(filepath.Join(p.EngineData(), "inputs.json"))
	for _, want := range []string{"self-engine", "self-vector", "self-clickhouse", "self-audit", "logline:engine", "clickhouse:server", "_internal", "_audit", "logline-helper.service"} {
		if !strings.Contains(string(inputsJSON), want) {
			t.Errorf("inputs.json lacks the self input piece %q", want)
		}
	}
	if !strings.Contains(string(yaml), "include_units") || !strings.Contains(string(yaml), p.Host(p.AuditFile())) {
		t.Errorf("vector.yaml lacks the self inputs:\n%s", yaml)
	}
	if st, err := os.Stat(p.AuditDir()); err != nil || !st.IsDir() {
		t.Errorf("audit dir: %v", err)
	}
	vunit, _ := os.ReadFile(p.Unit(VectorUnit))
	for _, want := range []string{"SupplementaryGroups=systemd-journal", "Environment=VECTOR_LOG_FORMAT=json"} {
		if !strings.Contains(string(vunit), want) {
			t.Errorf("vector unit lacks %s", want)
		}
	}
	unit, _ := os.ReadFile(p.Unit(EngineUnit))
	for _, want := range []string{"User=logline", "ProtectSystem=strict", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "EnvironmentFile=", "LoadCredential=master.key:"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("engine unit lacks %s", want)
		}
	}
	if inst.adminPassword == "" {
		t.Fatal("first run must generate an admin password")
	}
	store, err := auth.Open(p.EngineData())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Authenticate("admin", inst.adminPassword, "127.0.0.1"); err != nil {
		t.Fatalf("admin login with the printed password: %v", err)
	}

	// Re-running keeps the password, the CA and the admin, generates nothing
	// new, and does not bring back a self input the operator removed.
	ca1, _ := os.ReadFile(p.CACert())
	istore, err := ingest.NewStore(p.EngineData())
	if err != nil {
		t.Fatal(err)
	}
	if istore.Key, err = mkey.Load(p.MasterKey()); err != nil {
		t.Fatal(err)
	}
	if err := istore.RemoveInput("self-vector"); err != nil {
		t.Fatal(err)
	}
	inst2 := run()
	if _, err := istore.Input("self-vector"); err == nil {
		t.Error("re-run re-added the removed self-vector input")
	}
	env2, _ := ReadEnv(p.EngineEnv())
	if env2["LOGLINE_CH_PASSWORD"] != pw {
		t.Fatal("re-run changed the ClickHouse password")
	}
	if key2, _ := os.ReadFile(p.MasterKey()); string(key2) != string(key1) {
		t.Fatal("re-run changed the master key")
	}
	ca2, _ := os.ReadFile(p.CACert())
	if string(ca1) != string(ca2) {
		t.Fatal("re-run regenerated the CA")
	}
	if inst2.adminPassword != "" {
		t.Fatal("re-run must not create another admin password")
	}
	if store.Count() != 1 {
		t.Fatalf("users after re-run: %d", store.Count())
	}
	if env2["LOGLINE_CH_SEARCH_PASSWORD"] != spw {
		t.Fatal("re-run changed the search user's password")
	}

	// A host installed before the search user existed gets one on a re-run.
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		t.Fatal(err)
	}
	st.CHSearchPassword = ""
	raw, _ := json.Marshal(st)
	if err := os.WriteFile(p.State(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	old := []byte(strings.ReplaceAll(string(users), "logline_search", "x"))
	if err := os.WriteFile(p.ClickHouseUsers(), old, 0o640); err != nil {
		t.Fatal(err)
	}
	run()
	env3, _ := ReadEnv(p.EngineEnv())
	users3, _ := os.ReadFile(p.ClickHouseUsers())
	if spw3 := env3["LOGLINE_CH_SEARCH_PASSWORD"]; len(spw3) != 32 || spw3 == spw || !strings.Contains(string(users3), "<logline_search>") {
		t.Fatalf("migration: search password length %d, users.xml has the search user: %v", len(spw3), strings.Contains(string(users3), "<logline_search>"))
	}
	if env3["LOGLINE_CH_PASSWORD"] != pw {
		t.Fatal("migration changed the main ClickHouse password")
	}

	// The operator's overrides: the template is written once, never
	// rewritten, and what it sets reaches engine.env and users.xml alike.
	tmpl, err := os.ReadFile(p.EngineLocalEnv())
	if err != nil || !strings.Contains(string(tmpl), "#LOGLINE_SEARCH_PER_USER=2") || !strings.Contains(string(tmpl), "sudo logline tune") {
		t.Fatalf("engine.local.env template: %v\n%s", err, tmpl)
	}
	local := string(tmpl) + "LOGLINE_SEARCH_PER_USER=5\nLOGLINE_SEARCH_TIMEOUT=300\n"
	if err := os.WriteFile(p.EngineLocalEnv(), []byte(local), 0o640); err != nil {
		t.Fatal(err)
	}
	run()
	env4, _ := ReadEnv(p.EngineEnv())
	users4, _ := os.ReadFile(p.ClickHouseUsers())
	kept, _ := os.ReadFile(p.EngineLocalEnv())
	if env4["LOGLINE_SEARCH_PER_USER"] != "5" || env4["LOGLINE_SEARCH_TIMEOUT"] != "300" || env4["LOGLINE_SEARCH_CONCURRENCY"] != "3" {
		t.Errorf("overrides in engine.env: per user %s, timeout %s, concurrency %s", env4["LOGLINE_SEARCH_PER_USER"], env4["LOGLINE_SEARCH_TIMEOUT"], env4["LOGLINE_SEARCH_CONCURRENCY"])
	}
	if !strings.Contains(string(users4), "<max_execution_time>300</max_execution_time>") {
		t.Error("the timeout override did not reach users.xml")
	}
	if string(kept) != local {
		t.Error("the re-run rewrote engine.local.env")
	}
	// A bad override stops the install and says where it is.
	if err := os.WriteFile(p.EngineLocalEnv(), []byte("LOGLINE_SEARCH_TABLE_ROWS=lots\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	bad := New(Options{Root: root, Yes: true, Out: testWriter{t}, Profile: "small"}, "test")
	if err := bad.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "engine.local.env") || !strings.Contains(err.Error(), "LOGLINE_SEARCH_TABLE_ROWS") {
		t.Errorf("bad override: %v", err)
	}

	// Nothing the installer printed carries a ClickHouse password.
	for _, secret := range []string{pw, spw, env3["LOGLINE_CH_SEARCH_PASSWORD"]} {
		if strings.Contains(printed.String(), secret) {
			t.Fatal("the install output printed a ClickHouse password")
		}
	}
}

// TestRehearsalInstallOnClusterNode: a re-run of the installer on a
// cluster node (what `upgrade` and `tune` do) renders Vector's sink on
// the Distributed table over the shards with async inserts off, as the
// engine does. The installer's configuration naming `events` ran until
// the engine's own render, and on an ingest node, where `events` is the
// Distributed table too, the shards refused the asynchronous flush and
// Vector dropped the batches it sent meanwhile (#270).
func TestRehearsalInstallOnClusterNode(t *testing.T) {
	for _, tc := range []struct {
		roles []cluster.Role
		want  string
	}{
		{[]cluster.Role{cluster.RoleData, cluster.RoleEngine, cluster.RoleIngest}, schema.DistributedTable},
		{[]cluster.Role{cluster.RoleEngine, cluster.RoleIngest}, schema.DistributedTable},
	} {
		root := t.TempDir()
		if err := New(Options{Root: root, Yes: true, Out: io.Discard, Profile: "small"}, "test").Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		p := Paths{Root: root}
		yaml, _ := os.ReadFile(filepath.Join(p.VectorConfig(), "vector.yaml"))
		if !strings.Contains(string(yaml), `table: "events"`) || strings.Contains(string(yaml), "async_insert_settings") {
			t.Fatalf("a host alone writes to events without query settings:\n%s", yaml)
		}
		m := cluster.Membership{ID: "0123456789ab", Name: "logline", Created: time.Now().UTC(), Nodes: []cluster.Node{
			{Name: "a", Addr: "10.0.0.11", Roles: []cluster.Role{cluster.RoleData, cluster.RoleEngine, cluster.RoleIngest}, KeeperID: 1, Shard: 1},
			{Name: "this", Addr: "10.0.0.12", Roles: tc.roles, Shard: 1},
		}}
		if tc.roles[0] == cluster.RoleData {
			m.Nodes[1].KeeperID = 2
		}
		data, err := (cluster.Local{Membership: m, This: "this"}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.ClusterState(), data, 0o640); err != nil {
			t.Fatal(err)
		}
		var printed bytes.Buffer
		if err := New(Options{Root: root, Yes: true, Out: &printed, Profile: "small"}, "test").Run(context.Background()); err != nil {
			t.Fatalf("re-run on a cluster node (%v): %v", tc.roles, err)
		}
		yaml, _ = os.ReadFile(filepath.Join(p.VectorConfig(), "vector.yaml"))
		if !strings.Contains(string(yaml), `table: "`+tc.want+`"`) || !strings.Contains(string(yaml), "async_insert_settings") {
			t.Errorf("roles %v: the installer must render the sink on %s with async inserts off:\n%s", tc.roles, tc.want, yaml)
		}
		if !strings.Contains(printed.String(), "the sink writes through "+tc.want) {
			t.Errorf("roles %v: the log does not say where the sink writes:\n%s", tc.roles, printed.String())
		}
	}
}

func TestEventsTable(t *testing.T) {
	m := cluster.Membership{ID: "0123456789ab", Name: "logline", Nodes: []cluster.Node{
		{Name: "a", Addr: "10.0.0.11", Roles: []cluster.Role{cluster.RoleData, cluster.RoleEngine, cluster.RoleIngest}, KeeperID: 1, Shard: 1},
		{Name: "i", Addr: "10.0.0.12", Roles: []cluster.Role{cluster.RoleEngine, cluster.RoleIngest}},
		{Name: "w", Addr: "10.0.0.13", Roles: []cluster.Role{cluster.RoleWitness}, KeeperID: 3},
	}}
	for this, want := range map[string]string{"a": schema.DistributedTable, "i": schema.DistributedTable, "w": "events", "": "events"} {
		if got := EventsTable(&cluster.Local{Membership: m, This: this}); got != want {
			t.Errorf("EventsTable(this=%q) = %q, want %q", this, got, want)
		}
	}
	if got := EventsTable(nil); got != "events" {
		t.Errorf("EventsTable(nil) = %q", got)
	}
}

func TestRehearsalDoctorAndUninstall(t *testing.T) {
	root := t.TempDir()
	inst := New(Options{Root: root, Yes: true, Out: testWriter{t}}, "test")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := inst.Paths()
	rep := Doctor(context.Background(), p, inst.sys)
	if len(rep) == 0 || rep[0].Name != "install" || rep[0].Status != "ok" {
		t.Fatalf("doctor: %+v", rep)
	}
	if err := Uninstall(context.Background(), p, inst.sys, false); err != nil {
		t.Fatal(err)
	}
	if exists(p.Unit(EngineUnit)) || !exists(p.EngineEnv()) || !exists(p.EngineData()) {
		t.Fatal("uninstall without --purge must remove units and keep config and data")
	}
	if err := Uninstall(context.Background(), p, inst.sys, true); err != nil {
		t.Fatal(err)
	}
	if exists(p.Etc()) || exists(p.Data()) {
		t.Fatal("purge must remove config and data")
	}
}

func TestReadEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.env")
	os.WriteFile(path, []byte("# c\nA=1\nB=\"two words\"\n\nbad line\n"), 0o600)
	env, err := ReadEnv(path)
	if err != nil || env["A"] != "1" || env["B"] != "two words" || len(env) != 2 {
		t.Fatalf("%v %v", env, err)
	}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(b []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(b), "\n"))
	return len(b), nil
}
