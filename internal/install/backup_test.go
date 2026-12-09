// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/backup"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
)

// fakeClickHouse answers the statements backup and restore send, keeping
// tables as lists of rows and writing a backup to the backups disk as
// real files, so the checksums and the restore path are exercised.
type fakeClickHouse struct {
	t      *testing.T
	disk   string
	mu     sync.Mutex
	tables map[string][]string // "logline.events" -> rows
	ops    map[string]string   // id -> status
	errs   map[string]string
	log    []string
	failOp bool
	// replicated makes the events table read as a replica: system.tables
	// says ReplicatedMergeTree and system.replicas has a row for it.
	replicated bool
}

var (
	reBackup   = regexp.MustCompile("^BACKUP TABLE `(\\w+)`\\.`(\\w+)` TO Disk\\('backups', '([\\w-]+)'\\)(?: SETTINGS base_backup = Disk\\('backups', '([\\w-]+)'\\))? ASYNC$")
	reRestore  = regexp.MustCompile("^RESTORE TABLE `(\\w+)`\\.`(\\w+)` AS `(\\w+)`\\.`(\\w+)` FROM Disk\\('backups', '([\\w-]+)'\\)( SETTINGS allow_different_table_def = 1)? ASYNC$")
	reEngine   = regexp.MustCompile(`^SELECT engine FROM system\.tables WHERE database = '(\w+)' AND name = '(\w+)'$`)
	rePolicy   = regexp.MustCompile(`^SELECT storage_policy FROM system\.tables WHERE database = '(\w+)' AND name = '(\w+)'$`)
	reReplica  = regexp.MustCompile(`^SELECT is_readonly, absolute_delay, queue_size, active_replicas, total_replicas, zookeeper_exception FROM system\.replicas WHERE database = '(\w+)' AND table = '(\w+)'$`)
	reParts    = regexp.MustCompile(`^SELECT DISTINCT partition_id FROM system\.parts WHERE database = '(\w+)' AND table = '(\w+)' AND active ORDER BY partition_id$`)
	reCreateAs = regexp.MustCompile("^CREATE TABLE `(\\w+)`\\.`(\\w+)` AS `(\\w+)`\\.`(\\w+)`(?: ENGINE = MergeTree .*)?$")
	reCreate   = regexp.MustCompile("^CREATE TABLE IF NOT EXISTS `(\\w+)`\\.`(\\w+)` \\(")
	rePartFrom = regexp.MustCompile("^ALTER TABLE `(\\w+)`\\.`(\\w+)` (ATTACH|REPLACE) PARTITION ID '([\\w-]+)' FROM `(\\w+)`\\.`(\\w+)`$")
	rePartDrop = regexp.MustCompile("^ALTER TABLE `(\\w+)`\\.`(\\w+)` DROP PARTITION ID '([\\w-]+)'$")
	reCount    = regexp.MustCompile("^SELECT count\\(\\) FROM `(\\w+)`\\.`(\\w+)`$")
	reStatus   = regexp.MustCompile(`^SELECT status, error FROM system\.backups WHERE id = '([\w-]+)'$`)
	reTables   = regexp.MustCompile(`^SELECT count\(\) FROM system\.tables WHERE database = '(\w+)' AND name = '(\w+)'$`)
	reDrop     = regexp.MustCompile("^DROP TABLE (?:IF EXISTS )?`(\\w+)`\\.`(\\w+)` SYNC$")
	reExch     = regexp.MustCompile("^EXCHANGE TABLES `(\\w+)`\\.`(\\w+)` AND `(\\w+)`\\.`(\\w+)`$")
	reRename   = regexp.MustCompile("^RENAME TABLE `(\\w+)`\\.`(\\w+)` TO `(\\w+)`\\.`(\\w+)`$")
)

func (f *fakeClickHouse) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	sql := strings.TrimSpace(string(body))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = append(f.log, sql)
	rows := func(cols, types []string, vals ...[]any) {
		enc := json.NewEncoder(w)
		enc.Encode(cols)
		enc.Encode(types)
		for _, v := range vals {
			enc.Encode(v)
		}
	}
	key := func(db, t string) string { return db + "." + t }
	switch {
	case reCount.MatchString(sql):
		m := reCount.FindStringSubmatch(sql)
		rows([]string{"count()"}, []string{"UInt64"}, []any{len(f.tables[key(m[1], m[2])])})
	case reBackup.MatchString(sql):
		m := reBackup.FindStringSubmatch(sql)
		id := "b-" + m[3]
		all := f.tables[key(m[1], m[2])]
		var baseRows []string
		var baseErr error
		if m[4] != "" {
			// An increment holds the rows past what the base's chain holds.
			baseRows, baseErr = f.chainRows(m[1], m[2], m[4])
		}
		switch {
		case f.failOp:
			f.ops[id], f.errs[id] = "BACKUP_FAILED", "disk full"
		case baseErr != nil:
			f.ops[id], f.errs[id] = "BACKUP_FAILED", baseErr.Error()
		default:
			dir := filepath.Join(f.disk, m[3])
			os.MkdirAll(filepath.Join(dir, "data", m[1], m[2]), 0o750)
			meta := "<config/>"
			if m[4] != "" {
				meta = "<config><base_backup>Disk('backups', '" + m[4] + "')</base_backup></config>"
			}
			os.WriteFile(filepath.Join(dir, ".backup"), []byte(meta), 0o640)
			delta := all
			if len(baseRows) <= len(all) {
				delta = all[len(baseRows):]
			}
			data, _ := json.Marshal(delta)
			os.WriteFile(filepath.Join(dir, "data", m[1], m[2], "rows.json"), data, 0o640)
			f.ops[id] = "BACKUP_CREATED"
		}
		rows([]string{"id", "status"}, []string{"String", "String"}, []any{id, "CREATING_BACKUP"})
	case reRestore.MatchString(sql):
		m := reRestore.FindStringSubmatch(sql)
		id := "r-" + m[5]
		restored, err := f.chainRows(m[1], m[2], m[5])
		if err != nil {
			f.ops[id], f.errs[id] = "RESTORE_FAILED", err.Error()
		} else {
			f.tables[key(m[3], m[4])] = restored
			f.ops[id] = "RESTORED"
		}
		rows([]string{"id", "status"}, []string{"String", "String"}, []any{id, "RESTORING"})
	case reStatus.MatchString(sql):
		id := reStatus.FindStringSubmatch(sql)[1]
		rows([]string{"status", "error"}, []string{"String", "String"}, []any{f.ops[id], f.errs[id]})
	case reTables.MatchString(sql):
		m := reTables.FindStringSubmatch(sql)
		n := 0
		if _, ok := f.tables[key(m[1], m[2])]; ok {
			n = 1
		}
		rows([]string{"count()"}, []string{"UInt64"}, []any{n})
	case reEngine.MatchString(sql):
		m := reEngine.FindStringSubmatch(sql)
		if _, ok := f.tables[key(m[1], m[2])]; ok {
			engine := "MergeTree"
			if f.replicated {
				engine = "ReplicatedMergeTree"
			}
			rows([]string{"engine"}, []string{"String"}, []any{engine})
		} else {
			rows([]string{"engine"}, []string{"String"})
		}
	case rePolicy.MatchString(sql):
		rows([]string{"storage_policy"}, []string{"String"}, []any{"default"})
	case reReplica.MatchString(sql):
		m := reReplica.FindStringSubmatch(sql)
		cols, types := []string{"is_readonly", "absolute_delay", "queue_size", "active_replicas", "total_replicas", "zookeeper_exception"}, []string{"UInt8", "UInt64", "UInt32", "UInt8", "UInt8", "String"}
		if _, ok := f.tables[key(m[1], m[2])]; ok && f.replicated {
			rows(cols, types, []any{0, 0, 0, 2, 2, ""})
		} else {
			rows(cols, types)
		}
	case reParts.MatchString(sql):
		// Each row is its own partition, named by its text.
		m := reParts.FindStringSubmatch(sql)
		var vals [][]any
		for _, r := range sortedRows(f.tables[key(m[1], m[2])]) {
			vals = append(vals, []any{r})
		}
		rows([]string{"partition_id"}, []string{"String"}, vals...)
	case reCreateAs.MatchString(sql):
		m := reCreateAs.FindStringSubmatch(sql)
		if _, ok := f.tables[key(m[3], m[4])]; !ok {
			f.t.Errorf("fake ClickHouse: CREATE TABLE AS a table that is not there: %q", sql)
		}
		f.tables[key(m[1], m[2])] = []string{}
	case reCreate.MatchString(sql):
		m := reCreate.FindStringSubmatch(sql)
		if _, ok := f.tables[key(m[1], m[2])]; !ok {
			f.tables[key(m[1], m[2])] = []string{}
		}
	case rePartFrom.MatchString(sql):
		m := rePartFrom.FindStringSubmatch(sql)
		dst, src, id := key(m[1], m[2]), key(m[5], m[6]), m[4]
		found := false
		for _, r := range f.tables[src] {
			found = found || r == id
		}
		if !found {
			f.t.Errorf("fake ClickHouse: partition %s is not in %s", id, src)
		}
		f.tables[dst] = append(without(f.tables[dst], id), id)
	case rePartDrop.MatchString(sql):
		m := rePartDrop.FindStringSubmatch(sql)
		f.tables[key(m[1], m[2])] = without(f.tables[key(m[1], m[2])], m[3])
	case reDrop.MatchString(sql):
		m := reDrop.FindStringSubmatch(sql)
		delete(f.tables, key(m[1], m[2]))
	case reExch.MatchString(sql):
		m := reExch.FindStringSubmatch(sql)
		a, b := key(m[1], m[2]), key(m[3], m[4])
		f.tables[a], f.tables[b] = f.tables[b], f.tables[a]
	case reRename.MatchString(sql):
		m := reRename.FindStringSubmatch(sql)
		f.tables[key(m[3], m[4])] = f.tables[key(m[1], m[2])]
		delete(f.tables, key(m[1], m[2]))
	case strings.HasPrefix(sql, "CREATE DATABASE"):
	default:
		f.t.Errorf("fake ClickHouse: unexpected statement %q", sql)
		http.Error(w, "unexpected", 400)
	}
}

func without(rows []string, id string) []string {
	out := []string{}
	for _, r := range rows {
		if r != id {
			out = append(out, r)
		}
	}
	return out
}

func sortedRows(rows []string) []string {
	out := append([]string{}, rows...)
	sort.Strings(out)
	return out
}

// chainRows is the table as a backup holds it: the rows of the backup it
// rests on (following .backup files like ClickHouse does), then its own.
// A missing link fails as ClickHouse fails, BACKUP_NOT_FOUND.
func (f *fakeClickHouse) chainRows(db, table, name string) ([]string, error) {
	dir := filepath.Join(f.disk, name)
	meta, err := os.ReadFile(filepath.Join(dir, ".backup"))
	if err != nil {
		return nil, fmt.Errorf("Backup Disk('backups', '%s') not found. (BACKUP_NOT_FOUND)", name)
	}
	var rows []string
	if bm := regexp.MustCompile(`<base_backup>Disk\('backups', '([\w-]+)'\)</base_backup>`).FindSubmatch(meta); bm != nil {
		if rows, err = f.chainRows(db, table, string(bm[1])); err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "data", db, table, "rows.json"))
	if err != nil {
		return nil, err
	}
	var own []string
	if err := json.Unmarshal(data, &own); err != nil {
		return nil, err
	}
	return append(rows, own...), nil
}

func newFakeClickHouse(t *testing.T, disk string, events ...string) (*fakeClickHouse, *ch.Client) {
	f := &fakeClickHouse{t: t, disk: disk, tables: map[string][]string{"logline.events": events}, ops: map[string]string{}, errs: map[string]string{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	client, err := ch.Open("http://logline:pw@"+strings.TrimPrefix(srv.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	return f, client
}

// treeSums hashes every regular file under dir.
func treeSums(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dir, p)
			h := sha256.Sum256(data)
			out[filepath.ToSlash(rel)] = hex.EncodeToString(h[:])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rehearsalInstall(t *testing.T) (*Installer, Paths) {
	t.Helper()
	inst := New(Options{Root: t.TempDir(), Yes: true, Out: testWriter{t}, Profile: "small"}, "test")
	if err := inst.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	return inst, inst.Paths()
}

// TestBackupRestoreRoundTrip is the tested restore: back up a rehearsal
// install with its events table, destroy the data directory, the
// configuration and the table, restore, and get every file, the admin's
// password and the events back.
func TestBackupRestoreRoundTrip(t *testing.T) {
	inst, p := rehearsalInstall(t)
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one", "event two", "event three")
	var out bytes.Buffer
	sys := &Sys{Log: &Log{Out: io.MultiWriter(&out, testWriter{t})}, Rehearsal: true}
	ctx := context.Background()

	etcBefore, engineBefore := treeSums(t, p.Etc()), treeSums(t, p.EngineData())
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Actor: "tester", Version: "test"})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if !res.ClickHouse || res.Rows != 3 || res.Files == 0 {
		t.Fatalf("result: %+v", res)
	}
	// Permission bits only exist on Unix; os.Stat on Windows reports none.
	if runtime.GOOS != "windows" {
		st, err := os.Stat(res.Archive)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("archive mode: %v %v", st, err)
		}
		if dst, err := os.Stat(p.Backups()); err != nil || dst.Mode().Perm() != 0o700 {
			t.Fatalf("backups dir mode: %v %v", dst, err)
		}
	}
	status, err := ReadBackupStatus(p)
	if err != nil || !status.OK || status.Name != res.Name || !status.ClickHouse {
		t.Fatalf("status: %+v %v", status, err)
	}

	if audit, _ := os.ReadFile(p.AuditFile()); !strings.Contains(string(audit), `"event":"backup.run"`) || !strings.Contains(string(audit), res.Name) {
		t.Fatalf("audit log lacks the backup.run line:\n%s", audit)
	}

	// Destroy: the engine's data directory, the configuration, the events.
	pw := readEnvKey(t, p, "LOGLINE_CH_PASSWORD")
	adminPW := inst.adminPassword
	if err := os.RemoveAll(p.EngineData()); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p.EngineEnv(), []byte("LOGLINE_CH_PASSWORD=wrong\n"), 0o640)
	os.Remove(p.CAKey())
	fake.tables["logline.events"] = []string{"something else"}

	m, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Actor: "tester", Version: "test"})
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if m.Name != res.Name {
		t.Fatalf("restored %s, wanted %s", m.Name, res.Name)
	}
	// /etc/logline is back, apart from the two files the restore derives
	// again for this version and host (#267): engine.env seals the same
	// passwords under a fresh nonce, and install.json is written anew.
	// Their values are checked below; users.xml carries password hashes,
	// so with the passwords kept it is byte for byte the same.
	if got := treeSums(t, p.Etc()); !sameSums(etcBefore, got, map[string]bool{"engine.env": true, "install.json": true}) {
		t.Fatalf("/etc/logline differs after restore:\n%v\n%v", etcBefore, got)
	}
	if got := readEnvKey(t, p, "LOGLINE_CH_PASSWORD"); got != pw {
		t.Fatal("the ClickHouse password changed across the restore")
	}
	if got := readEnvKey(t, p, "LOGLINE_SEARCH_MAX_MEMORY_ALL"); got == "" {
		t.Fatal("engine.env lost its search limits across the restore")
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil || st.EngineVersion != "test" || st.Profile.Name != "small" {
		t.Fatalf("install.json after the restore: %+v %v", st, err)
	}
	// The audit log grew by the backup.restore line; the rest of the engine's data is byte for byte what it was.
	if got := treeSums(t, p.EngineData()); !sameSums(engineBefore, got, map[string]bool{"audit/audit.jsonl": true}) {
		t.Fatalf("engine data differs after restore:\n%v\n%v", engineBefore, got)
	}
	if ev := fake.tables["logline.events"]; strings.Join(ev, "|") != "event one|event two|event three" {
		t.Fatalf("events after restore: %v", ev)
	}
	if _, ok := fake.tables["logline.events_restore"]; ok {
		t.Fatal("the scratch table was left behind")
	}
	if kept := fake.tables["logline."+PreRestoreTable]; len(kept) != 1 || kept[0] != "something else" {
		t.Fatalf("the replaced table was not kept: %v", kept)
	}
	store, err := auth.Open(p.EngineData())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Authenticate("admin", adminPW, "127.0.0.1"); err != nil {
		t.Fatalf("admin login after restore: %v", err)
	}
	for _, leftover := range []string{p.Etc() + ".restore", p.Etc() + ".pre-restore", p.EngineData() + ".restore", p.EngineData() + ".pre-restore"} {
		if exists(leftover) {
			t.Errorf("left behind: %s", leftover)
		}
	}
	list, err := ListBackups(p, "")
	if err != nil || len(list) != 2 {
		t.Fatalf("backups after restore (the backup and a pre-restore copy): %+v %v", list, err)
	}
	audit, _ := os.ReadFile(p.AuditFile())
	// The restored audit log is the one from the backup, plus the restore.
	for _, want := range []string{`"event":"backup.restore"`, `"actor":"tester"`, `"pre_restore":"pre-restore-`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit log lacks %s:\n%s", want, audit)
		}
	}
	// Secrets never reach the output or the audit log.
	for _, secret := range []string{pw, adminPW} {
		if strings.Contains(out.String(), secret) || strings.Contains(string(audit), secret) {
			t.Fatalf("a secret appeared in the output or the audit log")
		}
	}
	statusJSON, _ := os.ReadFile(p.BackupStatus())
	if strings.Contains(string(statusJSON), pw) {
		t.Fatal("backup-status.json carries a secret")
	}
}

func readEnvKey(t *testing.T, p Paths, key string) string {
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		t.Fatal(err)
	}
	return env[key]
}

// TestRestoreBringsAnOlderConfigurationUp: an archive an older release
// took brings that release's /etc/logline back; the restore then writes
// this version's search profile and limits for this host (#267), keeping
// the restored passwords, the forced profile and the operator's
// engine.local.env, and install.json names this engine version. The
// older release is played by editing the files before the backup: a
// 1.1.0-shaped engine.env without LOGLINE_SEARCH_MAX_MEMORY_ALL, a
// users.xml with another limit, install.json saying 1.1.0. A dry run
// says the configuration would be written and changes nothing.
func TestRestoreBringsAnOlderConfigurationUp(t *testing.T) {
	_, p := rehearsalInstall(t)
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "event one")
	var out bytes.Buffer
	sys := &Sys{Log: &Log{Out: io.MultiWriter(&out, testWriter{t})}, Rehearsal: true}
	ctx := context.Background()
	pw, spw := readEnvKey(t, p, "LOGLINE_CH_PASSWORD"), readEnvKey(t, p, "LOGLINE_CH_SEARCH_PASSWORD")
	usersNow := readFile(t, p.ClickHouseUsers())

	// The operator's override, kept across the restore and applied again.
	if err := WriteLimitOverrides(p, map[string]string{"LOGLINE_SEARCH_MAX_THREADS": "3"}); err != nil {
		t.Fatal(err)
	}
	// The older release's files.
	env, err := os.ReadFile(p.EngineEnv())
	if err != nil {
		t.Fatal(err)
	}
	var older []string
	for _, line := range strings.Split(string(env), "\n") {
		if !strings.HasPrefix(line, "LOGLINE_SEARCH_MAX_MEMORY_ALL=") && !strings.HasPrefix(line, "LOGLINE_LICENSE=") {
			older = append(older, line)
		}
	}
	writeFile(t, p.EngineEnv(), strings.Join(older, "\n"))
	writeFile(t, p.ClickHouseUsers(), strings.Replace(usersNow, "<max_execution_time>", "<!-- older --><max_execution_time>", 1))
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		t.Fatal(err)
	}
	st.EngineVersion = "1.1.0"
	data, _ := json.MarshalIndent(st, "", "  ")
	writeFile(t, p.State(), string(data)+"\n")

	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 7, Actor: "tester", Version: "1.1.0"})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	// Meanwhile the host runs this version with its own files; the
	// override is the operator's and stays.
	writeFile(t, p.EngineEnv(), "LOGLINE_CH_PASSWORD=wrong\n")

	out.Reset()
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, DryRun: true, ClickHouse: true, Client: client, Actor: "tester", Version: "test"}); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if !strings.Contains(out.String(), "taken by engine 1.1.0") || !strings.Contains(out.String(), "would write this version's (test) configuration") {
		t.Errorf("the dry run does not say the configuration would be written:\n%s", out.String())
	}
	if got := readFile(t, p.EngineEnv()); got != "LOGLINE_CH_PASSWORD=wrong\n" {
		t.Error("the dry run changed engine.env")
	}

	out.Reset()
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Actor: "tester", Version: "test"}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !strings.Contains(out.String(), "Configuration for this version and this host") || !strings.Contains(out.String(), "written for a single host") {
		t.Errorf("the restore does not report the configuration step:\n%s", out.String())
	}
	// This version's engine.env: the limits are back, the passwords are
	// the restored ones, and the override is applied.
	for key, want := range map[string]string{"LOGLINE_CH_PASSWORD": pw, "LOGLINE_CH_SEARCH_PASSWORD": spw, "LOGLINE_SEARCH_MAX_THREADS": "3"} {
		if got := readEnvKey(t, p, key); got != want {
			t.Errorf("%s after the restore: %q, want %q", key, got, want)
		}
	}
	for _, key := range []string{"LOGLINE_SEARCH_MAX_MEMORY_ALL"} {
		if readEnvKey(t, p, key) == "" {
			t.Errorf("engine.env lacks %s after the restore", key)
		}
	}
	// This version's users.xml, with the override on the ClickHouse side too.
	users := readFile(t, p.ClickHouseUsers())
	if strings.Contains(users, "older") || !strings.Contains(users, "<max_threads>3</max_threads>") {
		t.Errorf("users.xml after the restore is not this version's:\n%s", users)
	}
	if got := readFile(t, p.EngineLocalEnv()); !strings.Contains(got, "LOGLINE_SEARCH_MAX_THREADS=3") {
		t.Errorf("engine.local.env lost the override:\n%s", got)
	}
	if err := readJSON(p.State(), &st); err != nil || st.EngineVersion != "test" || st.ForcedProfile != "small" || st.Profile.Name != "small" {
		t.Errorf("install.json after the restore: version %q, forced %q, profile %q, err %v", st.EngineVersion, st.ForcedProfile, st.Profile.Name, err)
	}
	if ev := fake.tables["logline.events"]; len(ev) != 1 || ev[0] != "event one" {
		t.Errorf("events after the restore: %v", ev)
	}
	for _, secret := range []string{pw, spw} {
		if strings.Contains(out.String(), secret) {
			t.Fatal("a password appeared in the output")
		}
	}
}

func sameSums(a, b map[string]string, ignore map[string]bool) bool {
	for k, v := range a {
		if !ignore[k] && b[k] != v {
			return false
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok && !ignore[k] {
			return false
		}
	}
	return true
}

// TestRestoreRefusesDamage: a damaged archive or ClickHouse part stops the
// restore before anything changes.
func TestRestoreRefusesDamage(t *testing.T) {
	_, p := rehearsalInstall(t)
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "e1")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, DryRun: true, ClickHouse: true, Client: client}); err != nil {
		t.Fatalf("dry run of a good backup: %v", err)
	}

	before := treeSums(t, p.Etc())
	fake.tables["logline.events"] = []string{"live"}
	noChange := func(what string) {
		t.Helper()
		if !sameSums(before, treeSums(t, p.Etc()), nil) || fake.tables["logline.events"][0] != "live" {
			t.Fatalf("%s: something changed", what)
		}
		if len(listArchives(p.Backups(), PreRestorePrefix, false)) != 0 {
			t.Fatalf("%s: a pre-restore copy was taken before verification", what)
		}
	}

	// A changed byte in the ClickHouse part.
	part := filepath.Join(p.ClickHouseBackups(), res.Name, "data", "logline", "events", "rows.json")
	good, _ := os.ReadFile(part)
	os.WriteFile(part, []byte(`["tampered"]`), 0o640)
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client}); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampered ClickHouse part: %v", err)
	}
	noChange("tampered ClickHouse part")
	os.WriteFile(part, good, 0o640)

	// A missing ClickHouse part is refused unless --no-clickhouse.
	os.Rename(filepath.Join(p.ClickHouseBackups(), res.Name), filepath.Join(p.ClickHouseBackups(), "moved"))
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client}); err == nil || !strings.Contains(err.Error(), "--no-clickhouse") {
		t.Fatalf("missing ClickHouse part: %v", err)
	}
	noChange("missing ClickHouse part")
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, DryRun: true, ClickHouse: false}); err != nil {
		t.Fatalf("files-only dry run: %v", err)
	}
	os.Rename(filepath.Join(p.ClickHouseBackups(), "moved"), filepath.Join(p.ClickHouseBackups(), res.Name))

	// A flipped byte in the archive.
	data, _ := os.ReadFile(res.Archive)
	bad := append([]byte{}, data...)
	bad[len(bad)/2] ^= 0xff
	damaged := filepath.Join(p.Backups(), "logline-20200101T000000Z.tar.gz")
	os.WriteFile(damaged, bad, 0o600)
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: damaged, ClickHouse: true, Client: client}); err == nil {
		t.Fatal("a damaged archive was restored")
	}
	noChange("damaged archive")

	// A symlink to an archive is not followed.
	link := filepath.Join(t.TempDir(), "link.tar.gz")
	if err := os.Symlink(res.Archive, link); err == nil {
		if _, err := Restore(ctx, p, sys, RestoreOptions{Source: link}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlinked archive: %v", err)
		}
	}

	// A declined confirmation changes nothing.
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client, Confirm: func(*backup.Manifest) bool { return false }}); err == nil {
		t.Fatal("declined restore went ahead")
	}
	noChange("declined")

	// A ClickHouse failure while restoring leaves files and table alone.
	os.Rename(part, part+".gone")
	partDir := filepath.Join(p.ClickHouseBackups(), res.Name)
	fixSums(t, p, res.Archive, partDir) // the part verifies, but ClickHouse cannot restore it
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name, ClickHouse: true, Client: client}); err == nil {
		t.Fatal("restore succeeded although ClickHouse failed")
	}
	if !sameSums(before, treeSums(t, p.Etc()), nil) || fake.tables["logline.events"][0] != "live" {
		t.Fatal("a failed ClickHouse restore changed the files or the table")
	}
}

// TestBackupFailureIsRecorded: a failed backup leaves no archive and no
// ClickHouse part, and says so in the status file and the audit log.
func TestBackupFailureIsRecorded(t *testing.T) {
	_, p := rehearsalInstall(t)
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "e1")
	fake.failOp = true
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	if _, err := Backup(context.Background(), p, sys, BackupOptions{ClickHouse: true, Client: client}); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("backup error: %v", err)
	}
	st, err := ReadBackupStatus(p)
	if err != nil || st.OK || !strings.Contains(st.Error, "disk full") {
		t.Fatalf("status: %+v %v", st, err)
	}
	if n := len(listArchives(p.Backups(), BackupPrefix, false)); n != 0 {
		t.Fatalf("%d archives after a failure", n)
	}
	audit, _ := os.ReadFile(p.AuditFile())
	if !strings.Contains(string(audit), `"event":"backup.run"`) || !strings.Contains(string(audit), `"ok":false`) || !strings.Contains(string(audit), "disk full") {
		t.Fatalf("audit: %s", audit)
	}
}

// TestBackupRetention: nightly backups are increments on the night
// before, so retention keeps the chain a kept backup rests on; --full
// starts a new chain and the old one goes once nothing rests on it; a
// chain's complete copy older than BackupFullEvery is not built on.
func TestBackupRetention(t *testing.T) {
	_, p := rehearsalInstall(t)
	_, client := newFakeClickHouse(t, p.ClickHouseBackups(), "e1")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	base := time.Date(2026, 11, 1, 2, 30, 0, 0, time.UTC)
	// A ClickHouse part whose archive is elsewhere.
	stray := filepath.Join(p.ClickHouseBackups(), "logline-20260101T000000Z")
	os.MkdirAll(stray, 0o700)
	run := func(day int, full bool) BackupResult {
		t.Helper()
		now := base.Add(time.Duration(day) * 24 * time.Hour)
		res, err := Backup(context.Background(), p, sys, BackupOptions{ClickHouse: true, Client: client, Keep: 1, Full: full, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	chain := func(res BackupResult, base string, links ...string) {
		t.Helper()
		if res.Base != base || strings.Join(res.Chain, ",") != strings.Join(links, ",") {
			t.Fatalf("%s: base %q chain %v, want %q %v", res.Name, res.Base, res.Chain, base, links)
		}
	}
	parts := func(want bool, names ...string) {
		t.Helper()
		for _, n := range names {
			if exists(filepath.Join(p.ClickHouseBackups(), n)) != want {
				t.Errorf("ClickHouse part of %s present=%v, want %v", n, !want, want)
			}
		}
	}

	// Night one is complete; the next two are increments, so keep 1
	// leaves the whole chain standing.
	first := run(0, false)
	chain(first, "")
	second := run(1, false)
	chain(second, first.Name, first.Name)
	third := run(2, false)
	chain(third, second.Name, first.Name, second.Name)
	if len(third.Pruned) != 0 {
		t.Fatalf("pruned %v from a chain the kept backup rests on", third.Pruned)
	}
	if got := listArchives(p.Backups(), BackupPrefix, false); strings.Join(got, ",") != strings.Join([]string{first.Name, second.Name, third.Name}, ",") {
		t.Fatalf("kept %v", got)
	}
	st, _ := ReadBackupStatus(p)
	if st.Base != second.Name {
		t.Errorf("status base %q", st.Base)
	}
	list, _ := ListBackups(p, "")
	if len(list) != 3 || list[0].Base != second.Name || list[2].Base != "" {
		t.Errorf("list: %+v", list)
	}

	// --full starts a new chain; nothing rests on the old one, so it goes
	// with its parts. The stray part is nobody's and stays.
	fourth := run(3, true)
	chain(fourth, "")
	if strings.Join(fourth.Pruned, ",") != strings.Join([]string{first.Name, second.Name, third.Name}, ",") {
		t.Fatalf("pruned %v", fourth.Pruned)
	}
	parts(false, first.Name, second.Name, third.Name)
	parts(true, fourth.Name)
	if !exists(stray) {
		t.Error("retention removed a ClickHouse part it has no archive for")
	}

	// Six days on the chain is still built on; at seven the night takes
	// a complete copy of its own, and the old chain is pruned.
	fifth := run(9, false)
	chain(fifth, fourth.Name, fourth.Name)
	sixth := run(10, false)
	chain(sixth, "")
	if strings.Join(sixth.Pruned, ",") != strings.Join([]string{fourth.Name, fifth.Name}, ",") {
		t.Fatalf("pruned %v", sixth.Pruned)
	}
	parts(false, fourth.Name, fifth.Name)

	// Another directory given with --to has its own retention and takes
	// complete copies.
	other := filepath.Join(t.TempDir(), "offsite")
	off, err := Backup(context.Background(), p, sys, BackupOptions{To: other, Keep: 1, ClickHouse: true, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if off.Base != "" {
		t.Errorf("a --to backup was an increment on %s", off.Base)
	}
	if st, err := os.Stat(other); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o700) {
		t.Fatalf("--to directory: %v %v", st, err)
	}
	if n := len(listArchives(p.Backups(), BackupPrefix, false)); n != 1 {
		t.Fatalf("--to pruned the default directory: %d left", n)
	}
}

// TestBackupIncrements: an increment holds only what changed, restores
// through its chain, and is refused with a clear message when a backup it
// rests on is missing or damaged; doctor warns about a missing link.
func TestBackupIncrements(t *testing.T) {
	_, p := rehearsalInstall(t)
	fake, client := newFakeClickHouse(t, p.ClickHouseBackups(), "e1")
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	base := time.Date(2026, 11, 1, 2, 30, 0, 0, time.UTC)
	run := func(day int) BackupResult {
		t.Helper()
		now := base.Add(time.Duration(day) * 24 * time.Hour)
		res, err := Backup(ctx, p, sys, BackupOptions{ClickHouse: true, Client: client, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	first := run(0)
	fake.tables["logline.events"] = append(fake.tables["logline.events"], "e2")
	second := run(1)
	fake.tables["logline.events"] = append(fake.tables["logline.events"], "e3")
	third := run(2)
	if third.Base != second.Name || len(third.Chain) != 2 {
		t.Fatalf("third: base %q chain %v", third.Base, third.Chain)
	}
	rows, _ := os.ReadFile(filepath.Join(p.ClickHouseBackups(), third.Name, "data", "logline", "events", "rows.json"))
	if string(rows) != `["e3"]` {
		t.Fatalf("the increment holds %s, not only what changed", rows)
	}

	// The restore follows the chain.
	fake.tables["logline.events"] = []string{"live"}
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: third.Name, ClickHouse: true, Client: client, Actor: "test"}); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := strings.Join(fake.tables["logline.events"], ","); got != "e1,e2,e3" {
		t.Fatalf("restored %s", got)
	}

	// A missing link: refused before anything changes, and doctor warns.
	doctor := func() health.Check {
		c := &checker{p: p, sys: sys}
		c.backupArchive()
		for _, x := range c.r {
			if x.Name == "backup archive" {
				return x
			}
		}
		t.Fatalf("no archive check in %+v", c.r)
		return health.Check{}
	}
	if ck := doctor(); ck.Status != health.OK || !strings.Contains(ck.Message, "the 2 backups it rests on are present") {
		t.Errorf("doctor: %+v", ck)
	}
	fake.tables["logline.events"] = []string{"live"}
	firstPart := filepath.Join(p.ClickHouseBackups(), first.Name)
	os.Rename(firstPart, firstPart+".away")
	_, err := Restore(ctx, p, sys, RestoreOptions{Source: third.Name, ClickHouse: true, Client: client, Actor: "test"})
	if err == nil || !strings.Contains(err.Error(), "rests on "+first.Name) || !strings.Contains(err.Error(), "--from-remote") {
		t.Fatalf("missing link: %v", err)
	}
	if fake.tables["logline.events"][0] != "live" {
		t.Fatal("a refused restore changed the table")
	}
	if ck := doctor(); ck.Status != health.Warn || !strings.Contains(ck.Message, "rests on "+first.Name) {
		t.Errorf("doctor with a missing link: %+v", ck)
	}
	// The next nightly backup notices and takes a complete copy.
	if fourth := run(3); fourth.Base != "" {
		t.Errorf("built on a chain with a missing link: %s", fourth.Base)
	}
	os.Rename(firstPart+".away", firstPart)

	// A damaged link's part is caught against its own archive's manifest.
	secondRows := filepath.Join(p.ClickHouseBackups(), second.Name, "data", "logline", "events", "rows.json")
	os.WriteFile(secondRows, []byte(`["e2","extra"]`), 0o640)
	_, err = Restore(ctx, p, sys, RestoreOptions{Source: third.Name, ClickHouse: true, Client: client, Actor: "test"})
	if err == nil || !strings.Contains(err.Error(), "which "+third.Name+" rests on") {
		t.Fatalf("damaged link: %v", err)
	}
	os.WriteFile(secondRows, []byte(`["e2"]`), 0o640)
	// A link's archive is needed to check its part.
	os.Rename(second.Archive, second.Archive+".away")
	_, err = Restore(ctx, p, sys, RestoreOptions{Source: third.Name, ClickHouse: true, Client: client, Actor: "test"})
	if err == nil || !strings.Contains(err.Error(), "whose archive") {
		t.Fatalf("link without its archive: %v", err)
	}
	os.Rename(second.Archive+".away", second.Archive)
	fake.tables["logline.events"] = []string{"live"}
	for _, n := range listArchives(p.Backups(), PreRestorePrefix, false) {
		os.Remove(filepath.Join(p.Backups(), n+".tar.gz")) // the earlier restore's, named to the second
	}
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: third.Name, ClickHouse: true, Client: client, Actor: "test"}); err != nil {
		t.Fatalf("restore after the repairs: %v", err)
	}
	if got := strings.Join(fake.tables["logline.events"], ","); got != "e1,e2,e3" {
		t.Fatalf("restored %s", got)
	}
}

func TestBackupCheck(t *testing.T) {
	_, p := rehearsalInstall(t)
	now := time.Now().UTC()
	check := func() health.Check {
		c := &checker{p: p, sys: &Sys{Log: &Log{}, Rehearsal: true}}
		c.backup(now)
		for _, x := range c.r {
			if x.Name == "backup" {
				return x
			}
		}
		t.Fatalf("no backup check in %+v", c.r)
		return health.Check{}
	}
	// Fresh install, nothing yet: fine for a day and a half.
	if c := check(); c.Status != health.OK || !strings.Contains(c.Message, "no backup yet") {
		t.Fatalf("fresh: %+v", c)
	}
	// A files-only run by hand on a new host, before the nightly timer's
	// first backup with the events table: not a warning yet (#456).
	sys0 := &Sys{Log: &Log{}, Rehearsal: true}
	writeBackupStatus(p, sys0, BackupStatus{Time: now.Add(-40 * time.Minute), OK: true, Name: "logline-hand", ClickHouse: false})
	if c := check(); c.Status != health.OK || !strings.Contains(c.Message, "nightly timer takes the first backup with the events table") {
		t.Fatalf("fresh, files only: %+v", c)
	}
	os.Remove(p.BackupStatus())
	old := now.Add(-72 * time.Hour)
	os.Chtimes(p.CACert(), old, old)
	if c := check(); c.Status != health.Warn || !strings.Contains(c.Message, "no backup") {
		t.Fatalf("old install, no backup: %+v", c)
	}
	sys := &Sys{Log: &Log{}, Rehearsal: true}
	writeBackupStatus(p, sys, BackupStatus{Time: now.Add(-2 * time.Hour), OK: true, Name: "logline-x", Size: 2048, ClickHouse: true})
	if c := check(); c.Status != health.OK || !strings.Contains(c.Message, "logline-x") {
		t.Fatalf("fresh backup: %+v", c)
	}
	writeBackupStatus(p, sys, BackupStatus{Time: now.Add(-50 * time.Hour), OK: true, Name: "logline-x"})
	if c := check(); c.Status != health.Warn || !strings.Contains(c.Message, "2 days old") {
		t.Fatalf("stale: %+v", c)
	}
	writeBackupStatus(p, sys, BackupStatus{Time: now.Add(-time.Hour), OK: false, Error: "ClickHouse: disk full"})
	if c := check(); c.Status != health.Warn || !strings.Contains(c.Message, "disk full") {
		t.Fatalf("failed: %+v", c)
	}
	// A files-only run after a recent full one is fine; the full one is named.
	os.Remove(p.BackupStatus())
	writeBackupStatus(p, sys, BackupStatus{Time: now.Add(-3 * time.Hour), OK: true, Name: "logline-full", ClickHouse: true})
	writeBackupStatus(p, sys, BackupStatus{Time: now.Add(-time.Hour), OK: true, Name: "logline-files", ClickHouse: false})
	if c := check(); c.Status != health.OK || !strings.Contains(c.Message, "logline-full") {
		t.Fatalf("files only after a full one: %+v", c)
	}
	// Files only, and no full backup for days: warn.
	os.Remove(p.BackupStatus())
	writeBackupStatus(p, sys, BackupStatus{Time: now.Add(-72 * time.Hour), OK: true, Name: "logline-full", ClickHouse: true})
	writeBackupStatus(p, sys, BackupStatus{Time: now.Add(-time.Hour), OK: true, Name: "logline-files", ClickHouse: false})
	if c := check(); c.Status != health.Warn || !strings.Contains(c.Message, "files only") {
		t.Fatalf("files only, stale full: %+v", c)
	}
}

// fixSums rewrites the archive's manifest so the ClickHouse part as it is
// now on disk verifies: a stand-in for a part ClickHouse itself cannot
// restore.
func fixSums(t *testing.T, p Paths, archive, partDir string) {
	t.Helper()
	m, err := verifyArchive(archive)
	if err != nil {
		t.Fatal(err)
	}
	files, err := backup.HashTree(partDir)
	if err != nil {
		t.Fatal(err)
	}
	m.ClickHouse.Files = files
	m.Files = nil
	if err := writeArchive(archive, m, p.trees()); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
}

func TestOpenArchiveRefusesWritableByOthers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to own the file")
	}
	path := filepath.Join(t.TempDir(), "logline-20260101T000000Z.tar.gz")
	os.WriteFile(path, []byte("x"), 0o600)
	os.Chmod(path, 0o666)
	if _, err := openArchive(path, false); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("world-writable archive: %v", err)
	}
	os.Chmod(path, 0o600)
	f, err := openArchive(path, false)
	if err != nil {
		t.Fatalf("root 0600 archive: %v", err)
	}
	f.Close()
}

// TestRestoreKeepsLiveAuditLog: the audit log is a record; a restore does
// not roll it back, and appends its own line.
func TestRestoreKeepsLiveAuditLog(t *testing.T) {
	_, p := rehearsalInstall(t)
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	ctx := context.Background()
	res, err := Backup(ctx, p, sys, BackupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	auditRoot(p, sys, auth.AuditEvent{Event: "marker.after.backup", OK: true})
	if _, err := Restore(ctx, p, sys, RestoreOptions{Source: res.Name}); err != nil {
		t.Fatal(err)
	}
	audit, _ := os.ReadFile(p.AuditFile())
	for _, want := range []string{`"event":"backup.run"`, "marker.after.backup", `"event":"backup.restore"`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit log lacks %s after restore:\n%s", want, audit)
		}
	}
}

func TestAuditRootDoesNotFollowSymlinks(t *testing.T) {
	_, p := rehearsalInstall(t)
	sys := &Sys{Log: &Log{Out: testWriter{t}}, Rehearsal: true}
	target := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(target, []byte("untouched\n"), 0o600)
	os.Remove(p.AuditFile())
	if err := os.Symlink(target, p.AuditFile()); err != nil {
		t.Skip("no symlinks here")
	}
	auditRoot(p, sys, auth.AuditEvent{Event: "x", OK: true})
	if data, _ := os.ReadFile(target); string(data) != "untouched\n" {
		t.Fatalf("auditRoot wrote through a symlinked audit file: %q", data)
	}
	// The directory swapped for a symlink.
	os.Remove(p.AuditFile())
	elsewhere := t.TempDir()
	os.RemoveAll(p.AuditDir())
	os.Symlink(elsewhere, p.AuditDir())
	auditRoot(p, sys, auth.AuditEvent{Event: "x", OK: true})
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatal("auditRoot wrote through a symlinked audit directory")
	}
}
