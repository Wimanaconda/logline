// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/schema"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// checker accumulates one report. The same checks serve `logline doctor`
// (run as root on the host) and the Health page (run inside the engine
// with its own ClickHouse client); each caller composes the list it can
// answer from where it runs.
type checker struct {
	p       Paths
	sys     *Sys
	client  *ch.Client
	db      string
	r       health.Report
	acmeDir string // LOGLINE_ACME_DIR when ACME is on
	// self and leader are set on a cluster node with more than one data
	// node: this node and the node that takes the nightly backup of its
	// events (the leader, or on a cluster of shards the node that backs
	// up this node's shard, then shard), so the backup check on the
	// others points at it.
	self, leader string
	shard        int
	// open makes a client for another data node's ClickHouse: the
	// engine's own replica clients on the Health page, nil for root's
	// (DataNodeClient, from the root-only install.json) in the shell.
	open NodeOpener
}

// Doctor checks a running install from the shell: everything, including
// the engine itself over TLS.
func Doctor(ctx context.Context, p Paths, sys *Sys) health.Report {
	c := &checker{p: p, sys: sys, db: "logline"}
	if !c.install() {
		return c.r
	}
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		c.r.Add("config", health.Fail, "cannot read "+p.Host(p.EngineEnv())+": "+err.Error(), "run as root, or re-run logline install")
		return c.r
	}
	c.units(ctx)
	c.helper(ctx, p)
	c.helperLog(time.Now())
	if dsn := env["LOGLINE_CH_DSN"]; dsn != "" {
		if client, err := ch.Open(dsn, c.db); err != nil {
			c.r.Add("clickhouse", health.Fail, err.Error(), "")
		} else {
			c.client = client
			c.clickhouse(ctx)
			c.clickhouseErrors(ctx)
			c.storage(ctx)
		}
	}
	c.cluster(ctx)
	c.stateStore(ctx, env)
	c.searchLimits(ctx, func(k string) string { return env[k] })
	c.engineEnv()
	c.vector(ctx, env["LOGLINE_VECTOR_API"])
	c.selflog(ctx)
	c.acmeDir = env["LOGLINE_ACME_DIR"]
	c.inputs(ctx, loadInputs(p, p.EngineData()))
	if addr := env["LOGLINE_ADDR"]; addr != "" {
		if status, err := engineHealth(ctx, p, addr); err != nil {
			c.r.Add("engine", health.Fail, err.Error(), "journalctl -u "+EngineUnit+" -n 50")
		} else if status == "ok" {
			c.r.Add("engine", health.OK, "answers on "+addr+" over TLS", "")
		} else {
			c.r.Add("engine", health.Warn, "answers but reports "+status, "the engine cannot reach ClickHouse; see the clickhouse check")
		}
	}
	c.cert(c.acmeDir)
	c.backup(time.Now())
	c.backupTarget()
	c.backupAccess(ctx, time.Now())
	c.backupTimer(ctx)
	c.backupArchive()
	c.configGit(p.EngineData(), time.Now())
	c.retention(ctx, p.EngineData(), time.Now())
	c.scheduled(p.EngineData(), time.Now())
	if st, err := doctorState(ctx, p, c.client); err == nil {
		c.vulns(st, time.Now().UTC())
		c.firewallFromHost(st, nil, env, time.Now())
		_ = st.Close() // best effort: doctor exits next
	} else {
		c.firewallFromHost(nil, err, env, time.Now())
	}
	c.disk(p.Data())
	c.memory()
	c.resourceGuard(ctx, time.Now())
	c.tuned()
	c.clock(ctx)
	c.masterKey()
	c.perms()
	return c.r
}

// masterKey checks that the key stored secrets are encrypted with is
// there and that engine.env uses it.
func (c *checker) masterKey() {
	if !exists(c.p.MasterKey()) {
		c.r.Add("master key", health.Warn, c.p.Host(c.p.MasterKey())+" is missing; stored secrets are in the clear", "sudo logline install (a re-run) generates it and encrypts the stored secrets")
		return
	}
	raw, err := os.ReadFile(c.p.EngineEnv())
	if err != nil {
		return // the config check said so
	}
	for _, name := range []string{"LOGLINE_CH_PASSWORD=", "LOGLINE_CH_SEARCH_PASSWORD="} {
		if strings.Contains(string(raw), "\n"+name) && !strings.Contains(string(raw), "\n"+name+secrets.Prefix) {
			c.r.Add("master key", health.Warn, "present, but "+c.p.Host(c.p.EngineEnv())+" holds a ClickHouse password in the clear", "sudo logline install (a re-run) rewrites engine.env with the passwords encrypted")
			return
		}
	}
	c.r.Add("master key", health.OK, "present; the ClickHouse passwords in engine.env are encrypted with it", "")
}

// Checks is the Health page's list: run inside the engine, with its
// ClickHouse client, on an installed host or in development. open reaches
// the other data nodes' ClickHouse with the engine's own clients; nil uses
// root's, which the engine account cannot (#356).
func Checks(ctx context.Context, p Paths, sys *Sys, client *ch.Client, db, dataDir string, inputs []ingest.Input, open NodeOpener) health.Report {
	c := &checker{p: p, sys: sys, client: client, db: db, open: open}
	if p.Installed() {
		if !c.install() {
			return c.r
		}
		c.units(ctx)
		c.helper(ctx, p)
		c.helperLog(time.Now())
		c.clickhouse(ctx)
		c.clickhouseErrors(ctx)
		c.storage(ctx)
		c.cluster(ctx)
		c.stateStore(ctx, map[string]string{StoreEnv: os.Getenv(StoreEnv)})
		c.searchLimits(ctx, os.Getenv)
		c.vector(ctx, os.Getenv("LOGLINE_VECTOR_API"))
		c.selflog(ctx)
		c.inputs(ctx, inputs)
		c.reservedIndexes(ctx)
		c.cert(c.acmeDir)
		c.backup(time.Now())
		c.backupTarget()
		c.backupAccess(ctx, time.Now())
		c.backupTimer(ctx)
		c.configGit(dataDir, time.Now())
		c.retention(ctx, dataDir, time.Now())
		c.scheduled(dataDir, time.Now())
		c.disk(p.Data())
		c.memory()
		c.tuned()
		c.clock(ctx)
		c.egress(time.Now())
		return c.r
	}
	c.r.Add("install", health.Skip, "not an installed host; service checks are off", "")
	c.clickhouse(ctx)
	c.clickhouseErrors(ctx)
	c.storage(ctx)
	c.searchLimits(ctx, os.Getenv)
	c.inputs(ctx, inputs)
	c.reservedIndexes(ctx)
	c.configGit(dataDir, time.Now())
	c.retention(ctx, dataDir, time.Now())
	c.scheduled(dataDir, time.Now())
	c.disk(dataDir)
	c.memory()
	c.tuned()
	c.egress(time.Now())
	return c.r
}

func (c *checker) install() bool {
	if !c.p.Installed() {
		c.r.Add("install", health.Fail, "no install found at "+c.p.Host(c.p.State()), "logline install")
		return false
	}
	var st State
	if err := readJSON(c.p.State(), &st); err != nil {
		if os.IsPermission(err) {
			// The engine cannot read the root-only state; versions.json says enough.
			var have map[string]string
			_ = readJSON(c.p.Versions(), &have) // best effort: without versions.json the versions show empty
			c.r.Add("install", health.OK, fmt.Sprintf("ClickHouse %s, Vector %s", have["clickhouse"], have["vector"]), "")
			return true
		}
		c.r.Add("install", health.Fail, "cannot read "+c.p.Host(c.p.State())+": "+err.Error(), "")
		return false
	}
	c.r.Add("install", health.OK, fmt.Sprintf("engine %s, ClickHouse %s, Vector %s, installed %s", st.EngineVersion, st.ClickHouseVersion, st.VectorVersion, st.InstalledAt.Format("2006-01-02")), "")
	if st.ClickHouseVersion != ClickHouseVersion || st.VectorVersion != VectorVersion {
		c.r.Add("versions", health.Warn, fmt.Sprintf("this binary pins ClickHouse %s and Vector %s; installed %s and %s", ClickHouseVersion, VectorVersion, st.ClickHouseVersion, st.VectorVersion), "logline install (re-run) updates the components")
	}
	return true
}

func (c *checker) units(ctx context.Context) {
	for _, u := range Units {
		if c.sys.Rehearsal {
			c.r.Add(u, health.Skip, "rehearsal", "")
			continue
		}
		st := UnitStatus(ctx, c.sys, u)
		switch {
		case st.Load != "loaded":
			c.r.Add(u, health.Fail, "unit not loaded", "logline install")
		case st.State == "active":
			msg := "active since " + st.Since.Format("2006-01-02 15:04 MST")
			if st.Restarts > 0 {
				msg += fmt.Sprintf(", restarted %d times by systemd", st.Restarts)
			}
			c.r.Add(u, health.OK, msg, "")
		default:
			c.r.Add(u, health.Fail, st.State+" ("+st.Sub+")", "journalctl -u "+u+" -n 50; logline service restart "+shortUnit(u))
		}
	}
}

func (c *checker) helper(ctx context.Context, p Paths) {
	if c.sys.Rehearsal {
		return
	}
	hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := (HelperClient{SocketPath: p.HelperSocket()}).Ping(hctx); errors.Is(err, ErrHelperRefused) {
		// Doctor run by someone who is neither root nor the engine: the
		// helper is up, and refusing them is what it should do.
		c.r.Add("helper", health.OK, "service control answers on "+p.Host(p.HelperSocket())+" (to the engine and root; this check ran as neither)", "")
	} else if err != nil {
		c.r.Add("helper", health.Warn, "service control is unavailable: "+err.Error(), "systemctl restart "+HelperUnit)
	} else {
		c.r.Add("helper", health.OK, "service control answers on "+p.Host(p.HelperSocket()), "")
	}
}

func (c *checker) clickhouse(ctx context.Context) {
	if c.client == nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	v, err := c.client.Ping(cctx)
	cancel()
	if err != nil {
		c.r.Add("clickhouse", health.Fail, "not answering: "+err.Error(), "journalctl -u "+ClickHouseUnit+" -n 50; "+c.p.Host(c.p.ClickHouseLogs())+"/clickhouse-server.err.log")
		return
	}
	c.r.Add("clickhouse", health.OK, "version "+v+" answers", "")
	cctx, cancel = context.WithTimeout(ctx, 10*time.Second)
	res, err := c.client.Query(cctx, fmt.Sprintf("SELECT count() AS parts, sum(rows) AS rows, formatReadableSize(sum(bytes_on_disk)) AS size FROM system.parts WHERE active AND database = '%s' AND table = 'events'", c.db))
	cancel()
	switch {
	case IngestNode(c.p):
		c.r.Add("events table", health.OK, "this node holds no events: its events table is Distributed over the shards (the cluster shard lines)", "")
	case err != nil:
		c.r.Add("events table", health.Fail, err.Error(), "logline install (re-run) recreates the schema")
	case len(res.Rows) == 0 || len(res.Rows[0]) < 3 || toInt(res.Rows[0][0]) == 0:
		c.r.Add("events table", health.Warn, "no parts yet (nothing ingested)", "")
	default:
		parts := toInt(res.Rows[0][0])
		status, fix := health.OK, ""
		if parts > 1000 {
			status, fix = health.Warn, "too many parts; merges are behind or inserts are too small (Vector batches at 1s)"
		}
		c.r.Add("events table", status, fmt.Sprintf("%v active parts, %v rows, %v on disk", res.Rows[0][0], res.Rows[0][1], res.Rows[0][2]), fix)
	}
	c.schema(ctx)
	cctx, cancel = context.WithTimeout(ctx, 10*time.Second)
	res, err = c.client.Query(cctx, "SELECT value FROM system.settings WHERE name = 'readonly'")
	cancel()
	if err == nil && len(res.Rows) > 0 && fmt.Sprint(res.Rows[0][0]) != "0" {
		c.r.Add("clickhouse writable", health.Fail, "the database user is read-only", "check "+c.p.Host(c.p.ClickHouseUsers()))
	}
	cctx, cancel = context.WithTimeout(ctx, 10*time.Second)
	res, err = c.client.Query(cctx, fmt.Sprintf("SELECT formatReadableSize(total_bytes) FROM system.tables WHERE database = '%s' AND name = '%s'", c.db, PreRestoreTable))
	cancel()
	if err == nil && len(res.Rows) > 0 {
		c.r.Add("restore leftover", health.Warn, fmt.Sprintf("the events table a restore replaced is kept as %s.%s (%v)", c.db, PreRestoreTable, res.Rows[0][0]),
			"once the restore is confirmed: sudo logline restore --drop-replaced")
	}
}

// schema says whether the events table carries this version's skip
// indexes and codecs (schema.Plan has nothing to apply), and whether a
// change to them is still running or failed (system.mutations).
func (c *checker) schema(ctx context.Context) {
	if IngestNode(c.p) {
		c.r.Add("events schema", health.OK, "this node's events table is Distributed over the shards, whose tables carry the skip indexes and codecs", "")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	plan, err := schema.Plan(cctx, c.client, c.db)
	if err != nil {
		c.r.Add("events schema", health.Warn, err.Error(), "")
		return
	}
	running, failure, err := schema.Pending(cctx, c.client, c.db)
	switch {
	case err != nil:
		c.r.Add("events schema", health.Warn, err.Error(), "")
	case failure != "":
		c.r.Add("events schema", health.Fail, "a change to the events table failed: "+failure,
			"SELECT * FROM system.mutations WHERE table = 'events' AND is_done = 0 shows it; KILL MUTATION drops it, and sudo logline install (a re-run) applies it again")
	case len(plan) > 0:
		c.r.Add("events schema", health.Warn, fmt.Sprintf("the events table is behind this version by %d statement%s (its skip indexes or codecs)", len(plan), plural(len(plan))),
			"sudo logline install (a re-run) or logline upgrade applies them")
	case len(running) > 0:
		// The line names what each mutation is from its command text
		// (#268): a skip index being built, the retention TTL being
		// re-applied, a column being changed, events being deleted, ...
		fix := "system.mutations shows the progress"
		if desc := schema.Describe(running); strings.Contains(desc, "skip index") && strings.Contains(desc, "built") {
			fix = "searches use the index once it is built; " + fix
		}
		c.r.Add("events schema", health.Warn, fmt.Sprintf("%d change%s to the events table still running (%s)", len(running), plural(len(running)), schema.Describe(running)), fix)
	default:
		c.r.Add("events schema", health.OK, "this version's skip indexes and codecs are in place", "")
	}
}

// writeErrorNames are the system.errors counters that mean ingest or
// storage is in trouble rather than a search: inserts refused, merges
// failing, writes failing, the disk full or read-only. Search limits
// (TIMEOUT_EXCEEDED, MEMORY_LIMIT_EXCEEDED) are not among them.
var writeErrorNames = []string{"INSERT", "MERGE", "CANNOT_WRITE", "CANNOT_FSYNC", "CANNOT_OPEN_FILE", "TOO_MANY_PARTS", "NOT_ENOUGH_SPACE",
	"TABLE_IS_READ_ONLY", "READONLY", "CORRUPTED_DATA", "CHECKSUM_DOESNT_MATCH", "CANNOT_ALLOCATE_MEMORY"}

// clickhouseErrors warns when ClickHouse counted an insert, merge or
// write failure in the last hour. The same counters are events in
// index=_metrics (source=clickhouse_errors) as they grow.
func (c *checker) clickhouseErrors(ctx context.Context) {
	if c.client == nil {
		return
	}
	like := make([]string, len(writeErrorNames))
	for i, n := range writeErrorNames {
		like[i] = "name LIKE '%" + n + "%'"
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := c.client.Query(cctx, "SELECT name, value, last_error_time, last_error_message FROM system.errors"+
		" WHERE remote = 0 AND value > 0 AND last_error_time > now() - INTERVAL 1 HOUR AND ("+strings.Join(like, " OR ")+") ORDER BY last_error_time DESC")
	if err != nil {
		c.r.Add("clickhouse errors", health.Warn, "cannot read system.errors: "+err.Error(), "")
		return
	}
	if len(res.Rows) == 0 {
		c.r.Add("clickhouse errors", health.OK, "no insert, merge or write failures in the last hour", "")
		return
	}
	var parts []string
	for i, r := range res.Rows {
		if i == 3 {
			parts = append(parts, fmt.Sprintf("%d more", len(res.Rows)-3))
			break
		}
		at := fmt.Sprint(cell(r, 2))
		if t, ok := cell(r, 2).(time.Time); ok {
			at = t.UTC().Format("15:04:05")
		}
		msg := strings.TrimSpace(fmt.Sprint(cell(r, 3)))
		if len(msg) > 120 {
			msg = msg[:120] + "..."
		}
		parts = append(parts, fmt.Sprintf("%s x%v (last %s: %s)", cell(r, 0), cell(r, 1), at, msg))
	}
	c.r.Add("clickhouse errors", health.Warn, "failures in the last hour: "+strings.Join(parts, "; "),
		"index=_metrics source=clickhouse_errors | table _time, name, delta, last_error_message; and index=_internal sourcetype=\"clickhouse:server\" level=Error")
}

func (c *checker) vector(ctx context.Context, api string) {
	if api == "" || c.sys.Rehearsal {
		return
	}
	if err := vectorHealth(ctx, api); err != nil {
		c.r.Add("vector", health.Fail, err.Error(), "journalctl -u "+VectorUnit+" -n 50")
	} else {
		c.r.Add("vector", health.OK, "healthy, config "+c.p.Host(c.p.VectorConfig())+"/vector.yaml", "")
	}
}

// cert checks the certificate the engine serves: the local CA's, or
// with ACME on the exported one (acmeDir is LOGLINE_ACME_DIR, "" without
// ACME), whose issuer the message names.
func (c *checker) cert(acmeDir string) {
	path, fix, via := c.p.ServerCert(), "logline install (re-run) reissues it", ""
	if acmeDir != "" {
		path, fix, via = filepath.Join(acmeDir, "current.crt"), "journalctl -u "+EngineUnit+" | grep ACME says what the CA answered", " (ACME)"
	}
	names, _, notAfter, err := certInfoInside(c.p.EngineData(), path)
	if err != nil {
		c.r.Add("certificate", health.Fail, err.Error(), fix)
		return
	}
	left := time.Until(notAfter)
	msg := fmt.Sprintf("for %s, expires %s%s", strings.Join(names, ", "), notAfter.Format("2006-01-02"), via)
	switch {
	case left < 0:
		c.r.Add("certificate", health.Fail, "expired "+notAfter.Format("2006-01-02")+via, fix)
	case left < 30*24*time.Hour:
		c.r.Add("certificate", health.Warn, msg, fix)
	default:
		c.r.Add("certificate", health.OK, msg, "")
	}
}

func (c *checker) disk(path string) {
	free, total, err := DiskFree(nearestExisting(path))
	if err != nil || total == 0 {
		return
	}
	pct := free * 100 / total
	msg := fmt.Sprintf("%s free of %s (%d%%) under %s", Human(free), Human(total), pct, c.p.Host(path))
	switch {
	case pct < 5 || free < 2*gib:
		c.r.Add("disk", health.Fail, msg, "free space now: ClickHouse stops inserting when the disk is full")
	case pct < 15:
		c.r.Add("disk", health.Warn, msg, "add a disk or shorten index retention")
	default:
		c.r.Add("disk", health.OK, msg, "")
	}
}

func (c *checker) memory() {
	total, avail := memTotal(), memAvailable()
	if total == 0 {
		return
	}
	pct := avail * 100 / total
	msg := fmt.Sprintf("%s available of %s (%d%%)", Human(avail), Human(total), pct)
	switch {
	case pct < 5:
		c.r.Add("memory", health.Fail, msg, "the host is out of memory; ClickHouse will be killed first")
	case pct < 15:
		c.r.Add("memory", health.Warn, msg, "")
	default:
		c.r.Add("memory", health.OK, msg, "")
	}
}

// tuned warns when the host's RAM moved since the limits were sized
// from it, at install or by logline tune (D135-1).
func (c *checker) tuned() {
	var st State
	if err := readJSON(c.p.State(), &st); err != nil || st.Profile.RAM == 0 {
		return
	}
	total := memTotal()
	if total == 0 {
		return
	}
	was := st.Profile.RAM
	diff := total - was
	if diff < 0 {
		diff = -diff
	}
	msg := fmt.Sprintf("sized for %s of RAM, profile %s", Human(was), st.Profile.Name)
	if st.ForcedProfile != "" {
		msg += " (forced)"
	}
	if diff*10 > was {
		c.r.Add("tune", health.Warn, fmt.Sprintf("the host has %s of RAM now, the limits are %s", Human(total), msg), "sudo logline tune")
		return
	}
	c.r.Add("tune", health.OK, msg, "")
}

func (c *checker) clock(ctx context.Context) {
	out, err := c.sys.Quiet(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
	if err != nil {
		return // no timedatectl (a container, or no systemd): nothing to report
	}
	if out == "yes" {
		c.r.Add("time", health.OK, "clock is synchronized", "")
	} else {
		c.r.Add("time", health.Warn, "clock is not synchronized", "timedatectl set-ntp true")
	}
}

func (c *checker) perms() {
	for _, f := range []struct{ path, want string }{
		{c.p.EngineEnv(), "0640"}, {c.p.ServerKey(), "0640"}, {c.p.CAKey(), "0600"}, {c.p.State(), "0600"}, {c.p.MasterKey(), "0440"},
	} {
		if st, err := os.Stat(f.path); err == nil {
			mode := fmt.Sprintf("%04o", st.Mode().Perm())
			if mode != f.want && !c.sys.Rehearsal {
				c.r.Add("permissions", health.Warn, c.p.Host(f.path)+" is "+mode+", expected "+f.want, "chmod "+f.want+" "+c.p.Host(f.path))
			}
		}
	}
}

// UnitInfo is what systemd says about one unit; readable without privileges.
type UnitInfo struct {
	Unit     string    `json:"unit"`
	Load     string    `json:"load"`
	State    string    `json:"state"` // active, inactive, failed, activating
	Sub      string    `json:"sub"`   // running, dead, auto-restart
	Since    time.Time `json:"since"`
	PID      int       `json:"pid"`
	Restarts int       `json:"restarts"`
	Memory   int64     `json:"memory"` // cgroup bytes, 0 unknown
}

// UnitStatus queries systemctl show for a unit.
func UnitStatus(ctx context.Context, sys *Sys, unit string) UnitInfo {
	info := UnitInfo{Unit: unit}
	out, err := sys.Quiet(ctx, "systemctl", "show", "-p", "LoadState,ActiveState,SubState,ActiveEnterTimestamp,MainPID,NRestarts,MemoryCurrent", unit)
	if err != nil {
		return info
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "LoadState":
			info.Load = v
		case "ActiveState":
			info.State = v
		case "SubState":
			info.Sub = v
		case "ActiveEnterTimestamp":
			if t, err := time.Parse("Mon 2006-01-02 15:04:05 MST", v); err == nil {
				info.Since = t
			}
		case "MainPID":
			fmt.Sscan(v, &info.PID)
		case "NRestarts":
			fmt.Sscan(v, &info.Restarts)
		case "MemoryCurrent":
			if v != "[not set]" {
				fmt.Sscan(v, &info.Memory)
			}
		}
	}
	return info
}

func shortUnit(u string) string {
	for short, unit := range ServiceUnits {
		if unit == u {
			return short
		}
	}
	return u
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int64:
		return x
	case int:
		return int64(x)
	case float64:
		return int64(x)
	case string:
		var n int64
		fmt.Sscan(x, &n)
		return n
	}
	return 0
}

// vectorHealth asks Vector's API whether it is healthy.
func vectorHealth(ctx context.Context, api string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+api+"/health", nil) // #nosec G704 -- Vector's API address from engine.env, on loopback
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second, Transport: egress.Direct()}).Do(req) // #nosec G704 -- Vector's API address from engine.env, on loopback
	if err != nil {
		return fmt.Errorf("API not answering on %s: %w", api, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 200)) // best effort: whatever of the answer arrived
	if resp.StatusCode != 200 || !strings.Contains(string(body), "true") {
		return fmt.Errorf("health %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// engineHealth calls /healthz over TLS, trusting the local CA.
func engineHealth(ctx context.Context, p Paths, addr string) (string, error) {
	caPEM, err := os.ReadFile(p.CACert())
	if err != nil {
		return "", err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	names, _, _, err := CertInfo(p.ServerCert())
	if err != nil {
		return "", err
	}
	serverName := "localhost"
	if len(names) > 0 {
		serverName = names[0]
	}
	// This host's own engine: never proxied (D-PX-8), with its own CA.
	tr := egress.Direct().Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12}
	hc := &http.Client{Timeout: 4 * time.Second, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(host, port)+"/healthz", nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 100)) // best effort: whatever of the answer arrived
	return strings.TrimSpace(string(body)), nil
}
