// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/release"
)

// The witness's upgrade from the Cluster page (#330, D330-1 to D330-5).
// The witness runs no engine, no helper and no client of the state
// store, so the request goes through its Keeper, the one thing every
// node shares with it:
//
//   - The page's engine asks its own helper for `logline cluster
//     witness-upgrade` (the relay, root on that node), which writes
//     /logline/witness/<name>/request in Keeper.
//   - The witness's minute timer (`cluster witness-sync`) takes it and
//     starts `logline cluster witness-run` in a transient unit of its
//     own, which writes /logline/witness/<name>/status as it goes.
//   - A check that needs the release asks for it in the status; the
//     relay puts the release it staged (the manifest and the binary)
//     into a table of its own ClickHouse and a one-time account that
//     only the witness's address may use, read-only, on that table
//     alone, and names them in /logline/witness/<name>/transfer. The
//     witness reads them over HTTPS with the cluster's CA, verifies the
//     manifest's signature and the binary's sum as every node does, and
//     stages it; the relay drops the account and the table.
//   - The relay prints what the witness prints, so the page's job shows
//     it, and ends with the witness's end.

// WitnessKeeperPath is where a witness's request, status and transfer
// live in Keeper.
func WitnessKeeperPath(node, leaf string) string { return "/logline/witness/" + node + "/" + leaf }

// The steps a witness can be asked for, as for any node.
const (
	WitnessCheck         = "check"
	WitnessUpgrade       = "upgrade"
	WitnessRollbackCheck = "rollback-check"
	WitnessRollback      = "rollback"
)

// WitnessRequest is what the relay asks of a witness.
type WitnessRequest struct {
	ID            string    `json:"id"`
	Node          string    `json:"node"`
	Step          string    `json:"step"`
	Version       string    `json:"version,omitempty"`
	Force         bool      `json:"force,omitempty"`
	AcceptLicense bool      `json:"accept_license,omitempty"`
	Actor         string    `json:"actor"`
	From          string    `json:"from"`
	At            time.Time `json:"at"`
}

// WitnessStatus is what the witness says of the request it runs.
type WitnessStatus struct {
	Request string `json:"request"`
	Node    string `json:"node"`
	Step    string `json:"step"`
	Version string `json:"version,omitempty"`
	State   string `json:"state"` // running, done, failed, expired
	// Need is "binary" while the witness waits for the release, with the
	// architecture it needs.
	Need string `json:"need,omitempty"`
	Arch string `json:"arch,omitempty"`
	// Output is the last WitnessOutputMax bytes of what the run printed;
	// Total how many it printed in all, so the relay prints the new part.
	Output  string     `json:"output"`
	Total   int64      `json:"total"`
	Stdout  string     `json:"stdout,omitempty"`
	Error   string     `json:"error,omitempty"`
	Engine  string     `json:"engine,omitempty"` // the logline the witness ran it with
	Started time.Time  `json:"started"`
	Updated time.Time  `json:"updated"`
	Ended   *time.Time `json:"ended,omitempty"`
}

// WitnessTransfer names the release's table and its one-time account.
type WitnessTransfer struct {
	Request  string `json:"request"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Table    string `json:"table"`
	CA       string `json:"ca"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

const (
	// WitnessRequestTTL is how old a request may be when the witness
	// first sees it.
	WitnessRequestTTL = 15 * time.Minute
	// WitnessOutputMax bounds the output a status carries: the status is
	// one keeper-client argument.
	WitnessOutputMax = 24 << 10
	// witnessCheckFor is how long a check that passed lets the upgrade
	// run, as on every node (D305-7).
	witnessCheckFor = time.Hour
	// transferDB is where the release's table goes on the relay node.
	transferDB = "logline_meta"
)

var requestIDRE = regexp.MustCompile(`^[0-9A-Za-z-]{8,64}$`)

// ValidWitnessStep says whether s is a step a witness takes.
func ValidWitnessStep(s string) bool {
	switch s {
	case WitnessCheck, WitnessUpgrade, WitnessRollbackCheck, WitnessRollback:
		return true
	}
	return false
}

// transferNames are the table and the account of one request.
func transferNames(id string) (table, user string) {
	clean := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return '_'
	}, id)
	return "witness_release_" + clean, "logline_witness_" + clean
}

// keeperOps reads and writes the witness's znodes through one Keeper
// host, or the first of several that answers.
type keeperOps struct {
	ctx   context.Context
	hosts []string
	run   func(ctx context.Context, host, query string) (string, error)
}

func (k keeperOps) do(query string) (string, error) {
	var last error
	for _, h := range k.hosts {
		ctx, cancel := context.WithTimeout(k.ctx, keeperWriteTimeout)
		out, err := k.run(ctx, h, query)
		cancel()
		if err == nil || errors.Is(err, errKeeperNoNode) {
			return out, err
		}
		last = err
	}
	if last == nil {
		last = errors.New("no Keeper to ask")
	}
	return "", last
}

func (k keeperOps) get(path string, v any) (bool, error) {
	out, err := k.do("get " + path)
	if errors.Is(err, errKeeperNoNode) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	raw := strings.TrimSpace(out)
	if raw == "" || strings.Contains(raw, "node doesn't exist") {
		return false, nil
	}
	if err := json.Unmarshal([]byte(raw), v); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

func (k keeperOps) set(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var qs []string
	for _, z := range keeperPaths(path) {
		qs = append(qs, "touch "+z)
	}
	for _, q := range append(qs, "set "+path+" "+keeperLiteral(string(data))) {
		out, err := k.do(q)
		if err != nil {
			return fmt.Errorf("keeper-client %s %s: %w", strings.Fields(q)[0], path, err)
		}
		if strings.Contains(strings.ToLower(out), "exception") {
			return fmt.Errorf("keeper-client %s %s: %s", strings.Fields(q)[0], path, strings.TrimSpace(out))
		}
	}
	return nil
}

func (k keeperOps) rm(path string) {
	_, _ = k.do("rm " + path) // best effort: a znode that is gone already is what was wanted
}

// keeperHosts are the Keepers a node asks: its own first, then the
// others of the membership.
func keeperHosts(loc cluster.Local) []string {
	var out []string
	if self := loc.Self(); self != nil && self.KeeperID != 0 {
		out = append(out, "127.0.0.1")
	}
	for _, k := range loc.Keepers() {
		if k.Name != loc.This {
			out = append(out, k.Addr)
		}
	}
	return out
}

// ---- the relay, on the node whose page asked -----------------------------

// WitnessRelayOptions drive `logline cluster witness-upgrade`.
type WitnessRelayOptions struct {
	Witness       string
	Step          string
	Version       string
	Force         bool
	AcceptLicense bool
	Request       string // the page's request id
	Actor         string
	// Client is this node's ClickHouse; nil opens it.
	Client *ch.Client
	// Keeper runs one keeper-client query; nil runs the ClickHouse
	// binary's keeper-client.
	Keeper func(ctx context.Context, host, query string) (string, error)
	// Poll is the pause between two looks; TakeWithin how long the
	// witness has to take the request (its timer runs every minute);
	// RunWithin bounds the whole run. Zero is 2 s, 3 min, 45 min.
	Poll, TakeWithin, RunWithin time.Duration
	Now                         func() time.Time
	// Stdout gets the witness's report (the check's JSON).
	Stdout io.Writer
}

// WitnessRelay asks the witness for a step through Keeper and follows
// it to its end, handing it the release this node staged when it asks
// for it.
func WitnessRelay(ctx context.Context, p Paths, sys *Sys, opt WitnessRelayOptions) error {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Poll <= 0 {
		opt.Poll = 2 * time.Second
	}
	if opt.TakeWithin <= 0 {
		opt.TakeWithin = 3 * time.Minute
	}
	if opt.RunWithin <= 0 {
		opt.RunWithin = 45 * time.Minute
	}
	if opt.Stdout == nil {
		opt.Stdout = io.Discard
	}
	log := sys.Log
	if !ValidWitnessStep(opt.Step) {
		return fmt.Errorf("%q is not a step: check, upgrade, rollback-check or rollback", opt.Step)
	}
	if !requestIDRE.MatchString(opt.Request) {
		return fmt.Errorf("%q is not a request's id", opt.Request)
	}
	if (opt.Step != WitnessRollbackCheck || opt.Version != "") && !release.ValidVersion(opt.Version) {
		return fmt.Errorf("%q is not a release version", opt.Version)
	}
	loc, ok, err := LoadCluster(p)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("this host is not in a cluster")
	}
	self := loc.Self()
	if self == nil || !self.Has(cluster.RoleEngine) {
		return fmt.Errorf("the witness's upgrade is relayed by a data or ingest node; %s is not one", loc.This)
	}
	w := loc.Node(opt.Witness)
	if w == nil || !w.Has(cluster.RoleWitness) || w.Has(cluster.RoleEngine) {
		return fmt.Errorf("%s is not a witness of this cluster", opt.Witness)
	}
	run := opt.Keeper
	if run == nil {
		run = func(ctx context.Context, host, query string) (string, error) {
			return keeperClient(ctx, quietSys(sys), p, host, query)
		}
	}
	k := keeperOps{ctx: ctx, hosts: keeperHosts(loc), run: run}
	client := opt.Client
	r := &relay{ctx: ctx, p: p, sys: sys, opt: opt, w: *w, self: *self, k: k}
	defer r.cleanup()

	log.Step(fmt.Sprintf("[1/4] The request to %s, through Keeper", w.Name))
	req := WitnessRequest{ID: opt.Request, Node: w.Name, Step: opt.Step, Version: opt.Version, Force: opt.Force, AcceptLicense: opt.AcceptLicense, Actor: opt.Actor, From: loc.This, At: opt.Now().UTC()}
	k.rm(WitnessKeeperPath(w.Name, "transfer"))
	if err := k.set(WitnessKeeperPath(w.Name, "request"), req); err != nil {
		return fmt.Errorf("writing the request: %w", err)
	}
	log.Infof("%s of %s asked of %s at %s", req.Step, orDash(req.Version), w.Name, WitnessKeeperPath(w.Name, "request"))

	log.Step(fmt.Sprintf("[2/4] Waiting for %s to take it", w.Name))
	log.Infof("its timer (logline-witness-sync.timer) looks once a minute")
	var st WitnessStatus
	deadline := opt.Now().Add(opt.TakeWithin)
	for {
		found, err := k.get(WitnessKeeperPath(w.Name, "status"), &st)
		if err == nil && found && st.Request == req.ID {
			break
		}
		if opt.Now().After(deadline) {
			return fmt.Errorf("%s did not take the request within %s: its sync timer runs `logline cluster witness-sync` every minute, which takes requests since 1.4.0 (on %s: systemctl list-timers %s; journalctl -u %s). Until it does, upgrade it from its shell: sudo ./logline upgrade --check, then sudo ./logline upgrade", w.Name, opt.TakeWithin, w.Name, WitnessSyncTimer, WitnessSyncUnit)
		}
		if err := r.sleep(); err != nil {
			return err
		}
	}
	log.Infof("%s took it at %s, with logline %s", w.Name, st.Started.UTC().Format("15:04:05 UTC"), orDash(st.Engine))

	log.Step(fmt.Sprintf("[3/4] %s on %s", stepWords(opt.Step, opt.Version), w.Name))
	var printed int64
	end := opt.Now().Add(opt.RunWithin)
	for {
		found, err := k.get(WitnessKeeperPath(w.Name, "status"), &st)
		switch {
		case err != nil:
			// The witness's Keeper restarts under its upgrade: another
			// Keeper answers, and the next look tries again.
		case !found || st.Request != req.ID:
			return fmt.Errorf("%s's status no longer names this request (another took its place)", w.Name)
		default:
			printed = r.print(st, printed)
			if st.Need == "binary" && !r.sent {
				if err := r.send(st.Arch, client); err != nil {
					return fmt.Errorf("handing %s the release: %w", w.Name, err)
				}
			}
			if st.Need == "" && r.sent && !r.dropped {
				r.cleanup()
				log.Infof("%s has the release; its account and table here are dropped", w.Name)
			}
			if st.State != "running" {
				log.Step("[4/4] Done")
				if st.Stdout != "" {
					fmt.Fprintln(opt.Stdout, strings.TrimRight(st.Stdout, "\n"))
				}
				if st.State != "done" {
					if st.Error == "" {
						st.Error = st.State
					}
					return fmt.Errorf("%s on %s: %s", opt.Step, w.Name, st.Error)
				}
				log.Infof("%s ended on %s", stepWords(opt.Step, opt.Version), w.Name)
				return nil
			}
			if opt.Now().Sub(st.Updated) > 10*time.Minute {
				return fmt.Errorf("%s has not written its status since %s: the run stopped (on %s: journalctl -u 'logline-witness-op-*')", w.Name, st.Updated.UTC().Format(time.RFC3339), w.Name)
			}
		}
		if opt.Now().After(end) {
			return fmt.Errorf("%s on %s did not end within %s", opt.Step, w.Name, opt.RunWithin)
		}
		if err := r.sleep(); err != nil {
			return err
		}
	}
}

func stepWords(step, version string) string {
	switch step {
	case WitnessCheck:
		return "The check of " + version
	case WitnessUpgrade:
		return "The upgrade to " + version
	case WitnessRollbackCheck:
		return "The rollback's check"
	}
	return "The rollback to " + version
}

type relay struct {
	ctx           context.Context
	p             Paths
	sys           *Sys
	opt           WitnessRelayOptions
	w, self       cluster.Node
	k             keeperOps
	sent, dropped bool
	client        *ch.Client
	table, user   string
}

func (r *relay) sleep() error {
	select {
	case <-r.ctx.Done():
		return r.ctx.Err()
	case <-time.After(r.opt.Poll):
		return nil
	}
}

// print writes what the witness printed since the last look.
func (r *relay) print(st WitnessStatus, printed int64) int64 {
	fresh := st.Total - printed
	if fresh <= 0 {
		return printed
	}
	out := st.Output
	if fresh < int64(len(out)) {
		out = out[int64(len(out))-fresh:]
	} else if fresh > int64(len(out)) {
		fmt.Fprintf(r.sys.Log.Out, "    (%d bytes of the witness's output not shown)\n", fresh-int64(len(out)))
	}
	io.WriteString(r.sys.Log.Out, out) // best effort: the job's output file
	return st.Total
}

// send puts the release this node staged into a table of its own
// ClickHouse with a one-time account for the witness, and names them in
// Keeper.
func (r *relay) send(arch string, client *ch.Client) error {
	log := r.sys.Log
	rec, err := (release.Staging{Dir: r.p.Upgrades()}).Get(r.opt.Version)
	if err != nil {
		return fmt.Errorf("release %s is not staged on %s (%v): the page fetches it first; or stage it here (Settings, Upgrade) and check again", r.opt.Version, r.self.Name, err)
	}
	if arch != "" && arch != rec.Arch {
		return fmt.Errorf("%s runs on %s, and the release staged on %s is for %s: upgrade the witness from its shell with the %s binary", r.w.Name, arch, r.self.Name, rec.Arch, release.BinaryName(arch))
	}
	if r.client == nil {
		if client == nil {
			if client, err = installedClient(r.p); err != nil {
				return err
			}
		}
		r.client = client
	}
	r.table, r.user = transferNames(r.opt.Request)
	r.dropLeftovers()
	ctx, cancel := context.WithTimeout(r.ctx, 10*time.Minute)
	defer cancel()
	if err := r.client.Exec(ctx, fmt.Sprintf("CREATE TABLE `%s`.`%s` (kind String, seq UInt32, data String) ENGINE = MergeTree ORDER BY (kind, seq)", transferDB, r.table)); err != nil {
		return fmt.Errorf("its table: %w", err)
	}
	r.sent = true // from here on the cleanup drops what was made
	manifest, err := json.Marshal(rec.Manifest)
	if err != nil {
		return err
	}
	f, err := os.Open(rec.Binary)
	if err != nil {
		return err
	}
	defer f.Close()
	pr, pw := io.Pipe()
	go func() {
		bw := bufio.NewWriterSize(pw, 1<<20)
		err := writeRowBinary(bw, "manifest", 0, manifest)
		buf := make([]byte, 1<<20)
		for seq := uint32(1); err == nil; seq++ {
			n, rerr := io.ReadFull(f, buf)
			if n > 0 {
				err = writeRowBinary(bw, "binary", seq, buf[:n])
			}
			if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
				break
			}
			if rerr != nil {
				err = rerr
			}
		}
		if err == nil {
			err = bw.Flush()
		}
		pw.CloseWithError(err)
	}()
	if err := r.client.InsertFrom(ctx, fmt.Sprintf("INSERT INTO `%s`.`%s` FORMAT RowBinary", transferDB, r.table), pr, map[string]string{"async_insert": "0"}); err != nil {
		return fmt.Errorf("the release into its table: %w", err)
	}
	pw2 := make([]byte, 24)
	if _, err := rand.Read(pw2); err != nil {
		return err
	}
	password := hex.EncodeToString(pw2)
	if err := r.client.Exec(ctx, fmt.Sprintf("CREATE USER `%s` IDENTIFIED WITH sha256_password BY %s HOST IP %s SETTINGS readonly = 1", r.user, chString(password), chString(r.w.Addr))); err != nil {
		return fmt.Errorf("its one-time account: %w", err)
	}
	if err := r.client.Exec(ctx, fmt.Sprintf("GRANT SELECT ON `%s`.`%s` TO `%s`", transferDB, r.table, r.user)); err != nil {
		return fmt.Errorf("its one-time account's grant: %w", err)
	}
	ca, err := os.ReadFile(r.p.CACert())
	if err != nil {
		return fmt.Errorf("the cluster's CA certificate: %w", err)
	}
	t := WitnessTransfer{Request: r.opt.Request, Host: r.self.Addr, Port: cluster.HTTPSPort, User: r.user, Password: password, Table: transferDB + "." + r.table, CA: string(ca), SHA256: rec.SHA256, Size: rec.Size}
	if err := r.k.set(WitnessKeeperPath(r.w.Name, "transfer"), t); err != nil {
		return err
	}
	log.Infof("release %s (%s, %s) offered to %s from this node's ClickHouse: a one-time account it alone may use, on that table alone", r.opt.Version, Human(rec.Size), rec.Arch, r.w.Name)
	return nil
}

// writeRowBinary writes one (kind, seq, data) row.
func writeRowBinary(w io.Writer, kind string, seq uint32, data []byte) error {
	var b [binary.MaxVarintLen64 + 4]byte
	n := binary.PutUvarint(b[:], uint64(len(kind)))
	if _, err := w.Write(b[:n]); err != nil {
		return err
	}
	if _, err := io.WriteString(w, kind); err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(b[:4], seq)
	if _, err := w.Write(b[:4]); err != nil {
		return err
	}
	n = binary.PutUvarint(b[:], uint64(len(data)))
	if _, err := w.Write(b[:n]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// dropLeftovers drops the accounts and tables a relay that stopped left.
func (r *relay) dropLeftovers() {
	ctx, cancel := context.WithTimeout(r.ctx, time.Minute)
	defer cancel()
	if res, err := r.client.Query(ctx, "SELECT name FROM system.users WHERE startsWith(name, 'logline_witness_')"); err == nil {
		for _, row := range res.Rows {
			_ = r.client.Exec(ctx, fmt.Sprintf("DROP USER IF EXISTS `%s`", fmt.Sprint(row[0]))) // best effort: the next relay tries again
		}
	}
	if res, err := r.client.Query(ctx, fmt.Sprintf("SELECT name FROM system.tables WHERE database = '%s' AND startsWith(name, 'witness_release_')", transferDB)); err == nil {
		for _, row := range res.Rows {
			_ = r.client.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS `%s`.`%s` SYNC", transferDB, fmt.Sprint(row[0]))) // best effort: as above
		}
	}
}

// cleanup drops the account and the table and the transfer's znode.
func (r *relay) cleanup() {
	if !r.sent || r.dropped {
		return
	}
	r.dropped = true
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := r.client.Exec(ctx, fmt.Sprintf("DROP USER IF EXISTS `%s`", r.user)); err != nil {
		r.sys.Log.Warnf("the one-time account %s not dropped: %v (DROP USER %s on this node)", r.user, err, r.user)
	}
	if err := r.client.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS `%s`.`%s` SYNC", transferDB, r.table)); err != nil {
		r.sys.Log.Warnf("the table %s.%s not dropped: %v", transferDB, r.table, err)
	}
	r.k.rm(WitnessKeeperPath(r.w.Name, "transfer"))
}

// ---- the witness's side ----------------------------------------------------

// WitnessTakeRequest is the witness's minute timer looking for a request
// addressed to it: a new one gets its status and its run, started by
// start (a transient unit on a host); an old one is marked expired; a
// run that stopped without its end is marked failed. It says what it
// did, "" for nothing.
func WitnessTakeRequest(ctx context.Context, p Paths, sys *Sys, loc cluster.Local, version string, start func(id string) error) (string, error) {
	k := keeperOps{ctx: ctx, hosts: keeperHosts(loc), run: func(ctx context.Context, host, query string) (string, error) {
		return keeperClient(ctx, quietSys(sys), p, host, query)
	}}
	return takeRequest(k, loc, version, time.Now().UTC(), start)
}

func takeRequest(k keeperOps, loc cluster.Local, version string, now time.Time, start func(id string) error) (string, error) {
	var req WitnessRequest
	found, err := k.get(WitnessKeeperPath(loc.This, "request"), &req)
	if err != nil || !found || req.Node != loc.This || !requestIDRE.MatchString(req.ID) {
		return "", err
	}
	var st WitnessStatus
	if ok, _ := k.get(WitnessKeeperPath(loc.This, "status"), &st); ok && st.Request == req.ID { // best effort: an unreadable status is taken as none
		if st.State == "running" && now.Sub(st.Updated) > 15*time.Minute {
			st.State, st.Error, st.Ended, st.Updated = "failed", "the run stopped without saying how it ended", &now, now
			return "marked request " + req.ID + " failed: its run stopped", k.set(WitnessKeeperPath(loc.This, "status"), st)
		}
		return "", nil
	}
	st = WitnessStatus{Request: req.ID, Node: loc.This, Step: req.Step, Version: req.Version, State: "running", Engine: version, Started: now, Updated: now}
	if now.Sub(req.At) > WitnessRequestTTL {
		st.State, st.Error, st.Ended = "expired", fmt.Sprintf("the request of %s reached the witness %s later; ask again", req.At.Format(time.RFC3339), now.Sub(req.At).Round(time.Second)), &now
		return "request " + req.ID + " expired", k.set(WitnessKeeperPath(loc.This, "status"), st)
	}
	if !ValidWitnessStep(req.Step) {
		st.State, st.Error, st.Ended = "failed", fmt.Sprintf("%q is not a step this witness knows", req.Step), &now
		return "request " + req.ID + " refused", k.set(WitnessKeeperPath(loc.This, "status"), st)
	}
	st.Output = fmt.Sprintf("%s took request %s (%s of %s, asked by %s on %s)\n", loc.This, req.ID, req.Step, orDash(req.Version), req.Actor, req.From)
	st.Total = int64(len(st.Output))
	if err := k.set(WitnessKeeperPath(loc.This, "status"), st); err != nil {
		return "", err
	}
	if err := start(req.ID); err != nil {
		st.State, st.Error, st.Ended = "failed", "its run did not start: "+err.Error(), &now
		return "", errors.Join(err, k.set(WitnessKeeperPath(loc.This, "status"), st))
	}
	return "took request " + req.ID + " (" + req.Step + ")", nil
}

// StartWitnessRun starts `logline cluster witness-run` in a transient
// unit of its own, so it outlives the binary's swap and the Keeper's
// restart its upgrade makes.
func StartWitnessRun(p Paths, id string) error {
	unit := "logline-witness-op-" + strings.ToLower(strings.ReplaceAll(id, "-", ""))
	out, err := exec.Command("systemd-run", "--unit", unit, "--collect", "--quiet", "--property=KillMode=mixed", "--", // #nosec G204 -- systemd-run with the engine binary and a checked request id, without a shell
		p.Host(p.Engine()), "cluster", "witness-run", "--request", id).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// WitnessRunOptions drive `logline cluster witness-run`.
type WitnessRunOptions struct {
	Request string
	Version string // the logline running it
	// Keeper and Exec stand in for keeper-client and the logline
	// commands in tests; Fetch for the release's download.
	Keeper func(ctx context.Context, host, query string) (string, error)
	Exec   func(ctx context.Context, args []string, stdout, output io.Writer) error
	Fetch  func(ctx context.Context, t WitnessTransfer, what string, w io.Writer) error
	Poll   time.Duration
	Wait   time.Duration // for the release; zero is 5 minutes
	Now    func() time.Time
}

// witnessCheckRecord is the last check that passed on the witness.
type witnessCheckRecord struct {
	Version string    `json:"version"`
	Force   bool      `json:"force,omitempty"`
	At      time.Time `json:"at"`
}

func (p Paths) witnessCheckFile() string { return filepath.Join(p.Upgrades(), "witness-check.json") }

// WitnessRun runs a request on the witness and writes its status as it
// goes: the release taken in from the relay when it is not staged here,
// then the commands a node's page runs, by the installed binary.
func WitnessRun(ctx context.Context, p Paths, sys *Sys, opt WitnessRunOptions) error {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Poll <= 0 {
		opt.Poll = 2 * time.Second
	}
	if opt.Wait <= 0 {
		opt.Wait = 5 * time.Minute
	}
	loc, ok := witnessHost(p)
	if !ok {
		return errors.New("this host is not a cluster witness")
	}
	run := opt.Keeper
	if run == nil {
		run = func(ctx context.Context, host, query string) (string, error) {
			return keeperClient(ctx, quietSys(sys), p, host, query)
		}
	}
	k := keeperOps{ctx: ctx, hosts: keeperHosts(loc), run: run}
	var req WitnessRequest
	if found, err := k.get(WitnessKeeperPath(loc.This, "request"), &req); err != nil || !found || req.ID != opt.Request {
		return fmt.Errorf("request %s is not this witness's request now (%v)", opt.Request, err)
	}
	var st WitnessStatus
	if found, _ := k.get(WitnessKeeperPath(loc.This, "status"), &st); !found || st.Request != req.ID { // best effort: a status not found is started afresh
		st = WitnessStatus{Request: req.ID, Node: loc.This, Step: req.Step, Version: req.Version, State: "running", Started: opt.Now().UTC()}
	}
	if st.State != "running" {
		return fmt.Errorf("request %s is %s already", req.ID, st.State)
	}
	st.Engine = opt.Version
	sw := &statusWriter{k: k, path: WitnessKeeperPath(loc.This, "status"), st: st, now: opt.Now}
	stop := sw.loop(ctx)
	err := witnessSteps(ctx, p, k, sw, req, loc, opt)
	stop()
	now := opt.Now().UTC()
	sw.mu.Lock()
	sw.st.Ended, sw.st.Need = &now, ""
	if err != nil {
		sw.st.State, sw.st.Error = "failed", err.Error()
		sw.appendLocked("error: " + err.Error() + "\n")
	} else {
		sw.st.State = "done"
	}
	sw.mu.Unlock()
	// The end is written until a Keeper takes it: the Keeper restarts
	// under an upgrade.
	var werr error
	for attempt := 0; attempt < 30; attempt++ {
		if werr = sw.flush(); werr == nil {
			break
		}
		time.Sleep(opt.Poll)
	}
	if werr != nil {
		return errors.Join(err, werr)
	}
	return err
}

func witnessSteps(ctx context.Context, p Paths, k keeperOps, sw *statusWriter, req WitnessRequest, loc cluster.Local, opt WitnessRunOptions) error {
	exe := p.Host(p.Engine())
	execute := opt.Exec
	if execute == nil {
		execute = func(ctx context.Context, args []string, stdout, output io.Writer) error {
			cmd := exec.CommandContext(ctx, exe, args...) // #nosec G204 -- the installed engine binary, with the arguments the witness's steps build
			cmd.Stdout, cmd.Stderr, cmd.Stdin = stdout, output, strings.NewReader("")
			// The step comes from the Cluster page: the upgrade records
			// who asked, and refuses a downgrade as the page's own jobs do
			// (#415), whatever force says.
			actor := req.Actor
			if actor == "" {
				actor = "the cluster page"
			}
			cmd.Env = append(os.Environ(), "LOGLINE_ACTOR="+actor)
			return cmd.Run()
		}
	}
	runCmd := func(args []string, jsonOut bool) (string, error) {
		sw.append("$ logline " + strings.Join(args, " ") + "\n")
		var stdout bytes.Buffer
		var out io.Writer = sw
		if jsonOut {
			out = &stdout
		}
		err := execute(ctx, args, out, sw)
		return stdout.String(), err
	}
	force := func(args []string) []string {
		if req.Force {
			return append(args, "--force")
		}
		return args
	}
	switch req.Step {
	case WitnessCheck:
		if err := ensureStaged(ctx, p, k, sw, req, loc, opt); err != nil {
			return err
		}
		stdout, err := runCmd(force([]string{"upgrade", "--staged", req.Version, "--check", "--json"}), true)
		sw.setStdout(stdout)
		if err != nil {
			return fmt.Errorf("the check refused the upgrade (%v)", err)
		}
		data, _ := json.Marshal(witnessCheckRecord{Version: req.Version, Force: req.Force, At: opt.Now().UTC()}) // cannot fail: plain fields
		return os.WriteFile(p.witnessCheckFile(), data, 0o600)
	case WitnessUpgrade:
		var rec witnessCheckRecord
		if err := readJSON(p.witnessCheckFile(), &rec); err != nil || rec.Version != req.Version || rec.Force != req.Force || opt.Now().Sub(rec.At) > witnessCheckFor {
			return fmt.Errorf("check it first: the upgrade follows a check of %s%s that passed on this witness in the last hour", req.Version, map[bool]string{true: " with force", false: ""}[req.Force])
		}
		args := force([]string{"upgrade", "--staged", req.Version, "--yes"})
		if req.AcceptLicense {
			args = append(args, "--accept-license")
		}
		if _, err := runCmd(args, false); err != nil {
			return fmt.Errorf("the upgrade failed (%v); its output says why", err)
		}
		_ = os.Remove(p.witnessCheckFile()) // best effort: a check is good for one upgrade
		return nil
	case WitnessRollbackCheck, WitnessRollback:
		args := []string{"upgrade", "--rollback", "--check", "--json"}
		if req.Version != "" {
			args = append(args, "--expect", req.Version)
		}
		stdout, err := runCmd(args, true)
		sw.setStdout(stdout)
		if err != nil {
			return fmt.Errorf("the rollback's check refused it (%v)", err)
		}
		if req.Step == WitnessRollbackCheck {
			return nil
		}
		if _, err := runCmd([]string{"upgrade", "--rollback", "--yes", "--expect", req.Version}, false); err != nil {
			return fmt.Errorf("the rollback failed (%v); its output says why", err)
		}
		return nil
	}
	return fmt.Errorf("%q is not a step", req.Step)
}

// ensureStaged has the release staged on the witness: verified again
// when it is, else asked of the relay and taken in from its ClickHouse.
func ensureStaged(ctx context.Context, p Paths, k keeperOps, sw *statusWriter, req WitnessRequest, loc cluster.Local, opt WitnessRunOptions) error {
	st := release.Staging{Dir: p.Upgrades()}
	if rec, err := st.Get(req.Version); err == nil {
		sw.append(fmt.Sprintf("==> Release %s is staged here already (%s, verified again)\n", req.Version, rec.SHA256))
		return nil
	}
	arch := runtime.GOARCH
	sw.append(fmt.Sprintf("==> Asking %s for release %s (%s)\n", req.From, req.Version, release.BinaryName(arch)))
	sw.mu.Lock()
	sw.st.Need, sw.st.Arch = "binary", arch
	sw.mu.Unlock()
	_ = sw.flush() // best effort: the loop writes it again
	var t WitnessTransfer
	deadline := opt.Now().Add(opt.Wait)
	for {
		if found, err := k.get(WitnessKeeperPath(loc.This, "transfer"), &t); err == nil && found && t.Request == req.ID {
			break
		}
		if opt.Now().After(deadline) {
			return fmt.Errorf("%s did not offer the release within %s", req.From, opt.Wait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(opt.Poll):
		}
	}
	fetch := opt.Fetch
	if fetch == nil {
		fetch = fetchTransfer
	}
	var manifest bytes.Buffer
	if err := fetch(ctx, t, "manifest", &manifest); err != nil {
		return fmt.Errorf("the release's manifest from %s: %w", t.Host, err)
	}
	m, err := release.ParseManifest(manifest.Bytes())
	if err != nil {
		return fmt.Errorf("the manifest %s offered: %w", req.From, err)
	}
	if m.Version != req.Version {
		return fmt.Errorf("the manifest %s offered is release %s, not %s", req.From, m.Version, req.Version)
	}
	tmp, err := st.Temp()
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // best effort: staging copies it
	defer tmp.Close()
	start := time.Now()
	if err := fetch(ctx, t, "binary", tmp); err != nil {
		return fmt.Errorf("the release from %s: %w", t.Host, err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	rec, err := st.Put(tmp, m, arch, "node "+req.From, req.Actor, opt.Now())
	if err != nil {
		return err
	}
	st.Prune(2, m.Version)
	sw.append(fmt.Sprintf("    %s from %s in %s, SHA-256 %s as the signed manifest says; staged at %s\n", Human(rec.Size), req.From, time.Since(start).Round(time.Millisecond), rec.SHA256, p.Host(rec.Binary)))
	sw.mu.Lock()
	sw.st.Need = ""
	sw.mu.Unlock()
	_ = sw.flush() // best effort: the loop writes it again
	return nil
}

// fetchTransfer reads the manifest or the binary from the relay's
// ClickHouse over HTTPS, with the cluster's CA and the one-time account.
func fetchTransfer(ctx context.Context, t WitnessTransfer, what string, w io.Writer) error {
	u := url.URL{Scheme: "https", User: url.UserPassword(t.User, t.Password), Host: net.JoinHostPort(t.Host, strconv.Itoa(t.Port))}
	c, err := ch.Open(u.String(), "")
	if err != nil {
		return err
	}
	if c, err = c.WithCA([]byte(t.CA)); err != nil {
		return err
	}
	// The relay asks for the witness's certificate once the cluster is
	// strict; the witness presents the one it installed.
	c = c.WithClientCert(RootClientCert(Paths{Root: "/"}))
	db, table, ok := strings.Cut(t.Table, ".")
	if !ok || !regexp.MustCompile(`^[a-z0-9_]+$`).MatchString(db+table) {
		return fmt.Errorf("%q is not the release's table", t.Table)
	}
	order := ""
	if what == "binary" {
		order = " ORDER BY seq"
	}
	qctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	n, err := c.QueryTo(qctx, fmt.Sprintf("SELECT data FROM `%s`.`%s` WHERE kind = '%s'%s FORMAT RawBLOB", db, table, what, order), w)
	if err != nil {
		return err
	}
	if what == "binary" && t.Size > 0 && n != t.Size {
		return fmt.Errorf("%d of %d bytes arrived", n, t.Size)
	}
	return nil
}

// statusWriter keeps the witness's status and writes it to Keeper every
// few seconds, and at once for what the relay waits on.
type statusWriter struct {
	mu    sync.Mutex
	k     keeperOps
	path  string
	st    WitnessStatus
	dirty bool
	now   func() time.Time
}

func (s *statusWriter) Write(b []byte) (int, error) {
	s.append(string(b))
	return len(b), nil
}

func (s *statusWriter) append(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.appendLocked(text)
}

func (s *statusWriter) appendLocked(text string) {
	s.st.Output = tailString(s.st.Output+text, WitnessOutputMax)
	s.st.Total += int64(len(text))
	s.dirty = true
}

func (s *statusWriter) setStdout(out string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(out) > WitnessOutputMax {
		out = out[:WitnessOutputMax]
	}
	s.st.Stdout, s.dirty = out, true
}

func (s *statusWriter) flush() error {
	s.mu.Lock()
	s.st.Updated = s.now().UTC()
	st := s.st
	s.dirty = false
	s.mu.Unlock()
	if err := s.k.set(s.path, st); err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
		return err
	}
	return nil
}

// loop writes the status every two seconds while it changes, and every
// thirty while it does not, so the relay sees the run is alive.
func (s *statusWriter) loop(ctx context.Context) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		last := time.Now()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			s.mu.Lock()
			dirty := s.dirty
			s.mu.Unlock()
			if dirty || time.Since(last) > 30*time.Second {
				if s.flush() == nil {
					last = time.Now()
				}
			}
		}
	}()
	return func() { close(done); wg.Wait() }
}

// quietSys is sys without the command lines: the relay and the witness
// ask Keeper every few seconds, and their output is the page's.
func quietSys(sys *Sys) *Sys { return &Sys{Log: &Log{Out: io.Discard}, Rehearsal: sys.Rehearsal} }

// tailString keeps the last max bytes of s, from a line's start.
func tailString(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[len(s)-max:]
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return s
}
