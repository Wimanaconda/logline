// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/cluster"
	"github.com/Wimanaconda/logline/internal/release"
)

// memKeeper is keeper-client over a map of znodes.
type memKeeper struct {
	mu    sync.Mutex
	nodes map[string]string
}

func (k *memKeeper) run(_ context.Context, _ string, q string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case strings.HasPrefix(q, "touch "):
		if _, ok := k.nodes[strings.TrimPrefix(q, "touch ")]; !ok {
			k.nodes[strings.TrimPrefix(q, "touch ")] = ""
		}
	case strings.HasPrefix(q, "set "):
		rest := strings.TrimPrefix(q, "set ")
		path, lit, _ := strings.Cut(rest, " ")
		v := strings.TrimSuffix(strings.TrimPrefix(lit, "'"), "'")
		k.nodes[path] = strings.NewReplacer(`\\`, `\`, `\'`, `'`).Replace(v)
	case strings.HasPrefix(q, "get "):
		v, ok := k.nodes[strings.TrimPrefix(q, "get ")]
		if !ok {
			return "", errKeeperNoNode
		}
		return v + "\n", nil
	case strings.HasPrefix(q, "rm "):
		delete(k.nodes, strings.TrimPrefix(q, "rm "))
	}
	return "", nil
}

// TestWitnessUpgradeRelay: a check of 1.4.1 asked of the witness w from
// data node a. The witness's timer takes the request; its run asks for
// the release, which a offers from its ClickHouse (a table, a one-time
// account for w's address, read-only, on that table); w verifies it
// against the signed manifest, stages it and runs the staged binary's
// check, whose report comes back to a's job. Then the upgrade, which
// follows that check, and refuses without it.
func TestWitnessUpgradeRelay(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	old := release.BuildKey
	release.BuildKey = hex.EncodeToString(pub)
	t.Cleanup(func() { release.BuildKey = old })

	// Data node a, with 1.4.1 staged.
	h := newChangeHarness(t)
	binData := bytes.Repeat([]byte("logline-1.4.1 "), 200000) // a little under 3 MB, three chunks
	sum := sha256.Sum256(binData)
	name := release.BinaryName(runtime.GOARCH)
	m := release.Sign(release.Manifest{Version: "1.4.1", Released: "2026-11-20", Notes: "Added: the witness's upgrade from the page.", Signed: time.Now().UTC(),
		Files: []release.File{{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(binData))}}}, priv)
	if _, err := (release.Staging{Dir: h.p.Upgrades()}).Put(bytes.NewReader(binData), m, runtime.GOARCH, "test", "tester", time.Now()); err != nil {
		t.Fatal(err)
	}
	// a's ClickHouse: what the relay asks of it, kept.
	var mu sync.Mutex
	var sqls []string
	var table bytes.Buffer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := r.URL.Query().Get("query")
		if q == "" {
			q = string(body)
		} else {
			table.Write(body)
		}
		mu.Lock()
		sqls = append(sqls, q)
		mu.Unlock()
		if strings.HasPrefix(q, "SELECT name FROM") {
			io.WriteString(w, "[\"name\"]\n[\"String\"]\n")
		}
	}))
	t.Cleanup(srv.Close)
	client, err := ch.Open(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}

	// Witness w: its own root, cluster.json naming it, a Keeper config.
	pw := Paths{Root: t.TempDir()}
	loc, _, _ := LoadCluster(h.p)
	wloc := cluster.Local{Membership: loc.Membership, This: "w"}
	data, _ := wloc.Marshal()
	for _, f := range []struct {
		path string
		data []byte
	}{{pw.ClusterState(), data}, {pw.KeeperConfig(), []byte("<clickhouse/>")}} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, f.data, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(pw.Upgrades(), 0o755); err != nil {
		t.Fatal(err)
	}
	keeper := &memKeeper{nodes: map[string]string{}}
	wk := keeperOps{ctx: context.Background(), hosts: []string{"127.0.0.1"}, run: keeper.run}
	var ran [][]string
	witnessOpt := WitnessRunOptions{Version: "1.4.0", Keeper: keeper.run, Poll: time.Millisecond, Wait: 5 * time.Second,
		Exec: func(_ context.Context, args []string, stdout, output io.Writer) error {
			ran = append(ran, args)
			io.WriteString(output, "==> Verifying the staged release 1.4.1\n")
			if strings.Contains(strings.Join(args, " "), "--check") {
				io.WriteString(stdout, `{"kind":"upgrade","ok":true,"checks":[]}`)
			}
			return nil
		},
		// The witness reads the release from a's ClickHouse: here, the
		// rows the relay inserted, decoded.
		Fetch: func(_ context.Context, tr WitnessTransfer, what string, w io.Writer) error {
			if tr.Host != "10.0.0.11" || tr.Port != cluster.HTTPSPort || !strings.HasPrefix(tr.User, "logline_witness_") || len(tr.Password) != 48 || !strings.Contains(tr.CA, "BEGIN CERTIFICATE") {
				t.Errorf("the transfer: %+v", tr)
			}
			mu.Lock()
			raw := table.Bytes()
			mu.Unlock()
			for len(raw) > 0 {
				kind, rest := readUvarintString(t, raw)
				rest = rest[4:]
				val, rest2 := readUvarintString(t, rest)
				if kind == what {
					w.Write([]byte(val))
				}
				raw = rest2
			}
			return nil
		},
	}
	// The witness: its timer every few milliseconds, its run when taken.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var runErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			var id string
			if _, err := takeRequest(wk, wloc, "1.4.0", time.Now().UTC(), func(got string) error { id = got; return nil }); err != nil {
				runErr = err
				return
			}
			if id != "" {
				o := witnessOpt
				o.Request = id
				runErr = WitnessRun(ctx, pw, &Sys{Log: &Log{Out: io.Discard}, Rehearsal: true}, o)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	var stdout bytes.Buffer
	h.out.Reset()
	opt := WitnessRelayOptions{Witness: "w", Step: WitnessCheck, Version: "1.4.1", Force: true, Request: "20261117T120000Z-abc123", Actor: "admin", Client: client, Keeper: keeper.run, Poll: time.Millisecond, Stdout: &stdout}
	if err := WitnessRelay(context.Background(), h.p, h.sys, opt); err != nil {
		t.Fatalf("relay: %v\n%s", err, h.out)
	}
	if !strings.Contains(stdout.String(), `"ok":true`) || runErr != nil {
		t.Fatalf("the check's report: %q, the run: %v", stdout.String(), runErr)
	}
	rec, err := (release.Staging{Dir: pw.Upgrades()}).Get("1.4.1")
	if err != nil || rec.Source != "node a" {
		t.Fatalf("staged on w: %+v %v", rec, err)
	}
	all := strings.Join(sqls, "\n")
	for _, want := range []string{"CREATE TABLE `logline_meta`.`witness_release_20261117t120000z_abc123`", "HOST IP '10.0.0.13' SETTINGS readonly = 1", "GRANT SELECT ON `logline_meta`.`witness_release_20261117t120000z_abc123` TO `logline_witness_20261117t120000z_abc123`",
		"DROP USER IF EXISTS `logline_witness_20261117t120000z_abc123`", "DROP TABLE IF EXISTS `logline_meta`.`witness_release_20261117t120000z_abc123` SYNC"} {
		if !strings.Contains(all, want) {
			t.Fatalf("a's ClickHouse was not asked %q:\n%s", want, all)
		}
	}
	if _, ok := keeper.nodes[WitnessKeeperPath("w", "transfer")]; ok {
		t.Fatal("the transfer's znode is left")
	}
	for _, step := range []string{"[1/4]", "[4/4]", "w took request 20261117T120000Z-abc123", "staged at"} {
		if !strings.Contains(h.out.String(), step) {
			t.Fatalf("no %q in the relay's output:\n%s", step, h.out)
		}
	}
	if len(ran) != 1 || strings.Join(ran[0], " ") != "upgrade --staged 1.4.1 --check --json --force" {
		t.Fatalf("ran %v", ran)
	}

	// The upgrade follows that check; without force it is another
	// check's, and refused.
	opt.Step, opt.Request, opt.Force = WitnessUpgrade, "20261117T120100Z-abc124", false
	if err := WitnessRelay(context.Background(), h.p, h.sys, opt); err == nil || !strings.Contains(err.Error(), "check it first") {
		t.Fatalf("an upgrade without its check: %v", err)
	}
	opt.Request, opt.Force = "20261117T120200Z-abc125", true
	if err := WitnessRelay(context.Background(), h.p, h.sys, opt); err != nil {
		t.Fatalf("the upgrade: %v\n%s", err, h.out)
	}
	if len(ran) != 2 || strings.Join(ran[1], " ") != "upgrade --staged 1.4.1 --yes --force" {
		t.Fatalf("ran %v", ran)
	}
	cancel()
	wg.Wait()
}

func readUvarintString(t *testing.T, b []byte) (string, []byte) {
	t.Helper()
	var n uint64
	var shift uint
	i := 0
	for ; i < len(b); i++ {
		n |= uint64(b[i]&0x7f) << shift
		if b[i] < 0x80 {
			i++
			break
		}
		shift += 7
	}
	return string(b[i : i+int(n)]), b[i+int(n):]
}

// TestWitnessTakesOldRequest: a request older than its time is marked
// expired, not run; one for another witness is left alone.
func TestWitnessTakesOldRequest(t *testing.T) {
	keeper := &memKeeper{nodes: map[string]string{}}
	k := keeperOps{ctx: context.Background(), hosts: []string{"127.0.0.1"}, run: keeper.run}
	m := cluster.Membership{ID: "c330", Name: "logline"}
	_ = m.Add(cluster.Node{Name: "w", Addr: "10.0.0.13", Roles: []cluster.Role{cluster.RoleWitness}, KeeperID: 3})
	loc := cluster.Local{Membership: m, This: "w"}
	now := time.Now().UTC()
	if err := k.set(WitnessKeeperPath("w", "request"), WitnessRequest{ID: "20261117T100000Z-aaaaaa", Node: "w", Step: WitnessCheck, Version: "1.4.1", At: now.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	started := false
	msg, err := takeRequest(k, loc, "1.4.0", now, func(string) error { started = true; return nil })
	var st WitnessStatus
	if ok, _ := k.get(WitnessKeeperPath("w", "status"), &st); err != nil || started || !ok || st.State != "expired" || !strings.Contains(msg, "expired") {
		t.Fatalf("%q %v %v %+v", msg, err, started, st)
	}
	// Taken already: nothing more.
	if msg, _ := takeRequest(k, loc, "1.4.0", now, func(string) error { started = true; return nil }); msg != "" || started {
		t.Fatalf("a second look: %q", msg)
	}
}
