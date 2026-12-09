// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/egress"
)

// ClickHouse's own outbound calls (#405, docs/OUTBOUND.md, "The cold
// tier"): a cold tier in a bucket is written by ClickHouse itself, so
// the outbound setting reaches it through ClickHouse's configuration,
// config.d/egress.xml: the server-level proxy for https and http with
// a no_proxy list (the always-direct hosts of D-PX-5, then the
// setting's), and a client CA file, egress-ca.pem, that holds the
// system's roots, the trusted CA bundle and, on a cluster node, the
// cluster's CA (D-PX-15). On a cluster node ClickHouse's client context
// trusts the cluster CA alone (cluster.xml), so before this a bucket on
// a public endpoint failed its certificate check there.
//
// Checked against ClickHouse 26.8: config.d files are merged in name
// order, so egress.xml's openSSL client settings override cluster.xml's;
// an s3 disk of the storage configuration follows the server-level
// proxy, through CONNECT for https; no_proxy takes host names, .suffix
// and addresses, comma-separated; a proxy URI's credentials are not
// sent (no Proxy-Authorization), and only http and https proxies are
// read; the proxy section is taken up by a configuration reload, the CA
// file at a restart.

// ClickHouseEgressConfig is the config.d file with ClickHouse's proxy
// and client CA.
func (p Paths) ClickHouseEgressConfig() string {
	return filepath.Join(p.ClickHouseEtc(), "config.d", "egress.xml")
}

// ClickHouseEgressCA is the combined CA file ClickHouse's client trusts.
func (p Paths) ClickHouseEgressCA() string { return filepath.Join(p.ClickHouseEtc(), "egress-ca.pem") }

// ClickHouseEgressStamp records what was last written for ClickHouse,
// readable by the engine (config.d is not), so the Outbound page can
// tell when ClickHouse uses an older setting.
func (p Paths) ClickHouseEgressStamp() string {
	return filepath.Join(p.Etc(), "clickhouse-egress.json")
}

// EgressCache is the engine's copy of the outbound setting.
func (p Paths) EgressCache() string { return filepath.Join(p.EngineData(), egress.CacheFile) }

// systemRootFiles are where Linux distributions keep the system's
// roots, in the order Go looks.
var systemRootFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// ClickHouseEgress is what ClickHouse's outbound files hold for this
// host, or why there are none.
type ClickHouseEgress struct {
	// Applies says the host needs the files: it has a cold tier in a
	// bucket, and a proxy, a trusted CA bundle or the cluster's CA to
	// apply to it.
	Applies bool
	Reason  string
	XML     string
	CA      []byte
	// Sum is the SHA-256 of the XML and of what the CA file adds to the
	// system's roots (the bundle, the cluster CA), which the stamp keeps.
	Sum string
	// Notes are what ClickHouse cannot follow: credentials, a SOCKS proxy.
	Notes []string
	// Endpoints are the buckets' endpoints.
	Endpoints []string
}

// EgressSettings is the outbound setting as root reads it: the engine's
// copy, or the environment mode when the engine never wrote one. The copy
// is in the engine's data directory, where the engine's user writes, so
// root reads it inside an os.Root of that directory, as a regular file:
// a link in its place is refused, not followed (#417, D417-17).
func EgressSettings(p Paths) (egress.Settings, error) {
	def := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeEnvironment}}
	r, err := os.OpenRoot(p.EngineData())
	if errors.Is(err, os.ErrNotExist) {
		return def, nil
	}
	if err != nil {
		return def, err
	}
	defer r.Close()
	f, err := openRegularIn(r, egress.CacheFile)
	if errors.Is(err, os.ErrNotExist) {
		return def, nil
	}
	if err != nil {
		return def, fmt.Errorf("%s: %w", p.Host(p.EgressCache()), err)
	}
	defer f.Close()
	var s egress.Settings
	if err := json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&s); err != nil {
		return def, fmt.Errorf("%s: %w", p.Host(p.EgressCache()), err)
	}
	if s.Proxy.Mode == "" {
		s.Proxy.Mode = egress.ModeEnvironment
	}
	return s, nil
}

// RenderClickHouseEgress renders ClickHouse's outbound files for set,
// the environment mode reading getenv (engine.env's variables, which
// ClickHouse's unit does not load).
func RenderClickHouseEgress(p Paths, set egress.Settings, getenv func(string) string) (ClickHouseEgress, error) {
	var r ClickHouseEgress
	st, err := LoadStorage(p)
	if err != nil {
		return r, fmt.Errorf("%s: %w", p.Host(p.StorageState()), err)
	}
	for _, t := range st.Tiers {
		if t.Kind == TierS3 && t.S3 != nil {
			r.Endpoints = append(r.Endpoints, t.Endpoint())
		}
	}
	loc, isCluster, err := LoadCluster(p)
	if err != nil {
		return r, err
	}
	plan := egress.PlanFor(set, getenv)
	if plan.Proxied() && plan.Credentials {
		r.Notes = append(r.Notes, "ClickHouse sends no credentials to a proxy: give this host's address a rule on the proxy, or run a local authenticating proxy (cntlm, px) and point the setting at it")
	}
	if plan.Unsupported != "" {
		r.Notes = append(r.Notes, "ClickHouse cannot use a "+plan.Unsupported+" proxy, so its calls go direct")
	}
	switch {
	case len(r.Endpoints) == 0:
		r.Reason = "no cold tier in a bucket: ClickHouse makes no outbound call"
		return r, nil
	case !plan.Proxied() && set.CABundle == "" && !isCluster:
		r.Reason = "no proxy and no trusted CA beyond the system's: ClickHouse's defaults reach the bucket"
		return r, nil
	}
	r.Applies = true
	var extra []byte
	if set.CABundle != "" {
		extra = append(extra, []byte(strings.TrimSpace(set.CABundle)+"\n")...)
	}
	if isCluster {
		ca, err := os.ReadFile(p.CACert())
		if err != nil {
			return r, fmt.Errorf("the cluster CA: %w", err)
		}
		extra = append(extra, []byte(strings.TrimSpace(string(ca))+"\n")...)
	}
	var roots []byte
	for _, f := range systemRootFiles {
		if b, err := os.ReadFile(p.j(f)); err == nil && len(b) > 0 {
			roots = b
			break
		}
	}
	if roots == nil {
		return r, fmt.Errorf("no file of the system's roots (looked for %s): ClickHouse's CA file would leave out the public CAs", strings.Join(systemRootFiles, ", "))
	}
	r.CA = append(append(append([]byte{}, roots...), '\n'), extra...)

	var b strings.Builder
	b.WriteString("<!-- Written by `logline`: the outbound setting (egress.json) for ClickHouse's own calls, the cold tier's bucket (docs/OUTBOUND.md). Do not edit: `logline egress clickhouse apply` rewrites it. -->\n<clickhouse>\n")
	if plan.Proxied() {
		b.WriteString("    <proxy>\n")
		if plan.HTTPS != "" {
			fmt.Fprintf(&b, "        <https>\n            <uri>%s</uri>\n        </https>\n", xmlText(plan.HTTPS))
		}
		if plan.HTTP != "" {
			fmt.Fprintf(&b, "        <http>\n            <uri>%s</uri>\n        </http>\n", xmlText(plan.HTTP))
		}
		np := []string{"127.0.0.1", "::1", "localhost"}
		if isCluster {
			for _, n := range loc.Nodes {
				if n.Addr != "" {
					np = append(np, n.Addr)
				}
			}
		}
		seen := map[string]bool{}
		var list []string
		for _, h := range append(np, plan.NoProxy...) {
			if !seen[h] {
				seen[h] = true
				list = append(list, h)
			}
		}
		fmt.Fprintf(&b, "        <no_proxy>%s</no_proxy>\n    </proxy>\n", xmlText(strings.Join(list, ",")))
	}
	b.WriteString("    <openSSL>\n        <client>\n")
	fmt.Fprintf(&b, "            <caConfig>%s</caConfig>\n", xmlText(p.Host(p.ClickHouseEgressCA())))
	b.WriteString("            <loadDefaultCAFile>false</loadDefaultCAFile>\n            <verificationMode>strict</verificationMode>\n            <invalidCertificateHandler>\n                <name>RejectCertificateHandler</name>\n            </invalidCertificateHandler>\n        </client>\n    </openSSL>\n</clickhouse>\n")
	r.XML = b.String()
	sum := sha256.New()
	sum.Write([]byte(r.XML)) // #nosec G104 -- a hash does not fail
	sum.Write([]byte{0})     // #nosec G104 -- a hash does not fail
	sum.Write(extra)         // #nosec G104 -- a hash does not fail
	r.Sum = hex.EncodeToString(sum.Sum(nil))
	if isCluster {
		r.Reason = "a cold tier in a bucket on a cluster node: ClickHouse's client trusts the cluster CA, the system's roots and the bundle"
	} else {
		r.Reason = "a cold tier in a bucket"
	}
	return r, nil
}

// clickhouseEgressStamp is what ClickHouseEgressStamp holds.
type clickhouseEgressStamp struct {
	SHA256        string    `json:"sha256"`
	Applied       time.Time `json:"applied"`
	RestartMillis int64     `json:"restart_ms,omitempty"`
}

func readEgressStamp(p Paths) (clickhouseEgressStamp, bool) {
	var s clickhouseEgressStamp
	b, err := os.ReadFile(p.ClickHouseEgressStamp())
	if err != nil || json.Unmarshal(b, &s) != nil {
		return clickhouseEgressStamp{}, false
	}
	return s, true
}

func writeEgressStamp(p Paths, sys *Sys, s clickhouseEgressStamp) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return sys.WriteFile(p.ClickHouseEgressStamp(), append(b, '\n'), 0o644, "", "")
}

// WriteClickHouseEgress brings ClickHouse's outbound files to r: written
// where they differ, removed when they no longer apply. It says whether
// anything changed; ClickHouse takes the proxy up on its own and the CA
// file at its next restart.
func WriteClickHouseEgress(p Paths, sys *Sys, r ClickHouseEgress) (bool, error) {
	changed := false
	if !r.Applies {
		for _, f := range []string{p.ClickHouseEgressConfig(), p.ClickHouseEgressCA()} {
			if err := os.Remove(f); err == nil {
				changed = true
			} else if !errors.Is(err, os.ErrNotExist) {
				return changed, err
			}
		}
		if st, ok := readEgressStamp(p); changed || (ok && st.SHA256 != "") {
			return true, writeEgressStamp(p, sys, clickhouseEgressStamp{Applied: time.Now().UTC(), RestartMillis: st.RestartMillis})
		}
		return changed, nil
	}
	if err := sys.Dir(filepath.Dir(p.ClickHouseEgressConfig()), 0o750, "", ClickHouseUser); err != nil {
		return false, err
	}
	for _, f := range []struct {
		path string
		data []byte
	}{{p.ClickHouseEgressCA(), r.CA}, {p.ClickHouseEgressConfig(), []byte(r.XML)}} {
		if have, err := os.ReadFile(f.path); err == nil && string(have) == string(f.data) {
			continue
		}
		if err := sys.WriteFile(f.path, f.data, 0o640, "", ClickHouseUser); err != nil {
			return changed, err
		}
		changed = true
	}
	st, ok := readEgressStamp(p)
	if changed || !ok || st.SHA256 != r.Sum {
		return true, writeEgressStamp(p, sys, clickhouseEgressStamp{SHA256: r.Sum, Applied: time.Now().UTC(), RestartMillis: st.RestartMillis})
	}
	return changed, nil
}

// writeClickHouseEgressFor renders and writes ClickHouse's outbound
// files from the engine's copy of the setting and this process's
// environment (engine.env's, loaded at start): what the installer,
// tune, an upgrade, a cold tier added and a membership change call.
func writeClickHouseEgressFor(p Paths, sys *Sys) (bool, error) {
	set, err := EgressSettings(p)
	if err != nil {
		return false, err
	}
	r, err := RenderClickHouseEgress(p, set, os.Getenv)
	if err != nil {
		return false, err
	}
	return WriteClickHouseEgress(p, sys, r)
}

// ClickHouseEgressStatus says whether ClickHouse's outbound files match
// the setting on this node: what the Outbound page and doctor show.
type ClickHouseEgressStatus struct {
	Applies       bool      `json:"applies"`
	Current       bool      `json:"current"`
	Reason        string    `json:"reason,omitempty"`
	Notes         []string  `json:"notes,omitempty"`
	Endpoints     []string  `json:"endpoints,omitempty"`
	Applied       time.Time `json:"applied,omitzero"`
	RestartMillis int64     `json:"restart_ms,omitempty"`
	Error         string    `json:"error,omitempty"`
}

// ClickHouseEgressState compares what set renders to with the stamp of
// what was last written.
func ClickHouseEgressState(p Paths, set egress.Settings, getenv func(string) string) ClickHouseEgressStatus {
	r, err := RenderClickHouseEgress(p, set, getenv)
	out := ClickHouseEgressStatus{Applies: r.Applies, Reason: r.Reason, Notes: r.Notes, Endpoints: r.Endpoints}
	if err != nil {
		out.Error = err.Error()
		return out
	}
	st, ok := readEgressStamp(p)
	if ok {
		out.Applied, out.RestartMillis = st.Applied, st.RestartMillis
	}
	switch {
	case r.Applies:
		out.Current = ok && st.SHA256 == r.Sum
	default:
		out.Current = !ok || st.SHA256 == ""
	}
	return out
}

// ApplyClickHouseEgress writes ClickHouse's outbound files from the
// engine's copy of the setting and restarts ClickHouse when they
// changed, timing the restart (the root helper's clickhouse-egress
// action, `logline egress clickhouse apply`). restart nil uses
// systemctl and waits for ClickHouse's HTTP port.
func ApplyClickHouseEgress(ctx context.Context, p Paths, sys *Sys, restart func(context.Context) error) (string, error) {
	if !exists(p.ClickHouseEtc()) {
		return "", fmt.Errorf("ClickHouse is not installed here (%s)", p.Host(p.ClickHouseEtc()))
	}
	changed, err := writeClickHouseEgressFor(p, sys)
	if err != nil {
		return "", err
	}
	if !changed {
		return "ClickHouse already uses the outbound setting; nothing to do", nil
	}
	if sys.Rehearsal && restart == nil {
		return "written (a rehearsal restarts nothing)", nil
	}
	if restart == nil {
		restart = func(ctx context.Context) error { return restartClickHousePing(ctx, sys) }
	}
	started := time.Now()
	if err := restart(ctx); err != nil {
		return "", err
	}
	took := time.Since(started)
	if st, ok := readEgressStamp(p); ok {
		st.RestartMillis = took.Milliseconds()
		if err := writeEgressStamp(p, sys, st); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("written; ClickHouse restarted and answered in %.1f s", took.Seconds()), nil
}

// restartClickHousePing restarts ClickHouse and waits up to two minutes for
// its HTTP port to answer.
func restartClickHousePing(ctx context.Context, sys *Sys) error {
	if err := sys.Systemctl(ctx, "restart", ClickHouseUnit); err != nil {
		return err
	}
	deadline := time.Now().Add(2 * time.Minute)
	client := &http.Client{Transport: egress.Direct(), Timeout: 3 * time.Second}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/ping", ClickHouseHTTPPort), nil)
		if err != nil {
			return err
		}
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close() // best effort: only the status is wanted
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return errors.New("ClickHouse did not answer within two minutes of its restart; see journalctl -u " + ClickHouseUnit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// ClickHouseEgressAction is the root helper's action that applies the
// outbound setting to ClickHouse: the Outbound page's Apply to
// ClickHouse.
const ClickHouseEgressAction = "clickhouse-egress"

// ClickHouseEgressTimeout bounds the action: the write, the restart and
// the wait for ClickHouse.
const ClickHouseEgressTimeout = 3 * time.Minute

// ClickHouseEgressHelper is the action: the files are rendered from
// what root reads (the engine's copy of the setting, engine.env), never
// from the request, as cluster-apply's are.
func ClickHouseEgressHelper(p Paths) HelperActionFunc {
	return func(ctx context.Context, _ string, log *slog.Logger) (string, error) {
		msg, err := ApplyClickHouseEgress(ctx, p, &Sys{Log: &Log{Out: io.Discard}}, nil)
		if err != nil {
			return "", err
		}
		log.Info("ClickHouse's outbound configuration applied", "result", msg)
		return msg, nil
	}
}

// ApplyClickHouseEgress asks the helper to apply the outbound setting
// to ClickHouse; the answer is the helper's sentence.
func (c HelperClient) ApplyClickHouseEgress(ctx context.Context) (string, error) {
	resp, err := c.Do(ctx, HelperRequest{Action: ClickHouseEgressAction})
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return resp.Output, errors.New(resp.Error)
	}
	return resp.Output, nil
}
