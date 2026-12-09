// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package support builds the support bundle (docs/SELF-LOGGING.md, "The
// support bundle") and sends it, a bug report or a message to the
// maintainers as a support case on logline.cloud ("Sending a bundle").
// Nothing leaves the host unless a person clicks Send or runs
// `logline support-bundle --send`.
package support

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/install"
)

// A support bundle is one tar.gz an operator attaches to a bug report
// or sends from the About page: doctor's report, the host facts, the
// versions, the configuration with every secret redacted, the generated
// Vector configuration, the units, the last hours of the services'
// journals and of index=_internal, and ClickHouse's parts and error
// counters. Nothing in it is a secret: the master key, Vector's
// secrets.json, the sessions, the API tokens, the audit log and the
// search histories are left out, and in every file that is included
// the value under a key that holds a secret (a token, a password, a
// hash) is replaced by "REDACTED".

// The parts of a bundle; each can be left out.
const (
	// PartConfig is the configuration: engine.env, install.json,
	// ClickHouse's files, the units, the generated Vector configuration.
	PartConfig = "config"
	// PartStores is the engine's stores: inputs, sourcetypes, roles,
	// users, SSO, dashboards, retention, searches, mail, lookups, agents.
	PartStores = "stores"
	// PartLogs is the journals and the recent index=_internal events.
	PartLogs = "logs"
	// PartDoctor is doctor's report, the host facts, the versions, the
	// backup and configuration-history status and ClickHouse's parts,
	// errors and merges.
	PartDoctor = "doctor"
)

// Parts lists the parts in the order the form and `--parts` show them.
var Parts = []string{PartConfig, PartStores, PartLogs, PartDoctor}

// ParseParts reads a comma list of parts; "" is every part. An unknown
// name is an error naming the four.
func ParseParts(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return append([]string(nil), Parts...), nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !knownPart(p) {
			return nil, fmt.Errorf("unknown part %q: the parts are %s", p, strings.Join(Parts, ", "))
		}
		if !contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no part named: the parts are " + strings.Join(Parts, ", "))
	}
	return out, nil
}

// NormalizeParts validates a list the way ParseParts validates a comma
// list: nil or empty is every part, an unknown name is an error.
func NormalizeParts(parts []string) ([]string, error) {
	return ParseParts(strings.Join(parts, ","))
}

func knownPart(p string) bool { return contains(Parts, p) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// Options says how to collect a support bundle.
type Options struct {
	Paths install.Paths
	// Sys runs journalctl and doctor's commands; nil is a quiet one, in
	// rehearsal when Paths.Root is not "/".
	Sys *install.Sys
	// Since is the window for the journals and index=_internal; 0 is an
	// hour.
	Since time.Duration
	// Parts are the parts to include; nil is every one.
	Parts []string
	// Client reads ClickHouse; nil opens one from engine.env when that
	// is readable, and leaves the ClickHouse files out otherwise.
	Client  *ch.Client
	DB      string
	Version string
	// Dir is where Build writes the archive; "" is the system's
	// temporary directory. Out is the archive's exact path instead.
	Dir string
	Out string
	// Now is for tests.
	Now func() time.Time
}

// File is one file in a bundle with its size.
type File struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// Manifest says what went into a bundle and what did not; it is
// bundle.json inside the archive, and what the About page lists before
// anything is sent.
type Manifest struct {
	Created       string   `json:"created"`
	EngineVersion string   `json:"engine_version"`
	Since         string   `json:"since"`
	Parts         []string `json:"parts"`
	Files         []File   `json:"files"`
	Missing       []string `json:"missing"`  // "<file>: <why>"
	Excluded      []string `json:"excluded"` // never included, by design
	Redaction     string   `json:"redaction"`
	// Bytes is the archive's size, known once it is written; 0 inside
	// bundle.json.
	Bytes int64 `json:"bytes,omitempty"`
}

// Names lists the files in the order they were added.
func (m *Manifest) Names() []string {
	out := make([]string, 0, len(m.Files))
	for _, f := range m.Files {
		out = append(out, f.Name)
	}
	return out
}

// Has says whether the bundle holds a file of that name.
func (m *Manifest) Has(name string) bool {
	for _, f := range m.Files {
		if f.Name == name {
			return true
		}
	}
	return false
}

// Result is a built bundle: where it is and what it holds.
type Result struct {
	Path     string    `json:"path"`
	Manifest *Manifest `json:"manifest"`
}

// Redacted replaces a secret in a bundle.
const Redacted = "REDACTED"

// secretKeys are the JSON keys whose string values are secrets or
// derived from one. The match is exact and case-insensitive, so the
// "tokens" list of a HEC input keeps its names and loses its secrets.
var secretKeys = map[string]bool{
	"token": true, "secret": true, "password": true, "password_hash": true, "hash": true, "secret_hash": true,
	"client_secret": true, "bind_password": true, "private_key": true, "key": true,
	"clickhouse_password": true, "clickhouse_search_password": true,
	"url":         true, // an alert's webhook URL carries its secret
	"routing_key": true, // a PagerDuty destination's integration key
}

var excludedAlways = []string{
	"etc/logline/master.key", "engine/vector/secrets.json", "engine/sessions.json", "engine/sessions/", "engine/tokens.json",
	"engine/audit/", "engine/history/", "etc/logline/tls/*.key",
}

// RedactionLine is the sentence bundle.json and the About page carry
// about what was redacted.
var RedactionLine = "values under the keys " + strings.Join(sortedKeys(secretKeys), ", ") + " and every password hash in users.xml are " + Redacted

// Build writes the bundle as a file of mode 0600 (o.Out, or a fresh
// name under o.Dir) and returns its path and manifest. A failure leaves
// no file behind.
func Build(ctx context.Context, o Options) (*Result, error) {
	path := o.Out
	if path == "" {
		dir := o.Dir
		if dir == "" {
			dir = os.TempDir()
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		name, err := bundleName(o)
		if err != nil {
			return nil, err
		}
		path = filepath.Join(dir, name)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- the bundle file the operator names, O_EXCL
	if err != nil {
		return nil, err
	}
	return writeFile(ctx, f, path, o, func() { os.Remove(path) }) // best effort: a half-written bundle is worth nothing
}

// bundleName is a fresh archive name: the time and six random bytes.
func bundleName(o Options) (string, error) {
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	return fmt.Sprintf("logline-support-%s-%s.tar.gz", now().UTC().Format("20060102T150405Z"), hex.EncodeToString(rnd[:])), nil
}

// writeFile writes the bundle into f, opened at path, closes it and
// says what it holds; on a failure remove takes the file away.
func writeFile(ctx context.Context, f *os.File, path string, o Options, remove func()) (*Result, error) {
	m, err := Write(ctx, f, o)
	var size int64
	if err == nil {
		var st os.FileInfo
		if st, err = f.Stat(); err == nil {
			size = st.Size()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		remove()
		return nil, err
	}
	m.Bytes = size
	return &Result{Path: path, Manifest: m}, nil
}

// buildInside is Build for the root helper, into dir under root, a
// directory the engine's user writes: dir must be a directory, not a
// link, and the archive is created through root, so it lands inside
// root whatever is swapped in meanwhile.
func buildInside(ctx context.Context, root, dir string, o Options) (*Result, error) {
	rel, err := filepath.Rel(root, dir)
	if err != nil || !within(root, dir) {
		return nil, fmt.Errorf("%s is not inside %s", dir, root)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if st, err := r.Lstat(rel); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	name, err := bundleName(o)
	if err != nil {
		return nil, err
	}
	relFile := filepath.Join(rel, name)
	f, err := r.OpenFile(relFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return writeFile(ctx, f, filepath.Join(dir, name), o, func() { r.Remove(relFile) }) // best effort: as in Build
}

// Write writes the bundle to w and says what it holds.
func Write(ctx context.Context, w io.Writer, o Options) (*Manifest, error) {
	if o.Since <= 0 {
		o.Since = time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.DB == "" {
		o.DB = "logline"
	}
	if o.Sys == nil {
		o.Sys = &install.Sys{Log: &install.Log{Out: io.Discard}, Rehearsal: o.Paths.Root != "/" && o.Paths.Root != ""}
	}
	parts, err := NormalizeParts(o.Parts)
	if err != nil {
		return nil, err
	}
	p := o.Paths
	b := &bundler{p: p, sys: o.Sys, o: o, now: o.Now().UTC(), m: &Manifest{Excluded: excludedAlways, Parts: parts, Files: []File{}, Missing: []string{}}}
	gz := gzip.NewWriter(w)
	b.tw = tar.NewWriter(gz)
	has := func(part string) bool { return contains(parts, part) }

	if has(PartDoctor) {
		b.doctor(ctx)
		b.facts(ctx)
		b.copy("versions.json", p.Versions(), nil)
	}
	if has(PartConfig) {
		b.copy("config/engine.env", p.EngineEnv(), redactEnv)
		b.copy("config/engine.local.env", p.EngineLocalEnv(), redactEnv)
		b.copy("config/install.json", p.State(), redactJSON)
		b.copy("config/clickhouse/config.xml", p.ClickHouseConfig(), nil)
		b.copy("config/clickhouse/users.xml", p.ClickHouseUsers(), redactXMLHashes)
		b.copy("config/clickhouse/config.d/cluster.xml", p.ClickHouseClusterConfig(), redactXMLSecrets)
		b.copy("config/cluster.json", p.ClusterState(), nil)
		for _, u := range []string{install.EngineUnit, install.VectorUnit, install.ClickHouseUnit, install.HelperUnit, install.BackupUnit, install.BackupTimer} {
			b.copy("config/units/"+u, p.Unit(u), nil)
		}
		b.copy("vector/vector.yaml", filepath.Join(p.VectorConfig(), "vector.yaml"), nil)
	}
	if has(PartStores) {
		for _, f := range []string{"inputs.json", "sourcetypes.json", "roles.json", "users.json", "sso.json", "dashboards.json", "retention.json", "retention-state.json", "searches.json", "saved-state.json", "mail.json", "egress.json", "lookups.json", "agents.json", "agent-groups.json", "agent-keys.json", "destinations.json"} {
			b.copy("engine/"+f, filepath.Join(p.EngineData(), f), redactJSON)
		}
	}
	if has(PartDoctor) {
		b.copy("backup-status.json", p.BackupStatus(), nil)
		b.copy("config-git-status.json", confgit.StatusPath(p.EngineData()), nil)
		b.copy("config-git-remote-status.json", filepath.Join(p.EngineData(), confgit.DirName, confgit.RemoteStatusFile), nil)
	}
	if has(PartLogs) {
		b.journals(ctx)
	}
	if has(PartLogs) || has(PartDoctor) {
		b.clickhouse(ctx, has(PartLogs), has(PartDoctor))
	}

	b.m.Created = b.now.Format(time.RFC3339)
	b.m.EngineVersion = o.Version
	b.m.Since = o.Since.String()
	b.m.Redaction = RedactionLine
	// bundle.json lists itself too, so the manifest the page shows and
	// the file in the archive name the same files.
	b.m.Files = append(b.m.Files, File{Name: "bundle.json"})
	data, _ := json.MarshalIndent(b.m, "", "  ") // cannot fail: strings, integers and string lists
	data = append(data, '\n')
	b.m.Files = b.m.Files[:len(b.m.Files)-1]
	b.add("bundle.json", data)
	if err := b.tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return b.m, b.err
}

type bundler struct {
	p   install.Paths
	sys *install.Sys
	o   Options
	now time.Time
	tw  *tar.Writer
	m   *Manifest
	err error
}

func (b *bundler) add(name string, data []byte) {
	if b.err != nil {
		return
	}
	hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: b.now, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
	if err := b.tw.WriteHeader(hdr); err != nil {
		b.err = err
		return
	}
	if _, err := b.tw.Write(data); err != nil {
		b.err = err
		return
	}
	b.m.Files = append(b.m.Files, File{Name: name, Size: int64(len(data))})
}

func (b *bundler) miss(name, why string) {
	b.m.Missing = append(b.m.Missing, name+": "+why)
}

// copy adds a file after passing it through redact, when there is one.
// A file that is not there is not a miss worth a line; one that cannot
// be read or redacted is, and so is anything but a regular file
// (readPart).
func (b *bundler) copy(name, path string, redact func([]byte) ([]byte, error)) {
	data, err := readPart(b.p.EngineData(), path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		b.miss(name, err.Error())
		return
	}
	if redact != nil {
		if data, err = redact(data); err != nil {
			b.miss(name, "not included: "+err.Error())
			return
		}
	}
	b.add(name, data)
}

func (b *bundler) doctor(ctx context.Context) {
	var buf bytes.Buffer
	rep := install.Doctor(ctx, b.p, b.sys)
	if err := rep.JSON(&buf); err != nil {
		b.miss("doctor.json", err.Error())
		return
	}
	b.add("doctor.json", buf.Bytes())
}

func (b *bundler) facts(ctx context.Context) {
	data, err := json.MarshalIndent(install.Gather(ctx, b.sys), "", "  ")
	if err != nil {
		b.miss("facts.json", err.Error())
		return
	}
	b.add("facts.json", append(data, '\n'))
}

func (b *bundler) journals(ctx context.Context) {
	if b.sys.Rehearsal {
		return
	}
	since := fmt.Sprintf("-%ds", int(b.o.Since.Seconds()))
	for _, u := range []string{install.EngineUnit, install.HelperUnit, install.VectorUnit, install.ClickHouseUnit, install.BackupUnit} {
		out, err := b.sys.Quiet(ctx, "journalctl", "-u", u, "--since", since, "--no-pager", "-o", "short-iso")
		if err != nil {
			why := err.Error()
			var exit *exec.ExitError
			if errors.As(err, &exit) && len(exit.Stderr) > 0 {
				// journalctl says why on its last line (no access, no such
				// unit); the lines before are a hint about groups.
				why = lastLine(string(exit.Stderr))
			}
			b.miss("journal/"+u+".log", why)
			continue
		}
		b.add("journal/"+u+".log", []byte(out))
	}
}

// clickhouse adds the recent index=_internal events (the logs part) and
// what system.parts, system.errors and system.merges say (the doctor
// part), through the client given or one from engine.env.
func (b *bundler) clickhouse(ctx context.Context, logs, doctor bool) {
	c := b.o.Client
	if c == nil {
		env, err := install.ReadEnv(b.p.EngineEnv())
		if err != nil || env["LOGLINE_CH_DSN"] == "" {
			b.miss("clickhouse/", "no ClickHouse client: engine.env not readable here (run as root)")
			return
		}
		if c, err = ch.Open(env["LOGLINE_CH_DSN"], b.o.DB); err != nil {
			b.miss("clickhouse/", err.Error())
			return
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var queries []struct{ name, sql string }
	if logs {
		queries = append(queries, struct{ name, sql string }{"internal/events.jsonl", fmt.Sprintf("SELECT * EXCEPT (fields) FROM `%s`.`events` WHERE `index` = '_internal' AND `_time` > now() - INTERVAL %d SECOND ORDER BY `_time` DESC LIMIT 2000", b.o.DB, int(b.o.Since.Seconds()))})
	}
	if doctor {
		queries = append(queries,
			struct{ name, sql string }{"clickhouse/parts.jsonl", fmt.Sprintf("SELECT `table`, count() AS parts, sum(rows) AS rows, sum(bytes_on_disk) AS bytes, min(min_time) AS oldest, max(max_time) AS newest FROM system.parts WHERE active AND database = '%s' GROUP BY `table` ORDER BY `table`", b.o.DB)},
			struct{ name, sql string }{"clickhouse/errors.jsonl", "SELECT name, value, last_error_time, last_error_message FROM system.errors WHERE value > 0 ORDER BY value DESC LIMIT 50"},
			struct{ name, sql string }{"clickhouse/merges.jsonl", "SELECT `table`, elapsed, progress, num_parts, total_size_bytes_compressed FROM system.merges"})
	}
	for _, q := range queries {
		res, err := c.Query(cctx, q.sql)
		if err != nil {
			b.miss(q.name, err.Error())
			continue
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, row := range res.Rows {
			m := make(map[string]any, len(row))
			for i, col := range res.Columns {
				if i < len(row) {
					m[col] = row[i]
				}
			}
			if err := enc.Encode(m); err != nil {
				b.miss(q.name, err.Error())
				break
			}
		}
		b.add(q.name, buf.Bytes())
	}
}

// redactEnv blanks the values of variables that hold a password, and
// the password inside a URL (the ClickHouse DSN). Encrypted values are
// redacted like clear ones: a bundle travels.
func redactEnv(data []byte) ([]byte, error) {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(k))
		switch {
		case strings.Contains(key, "PASSWORD"), strings.Contains(key, "SECRET"), strings.Contains(key, "TOKEN"):
			lines[i] = k + "=" + Redacted
		case strings.Contains(v, "://"):
			if u, err := url.Parse(strings.Trim(strings.TrimSpace(v), `"`)); err == nil && u.User != nil {
				if _, has := u.User.Password(); has {
					u.User = url.UserPassword(u.User.Username(), Redacted)
					lines[i] = k + "=" + u.String()
				}
			}
		}
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// redactJSON replaces every string under a secret key, at any depth.
func redactJSON(data []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	redactValue(v)
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func redactValue(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if secretKeys[strings.ToLower(k)] {
				if s, ok := val.(string); ok && s != "" {
					x[k] = Redacted
				}
				continue
			}
			redactValue(val)
		}
	case []any:
		for _, item := range x {
			redactValue(item)
		}
	}
}

var hashRe = regexp.MustCompile(`<password_sha256_hex>[^<]*</password_sha256_hex>`)

func redactXMLHashes(data []byte) ([]byte, error) {
	return hashRe.ReplaceAll(data, []byte("<password_sha256_hex>"+Redacted+"</password_sha256_hex>")), nil
}

// xmlSecretRe matches the interserver credential and the cluster secret
// in cluster.xml.
var xmlSecretRe = regexp.MustCompile(`<(password|secret)>[^<]*</(password|secret)>`)

func redactXMLSecrets(data []byte) ([]byte, error) {
	return xmlSecretRe.ReplaceAll(data, []byte("<$1>"+Redacted+"</$2>")), nil
}

// lastLine is the last non-empty line of a command's stderr: journalctl
// puts its hint about groups first and the refusal last.
func lastLine(s string) string {
	parts := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(parts[len(parts)-1])
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ReadFile returns one file from a bundle archive, for the preview
// before sending. The name must be one of the manifest's; a name the
// archive lacks is os.ErrNotExist.
func ReadFile(path, name string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a bundle the operator names
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// The engine's own bundle, written by the root helper; a tar entry reads no further than its header's size.
	// nosemgrep: logline-unbounded-decompression
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, os.ErrNotExist
		}
		if err != nil {
			return nil, err
		}
		if hdr.Name == name {
			return io.ReadAll(tr)
		}
	}
}

// IsText says whether a bundle file reads as text: valid UTF-8 without
// a NUL byte in its first kilobytes. Every file a bundle holds today is
// text; the check keeps a future binary out of the drawer.
func IsText(data []byte) bool {
	head := data
	if len(head) > 8192 {
		head = head[:8192]
		// The cut may fall inside a multi-byte sequence; drop it.
		for i := 0; i < 3 && len(head) > 0 && !utf8.Valid(head); i++ {
			head = head[:len(head)-1]
		}
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return false
	}
	return utf8.Valid(head)
}
