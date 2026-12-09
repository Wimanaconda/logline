// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package geoip

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/chsql"
	"github.com/Wimanaconda/logline/internal/state"
)

// UploadsDir is the directory under the engine's data directory that
// holds uploads waiting for a yes; the backups leave it out.
const UploadsDir = "geoip-uploads"

// MaxUpload is the largest file an upload may be. The City files are a
// few hundred megabytes; this leaves room.
const MaxUpload = 4 << 30

// uploadTTL is how long an upload nobody loaded is kept.
const uploadTTL = 24 * time.Hour

// readyFor is how long a node found ready is not asked again.
const readyFor = time.Minute

// Errors.
var (
	ErrNoUpload = errors.New("no such upload; it was loaded, discarded or is more than a day old: upload the file again")
	ErrBusy     = errors.New("a GeoIP database is being loaded; wait for it to finish")
	ErrNone     = errors.New("no GeoIP database is loaded")
)

// Manager loads, reports and removes the GeoIP database, and answers
// searches with the dictionaries to read. One per engine.
type Manager struct {
	State state.Store
	// DB is the events database the table and dictionaries live in.
	DB string
	// Dir is the engine's data directory; uploads wait under
	// Dir/geoip-uploads. "" takes no uploads (LoadFile still works).
	Dir string
	// Nodes are the data nodes whose ClickHouse searches run on: this
	// host alone, or every data node of a cluster. The first is where a
	// load writes its rows.
	Nodes  func() []Node
	Logger *slog.Logger

	mu    sync.Mutex
	load  *LoadStatus
	ok    map[string]okAt // node name -> the version found ready, and when
	repl  *bool
	reply sync.Mutex
}

type okAt struct {
	version int
	at      time.Time
}

// LoadStatus is a load as the Lookups page follows it.
type LoadStatus struct {
	State string `json:"state"` // running, done, failed
	// Phase is what a running load does: reading (writing the rows),
	// checking, preparing (the dictionaries on each node), swapping.
	Phase    string    `json:"phase,omitempty"`
	File     string    `json:"file,omitempty"`
	Title    string    `json:"title,omitempty"`
	Rows     int64     `json:"rows"`
	Total    int64     `json:"total"`
	Nodes    int       `json:"nodes,omitempty"`
	NodeDone int       `json:"nodes_done,omitempty"`
	Error    string    `json:"error,omitempty"`
	By       string    `json:"by,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitzero"`
	Version  int       `json:"version,omitempty"`
}

func (m *Manager) logger() *slog.Logger {
	if m.Logger == nil {
		return slog.Default()
	}
	return m.Logger
}

// Doc reads geoip.json.
func (m *Manager) Doc() (Doc, string, error) {
	var d Doc
	if m.State == nil {
		return d, state.Absent, nil
	}
	ver, err := state.ReadJSON(m.State, DocName, &d)
	return d, ver, err
}

// Current is the loaded database, nil when there is none.
func (m *Manager) Current() (*Meta, error) {
	d, _, err := m.Doc()
	return d.Active, err
}

// Status is the last load this engine ran, nil when it ran none.
func (m *Manager) Status() *LoadStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.load == nil {
		return nil
	}
	s := *m.load
	return &s
}

func (m *Manager) setStatus(fn func(*LoadStatus)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.load != nil {
		fn(m.load)
	}
}

func (m *Manager) nodes() []Node {
	if m.Nodes == nil {
		return nil
	}
	var out []Node
	for _, n := range m.Nodes() {
		if n.Client != nil {
			out = append(out, n)
		}
	}
	return out
}

// replicated says whether the table is replicated, asked once of the
// first node.
func (m *Manager) replicated(ctx context.Context, n Node) (bool, error) {
	m.reply.Lock()
	defer m.reply.Unlock()
	if m.repl != nil {
		return *m.repl, nil
	}
	r, err := IsReplicated(ctx, n.Client)
	if err != nil {
		return false, err
	}
	m.repl = &r
	return r, nil
}

// ---- uploads -------------------------------------------------------------------

var idRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

func (m *Manager) uploads() string { return filepath.Join(m.Dir, UploadsDir) }

// Stage keeps an upload under the data directory, reads it whole and
// answers what it holds, with an id that Load takes. Nothing is loaded.
func (m *Manager) Stage(r io.Reader, name string) (*Review, error) {
	if m.Dir == "" {
		return nil, errors.New("this engine has no data directory to keep an upload in")
	}
	m.expire()
	if err := os.MkdirAll(m.uploads(), 0o750); err != nil {
		return nil, err
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(b[:])
	file := filepath.Join(m.uploads(), id+".upload")
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640) // #nosec G304 -- an upload under the data directory named by a random hex id, O_EXCL
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(file) // best effort: a partial upload is useless
		return nil, fmt.Errorf("receiving the file: %w", err)
	}
	src, err := Open(file, name)
	if err != nil {
		os.Remove(file) // best effort: a file that is not a database is not kept
		return nil, err
	}
	rv, err := src.Review(name)
	if err != nil {
		os.Remove(file) // best effort: as above
		return nil, err
	}
	rv.ID = id
	data, err := json.Marshal(rv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(m.uploads(), id+".json"), data, 0o640); err != nil {
		os.Remove(file) // best effort: an upload without its review cannot be loaded
		return nil, err
	}
	return rv, nil
}

// Staged is an upload's review and file.
func (m *Manager) Staged(id string) (*Review, string, error) {
	if !idRe.MatchString(id) || m.Dir == "" {
		return nil, "", ErrNoUpload
	}
	data, err := os.ReadFile(filepath.Join(m.uploads(), id+".json")) // #nosec G304 -- an upload's record under the data directory, named by a checked hex id
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", ErrNoUpload
	}
	if err != nil {
		return nil, "", err
	}
	var rv Review
	if err := json.Unmarshal(data, &rv); err != nil {
		return nil, "", err
	}
	file := filepath.Join(m.uploads(), id+".upload")
	if _, err := os.Stat(file); err != nil {
		return nil, "", ErrNoUpload
	}
	return &rv, file, nil
}

// Discard removes an upload.
func (m *Manager) Discard(id string) error {
	if !idRe.MatchString(id) || m.Dir == "" {
		return ErrNoUpload
	}
	err1 := os.Remove(filepath.Join(m.uploads(), id+".upload"))
	err2 := os.Remove(filepath.Join(m.uploads(), id+".json"))
	if errors.Is(err1, os.ErrNotExist) && errors.Is(err2, os.ErrNotExist) {
		return ErrNoUpload
	}
	return nil
}

// expire removes uploads older than a day.
func (m *Manager) expire() {
	entries, err := os.ReadDir(m.uploads())
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if err == nil && time.Since(info.ModTime()) > uploadTTL {
			os.Remove(filepath.Join(m.uploads(), e.Name())) // best effort: the next upload tries again
		}
	}
}

// ---- loading -------------------------------------------------------------------

// Start loads an upload in the background; Status follows it. It
// refuses while another load runs on this engine.
func (m *Manager) Start(id, by string) (*LoadStatus, error) {
	rv, file, err := m.Staged(id)
	if err != nil {
		return nil, err
	}
	st, err := m.begin(rv, by)
	if err != nil {
		return nil, err
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		meta, err := m.run(ctx, file, rv, by)
		if err == nil {
			m.Discard(id) // best effort: a loaded upload is not needed; the next day's expiry takes it otherwise
			m.logger().Info("GeoIP database loaded", "source", meta.Title, "date", meta.Date, "networks", meta.Networks, "version", meta.Version, "by", by)
		} else {
			m.logger().Warn("GeoIP database not loaded", "file", rv.File, "err", err.Error())
		}
	}()
	return st, nil
}

// LoadFile loads a file and waits for it: the command line's load and
// the API's for scripts.
func (m *Manager) LoadFile(ctx context.Context, file, name, by string) (*Meta, error) {
	src, err := Open(file, name)
	if err != nil {
		return nil, err
	}
	rv := &Review{Format: src.Format, License: LicenseOf(src.Format), File: filepath.Base(name), Date: src.Date, Bytes: src.Bytes}
	if _, err := m.begin(rv, by); err != nil {
		return nil, err
	}
	return m.run(ctx, file, rv, by)
}

func (m *Manager) begin(rv *Review, by string) (*LoadStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.load != nil && m.load.State == "running" {
		return nil, ErrBusy
	}
	m.load = &LoadStatus{State: "running", Phase: "reading", File: rv.File, Title: rv.Title, Total: rv.Rows, By: by, Started: time.Now().UTC()}
	s := *m.load
	return &s, nil
}

// run is a load: the rows into a new version's partition on the first
// node, the counts checked, the dictionaries made and loaded on every
// node, then geoip.json names the new version, and the older ones go.
func (m *Manager) run(ctx context.Context, file string, rv *Review, by string) (meta *Meta, err error) {
	defer func() {
		m.setStatus(func(s *LoadStatus) {
			s.Finished = time.Now().UTC()
			if err != nil {
				s.State, s.Error = "failed", err.Error()
			} else {
				s.State, s.Phase = "done", ""
			}
		})
	}()
	nodes := m.nodes()
	if len(nodes) == 0 {
		return nil, errors.New("no ClickHouse to load the database into")
	}
	src, err := Open(file, rv.File)
	if err != nil {
		return nil, err
	}
	first := nodes[0]
	repl, err := m.replicated(ctx, first)
	if err != nil {
		return nil, err
	}
	version, err := m.claim()
	if err != nil {
		return nil, err
	}
	m.setStatus(func(s *LoadStatus) { s.Version, s.Nodes = version, len(nodes) })
	if err := ensureTable(ctx, first.Client, m.DB, repl, true); err != nil {
		return nil, fmt.Errorf("the GeoIP table: %w", err)
	}
	abandon := func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		first.Client.Exec(dctx, fmt.Sprintf("ALTER TABLE %s.%s DROP PARTITION %d", q(m.DB), q(Table), version)) // best effort: a later load drops what is left
		for _, n := range nodes {
			for _, d := range []string{NetDict(version), LocDict(version)} {
				n.Client.Exec(dctx, "DROP DICTIONARY IF EXISTS "+q(m.DB)+"."+q(d)) // best effort: as above
			}
		}
	}
	counts, err := write(ctx, first.Client, m.DB, version, src, func(c Counts) {
		m.setStatus(func(s *LoadStatus) { s.Rows = c.Rows })
	})
	if err != nil {
		abandon()
		return nil, fmt.Errorf("writing the rows: %w", err)
	}
	if counts.Networks == int64(len(reserved)) {
		abandon()
		return nil, errors.New("the file has no networks with a location")
	}
	m.setStatus(func(s *LoadStatus) { s.Phase, s.Total = "checking", counts.Rows })
	rows, locs, err := tableCounts(ctx, first.Client, m.DB, version)
	if err != nil {
		abandon()
		return nil, err
	}
	if rows != counts.Networks {
		abandon()
		return nil, fmt.Errorf("ClickHouse holds %d rows of the %d written", rows, counts.Networks)
	}
	counts.Locations = locs
	m.setStatus(func(s *LoadStatus) { s.Phase = "preparing" })
	for i, n := range nodes {
		if err := prepare(ctx, n.Client, m.DB, version, rows, repl); err != nil {
			abandon()
			if len(nodes) > 1 {
				return nil, fmt.Errorf("node %s: %w", n.Name, err)
			}
			return nil, err
		}
		m.setStatus(func(s *LoadStatus) { s.NodeDone = i + 1 })
	}
	m.setStatus(func(s *LoadStatus) { s.Phase = "swapping" })
	meta = &Meta{Version: version, Format: rv.Format, License: LicenseOf(rv.Format), File: rv.File, Date: rv.Date, Bytes: rv.Bytes, Counts: counts, LoadedAt: time.Now().UTC(), LoadedBy: by}
	newer := false
	err = state.Update(m.State, DocName, func(data []byte) ([]byte, error) {
		var d Doc
		if len(data) > 0 {
			if err := json.Unmarshal(data, &d); err != nil {
				return nil, err
			}
		}
		if d.Active != nil && d.Active.Version > version {
			newer = true // a load that started later finished first
			return data, nil
		}
		d.Active = meta
		return state.Marshal(d)
	})
	if err != nil {
		abandon()
		return nil, err
	}
	if newer {
		abandon()
		return nil, errors.New("another load finished first and is the one searches read")
	}
	m.forget()
	// The older versions go: their partitions once (a cluster's replicas
	// follow), their dictionaries on every node.
	for i, n := range nodes {
		if err := dropBelow(ctx, n.Client, m.DB, version, i == 0); err != nil {
			m.logger().Warn("an older GeoIP database was not removed; the next load or a search removes it", "node", n.Name, "err", err.Error())
		}
	}
	return meta, nil
}

// claim takes the next version number from geoip.json, so two loads
// never write one partition.
func (m *Manager) claim() (int, error) {
	if m.State == nil {
		return 0, errors.New("no state store")
	}
	version := 0
	err := state.Update(m.State, DocName, func(data []byte) ([]byte, error) {
		var d Doc
		if len(data) > 0 {
			if err := json.Unmarshal(data, &d); err != nil {
				return nil, err
			}
		}
		if d.Next < 1 {
			d.Next = 1
		}
		if d.Active != nil && d.Next <= d.Active.Version {
			d.Next = d.Active.Version + 1
		}
		version = d.Next
		d.Next++
		return state.Marshal(d)
	})
	return version, err
}

// Remove unloads the database: geoip.json names none, then every
// version's dictionaries and rows go. It returns what was loaded.
func (m *Manager) Remove(ctx context.Context) (*Meta, error) {
	var was *Meta
	err := state.Update(m.State, DocName, func(data []byte) ([]byte, error) {
		var d Doc
		if len(data) > 0 {
			if err := json.Unmarshal(data, &d); err != nil {
				return nil, err
			}
		}
		was, d.Active = d.Active, nil
		return state.Marshal(d)
	})
	if err != nil {
		return nil, err
	}
	m.forget()
	var errs []error
	for i, n := range m.nodes() {
		if err := dropBelow(ctx, n.Client, m.DB, 0, i == 0); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Name, err))
		}
	}
	if was == nil {
		return nil, ErrNone
	}
	if len(errs) > 0 {
		m.logger().Warn("GeoIP rows or dictionaries left in ClickHouse; a later load removes them", "err", errors.Join(errs...).Error())
	}
	return was, nil
}

func (m *Manager) forget() {
	m.mu.Lock()
	m.ok = nil
	m.mu.Unlock()
}

// ---- searches ------------------------------------------------------------------

// Resolve is the database a search reads: the active version's
// dictionaries, checked on each of the nodes the search runs on (made
// again where they are missing or failed: a node that joined since the
// load, a ClickHouse that lost them). With none loaded it is
// chsql.ErrNoGeoIP.
func (m *Manager) Resolve(ctx context.Context, nodes []Node) (*chsql.GeoIPDef, error) {
	d, _, err := m.Doc()
	if err != nil {
		return nil, err
	}
	a := d.Active
	if a == nil {
		return nil, chsql.ErrNoGeoIP
	}
	def := &chsql.GeoIPDef{Net: NetDict(a.Version), Loc: LocDict(a.Version)}
	if len(nodes) == 0 {
		return def, nil
	}
	repl, err := m.replicated(ctx, nodes[0])
	if err != nil {
		return nil, fmt.Errorf("iplocation: %w", err)
	}
	for _, n := range nodes {
		if n.Client == nil || m.fresh(n.Name, a.Version) {
			continue
		}
		ok, err := ready(ctx, n.Client, m.DB, a.Version)
		if err == nil && !ok {
			err = prepare(ctx, n.Client, m.DB, a.Version, a.Networks, repl)
		}
		if err != nil {
			where := ""
			if len(nodes) > 1 {
				where = " on node " + n.Name
			}
			return nil, fmt.Errorf("iplocation: the GeoIP database (%s, loaded %s) is not ready in ClickHouse%s: %w; load the file again under Settings, Lookups, GeoIP",
				a.Title, a.LoadedAt.Format("2006-01-02"), where, err)
		}
		if n.Search != nil && n.Search != n.Client {
			if err := canRead(ctx, n.Search, m.DB, a.Version); err != nil {
				return nil, fmt.Errorf("iplocation: %w", err)
			}
		}
		dropBelow(ctx, n.Client, m.DB, a.Version, false) // best effort: an older version's dictionaries a node kept
		m.mu.Lock()
		if m.ok == nil {
			m.ok = map[string]okAt{}
		}
		m.ok[n.Name] = okAt{version: a.Version, at: time.Now()}
		m.mu.Unlock()
	}
	return def, nil
}

func (m *Manager) fresh(node string, version int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	ok, has := m.ok[node]
	return has && ok.version == version && time.Since(ok.at) < readyFor
}

// Tidy removes from a node what no database names: dictionaries of
// versions below the active one, or of every version when none is
// loaded. The engine runs it at start, best effort.
func (m *Manager) Tidy(ctx context.Context, n Node) error {
	d, _, err := m.Doc()
	if err != nil {
		return err
	}
	keep := 0
	if d.Active != nil {
		keep = d.Active.Version
	}
	return dropBelow(ctx, n.Client, m.DB, keep, false)
}
