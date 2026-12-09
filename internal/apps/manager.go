// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package apps

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/detections"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// The documents the manager keeps: the list of installed apps and each
// app as installed.
const (
	listDoc   = "apps.json"
	appPrefix = "apps/"
)

// Source is where an installed app came from (D117-7), and whether
// anyone looked at it before it got here (D279-2).
type Source struct {
	Kind      string `json:"kind"` // builtin, library, file
	Publisher string `json:"publisher,omitempty"`
	Official  bool   `json:"official,omitempty"`
	Item      string `json:"item,omitempty"`    // the library's address
	Library   int    `json:"library,omitempty"` // the library's version number
	// Reviewed and Reviewer come from the library's envelope: when its
	// staff approved the version. A library version from before the
	// library reviewed apps has neither; a file never has them.
	Reviewed *time.Time `json:"reviewed,omitempty"`
	Reviewer string     `json:"reviewer,omitempty"`
	// InternalEndpoints says the administrator who installed the app
	// acknowledged that its connectors reach addresses inside the
	// network (#416): their calls are exempt from the outbound address
	// policy's loopback and private rules.
	InternalEndpoints bool `json:"internal_endpoints,omitempty"`
}

// Source kinds.
const (
	FromBuiltin = "builtin"
	FromLibrary = "library"
	FromFile    = "file"
)

// Review says in a few words who looked at the app before it was
// installed: the page and `logline apps` print the same.
func (s Source) Review() string {
	switch {
	case s.Kind == FromBuiltin:
		return "built into the engine"
	case s.Kind == FromLibrary && s.Reviewed != nil && !s.Reviewed.IsZero():
		who := s.Reviewer
		if who == "" {
			who = Reviewer
		}
		return "reviewed by " + who + " on " + s.Reviewed.UTC().Format("2006-01-02")
	case s.Kind == FromLibrary:
		return "published before review existed"
	default:
		return "unreviewed: from a file, published by " + s.Publisher
	}
}

// Object is something an app installed, with the hash of its content as
// installed, so a change the operator made is told from the app's own.
type Object struct {
	Kind string `json:"kind"` // sourcetype, dashboard, search
	ID   string `json:"id"`
	Hash string `json:"hash"`
}

// Installed is an installed app.
type Installed struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Title       string    `json:"title"`
	Source      Source    `json:"source"`
	Hosts       []string  `json:"hosts,omitempty"`
	Connectors  []string  `json:"connectors,omitempty"`
	Objects     []Object  `json:"objects"`
	InstalledAt time.Time `json:"installed_at"`
	InstalledBy string    `json:"installed_by"`
}

// Sourcetypes, Dashboards and Searches are the stores an app writes to.
type Sourcetypes interface {
	Sourcetypes() ([]ingest.Sourcetype, error)
	SaveSourcetype(ingest.Sourcetype) error
	RemoveSourcetype(name string) error
}

type Dashboards interface {
	Get(id string) (dashboard.Dashboard, error)
	Create(d dashboard.Dashboard) (dashboard.Dashboard, error)
	Update(d dashboard.Dashboard, version time.Time) (dashboard.Dashboard, error)
	Delete(id string) error
}

type Searches interface {
	Get(id string) (saved.Search, error)
	Create(s saved.Search) (saved.Search, error)
	Update(s saved.Search, version time.Time) (saved.Search, error)
	Delete(id string) error
}

// Detections is the Detections page's store, which an app's Sigma
// rules go to (internal/detections).
type Detections interface {
	Get(id string) (detections.Detection, error)
	InstallFromApp(id, text, app, by string) error
	Delete(id string) error
}

// Manager installs, upgrades and removes apps.
type Manager struct {
	St          state.Store
	Sourcetypes Sourcetypes
	Dashboards  Dashboards
	Searches    Searches
	// Detections takes an app's Sigma rules; nil refuses an app that
	// ships some.
	Detections Detections
	// Version is the engine's, which an app's requires is checked against.
	Version string
	// InUse names the connector inputs that use an app's connectors; an
	// app in use is not removed.
	InUse func(app string) []string
	Now   func() time.Time

	mu    sync.Mutex
	cache map[string]*App // name@version -> parsed app
}

// Result says what an install, an upgrade or a removal did.
type Result struct {
	App      string   `json:"app"`
	Version  string   `json:"version"`
	From     string   `json:"from,omitempty"` // the version replaced
	Created  []string `json:"created,omitempty"`
	Updated  []string `json:"updated,omitempty"`
	Adopted  []string `json:"adopted,omitempty"` // already there, identical
	Kept     []string `json:"kept,omitempty"`    // the operator changed them; left as they are
	Removed  []string `json:"removed,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// SourcetypesChanged says whether the result changed a sourcetype, which
// Vector parses with only once the inputs are applied.
func (r *Result) SourcetypesChanged() bool {
	for _, list := range [][]string{r.Created, r.Updated, r.Removed} {
		for _, x := range list {
			if strings.HasPrefix(x, "sourcetype ") {
				return true
			}
		}
	}
	return false
}

// ConflictError is an object the app would install that is someone
// else's: nothing was written.
type ConflictError struct{ Objects []string }

func (e *ConflictError) Error() string {
	return "these exist and are not this app's: " + strings.Join(e.Objects, ", ") + "; rename or remove them first"
}

// List is the installed apps, by name.
func (m *Manager) List() ([]Installed, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.list()
}

func (m *Manager) list() ([]Installed, error) {
	var all []Installed
	if err := state.Get(m.St, listDoc, &all); err != nil && !errors.Is(err, state.ErrNotFound) {
		return nil, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name < all[j].Name })
	return all, nil
}

// Get is an installed app and its document.
func (m *Manager) Get(name string) (Installed, *App, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.list()
	if err != nil {
		return Installed{}, nil, err
	}
	for _, in := range all {
		if in.Name == name {
			a, err := m.load(in)
			return in, a, err
		}
	}
	return Installed{}, nil, ErrNotFound
}

func (m *Manager) load(in Installed) (*App, error) {
	key := in.Name + "@" + in.Version
	if a, ok := m.cache[key]; ok {
		return a, nil
	}
	data, _, err := m.St.Read(appPrefix + in.Name + ".json")
	if err != nil {
		return nil, fmt.Errorf("the document of app %s: %w", in.Name, err)
	}
	a, err := Parse(data, "")
	if err != nil {
		return nil, err
	}
	if m.cache == nil {
		m.cache = map[string]*App{}
	}
	m.cache[key] = a
	return a, nil
}

// Connector finds an installed connector by its reference, "app/name".
func (m *Manager) Connector(ref string) (*App, int, error) {
	app, name, ok := strings.Cut(ref, "/")
	if !ok {
		return nil, 0, fmt.Errorf("%q: a connector is app/name", ref)
	}
	_, a, err := m.Get(app)
	if err != nil {
		return nil, 0, fmt.Errorf("connector %s: %w", ref, err)
	}
	for i := range a.Connectors {
		if a.Connectors[i].Name == name {
			return a, i, nil
		}
	}
	return nil, 0, fmt.Errorf("app %s has no connector %s", app, name)
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// step is one object of an install.
type step struct {
	kind, id string
	action   string // create, update, adopt, keep, conflict
	st       *ingest.Sourcetype
	dash     *dashboard.Dashboard
	search   *saved.Search
	// det is a Sigma rule's text; app and by are who installs it.
	det     string
	app, by string
	version time.Time // the stored copy's, for an update
	oldHash string
}

// detectionDocs are the state documents of the rules an install or a
// removal may write, for the snapshot.
func detectionDocs(steps []step, objs []Object) []string {
	var out []string
	for _, s := range steps {
		if s.kind == "detection" {
			out = append(out, detections.Prefix+s.id+".json")
		}
	}
	for _, o := range objs {
		if o.Kind == "detection" {
			out = append(out, detections.Prefix+o.ID+".json")
		}
	}
	return out
}

// Install installs an app, or upgrades the installed one to it: what the
// app owned and the operator did not change is replaced, what the
// operator changed is kept, and what is someone else's is a conflict
// (nothing is written). It is all or nothing: the documents are put
// back should a write fail.
func (m *Manager) Install(a *App, src Source, by string) (*Result, error) {
	if err := a.Check(m.Version); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.list()
	if err != nil {
		return nil, err
	}
	var prev *Installed
	for i := range all {
		if all[i].Name == a.Name {
			prev = &all[i]
		}
	}
	owned := map[string]Object{}
	if prev != nil {
		for _, o := range prev.Objects {
			owned[o.Kind+":"+o.ID] = o
		}
	}
	res := &Result{App: a.Name, Version: a.Version}
	if prev != nil {
		res.From = prev.Version
	}
	steps, err := m.plan(a, owned, by)
	if err != nil {
		return nil, err
	}
	var conflicts []string
	for _, s := range steps {
		if s.action == "conflict" {
			conflicts = append(conflicts, s.kind+" "+s.id)
		}
	}
	if len(conflicts) > 0 {
		return nil, &ConflictError{Objects: conflicts}
	}
	// What the old version owned and the new one does not ship.
	inNew := map[string]bool{}
	for _, s := range steps {
		inNew[s.kind+":"+s.id] = true
	}
	var gone []Object
	for k, o := range owned {
		if !inNew[k] {
			gone = append(gone, o)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].Kind+gone[i].ID < gone[j].Kind+gone[j].ID })

	snap, err := takeSnapshot(m.St, a.Name, detectionDocs(steps, gone))
	if err != nil {
		return nil, err
	}
	rec := Installed{Name: a.Name, Version: a.Version, Title: a.Title, Source: src, Hosts: a.Hosts(), InstalledAt: m.now().UTC().Truncate(time.Second), InstalledBy: by}
	for _, c := range a.Connectors {
		rec.Connectors = append(rec.Connectors, c.Name)
	}
	apply := func() error {
		for _, s := range steps {
			name := s.kind + " " + s.id
			switch s.action {
			case "keep":
				res.Kept = append(res.Kept, name)
				rec.Objects = append(rec.Objects, Object{Kind: s.kind, ID: s.id, Hash: s.oldHash})
				continue
			case "adopt":
				res.Adopted = append(res.Adopted, name)
			case "create":
				res.Created = append(res.Created, name)
			case "update":
				res.Updated = append(res.Updated, name)
			}
			h, err := m.write(s)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			rec.Objects = append(rec.Objects, Object{Kind: s.kind, ID: s.id, Hash: h})
		}
		for _, o := range gone {
			name := o.Kind + " " + o.ID
			cur, exists, err := m.current(o.Kind, o.ID)
			if err != nil {
				return err
			}
			if !exists {
				continue
			}
			if cur != o.Hash {
				res.Kept = append(res.Kept, name+" (no longer in the app; changed, so left)")
				continue
			}
			if err := m.remove(o.Kind, o.ID); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			res.Removed = append(res.Removed, name)
		}
		data, err := a.Marshal()
		if err != nil {
			return err
		}
		if _, err := m.St.Write(appPrefix+a.Name+".json", data, state.Any); err != nil {
			return err
		}
		var next []Installed
		for _, in := range all {
			if in.Name != a.Name {
				next = append(next, in)
			}
		}
		return state.Put(m.St, listDoc, append(next, rec))
	}
	if err := apply(); err != nil {
		if perr := snap.putBack(); perr != nil {
			return nil, fmt.Errorf("%w; and putting the documents back failed: %v", err, perr)
		}
		return nil, err
	}
	delete(m.cache, a.Name+"@"+a.Version)
	return res, nil
}

// plan decides what happens to each object the app ships.
func (m *Manager) plan(a *App, owned map[string]Object, by string) ([]step, error) {
	sts, err := m.Sourcetypes.Sourcetypes()
	if err != nil {
		return nil, err
	}
	have := map[string]ingest.Sourcetype{}
	for _, st := range sts {
		have[st.Name] = st
	}
	decide := func(s *step, newHash, curHash string, exists, foreign bool) {
		o, mine := owned[s.kind+":"+s.id]
		switch {
		case !exists:
			s.action = "create"
		case foreign:
			s.action = "conflict"
		case mine && curHash == o.Hash:
			s.action = "update"
		case mine:
			s.action, s.oldHash = "keep", o.Hash
		case curHash == newHash:
			s.action = "adopt"
		default:
			s.action = "conflict"
		}
	}
	var steps []step
	for _, e := range a.Sourcetypes {
		st := e.Entry.Sourcetype
		st.Library, st.Builtin = nil, false
		s := step{kind: "sourcetype", id: st.Name, st: &st}
		cur, exists := have[st.Name]
		decide(&s, hashSourcetype(st), hashSourcetype(cur), exists, exists && cur.Builtin)
		steps = append(steps, s)
	}
	for _, d := range a.Dashboards {
		d := d
		d.Owner, d.Private = by, false
		s := step{kind: "dashboard", id: d.ID, dash: &d}
		cur, err := m.Dashboards.Get(d.ID)
		exists := err == nil
		if err != nil && !errors.Is(err, dashboard.ErrNotFound) {
			return nil, err
		}
		decide(&s, hashJSON(d, dashVolatile), hashJSON(cur, dashVolatile), exists, exists && cur.Builtin)
		s.version = cur.UpdatedAt
		steps = append(steps, s)
	}
	for _, sv := range a.Searches {
		sv := sv
		sv.Owner = by
		s := step{kind: "search", id: sv.ID, search: &sv}
		cur, err := m.Searches.Get(sv.ID)
		exists := err == nil
		if err != nil && !errors.Is(err, saved.ErrNotFound) {
			return nil, err
		}
		decide(&s, hashJSON(sv, searchVolatile), hashJSON(cur, searchVolatile), exists, exists && cur.Builtin)
		s.version = cur.UpdatedAt
		// A new search's schedule starts off; the operator turns it on.
		if s.action == "create" && sv.Schedule != nil {
			sch := *sv.Schedule
			sch.Enabled = false
			sv.Schedule = &sch
		}
		steps = append(steps, s)
	}
	if len(a.Detections) > 0 && m.Detections == nil {
		return nil, fmt.Errorf("app %s ships detections, and this engine has no store for them", a.Name)
	}
	for _, text := range a.Detections {
		_, norm, err := detections.Parse(text)
		if err != nil {
			return nil, err
		}
		id, err := DetectionID(text)
		if err != nil {
			return nil, err
		}
		// A rule arrives disabled with the defaults; its hash is its
		// text, so enabling or tuning it is not changing it.
		s := step{kind: "detection", id: id, det: norm, app: a.Name, by: by}
		cur, err := m.Detections.Get(id)
		exists := err == nil
		if err != nil && !errors.Is(err, detections.ErrNotFound) {
			return nil, err
		}
		decide(&s, hashText(norm), hashText(cur.YAML), exists, false)
		steps = append(steps, s)
	}
	return steps, nil
}

func hashText(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// write saves one object and returns the hash of what was stored.
func (m *Manager) write(s step) (string, error) {
	switch s.kind {
	case "sourcetype":
		if err := m.Sourcetypes.SaveSourcetype(*s.st); err != nil {
			return "", err
		}
		h, _, err := m.current("sourcetype", s.id)
		return h, err
	case "dashboard":
		var err error
		if s.action == "create" {
			_, err = m.Dashboards.Create(*s.dash)
		} else {
			_, err = m.Dashboards.Update(*s.dash, time.Time{})
		}
		if err != nil {
			return "", err
		}
		h, _, err := m.current("dashboard", s.id)
		return h, err
	case "search":
		var err error
		if s.action == "create" {
			_, err = m.Searches.Create(*s.search)
		} else {
			_, err = m.Searches.Update(*s.search, time.Time{})
		}
		if err != nil {
			return "", err
		}
		h, _, err := m.current("search", s.id)
		return h, err
	case "detection":
		if err := m.Detections.InstallFromApp(s.id, s.det, s.app, s.by); err != nil {
			return "", err
		}
		h, _, err := m.current("detection", s.id)
		return h, err
	}
	return "", fmt.Errorf("kind %s", s.kind)
}

// current is an object's hash as it is stored now.
func (m *Manager) current(kind, id string) (string, bool, error) {
	switch kind {
	case "sourcetype":
		sts, err := m.Sourcetypes.Sourcetypes()
		if err != nil {
			return "", false, err
		}
		for _, st := range sts {
			if st.Name == id && !st.Builtin {
				return hashSourcetype(st), true, nil
			}
		}
		return "", false, nil
	case "dashboard":
		d, err := m.Dashboards.Get(id)
		if errors.Is(err, dashboard.ErrNotFound) {
			return "", false, nil
		}
		return hashJSON(d, dashVolatile), err == nil, err
	case "search":
		s, err := m.Searches.Get(id)
		if errors.Is(err, saved.ErrNotFound) {
			return "", false, nil
		}
		return hashJSON(s, searchVolatile), err == nil, err
	case "detection":
		if m.Detections == nil {
			return "", false, nil
		}
		d, err := m.Detections.Get(id)
		if errors.Is(err, detections.ErrNotFound) {
			return "", false, nil
		}
		return hashText(d.YAML), err == nil, err
	}
	return "", false, fmt.Errorf("kind %s", kind)
}

func (m *Manager) remove(kind, id string) error {
	switch kind {
	case "sourcetype":
		return m.Sourcetypes.RemoveSourcetype(id)
	case "dashboard":
		return m.Dashboards.Delete(id)
	case "search":
		return m.Searches.Delete(id)
	case "detection":
		if m.Detections == nil {
			return nil
		}
		return m.Detections.Delete(id)
	}
	return fmt.Errorf("kind %s", kind)
}

// ErrInUse is an app whose connectors inputs use.
var ErrInUse = errors.New("connector inputs use this app")

// Remove uninstalls an app: what it installed and the operator did not
// change goes, the rest is kept and named. An app whose connectors an
// input uses is refused.
func (m *Manager) Remove(name string) (*Result, error) {
	if m.InUse != nil {
		if used := m.InUse(name); len(used) > 0 {
			return nil, fmt.Errorf("%w: %s; remove them first", ErrInUse, strings.Join(used, ", "))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	all, err := m.list()
	if err != nil {
		return nil, err
	}
	var in *Installed
	var next []Installed
	for i := range all {
		if all[i].Name == name {
			in = &all[i]
		} else {
			next = append(next, all[i])
		}
	}
	if in == nil {
		return nil, ErrNotFound
	}
	res := &Result{App: name, Version: in.Version}
	snap, err := takeSnapshot(m.St, name, detectionDocs(nil, in.Objects))
	if err != nil {
		return nil, err
	}
	apply := func() error {
		for _, o := range in.Objects {
			label := o.Kind + " " + o.ID
			cur, exists, err := m.current(o.Kind, o.ID)
			if err != nil {
				return err
			}
			switch {
			case !exists:
			case cur != o.Hash:
				res.Kept = append(res.Kept, label)
			default:
				if err := m.remove(o.Kind, o.ID); err != nil {
					return fmt.Errorf("%s: %w", label, err)
				}
				res.Removed = append(res.Removed, label)
			}
		}
		if err := m.St.Remove(appPrefix + name + ".json"); err != nil && !errors.Is(err, state.ErrNotFound) {
			return err
		}
		if next == nil {
			next = []Installed{}
		}
		return state.Put(m.St, listDoc, next)
	}
	if err := apply(); err != nil {
		if perr := snap.putBack(); perr != nil {
			return nil, fmt.Errorf("%w; and putting the documents back failed: %v", err, perr)
		}
		return nil, err
	}
	delete(m.cache, name+"@"+in.Version)
	return res, nil
}

// The fields that change without the content changing.
var (
	dashVolatile   = []string{"created_at", "updated_at", "updated_by", "owner", "builtin", "reads", "private"}
	searchVolatile = []string{"created_at", "updated_at", "updated_by", "owner", "builtin"}
)

func hashSourcetype(st ingest.Sourcetype) string {
	st.Library, st.Builtin = nil, false
	return hashJSON(st, nil)
}

func hashJSON(v any, drop []string) string {
	b, _ := json.Marshal(v) // cannot fail: the stores' own types
	var m map[string]any
	if json.Unmarshal(b, &m) == nil {
		for _, k := range drop {
			delete(m, k)
		}
		b, _ = json.Marshal(m) // cannot fail: decoded JSON; map keys sorted
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// snapshot keeps the documents an install writes, to put them back.
type snapshot struct {
	st   state.Store
	docs map[string][]byte
}

func takeSnapshot(st state.Store, app string, extra []string) (*snapshot, error) {
	s := &snapshot{st: st, docs: map[string][]byte{}}
	for _, name := range append([]string{"sourcetypes.json", "dashboards.json", saved.FileName, listDoc, appPrefix + app + ".json"}, extra...) {
		data, _, err := st.Read(name)
		if errors.Is(err, state.ErrNotFound) {
			s.docs[name] = nil
			continue
		}
		if err != nil {
			return nil, err
		}
		s.docs[name] = data
	}
	return s, nil
}

func (s *snapshot) putBack() error {
	var first error
	for name, data := range s.docs {
		var err error
		if data == nil {
			if err = s.st.Remove(name); errors.Is(err, state.ErrNotFound) {
				err = nil
			}
		} else {
			_, err = s.st.Write(name, data, state.Any)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}
