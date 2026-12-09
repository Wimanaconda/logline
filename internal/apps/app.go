// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package apps installs apps (docs/APPS.md, decisions D117-6 to D117-8 in
// docs/decisions/APPS.md): one JSON document with a manifest and the
// connectors, sourcetypes, dashboards and saved searches it ships. Apps
// come built into the engine, from the library on logline.cloud (signed
// by the site) or from a file; the Manager installs, upgrades and removes
// them and remembers what each one owns.
package apps

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/connector"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/detections"
	"github.com/Wimanaconda/logline/internal/ingest/library"
	"github.com/Wimanaconda/logline/internal/saved"
)

// Format is the app document's format version.
const Format = 1

// MaxSize is the largest app document: the library's limit.
const MaxSize = 1 << 20

// App is an app document.
type App struct {
	Format      int      `json:"format"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Publisher   string   `json:"publisher"`
	Connects    []string `json:"connects,omitempty"` // the services, for the library's filter
	Requires    string   `json:"requires,omitempty"` // the oldest engine version it runs on
	Docs        []string `json:"docs,omitempty"`

	Connectors  []connector.Spec      `json:"connectors,omitempty"`
	Sourcetypes []SourcetypeEntry     `json:"sourcetypes,omitempty"`
	Dashboards  []dashboard.Dashboard `json:"dashboards,omitempty"`
	Searches    []saved.Search        `json:"searches,omitempty"`
	// Detections are Sigma rules, each the text of one rule, for the
	// Detections page (docs/DETECTIONS.md); they arrive disabled.
	Detections []string `json:"detections,omitempty"`
}

// MaxDetections is the most Sigma rules one app ships.
const MaxDetections = 500

// DetectionID is the id one of an app's rules takes on the Detections
// page: its title made an id.
func DetectionID(text string) (string, error) {
	r, _, err := detections.Parse(text)
	if err != nil {
		return "", err
	}
	return detections.AppID(r.Title), nil
}

// SourcetypeEntry is a sourcetype the app ships: a library entry written
// out, or, as a bare string, the name of an entry in the engine's own
// sourcetype library.
type SourcetypeEntry struct {
	library.Entry
	Ref string `json:"-"`
}

func (s SourcetypeEntry) MarshalJSON() ([]byte, error) {
	if s.Ref != "" {
		return json.Marshal(s.Ref)
	}
	return json.Marshal(s.Entry)
}

func (s *SourcetypeEntry) UnmarshalJSON(b []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte(`"`)) {
		return json.Unmarshal(b, &s.Ref)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(&s.Entry)
}

var (
	appNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	connectsRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)
	errTooLarge = fmt.Errorf("an app is at most %d KiB", MaxSize>>10)
)

// Parse reads an app document strictly (unknown keys refused) and checks
// it against this engine (version).
func Parse(data []byte, version string) (*App, error) {
	if len(data) > MaxSize {
		return nil, errTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var a App
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}
	if err := a.Check(version); err != nil {
		return nil, err
	}
	return &a, nil
}

// Check validates an app, resolves its references to the engine's
// sourcetype library and fills its parts' defaults.
func (a *App) Check(version string) error {
	bad := func(f string, args ...any) error {
		return fmt.Errorf("app %s: "+f, append([]any{a.Name}, args...)...)
	}
	switch {
	case a.Format != Format:
		return fmt.Errorf("app %s: format %d; this engine reads format %d", a.Name, a.Format, Format)
	case !appNameRe.MatchString(a.Name):
		return fmt.Errorf("app %q: a name is 1 to 63 of a-z, 0-9 and -", a.Name)
	case !agent.VersionRe.MatchString(a.Version):
		return bad("version %q: MAJOR.MINOR.PATCH", a.Version)
	case strings.TrimSpace(a.Title) == "" || len(a.Title) > 120:
		return bad("a title of 1 to 120 characters")
	case strings.TrimSpace(a.Description) == "" || len(a.Description) > 4000:
		return bad("a description of 1 to 4000 characters")
	case strings.TrimSpace(a.Publisher) == "" || len(a.Publisher) > 120:
		return bad("a publisher of 1 to 120 characters")
	case len(a.Connects) > 10:
		return bad("connects: at most 10")
	case len(a.Connectors)+len(a.Sourcetypes)+len(a.Dashboards)+len(a.Searches)+len(a.Detections) == 0:
		return bad("it ships nothing")
	case len(a.Connectors) > 20 || len(a.Sourcetypes) > 50 || len(a.Dashboards) > 50 || len(a.Searches) > 100 || len(a.Detections) > MaxDetections:
		return bad("at most 20 connectors, 50 sourcetypes, 50 dashboards, 100 saved searches and %d detections", MaxDetections)
	}
	detIDs := map[string]bool{}
	for i, text := range a.Detections {
		id, err := DetectionID(text)
		if err != nil {
			return bad("detection %d: %v", i+1, err)
		}
		if detIDs[id] {
			return bad("detection %s is there twice", id)
		}
		detIDs[id] = true
	}
	for _, c := range a.Connects {
		if !connectsRe.MatchString(c) {
			return bad("connects %q: lower-case words", c)
		}
	}
	if a.Requires != "" {
		if !agent.VersionRe.MatchString(a.Requires) {
			return bad("requires %q: a version", a.Requires)
		}
		if version != "" && agent.Older(trimDev(version), a.Requires) {
			return bad("it needs engine %s or later; this one is %s", a.Requires, version)
		}
	}
	names := map[string]bool{}
	for i := range a.Connectors {
		c := &a.Connectors[i]
		if err := c.Check(); err != nil {
			return bad("%v", err)
		}
		if names[c.Name] {
			return bad("connector %s is there twice", c.Name)
		}
		names[c.Name] = true
	}
	stNames := map[string]bool{}
	for i := range a.Sourcetypes {
		s := &a.Sourcetypes[i]
		if s.Ref != "" {
			e, ok := library.Get(s.Ref)
			if !ok {
				return bad("sourcetype %q is not in this engine's library", s.Ref)
			}
			s.Entry = e
		} else if err := library.CheckEntry(&s.Entry); err != nil {
			return bad("sourcetype %s: %v", s.Name, err)
		}
		if stNames[s.Name] {
			return bad("sourcetype %s is there twice", s.Name)
		}
		stNames[s.Name] = true
	}
	ids := map[string]bool{}
	for i := range a.Dashboards {
		d := &a.Dashboards[i]
		if d.ID == "" || dashboard.Reserved(d.ID) {
			return bad("dashboard %q: an id outside the built-ins'", d.ID)
		}
		d.Builtin, d.Reads, d.Owner = false, nil, "app:"+a.Name
		if err := d.Validate(); err != nil {
			return bad("dashboard %s: %v", d.ID, err)
		}
		if ids[d.ID] {
			return bad("dashboard %s is there twice", d.ID)
		}
		ids[d.ID] = true
	}
	ids = map[string]bool{}
	for i := range a.Searches {
		s := &a.Searches[i]
		if s.ID == "" {
			return bad("a saved search without an id")
		}
		s.Builtin, s.Owner, s.Shared = false, "app:"+a.Name, true
		if s.Alert != nil {
			for _, act := range s.Alert.Actions {
				if act.Type == saved.ActionWebhook || act.URL != "" {
					return bad("saved search %s: an app ships no webhook", s.ID)
				}
			}
		}
		if err := s.Validate(); err != nil {
			return bad("saved search %s: %v", s.ID, err)
		}
		if ids[s.ID] {
			return bad("saved search %s is there twice", s.ID)
		}
		ids[s.ID] = true
	}
	return nil
}

// Hosts are every host the app's connectors talk to (D117-2), for the
// page to show before anything is installed.
func (a *App) Hosts() []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range a.Connectors {
		for _, h := range c.Hosts {
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out
}

// AddressHosts are the hosts of the app's connectors that are addresses
// rather than names (connector.IsAddressHost): such an app is installed
// only with its internal endpoints acknowledged (#416).
func (a *App) AddressHosts() []string {
	var out []string
	for _, h := range a.Hosts() {
		if connector.IsAddressHost(h) {
			out = append(out, h)
		}
	}
	return out
}

// Connector is one of the app's connectors.
func (a *App) Connector(name string) (*connector.Spec, bool) {
	for i := range a.Connectors {
		if a.Connectors[i].Name == name {
			return &a.Connectors[i], true
		}
	}
	return nil, false
}

// Marshal writes the app as it is kept: references written out, so an
// installed app does not change when the engine's library does.
func (a *App) Marshal() ([]byte, error) {
	c := *a
	c.Sourcetypes = make([]SourcetypeEntry, len(a.Sourcetypes))
	for i, s := range a.Sourcetypes {
		s.Ref = ""
		c.Sourcetypes[i] = s
	}
	return json.MarshalIndent(c, "", "  ")
}

// trimDev compares a development build as its release.
func trimDev(v string) string {
	if base, pre, ok := strings.Cut(v, "-"); ok && pre == "dev" {
		return base
	}
	return v
}

// ErrNotFound is an app that is not installed or not built in.
var ErrNotFound = errors.New("no such app")
