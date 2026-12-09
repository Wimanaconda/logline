// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package intel

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// The documents (docs/STORE.md).
const (
	FeedPrefix   = "intel/feeds/"
	ListPrefix   = "intel/lists/"
	SettingsDoc  = "intel/settings.json"
	AllowDoc     = "intel/allowlist.json"
	ActiveDoc    = "intel/active.json"
	secretPurpse = "intel-feed-secret" // #nosec G101 -- the name of a key purpose, not a credential
)

// The kinds of feed.
const (
	KindPreset = "preset" // a known public feed, fetched from its URL
	KindURL    = "url"    // any URL: text, CSV, JSON or a STIX bundle
	KindTAXII  = "taxii"  // a TAXII 2.1 collection
	KindList   = "list"   // indicators uploaded or pasted, kept here
)

// The formats a fetched body is read in.
const (
	FormatAuto = ""
	FormatText = "text"
	FormatCSV  = "csv"
	FormatJSON = "json"
	FormatSTIX = "stix"
)

// Everies are the refresh schedules a feed may have, in seconds; 0
// refreshes only on demand.
var Everies = []int{0, 900, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 7 * 86400}

// Feed is one source of indicators with its settings and its state.
type Feed struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Preset      string `json:"preset,omitempty"`
	Description string `json:"description,omitempty"`
	// URL is fetched for a preset, a URL feed and a TAXII server's API
	// root; "{key}" in it is replaced by the secret when fetched, for a
	// source that takes its key in the path.
	URL     string   `json:"url,omitempty"`
	Format  string   `json:"format,omitempty"`
	Mapping *Mapping `json:"mapping,omitempty"`
	// Collection is the TAXII collection's id, and its title.
	Collection      string `json:"collection,omitempty"`
	CollectionTitle string `json:"collection_title,omitempty"`
	Auth            Auth   `json:"auth"`
	// Every is the refresh schedule in seconds, one of Everies.
	Every int `json:"every"`
	// Confidence is given to the indicators that carry none, and to all
	// of them unless SourceConfidence is set, 1 to 100.
	Confidence       int  `json:"confidence"`
	SourceConfidence bool `json:"source_confidence,omitempty"`
	// ExpireDays expires an indicator this many days after the feed last
	// listed it (or after its own valid_until); 0 never.
	ExpireDays int `json:"expire_days"`
	// Keep holds an indicator the feed stops listing until it expires,
	// rather than dropping it at the next refresh.
	Keep bool `json:"keep,omitempty"`
	// Types keeps the feed's indicators of these types; empty is all.
	Types   []string `json:"types,omitempty"`
	Enabled bool     `json:"enabled"`
	// Terms are what the preset's source asks of its users, kept with
	// the feed so the page shows them.
	Terms   string `json:"terms,omitempty"`
	Status  Status `json:"status"`
	History []Run  `json:"history,omitempty"`
	// LastBatch is the last batch number a refresh claimed.
	LastBatch uint32    `json:"last_batch,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// Auth is how a feed's requests prove who asks: none, a header and its
// value, HTTP basic, or a key put in the URL in place of "{key}". The
// secret is sealed with the master key and never shown.
type Auth struct {
	Kind   string `json:"kind,omitempty"` // "", header, basic, key
	Header string `json:"header,omitempty"`
	User   string `json:"user,omitempty"`
	Secret string `json:"secret,omitempty"`
	// SecretSet is what the API says instead of the secret.
	SecretSet bool `json:"secret_set,omitempty"`
}

// Mapping says which columns of a CSV, or keys of JSON objects, hold
// what. Value is required; the others are optional. Type names a
// column of types, FixedType gives every row one type; with neither,
// each value's type is told from the value.
type Mapping struct {
	Value      string `json:"value"`
	Type       string `json:"type,omitempty"`
	FixedType  string `json:"fixed_type,omitempty"`
	Confidence string `json:"confidence,omitempty"`
	Threat     string `json:"threat,omitempty"`
	Tags       string `json:"tags,omitempty"`
	Ref        string `json:"ref,omitempty"`
	FirstSeen  string `json:"first_seen,omitempty"`
	LastSeen   string `json:"last_seen,omitempty"`
	ValidUntil string `json:"valid_until,omitempty"`
	// Path is where a JSON body's array of objects is ("data", "results"),
	// "" for a body that is the array or one object per line.
	Path string `json:"path,omitempty"`
	// Header says the CSV's first line names its columns; without one
	// the columns are named 1, 2, 3 ...
	Header *bool `json:"header,omitempty"`
}

// Status is a feed's last refresh.
type Status struct {
	State      string         `json:"state"` // new, ok, failing, refreshing, disabled
	Phase      string         `json:"phase,omitempty"`
	LastRun    time.Time      `json:"last_run,omitzero"`
	LastOK     time.Time      `json:"last_ok,omitzero"`
	NextRun    time.Time      `json:"next_run,omitzero"`
	Error      string         `json:"error,omitempty"`
	Bytes      int64          `json:"bytes,omitempty"`
	Read       int            `json:"read,omitempty"`
	Skipped    int            `json:"skipped,omitempty"`
	Count      int            `json:"count"`
	ByType     map[string]int `json:"by_type,omitempty"`
	Format     string         `json:"format,omitempty"`
	Batch      uint32         `json:"batch,omitempty"`
	DurationMS int64          `json:"duration_ms,omitempty"`
	// Cursor is a TAXII collection's last added date, for the next
	// request's added_after.
	Cursor string `json:"cursor,omitempty"`
}

// Run is one refresh in a feed's history.
type Run struct {
	At         time.Time `json:"at"`
	OK         bool      `json:"ok"`
	Count      int       `json:"count"`
	Added      int       `json:"added"`
	Removed    int       `json:"removed"`
	DurationMS int64     `json:"duration_ms"`
	Error      string    `json:"error,omitempty"`
	By         string    `json:"by,omitempty"`
}

// Settings are the matching's: the fields searched, and what the
// built-in detection alerts on.
type Settings struct {
	// Fields are tried by ioc without fields, the enrichment and the
	// detection; nil is DefaultFields.
	Fields []string `json:"fields,omitempty"`
	// Auto enriches every events search with the ioc fields; nil is on.
	Auto *bool `json:"auto,omitempty"`
	// MinConfidence is the least confidence the detection alerts on.
	MinConfidence int `json:"min_confidence"`
	// Types are the indicator types the detection alerts on; empty is all.
	Types     []string  `json:"types,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// MatchFields is the fields in effect.
func (s Settings) MatchFields() []string {
	if len(s.Fields) == 0 {
		return slices.Clone(DefaultFields)
	}
	return slices.Clone(s.Fields)
}

// AutoOn says events searches are enriched.
func (s Settings) AutoOn() bool { return s.Auto == nil || *s.Auto }

// DefaultMinConfidence is the detection's default threshold.
const DefaultMinConfidence = 50

var fieldRe = regexp.MustCompile(`^[A-Za-z_@][A-Za-z0-9_.:@-]{0,127}$`)

// Check validates settings.
func (s *Settings) Check() error {
	var keep []string
	for _, f := range s.Fields {
		f = strings.TrimSpace(f)
		if f == "" || slices.Contains(keep, f) {
			continue
		}
		if !fieldRe.MatchString(f) {
			return invalid("%q is not a field name", f)
		}
		keep = append(keep, f)
	}
	if len(keep) > MaxFields {
		return invalid("at most %d match fields", MaxFields)
	}
	s.Fields = keep
	if s.MinConfidence < 0 || s.MinConfidence > 100 {
		return invalid("the confidence is 0 to 100")
	}
	types, err := checkTypes(s.Types)
	if err != nil {
		return err
	}
	s.Types = types
	return nil
}

func checkTypes(in []string) ([]string, error) {
	var out []string
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		switch t {
		case "hash":
			for _, h := range []string{TypeMD5, TypeSHA1, TypeSHA256} {
				if !slices.Contains(out, h) {
					out = append(out, h)
				}
			}
			continue
		}
		if !slices.Contains(Types, t) {
			return nil, invalid("type %q: one of %s", t, strings.Join(Types, ", "))
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return slices.Index(Types, out[i]) < slices.Index(Types, out[j]) })
	return out, nil
}

// Allow is one allowlisted value: an address, a network, a domain (with
// its subdomains), a URL, a hash or an email address, which never
// matches whatever a feed says.
type Allow struct {
	Value   string    `json:"value"`
	Type    string    `json:"type"`
	Note    string    `json:"note,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
	By      string    `json:"by,omitempty"`
	At      time.Time `json:"at"`
}

// Active reports whether an allowlist entry still applies.
func (a Allow) Active(now time.Time) bool { return a.Expires.IsZero() || a.Expires.After(now) }

// ListItem is one indicator of a list feed, as uploaded or pasted.
type ListItem struct {
	Value      string    `json:"value"`
	Type       string    `json:"type"`
	Confidence int       `json:"confidence,omitempty"`
	Threat     string    `json:"threat,omitempty"`
	Tags       []string  `json:"tags,omitempty"`
	Added      time.Time `json:"added"`
}

// ---- checking a feed -------------------------------------------------------------------

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

// ValidID says an id is one a feed may have.
func ValidID(id string) bool { return idRe.MatchString(id) }

// Slug makes an id from a name.
func Slug(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
		if b.Len() >= 40 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		var x [3]byte
		_, _ = rand.Read(x[:]) // cannot fail: crypto/rand.Read never returns an error (Go 1.24+)
		s = "feed-" + hex.EncodeToString(x[:])
	}
	return s
}

// Check validates a feed's settings as given, before its secret is
// sealed. It fills in the defaults.
func (f *Feed) Check() error {
	f.Name = cleanText(f.Name, 80)
	if f.Name == "" {
		return invalid("a feed needs a name")
	}
	f.Description = cleanText(f.Description, 500)
	switch f.Kind {
	case KindPreset, KindURL:
		if err := checkURL(f.URL); err != nil {
			return err
		}
		switch f.Format {
		case FormatAuto, FormatText, FormatCSV, FormatJSON, FormatSTIX:
		default:
			return invalid("format %q: text, csv, json, stix or empty to tell from the body", f.Format)
		}
	case KindTAXII:
		if err := checkURL(f.URL); err != nil {
			return err
		}
		f.Collection = strings.TrimSpace(f.Collection)
		if f.Collection == "" || strings.ContainsAny(f.Collection, "/?#") {
			return invalid("a TAXII feed needs a collection id")
		}
		f.Format = FormatSTIX
	case KindList:
		f.URL, f.Format, f.Mapping, f.Every = "", "", nil, 0
		f.Auth = Auth{}
	default:
		return invalid("kind %q: preset, url, taxii or list", f.Kind)
	}
	if f.Mapping != nil {
		if strings.TrimSpace(f.Mapping.Value) == "" {
			return invalid("the column mapping needs the column that holds the value")
		}
		if f.Mapping.FixedType != "" && !slices.Contains(Types, f.Mapping.FixedType) {
			return invalid("type %q: one of %s", f.Mapping.FixedType, strings.Join(Types, ", "))
		}
	}
	switch f.Auth.Kind {
	case "":
		f.Auth = Auth{}
	case "header":
		h := strings.TrimSpace(f.Auth.Header)
		if !headerName(h) {
			return invalid("%q is not a header name", h)
		}
		f.Auth.Header = h
	case "basic":
		if strings.TrimSpace(f.Auth.User) == "" {
			return invalid("basic authentication needs a user")
		}
	case "key":
		if !strings.Contains(f.URL, "{key}") {
			return invalid("a key put in the URL needs {key} in the URL where it goes")
		}
	default:
		return invalid("authentication %q: none, header, basic or key", f.Auth.Kind)
	}
	if !slices.Contains(Everies, f.Every) {
		return invalid("the refresh schedule is one of: on demand, 15 or 30 minutes, 1, 3, 6 or 12 hours, a day, a week")
	}
	if f.Kind == KindList {
		f.Every = 0
	}
	if f.Confidence == 0 {
		f.Confidence = 70
	}
	if f.Confidence < 1 || f.Confidence > 100 {
		return invalid("the confidence is 1 to 100")
	}
	if f.ExpireDays < 0 || f.ExpireDays > 3650 {
		return invalid("the expiry is 0 (never) to 3650 days")
	}
	if f.Keep && f.ExpireDays == 0 {
		return invalid("keeping indicators the feed stops listing needs an expiry, or they would be kept for ever")
	}
	types, err := checkTypes(f.Types)
	if err != nil {
		return err
	}
	f.Types = types
	return nil
}

func headerName(s string) bool {
	if s == "" || strings.EqualFold(s, "Host") {
		return false
	}
	for _, c := range s {
		if !(c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

func checkURL(raw string) error {
	u, err := url.Parse(strings.Replace(raw, "{key}", "key", 1))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return invalid("%q is not an http or https URL", raw)
	}
	if u.User != nil {
		return invalid("put credentials in the authentication settings, not in the URL")
	}
	return nil
}

// Public is a feed as the API shows it: the secret replaced by whether
// one is set.
func (f Feed) Public() Feed {
	f.Auth.SecretSet = f.Auth.Secret != ""
	f.Auth.Secret = ""
	f.Mapping = cloneMapping(f.Mapping)
	f.Types = slices.Clone(f.Types)
	f.History = slices.Clone(f.History)
	return f
}

func cloneMapping(m *Mapping) *Mapping {
	if m == nil {
		return nil
	}
	c := *m
	return &c
}

// seal seals a feed's secret with the key; a secret already sealed
// stays.
func (f *Feed) seal(k secrets.Key) error {
	if f.Auth.Secret == "" || secrets.IsSealed(f.Auth.Secret) {
		return nil
	}
	s, err := k.Seal(secretPurpse, f.Auth.Secret)
	if err != nil {
		return err
	}
	f.Auth.Secret = s
	return nil
}

// ---- the documents -------------------------------------------------------------------

func feedDoc(id string) string { return FeedPrefix + id + ".json" }
func listDoc(id string) string { return ListPrefix + id + ".json" }

// Feeds is every feed, by name.
func (m *Manager) Feeds() ([]Feed, error) {
	names, err := m.State.List(FeedPrefix)
	if err != nil {
		return nil, err
	}
	out := make([]Feed, 0, len(names))
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		var f Feed
		if err := state.Get(m.State, n, &f); err != nil {
			if errors.Is(err, state.ErrNotFound) {
				continue
			}
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if f.ID == "" {
			continue
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

// Feed is one feed.
func (m *Manager) Feed(id string) (Feed, error) {
	if !ValidID(id) {
		return Feed{}, ErrNotFound
	}
	var f Feed
	if _, err := state.ReadJSON(m.State, feedDoc(id), &f); err != nil {
		return Feed{}, err
	}
	if f.ID == "" {
		return Feed{}, ErrNotFound
	}
	return f, nil
}

// updateFeed changes one feed under the store's read-modify-write.
func (m *Manager) updateFeed(id string, fn func(*Feed) error) (Feed, error) {
	var out Feed
	err := state.Update(m.State, feedDoc(id), func(data []byte) ([]byte, error) {
		var f Feed
		if len(data) == 0 {
			return nil, ErrNotFound
		}
		if err := jsonUnmarshal(data, &f); err != nil {
			return nil, err
		}
		if f.ID == "" {
			return nil, ErrNotFound
		}
		if err := fn(&f); err != nil {
			return nil, err
		}
		out = f
		return state.Marshal(f)
	})
	return out, err
}

// Settings reads the matching settings.
func (m *Manager) Settings() (Settings, error) {
	var s Settings
	err := state.Get(m.State, SettingsDoc, &s)
	if s.MinConfidence == 0 && s.UpdatedAt.IsZero() {
		s.MinConfidence = DefaultMinConfidence
	}
	return s, err
}

// SetSettings validates and stores the matching settings.
func (m *Manager) SetSettings(s Settings, by string) (Settings, error) {
	if err := s.Check(); err != nil {
		return Settings{}, err
	}
	s.UpdatedAt, s.UpdatedBy = m.now(), by
	if err := state.Put(m.State, SettingsDoc, s); err != nil {
		return Settings{}, err
	}
	m.forget()
	return s, nil
}

// Allowlist reads the allowlist.
func (m *Manager) Allowlist() ([]Allow, error) {
	var a []Allow
	err := state.Get(m.State, AllowDoc, &a)
	return a, err
}

// CheckAllow classifies and validates allowlist entries as given.
func CheckAllow(in []Allow, by string, now time.Time) ([]Allow, error) {
	if len(in) > MaxAllow {
		return nil, invalid("at most %d allowlist entries", MaxAllow)
	}
	out := make([]Allow, 0, len(in))
	seen := map[string]bool{}
	for _, a := range in {
		typ, value, ok := Classify(a.Value)
		if !ok {
			return nil, invalid("%q is not an address, network, domain, URL, hash or email address", strings.TrimSpace(a.Value))
		}
		if seen[value] {
			continue
		}
		seen[value] = true
		a.Type, a.Value = typ, value
		a.Note = cleanText(a.Note, 200)
		if a.At.IsZero() {
			a.At, a.By = now, by
		}
		out = append(out, a)
	}
	return out, nil
}

// SetAllowlist replaces the allowlist; a build follows.
func (m *Manager) SetAllowlist(in []Allow, by string) ([]Allow, error) {
	out, err := CheckAllow(in, by, m.now())
	if err != nil {
		return nil, err
	}
	if err := state.Put(m.State, AllowDoc, out); err != nil {
		return nil, err
	}
	return out, nil
}

// List is a list feed's indicators.
func (m *Manager) List(id string) ([]ListItem, error) {
	var items []ListItem
	err := state.Get(m.State, listDoc(id), &items)
	return items, err
}
