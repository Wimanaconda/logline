// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package destinations is where the chat and paging actions send
// (docs/NOTIFICATIONS.md): Slack (an incoming webhook, or a bot token
// and a channel), Microsoft Teams (a workflow webhook taking an Adaptive
// Card), PagerDuty (the Events API v2) and a generic chat webhook
// (Mattermost, Rocket.Chat, Google Chat). A destination is defined once
// under Settings, Chat and paging, its secret sealed with the master
// key and never shown again, and an alert's action names it (D333-1).
//
// The package builds each product's message from a firing, sends it
// with retries under the destination's rate limit, keeps a delivery log
// per destination, and follows the alert inbox: a PagerDuty incident is
// acknowledged and resolved with its item, and a Slack bot's message
// gets the item's later firings and its resolution as thread replies
// (D333-3).
package destinations

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/secrets"
	"github.com/Wimanaconda/logline/internal/state"
)

// The documents in the state store.
const (
	Doc       = "destinations.json"        // the destinations, secrets sealed
	LogPrefix = "destinations/log/"        // <id>.json: a destination's deliveries
	FollowDoc = "destinations/follow.json" // the incidents and threads that follow inbox items
	SiteDoc   = "destinations/site.json"   // this tenant's id in the dedup keys
)

// Types.
const (
	TypeSlack     = saved.ActionSlack
	TypeTeams     = saved.ActionTeams
	TypePagerDuty = saved.ActionPagerDuty
	TypeChat      = saved.ActionChat
)

// Types lists them in the order the page offers them.
var Types = []string{TypeSlack, TypeTeams, TypePagerDuty, TypeChat}

// TypeNames are the types in words.
var TypeNames = map[string]string{TypeSlack: "Slack", TypeTeams: "Microsoft Teams", TypePagerDuty: "PagerDuty", TypeChat: "Chat webhook"}

// Slack's two ways in.
const (
	SlackWebhook = "webhook" // an incoming webhook URL, one channel
	SlackBot     = "bot"     // a bot token and a channel, threads possible
)

// A chat webhook's two formats.
const (
	ChatSlack = "slack" // Slack-compatible attachments: Mattermost, Rocket.Chat
	ChatText  = "text"  // {"text": ...} alone: Google Chat and anything that takes text
)

// PagerDuty's regions.
const (
	RegionUS     = "us"
	RegionEU     = "eu"
	RegionCustom = "custom"
)

// Endpoints.
const (
	DefaultSlackAPI = "https://slack.com/api"
	PagerDutyUS     = "https://events.pagerduty.com/v2/enqueue"
	PagerDutyEU     = "https://events.eu.pagerduty.com/v2/enqueue"
)

// The secrets' purpose when sealed with the master key.
const purpose = "destination.secret"

// Limits.
const (
	MaxDestinations = 200
	MaxName         = 80
	MaxDescription  = 500
	MaxPerMinute    = 600
	MaxRetries      = 5
	DefaultPerMin   = 30
	DefaultRetries  = 2
)

// Destination is one place messages go.
type Destination struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	// Disabled keeps the destination and its actions but sends nothing;
	// each action records that it is off.
	Disabled bool `json:"disabled,omitempty"`

	// Mode is Slack's way in: SlackWebhook or SlackBot.
	Mode string `json:"mode,omitempty"`
	// Channel is a Slack bot's channel: #name or its id.
	Channel string `json:"channel,omitempty"`
	// APIURL is a Slack bot's Web API base; "" is DefaultSlackAPI
	// (GovSlack's is https://slack-gov.com/api).
	APIURL string `json:"api_url,omitempty"`
	// Format is a chat webhook's: ChatSlack or ChatText.
	Format string `json:"format,omitempty"`
	// Region is PagerDuty's: RegionUS, RegionEU or RegionCustom with
	// Endpoint.
	Region   string `json:"region,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`

	// The secrets, sealed at rest, never returned: the webhook URL
	// (Slack's, Teams', a chat's), Slack's bot token, PagerDuty's
	// integration (routing) key.
	URL        string `json:"url,omitempty"`
	Token      string `json:"token,omitempty"`
	RoutingKey string `json:"routing_key,omitempty"`

	// Follow makes the destination follow the inbox items it was sent
	// about: PagerDuty acknowledges and resolves with them, a Slack bot
	// replies in the thread. nil is on.
	Follow *bool `json:"follow,omitempty"`
	// Severities route the destination as a whole: only these
	// severities are sent; none is all.
	Severities []string `json:"severities,omitempty"`
	// PerMinute is the rate limit: at most this many messages in a
	// minute; past it a message waits a little, then is dropped and
	// logged as rate limited. 0 is DefaultPerMin.
	PerMinute int `json:"per_minute,omitempty"`
	// Retries is how often a failed delivery (no answer, a 5xx, a 429)
	// is tried again; nil is DefaultRetries.
	Retries *int `json:"retries,omitempty"`
	// Internal marks the destination as an internal service (#416): the
	// outbound address policy lets it reach loopback and private
	// addresses, which it refuses (or counts) for other destinations.
	// Only settings.write changes destinations.
	Internal bool `json:"internal,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// Follows says the destination follows inbox items.
func (d Destination) Follows() bool { return d.Follow == nil || *d.Follow }

// Limit is the messages a minute the destination takes.
func (d Destination) Limit() int {
	if d.PerMinute <= 0 {
		return DefaultPerMin
	}
	return d.PerMinute
}

// Tries is how many times a message is tried at most.
func (d Destination) Tries() int {
	if d.Retries == nil {
		return 1 + DefaultRetries
	}
	return 1 + *d.Retries
}

// Routes says the destination takes severity sev.
func (d Destination) Routes(sev string) bool {
	return len(d.Severities) == 0 || slices.Contains(d.Severities, sev)
}

// PagerDutyURL is where a PagerDuty destination's events go.
func (d Destination) PagerDutyURL() string {
	switch d.Region {
	case RegionEU:
		return PagerDutyEU
	case RegionCustom:
		return d.Endpoint
	}
	return PagerDutyUS
}

// SlackAPI is a Slack bot's Web API base.
func (d Destination) SlackAPI() string {
	if d.APIURL == "" {
		return DefaultSlackAPI
	}
	return strings.TrimRight(d.APIURL, "/")
}

// Threads says a message to it can be followed by replies in a thread.
func (d Destination) Threads() bool { return d.Type == TypeSlack && d.Mode == SlackBot && d.Follows() }

// secretSet says the destination's secret is stored.
func (d Destination) secretSet() bool {
	switch d.Type {
	case TypeSlack:
		if d.Mode == SlackBot {
			return d.Token != ""
		}
		return d.URL != ""
	case TypePagerDuty:
		return d.RoutingKey != ""
	}
	return d.URL != ""
}

// Target is the destination as the runs and the delivery log name it:
// its name and, without the secret, where it points.
func (d Destination) Target() string {
	switch {
	case d.Type == TypeSlack && d.Mode == SlackBot:
		return fmt.Sprintf("%s (Slack %s)", d.Name, d.Channel)
	case d.Type == TypePagerDuty:
		return fmt.Sprintf("%s (PagerDuty %s)", d.Name, notify.Redact(d.PagerDutyURL()))
	}
	return fmt.Sprintf("%s (%s %s)", d.Name, TypeNames[d.Type], notify.Redact(d.URL))
}

// View is a destination as the API returns it: without its secrets.
type View struct {
	Destination
	// SecretSet says the secret is stored; Hint is where it points
	// without giving it away (a webhook's scheme and host).
	SecretSet bool   `json:"secret_set"`
	Hint      string `json:"hint,omitempty"`
	TypeName  string `json:"type_name"`
	Target    string `json:"target"`
}

// View is the destination without its secrets.
func (d Destination) View() View {
	v := View{Destination: d, SecretSet: d.secretSet(), TypeName: TypeNames[d.Type], Target: d.Target()}
	if d.URL != "" {
		v.Hint = notify.Redact(d.URL)
	}
	if d.Type == TypePagerDuty {
		v.Hint = notify.Redact(d.PagerDutyURL())
	}
	if d.Type == TypeSlack && d.Mode == SlackBot {
		v.Hint = notify.Redact(d.SlackAPI())
	}
	v.URL, v.Token, v.RoutingKey = "", "", ""
	return v
}

// Errors.
var (
	ErrNotFound = errors.New("no such destination")
	ErrExists   = errors.New("a destination with that id exists")
)

// ValidationError is a destination the store refuses.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

var (
	idRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	channelRe    = regexp.MustCompile(`^(#[a-z0-9][a-z0-9._-]{0,79}|[CGD][A-Z0-9]{6,20})$`)
	routingKeyRe = regexp.MustCompile(`^[A-Za-z0-9]{32}$`)
)

func checkURL(what, raw string) error {
	if err := notify.ValidateURL(raw); err != nil {
		return invalid("%s: %v", what, err)
	}
	return nil
}

// Validate normalizes and checks a destination, its secrets included.
func (d *Destination) Validate() error {
	d.Name = strings.TrimSpace(d.Name)
	d.Description = strings.TrimSpace(d.Description)
	d.Type = strings.ToLower(strings.TrimSpace(d.Type))
	d.Mode = strings.ToLower(strings.TrimSpace(d.Mode))
	d.Channel = strings.TrimSpace(d.Channel)
	d.APIURL = strings.TrimSpace(d.APIURL)
	d.Format = strings.ToLower(strings.TrimSpace(d.Format))
	d.Region = strings.ToLower(strings.TrimSpace(d.Region))
	d.Endpoint = strings.TrimSpace(d.Endpoint)
	d.URL = strings.TrimSpace(d.URL)
	d.Token = strings.TrimSpace(d.Token)
	d.RoutingKey = strings.TrimSpace(d.RoutingKey)
	if d.ID != "" && !idRe.MatchString(d.ID) {
		return invalid("id %q: lower-case letters, digits and dashes, up to 63", d.ID)
	}
	if d.Name == "" || len(d.Name) > MaxName {
		return invalid("a name of 1 to %d characters is required", MaxName)
	}
	if len(d.Description) > MaxDescription {
		return invalid("the description is longer than %d characters", MaxDescription)
	}
	if !slices.Contains(Types, d.Type) {
		return invalid("type %q: one of %s", d.Type, strings.Join(Types, ", "))
	}
	// Each type keeps only its own settings.
	keep := Destination{Mode: d.Mode, Channel: d.Channel, APIURL: d.APIURL, Format: d.Format, Region: d.Region, Endpoint: d.Endpoint, URL: d.URL, Token: d.Token, RoutingKey: d.RoutingKey}
	d.Mode, d.Channel, d.APIURL, d.Format, d.Region, d.Endpoint, d.URL, d.Token, d.RoutingKey = "", "", "", "", "", "", "", "", ""
	switch d.Type {
	case TypeSlack:
		d.Mode = keep.Mode
		if d.Mode == "" {
			d.Mode = SlackWebhook
		}
		switch d.Mode {
		case SlackWebhook:
			if keep.URL == "" {
				return invalid("a Slack incoming webhook needs its URL (https://hooks.slack.com/services/...)")
			}
			if err := checkURL("the webhook URL", keep.URL); err != nil {
				return err
			}
			d.URL = keep.URL
		case SlackBot:
			if keep.Token == "" {
				return invalid("a Slack bot needs its token (xoxb-...)")
			}
			if strings.ContainsAny(keep.Token, " \t\r\n") {
				return invalid("the bot token has spaces in it")
			}
			ch := keep.Channel
			if ch != "" && !strings.HasPrefix(ch, "#") && !channelRe.MatchString(ch) {
				ch = "#" + strings.ToLower(ch)
			}
			if !channelRe.MatchString(ch) {
				return invalid("channel %q: #name, or its id (C0123ABCD)", keep.Channel)
			}
			if keep.APIURL != "" && strings.TrimRight(keep.APIURL, "/") != DefaultSlackAPI {
				if err := checkURL("the Web API URL", keep.APIURL); err != nil {
					return err
				}
				d.APIURL = strings.TrimRight(keep.APIURL, "/")
			}
			d.Token, d.Channel = keep.Token, ch
		default:
			return invalid("Slack's mode %q: %s or %s", keep.Mode, SlackWebhook, SlackBot)
		}
	case TypeTeams:
		if keep.URL == "" {
			return invalid("a Teams workflow needs its webhook URL (the one the workflow's trigger gives)")
		}
		if err := checkURL("the webhook URL", keep.URL); err != nil {
			return err
		}
		d.URL = keep.URL
	case TypeChat:
		if keep.URL == "" {
			return invalid("a chat webhook needs its URL")
		}
		if err := checkURL("the webhook URL", keep.URL); err != nil {
			return err
		}
		d.URL, d.Format = keep.URL, keep.Format
		if d.Format == "" {
			d.Format = ChatSlack
		}
		if d.Format != ChatSlack && d.Format != ChatText {
			return invalid("format %q: %s or %s", keep.Format, ChatSlack, ChatText)
		}
	case TypePagerDuty:
		if keep.RoutingKey == "" {
			return invalid("PagerDuty needs the integration key of an Events API v2 integration")
		}
		if !routingKeyRe.MatchString(keep.RoutingKey) {
			return invalid("the integration key is 32 letters and digits")
		}
		d.RoutingKey, d.Region = keep.RoutingKey, keep.Region
		if d.Region == "" {
			d.Region = RegionUS
		}
		switch d.Region {
		case RegionUS, RegionEU:
		case RegionCustom:
			if err := checkURL("the events URL", keep.Endpoint); err != nil {
				return err
			}
			d.Endpoint = keep.Endpoint
		default:
			return invalid("region %q: %s, %s or %s", keep.Region, RegionUS, RegionEU, RegionCustom)
		}
	}
	var sevs []string
	for _, v := range d.Severities {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || slices.Contains(sevs, v) {
			continue
		}
		if !slices.Contains(saved.Severities, v) {
			return invalid("severity %q: one of %s", v, strings.Join(saved.Severities, ", "))
		}
		sevs = append(sevs, v)
	}
	if len(sevs) == len(saved.Severities) {
		sevs = nil
	}
	slices.SortFunc(sevs, func(x, y string) int { return slices.Index(saved.Severities, x) - slices.Index(saved.Severities, y) })
	d.Severities = sevs
	if d.PerMinute < 0 || d.PerMinute > MaxPerMinute {
		return invalid("the rate limit is 1 to %d messages a minute", MaxPerMinute)
	}
	if d.PerMinute == DefaultPerMin {
		d.PerMinute = 0
	}
	if d.Retries != nil && (*d.Retries < 0 || *d.Retries > MaxRetries) {
		return invalid("the retries are 0 to %d", MaxRetries)
	}
	if d.Follow != nil && *d.Follow {
		d.Follow = nil
	}
	return nil
}

// ---- the store ------------------------------------------------------------------

// Store keeps the destinations in one document, Doc, the secrets sealed
// with the master key; a nil key keeps them in the clear and refuses a
// document holding sealed ones.
type Store struct {
	st  state.Store
	key secrets.Key
	mu  sync.Mutex
	Now func() time.Time
}

// Open is the store on st.
func Open(st state.Store, key secrets.Key) *Store {
	return &Store{st: st, key: key, Now: time.Now}
}

// State is the state store it is on.
func (s *Store) State() state.Store { return s.st }

func (s *Store) now() time.Time { return s.Now().UTC().Truncate(time.Millisecond) }

func (s *Store) open(v string) (string, error) {
	if v == "" || !secrets.IsSealed(v) {
		return v, nil
	}
	return s.key.Open(purpose, v)
}

func (s *Store) seal(v string) (string, error) {
	if v == "" || s.key == nil {
		return v, nil
	}
	return s.key.Seal(purpose, v)
}

func (s *Store) load() ([]Destination, error) {
	var all []Destination
	if err := state.Get(s.st, Doc, &all); err != nil {
		return nil, fmt.Errorf("%s: %w", Doc, err)
	}
	for i := range all {
		d := &all[i]
		for _, p := range []*string{&d.URL, &d.Token, &d.RoutingKey} {
			plain, err := s.open(*p)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", Doc, d.ID, err)
			}
			*p = plain
		}
	}
	return all, nil
}

func (s *Store) save(all []Destination) error {
	out := make([]Destination, len(all))
	for i, d := range all {
		for _, p := range []*string{&d.URL, &d.Token, &d.RoutingKey} {
			sealed, err := s.seal(*p)
			if err != nil {
				return err
			}
			*p = sealed
		}
		out[i] = d
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return state.Put(s.st, Doc, out)
}

// List is every destination by name, secrets opened: the caller shows
// only their View.
func (s *Store) List() ([]Destination, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return nil, err
	}
	sort.SliceStable(all, func(i, j int) bool { return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name) })
	if all == nil {
		all = []Destination{}
	}
	return all, nil
}

// Get is one destination, secrets opened.
func (s *Store) Get(id string) (Destination, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Destination{}, err
	}
	for _, d := range all {
		if d.ID == id {
			return d, nil
		}
	}
	return Destination{}, ErrNotFound
}

// Create checks and keeps a new destination; an empty id is made from
// the name.
func (s *Store) Create(d Destination, by string) (Destination, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Destination{}, err
	}
	if len(all) >= MaxDestinations {
		return Destination{}, invalid("at most %d destinations", MaxDestinations)
	}
	if err := d.Validate(); err != nil {
		return Destination{}, err
	}
	taken := map[string]bool{}
	for _, x := range all {
		taken[x.ID] = true
	}
	if d.ID == "" {
		base := saved.Slug(d.Name)
		if base == "search" && strings.TrimSpace(d.Name) != "search" {
			base = d.Type
		}
		d.ID = base
		for n := 2; taken[d.ID]; n++ {
			d.ID = fmt.Sprintf("%s-%d", base, n)
		}
	} else if taken[d.ID] {
		return Destination{}, ErrExists
	}
	now := s.now()
	d.CreatedAt, d.CreatedBy, d.UpdatedAt, d.UpdatedBy = now, by, now, by
	if err := s.save(append(all, d)); err != nil {
		return Destination{}, err
	}
	return d, nil
}

// Update replaces a destination. Its type and creation stay; an empty
// secret keeps the stored one, so a form that never sees the secret
// saves without it.
func (s *Store) Update(d Destination, by string) (Destination, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return Destination{}, err
	}
	for i, x := range all {
		if x.ID != d.ID {
			continue
		}
		if t := strings.ToLower(strings.TrimSpace(d.Type)); t != "" && t != x.Type {
			return Destination{}, invalid("a destination's type does not change; make a new one")
		}
		d.Type, d.CreatedAt, d.CreatedBy = x.Type, x.CreatedAt, x.CreatedBy
		if strings.TrimSpace(d.URL) == "" {
			d.URL = x.URL
		}
		if strings.TrimSpace(d.Token) == "" {
			d.Token = x.Token
		}
		if strings.TrimSpace(d.RoutingKey) == "" {
			d.RoutingKey = x.RoutingKey
		}
		if err := d.Validate(); err != nil {
			return Destination{}, err
		}
		d.UpdatedAt, d.UpdatedBy = s.now(), by
		all[i] = d
		if err := s.save(all); err != nil {
			return Destination{}, err
		}
		return d, nil
	}
	return Destination{}, ErrNotFound
}

// Delete removes a destination and its delivery log.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.load()
	if err != nil {
		return err
	}
	kept := all[:0]
	found := false
	for _, x := range all {
		if x.ID == id {
			found = true
			continue
		}
		kept = append(kept, x)
	}
	if !found {
		return ErrNotFound
	}
	if err := s.save(kept); err != nil {
		return err
	}
	return s.st.Remove(LogPrefix + id + ".json")
}

// Probe is a destination as a form describes it before it is saved,
// filled from the stored one's secrets when it names one: what a test
// of unsaved settings sends with.
func (s *Store) Probe(d Destination) (Destination, error) {
	if d.ID != "" {
		if x, err := s.Get(d.ID); err == nil {
			if d.Type == "" {
				d.Type = x.Type
			}
			if d.Type == x.Type {
				if d.URL == "" {
					d.URL = x.URL
				}
				if d.Token == "" {
					d.Token = x.Token
				}
				if d.RoutingKey == "" {
					d.RoutingKey = x.RoutingKey
				}
			}
		}
	}
	if err := d.Validate(); err != nil {
		return Destination{}, err
	}
	return d, nil
}
