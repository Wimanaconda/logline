// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package connector polls cloud and SaaS APIs for events (docs/APPS.md,
// decisions in docs/decisions/APPS.md). A connector is data: a Spec says
// what to ask an API and how to read its answer, and one poller runs
// every spec, so an app installed from the library carries no code. The
// engine's runner (internal/server) keeps the checkpoints and sends the
// events through the pipeline.
package connector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Spec is one connector.
type Spec struct {
	// Name is the connector's name within its app.
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Docs        []string `json:"docs,omitempty"`
	// Hosts are the only hosts the connector talks to (D117-2): exact
	// names or a leading "*." for any subdomain.
	Hosts    []string  `json:"hosts"`
	Settings []Setting `json:"settings"`
	Auth     Auth      `json:"auth"`
	Request  Request   `json:"request"`
	Pages    Pages     `json:"pagination"`
	Records  Records   `json:"records"`
	Window   Window    `json:"window"`
	// Interval is the wait between polls; at least 30 s, 60 s when unset.
	Interval Duration `json:"interval,omitempty"`
	// RequestsPerMinute holds the connector to the API's rate limit; 60
	// when unset, at most 600.
	RequestsPerMinute int `json:"requests_per_minute,omitempty"`
	// Event says how a record becomes an event.
	Event EventSpec `json:"event"`
}

// Setting is something the operator gives an input of this connector.
type Setting struct {
	Name     string   `json:"name"`
	Title    string   `json:"title"`
	Type     string   `json:"type"` // string, host, secret, integer, choice, duration, json
	Required bool     `json:"required,omitempty"`
	Default  string   `json:"default,omitempty"`
	Example  string   `json:"example,omitempty"`
	Help     string   `json:"help,omitempty"`
	Choices  []string `json:"choices,omitempty"`
}

// Setting types.
const (
	TypeString   = "string"
	TypeHost     = "host"
	TypeSecret   = "secret"
	TypeInteger  = "integer"
	TypeChoice   = "choice"
	TypeDuration = "duration"
	TypeJSON     = "json" // a key file, such as a Google service account's; secret
)

// Auth is how requests prove who they are. Values are templates.
type Auth struct {
	Type string `json:"type"` // none, header, query, basic, oauth2_client, google_service_account, aws_sigv4, duo
	// header and query: the name and the value.
	Name  string `json:"name,omitempty"`
	Value string `json:"value,omitempty"`
	// basic.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// oauth2_client: the client credentials grant.
	TokenURL     string   `json:"token_url,omitempty"`
	ClientID     string   `json:"client_id,omitempty"`
	ClientSecret string   `json:"client_secret,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	// google_service_account: the setting holding the key file's JSON,
	// as a template ("{{key}}"), and Scopes. Subject is the user the
	// service account acts as under domain-wide delegation (a Workspace
	// administrator's address for the Reports API); empty for the account
	// itself.
	Key     string `json:"key,omitempty"`
	Subject string `json:"subject,omitempty"`
	// duo: Duo's Admin API request signature (its version 5: HMAC-SHA512
	// over the date, method, host, path, parameters and body, sent as
	// HTTP basic auth with the integration key); IntegrationKey and
	// SecretKey.
	IntegrationKey string `json:"integration_key,omitempty"`
	// aws_sigv4 (SecretKey is duo's too).
	Region       string `json:"region,omitempty"`
	Service      string `json:"service,omitempty"`
	AccessKey    string `json:"access_key,omitempty"`
	SecretKey    string `json:"secret_key,omitempty"`
	SessionToken string `json:"session_token,omitempty"`
}

// Auth types.
const (
	AuthNone    = "none"
	AuthHeader  = "header"
	AuthQuery   = "query"
	AuthBasic   = "basic"
	AuthOAuth2  = "oauth2_client"
	AuthGoogle  = "google_service_account"
	AuthAWSSig4 = "aws_sigv4"
	AuthDuo     = "duo"
)

// Request is the first page's request. Every string is a template; a
// query value, header or body string that is one placeholder and comes
// out empty is left out (a cursor on the first page).
type Request struct {
	Method  string            `json:"method,omitempty"` // GET (default) or POST
	URL     string            `json:"url"`
	Query   map[string]string `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	// Body is JSON whose string values are templates; a value that is
	// one placeholder with a number filter (unix) becomes a number.
	Body json.RawMessage `json:"body,omitempty"`
}

// Pages is how the next page is found.
type Pages struct {
	Type string `json:"type"` // none, link, header, cursor
	// header: the response header holding the next page's URL (Microsoft
	// 365's NextPageUri); link reads the RFC 8288 Link header instead.
	Header string `json:"header,omitempty"`
	// cursor: the path of the next page's token in the answer, and the
	// query parameter or body field ("in") it goes back in. A token that
	// is an array of strings is sent joined with commas (Duo's offsets).
	Next  string `json:"next,omitempty"`
	Param string `json:"param,omitempty"`
	In    string `json:"in,omitempty"` // query (default) or body
	// MaxPages caps the pages of one window; 1000 when unset.
	MaxPages int `json:"max_pages,omitempty"`
}

// Records says where the records are in an answer and how to read one.
type Records struct {
	// Follow, when set, says the answer lists documents to fetch rather
	// than the records themselves: each entry of the array at FollowPath
	// ("" for the answer itself) holds at this path the URL of a document
	// whose records are read with Path, Time and ID below (Microsoft
	// 365's content blobs). The URLs must be on the connector's hosts and
	// are fetched with the same credentials.
	Follow     string `json:"follow,omitempty"`
	FollowPath string `json:"follow_path,omitempty"`
	// Path is the dot path of the array of records; "" when the answer
	// is the array.
	Path string `json:"path,omitempty"`
	// Time is the path of a record's time, read as TimeFormat: rfc3339
	// (default; a time without a zone is read as UTC), unix (seconds,
	// fractions allowed) or unix_ms.
	Time       string `json:"time"`
	TimeFormat string `json:"time_format,omitempty"`
	// ID is the path of a record's unique id, for skipping records read
	// twice in the overlap.
	ID string `json:"id"`
	// Raw is the path of a string holding the event when it is not the
	// record itself (CloudTrail's lookups wrap the event in a string).
	Raw string `json:"raw,omitempty"`
}

// Window is the time window each poll reads (D117-3).
type Window struct {
	// Start is how far back the first poll reads; 1 h when unset, at most
	// 30 days.
	Start Duration `json:"start,omitempty"`
	// Overlap is how much of the last window each poll reads again, for
	// records that arrive late; 1 m when unset.
	Overlap Duration `json:"overlap,omitempty"`
	// Delay keeps the window's end this far behind now, the API's own
	// delivery lag.
	Delay Duration `json:"delay,omitempty"`
	// Max is the longest window one poll reads, so an outage is caught up
	// in pieces; 24 h when unset.
	Max Duration `json:"max,omitempty"`
}

// EventSpec names a record's event. Templates; the sourcetype is
// required, source and host default to the connector's name and "".
type EventSpec struct {
	Sourcetype string `json:"sourcetype"`
	Source     string `json:"source,omitempty"`
	Host       string `json:"host,omitempty"`
}

// Duration is a time.Duration written as "90s", "15m", "1h", "7d".
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(FormatDuration(time.Duration(d)))
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("a duration is a string such as \"90s\", \"15m\", \"1h\" or \"7d\"")
	}
	v, err := ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// ParseDuration reads Go durations and days ("7d").
func ParseDuration(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 0 {
			return 0, fmt.Errorf("%q is not a duration", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%q is not a duration", s)
	}
	return v, nil
}

// FormatDuration writes whole days as "7d".
func FormatDuration(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return strconv.Itoa(int(d/(24*time.Hour))) + "d"
	}
	s := d.String()
	// "5m0s" reads as "5m", "1h30m0s" as "1h30m".
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	settingRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	hostPatRe = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|\*)(\.([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|\*))+$`)
	pathRe    = regexp.MustCompile(`^[A-Za-z0-9_@$-]+(\.[A-Za-z0-9_@$-]+)*$`)
	headerRe  = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
)

// Limits.
const (
	MinInterval     = 30 * time.Second
	DefaultInterval = time.Minute
	MaxRequestsPM   = 600
	MaxWindowStart  = 30 * 24 * time.Hour
	DefaultMaxPages = 1000
	maxSettings     = 32
)

// ParseSpec reads a spec strictly (unknown keys refused, D117-1) and
// checks it.
func ParseSpec(data []byte) (*Spec, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var s Spec
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("connector: %w", err)
	}
	if err := s.Check(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Check validates a spec and fills its defaults.
func (s *Spec) Check() error {
	bad := func(f string, a ...any) error {
		return fmt.Errorf("connector %s: "+f, append([]any{s.Name}, a...)...)
	}
	switch {
	case !nameRe.MatchString(s.Name):
		return fmt.Errorf("connector %q: a name is 1 to 63 of a-z, 0-9, _ and -", s.Name)
	case strings.TrimSpace(s.Title) == "" || len(s.Title) > 120:
		return bad("a title of 1 to 120 characters")
	case len(s.Description) > 4000:
		return bad("the description is at most 4000 characters")
	case len(s.Hosts) == 0 || len(s.Hosts) > 16:
		return bad("hosts: 1 to 16")
	case len(s.Settings) > maxSettings:
		return bad("at most %d settings", maxSettings)
	}
	for _, h := range s.Hosts {
		if !hostPatRe.MatchString(h) || strings.Count(h, "*") > 2 || h == "*" {
			return bad("host %q: a host name, or *. and a domain", h)
		}
	}
	vars := map[string]Setting{}
	for _, st := range s.Settings {
		if err := st.check(); err != nil {
			return bad("%v", err)
		}
		if _, dup := vars[st.Name]; dup || reserved[st.Name] {
			return bad("setting %s: the name is taken", st.Name)
		}
		vars[st.Name] = st
	}
	known := func(t string, extra ...string) error {
		for _, v := range templateVars(t) {
			if _, ok := vars[v]; ok || slicesContain(extra, v) {
				continue
			}
			return fmt.Errorf("%q names %s, which is not a setting", t, v)
		}
		return checkTemplate(t)
	}
	windowVars := []string{"window.start", "window.end", "cursor"}
	// Auth.
	a := &s.Auth
	switch a.Type {
	case AuthNone:
	case AuthHeader, AuthQuery:
		if a.Name == "" || a.Value == "" || (a.Type == AuthHeader && !headerRe.MatchString(a.Name)) {
			return bad("auth %s: a name and a value", a.Type)
		}
	case AuthBasic:
		if a.Username == "" {
			return bad("auth basic: a username")
		}
	case AuthOAuth2:
		if a.TokenURL == "" || a.ClientID == "" || a.ClientSecret == "" {
			return bad("auth oauth2_client: token_url, client_id and client_secret")
		}
	case AuthGoogle:
		if a.Key == "" || len(a.Scopes) == 0 {
			return bad("auth google_service_account: key and scopes")
		}
	case AuthAWSSig4:
		if a.Region == "" || a.Service == "" || a.AccessKey == "" || a.SecretKey == "" {
			return bad("auth aws_sigv4: region, service, access_key and secret_key")
		}
	case AuthDuo:
		if a.IntegrationKey == "" || a.SecretKey == "" {
			return bad("auth duo: integration_key and secret_key")
		}
	default:
		return bad("auth type %q is not one of none, header, query, basic, oauth2_client, google_service_account, aws_sigv4, duo", a.Type)
	}
	for _, t := range []string{a.Value, a.Username, a.Password, a.TokenURL, a.ClientID, a.ClientSecret, a.Key, a.Subject, a.Region, a.AccessKey, a.SecretKey, a.SessionToken, a.IntegrationKey} {
		if err := known(t); err != nil {
			return bad("auth: %v", err)
		}
	}
	// The secret settings appear only in auth, so they cannot be put
	// in a URL, a query, a body or an event (and so be logged or stored).
	for _, st := range s.Settings {
		if st.Type != TypeSecret && st.Type != TypeJSON {
			continue
		}
		for _, t := range s.nonAuthTemplates() {
			if slicesContain(templateVars(t), st.Name) {
				return bad("the secret setting %s may be used only in auth", st.Name)
			}
		}
	}
	// The request.
	r := &s.Request
	switch r.Method {
	case "":
		r.Method = "GET"
	case "GET", "POST":
	default:
		return bad("request method: GET or POST")
	}
	if r.Method == "GET" && len(r.Body) > 0 {
		return bad("a GET request has no body")
	}
	if !strings.HasPrefix(r.URL, "https://") {
		return bad("request url: https://")
	}
	if err := known(r.URL, windowVars...); err != nil {
		return bad("request url: %v", err)
	}
	for k, v := range r.Query {
		if k == "" || len(k) > 128 {
			return bad("request query: a parameter name")
		}
		if err := known(v, windowVars...); err != nil {
			return bad("request query %s: %v", k, err)
		}
	}
	for k, v := range r.Headers {
		lk := strings.ToLower(k)
		if !headerRe.MatchString(k) || lk == "authorization" || lk == "host" || lk == "cookie" {
			return bad("request header %q: a header the connector may set", k)
		}
		if err := known(v, windowVars...); err != nil {
			return bad("request header %s: %v", k, err)
		}
	}
	if len(r.Body) > 0 {
		var body any
		if err := json.Unmarshal(r.Body, &body); err != nil {
			return bad("request body: %v", err)
		}
		if _, ok := body.(map[string]any); !ok {
			return bad("request body: a JSON object")
		}
		var err error
		walkStrings(body, func(t string) {
			if err == nil {
				err = known(t, windowVars...)
			}
		})
		if err != nil {
			return bad("request body: %v", err)
		}
	}
	// Pages.
	p := &s.Pages
	switch p.Type {
	case "", "none":
		p.Type = "none"
	case "link":
	case "header":
		if !headerRe.MatchString(p.Header) {
			return bad("pagination header: the name of the header holding the next page's URL")
		}
	case "cursor":
		if !pathRe.MatchString(p.Next) || p.Param == "" {
			return bad("pagination cursor: next (a path) and param")
		}
		switch p.In {
		case "":
			p.In = "query"
		case "query":
		case "body":
			if r.Method != "POST" {
				return bad("pagination cursor in the body needs a POST request")
			}
		default:
			return bad("pagination in: query or body")
		}
	default:
		return bad("pagination type: none, link, header or cursor")
	}
	if p.MaxPages == 0 {
		p.MaxPages = DefaultMaxPages
	}
	if p.MaxPages < 1 || p.MaxPages > 100000 {
		return bad("pagination max_pages: 1 to 100000")
	}
	// Records.
	rec := &s.Records
	for _, f := range []struct{ name, v string }{{"time", rec.Time}, {"id", rec.ID}} {
		if !pathRe.MatchString(f.v) {
			return bad("records %s: a path", f.name)
		}
	}
	for _, f := range []string{rec.Path, rec.Raw, rec.Follow, rec.FollowPath} {
		if f != "" && !pathRe.MatchString(f) {
			return bad("records: %q is not a path", f)
		}
	}
	if rec.Follow == "" && rec.FollowPath != "" {
		return bad("records follow_path: only with follow")
	}
	switch rec.TimeFormat {
	case "":
		rec.TimeFormat = "rfc3339"
	case "rfc3339", "unix", "unix_ms":
	default:
		return bad("records time_format: rfc3339, unix or unix_ms")
	}
	// The window.
	w := &s.Window
	if w.Start == 0 {
		w.Start = Duration(time.Hour)
	}
	if w.Overlap == 0 {
		w.Overlap = Duration(time.Minute)
	}
	if w.Max == 0 {
		w.Max = Duration(24 * time.Hour)
	}
	switch {
	case w.Start.D() > MaxWindowStart:
		return bad("window start: at most 30 days")
	case w.Overlap.D() > 24*time.Hour, w.Delay.D() > 24*time.Hour:
		return bad("window overlap and delay: at most a day")
	case w.Max.D() < time.Minute || w.Max.D() > 30*24*time.Hour:
		return bad("window max: a minute to 30 days")
	}
	if s.Interval == 0 {
		s.Interval = Duration(DefaultInterval)
	}
	if s.Interval.D() < MinInterval || s.Interval.D() > 24*time.Hour {
		return bad("interval: 30 s to a day")
	}
	if s.RequestsPerMinute == 0 {
		s.RequestsPerMinute = 60
	}
	if s.RequestsPerMinute < 1 || s.RequestsPerMinute > MaxRequestsPM {
		return bad("requests_per_minute: 1 to %d", MaxRequestsPM)
	}
	// The event.
	if s.Event.Sourcetype == "" {
		return bad("event sourcetype")
	}
	for _, t := range []string{s.Event.Sourcetype, s.Event.Source, s.Event.Host} {
		if err := known(t); err != nil {
			return bad("event: %v", err)
		}
	}
	return nil
}

func (s *Spec) nonAuthTemplates() []string {
	out := []string{s.Request.URL, s.Event.Sourcetype, s.Event.Source, s.Event.Host}
	for _, v := range s.Request.Query {
		out = append(out, v)
	}
	for _, v := range s.Request.Headers {
		out = append(out, v)
	}
	if len(s.Request.Body) > 0 {
		var body any
		if json.Unmarshal(s.Request.Body, &body) == nil {
			walkStrings(body, func(t string) { out = append(out, t) })
		}
	}
	return out
}

var reserved = map[string]bool{"window": true, "cursor": true, "now": true}

func (st Setting) check() error {
	switch {
	case !settingRe.MatchString(st.Name):
		return fmt.Errorf("setting %q: a name is a-z, 0-9 and _, starting with a letter", st.Name)
	case strings.TrimSpace(st.Title) == "" || len(st.Title) > 120:
		return fmt.Errorf("setting %s: a title of 1 to 120 characters", st.Name)
	case len(st.Help) > 1000:
		return fmt.Errorf("setting %s: help is at most 1000 characters", st.Name)
	}
	switch st.Type {
	case TypeString, TypeHost, TypeInteger, TypeDuration:
	case TypeSecret, TypeJSON:
		if st.Default != "" {
			return fmt.Errorf("setting %s: a secret has no default", st.Name)
		}
	case TypeChoice:
		if len(st.Choices) == 0 {
			return fmt.Errorf("setting %s: a choice needs choices", st.Name)
		}
	default:
		return fmt.Errorf("setting %s: type %q is not one of string, host, secret, integer, choice, duration, json", st.Name, st.Type)
	}
	if st.Default != "" {
		if _, err := st.Clean(st.Default, nil); err != nil {
			return fmt.Errorf("setting %s: the default: %v", st.Name, err)
		}
	}
	return nil
}

// Clean checks a value of the setting and returns it as kept. hosts are
// the connector's, which a host setting must match.
func (st Setting) Clean(v string, hosts []string) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) > 64<<10 {
		return "", errors.New("too long")
	}
	switch st.Type {
	case TypeString:
		if len(v) > 1024 || strings.ContainsAny(v, "\r\n") {
			return "", errors.New("one line of at most 1024 characters")
		}
	case TypeSecret:
		if len(v) > 8192 || strings.ContainsAny(v, "\r\n") {
			return "", errors.New("one line of at most 8192 characters")
		}
	case TypeHost:
		v = strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(v, "https://"), "http://"))
		v = strings.TrimRight(v, "/")
		h := v
		if hh, port, err := net.SplitHostPort(v); err == nil {
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				return "", errors.New("a host name, with a port if any")
			}
			h = hh
		}
		if !hostPatRe.MatchString(h) || strings.Contains(h, "*") {
			return "", errors.New("a host name such as example.okta.com")
		}
		if hosts != nil && !hostAllowed(h, hosts) {
			return "", fmt.Errorf("%s is not one of the connector's hosts (%s)", h, strings.Join(hosts, ", "))
		}
	case TypeInteger:
		if _, err := strconv.ParseInt(v, 10, 64); err != nil {
			return "", errors.New("a whole number")
		}
	case TypeDuration:
		if _, err := ParseDuration(v); err != nil {
			return "", err
		}
	case TypeChoice:
		if !slicesContain(st.Choices, v) {
			return "", fmt.Errorf("one of %s", strings.Join(st.Choices, ", "))
		}
	case TypeJSON:
		var obj map[string]any
		if err := json.Unmarshal([]byte(v), &obj); err != nil {
			return "", errors.New("a JSON object (the key file as downloaded)")
		}
	}
	return v, nil
}

// CleanSettings checks an input's settings against the spec: unknown
// names refused, required ones present, defaults filled.
func (s *Spec) CleanSettings(in map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for k := range in {
		found := false
		for _, st := range s.Settings {
			found = found || st.Name == k
		}
		if !found {
			return nil, fmt.Errorf("%s is not a setting of %s", k, s.Name)
		}
	}
	for _, st := range s.Settings {
		v, ok := in[st.Name]
		if !ok || strings.TrimSpace(v) == "" {
			if st.Default != "" {
				out[st.Name] = st.Default
				continue
			}
			if st.Required {
				return nil, fmt.Errorf("%s (%s) is required", st.Title, st.Name)
			}
			continue
		}
		c, err := st.Clean(v, s.Hosts)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", st.Title, err)
		}
		out[st.Name] = c
	}
	return out, nil
}

// Secret says whether a setting is sealed and never answered.
func (s *Spec) Secret(name string) bool {
	for _, st := range s.Settings {
		if st.Name == name {
			return st.Type == TypeSecret || st.Type == TypeJSON
		}
	}
	return false
}

func slicesContain(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// walkStrings calls f for every string in a decoded JSON value.
func walkStrings(v any, f func(string)) {
	switch x := v.(type) {
	case string:
		f(x)
	case map[string]any:
		for _, e := range x {
			walkStrings(e, f)
		}
	case []any:
		for _, e := range x {
			walkStrings(e, f)
		}
	}
}

// AddressHosts are the spec's hosts that are addresses rather than
// names: an IPv4 literal, or a pattern of four numeric or * labels. An
// app that names one is installed only with its internal endpoints
// acknowledged (#416); the host pattern itself accepts them, so an app
// installed before keeps loading.
func (s *Spec) AddressHosts() []string {
	var out []string
	for _, h := range s.Hosts {
		if IsAddressHost(h) {
			out = append(out, h)
		}
	}
	return out
}

// IsAddressHost says a host pattern is an address: four labels, each
// digits or *.
func IsAddressHost(h string) bool {
	labels := strings.Split(strings.TrimPrefix(h, "*."), ".")
	if strings.HasPrefix(h, "*.") {
		labels = append([]string{"*"}, labels...)
	}
	if len(labels) != 4 {
		return false
	}
	for _, l := range labels {
		if l == "*" {
			continue
		}
		if l == "" || strings.Trim(l, "0123456789") != "" {
			return false
		}
	}
	return true
}

// hostAllowed says whether host matches one of the patterns.
func hostAllowed(host string, patterns []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, p := range patterns {
		if matchHost(host, p) {
			return true
		}
	}
	return false
}

// matchHost: a pattern's "*" stands for one label.
func matchHost(host, pattern string) bool {
	hl, pl := strings.Split(host, "."), strings.Split(pattern, ".")
	if len(hl) != len(pl) {
		return false
	}
	for i := range pl {
		if pl[i] != "*" && pl[i] != hl[i] {
			return false
		}
	}
	return true
}

// urlHost is the host a URL names, without a port.
func urlHost(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	return strings.ToLower(u.Hostname()), nil
}
