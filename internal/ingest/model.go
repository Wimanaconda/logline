// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package ingest models data inputs and sourcetypes and renders them into a
// Vector configuration. The engine owns that configuration: operators edit
// inputs and sourcetypes, never vector.yaml.
package ingest

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// InputType is the transport an input listens on.
type InputType string

const (
	InputSyslog   InputType = "syslog"   // UDP or TCP, parsed as syslog
	InputTCP      InputType = "tcp"      // newline-delimited raw TCP
	InputUDP      InputType = "udp"      // raw UDP datagrams
	InputHEC      InputType = "hec"      // Splunk HTTP Event Collector protocol
	InputHTTP     InputType = "http"     // custom HTTP endpoint
	InputFile     InputType = "file"     // files on the Vector host
	InputJournald InputType = "journald" // systemd journal on the Vector host
	// InputConnector polls an API with a connector from an installed app
	// (docs/APPS.md); the engine runs it, not Vector.
	InputConnector InputType = "connector"
)

// InputTypes lists the supported types in display order.
var InputTypes = []InputType{InputSyslog, InputTCP, InputUDP, InputHEC, InputHTTP, InputFile, InputJournald, InputConnector}

// Input is one configured data input.
type Input struct {
	ID      string    `json:"id"`
	Type    InputType `json:"type"`
	Enabled bool      `json:"enabled"`

	// Listener settings for network inputs.
	Bind     string `json:"bind,omitempty"`     // default 0.0.0.0
	Port     int    `json:"port,omitempty"`     // required for syslog, tcp, udp, hec, http
	Protocol string `json:"protocol,omitempty"` // syslog only: udp (default) or tcp
	// TLS makes a TCP listener (syslog over tcp, tcp, hec, http) speak TLS
	// with the host's certificate, the one the UI serves (RenderOptions
	// name the files). Clients trust the local CA. UDP has no TLS.
	TLS bool `json:"tls,omitempty"`

	// File settings.
	Path      string `json:"path,omitempty"`      // glob, file only
	Multiline string `json:"multiline,omitempty"` // regex that starts a new event, file only

	// Journald settings.
	Units []string `json:"units,omitempty"` // systemd units to read; empty means the whole journal

	// HTTP settings.
	HTTPPath string `json:"http_path,omitempty"` // default "/"
	Decoding string `json:"decoding,omitempty"`  // http, tcp, udp: text (default), json or ndjson

	// HEC settings: the tokens the input accepts (hectokens.go). Token is
	// how inputs written before tokens were named kept their one token;
	// it is carried into Tokens as "default" when the input is read.
	Token  string     `json:"token,omitempty"`
	Tokens []HECToken `json:"tokens,omitempty"`

	// Connector settings: the connector ("app/name") and its settings;
	// Secrets are the settings the connector marks secret, sealed with
	// the master key on disk (PurposeConnector) and never answered by the
	// API or written to the configuration history.
	Connector string            `json:"connector,omitempty"`
	Settings  map[string]string `json:"settings,omitempty"`
	Secrets   map[string]string `json:"secrets,omitempty"`

	// Defaults applied to every event this input receives. Events that
	// already carry a value (HEC payloads, syslog hostnames) keep it.
	Index      string `json:"index,omitempty"`
	Sourcetype string `json:"sourcetype,omitempty"`
	Host       string `json:"host,omitempty"` // fixed host for every event; overrides HostFrom
	Source     string `json:"source,omitempty"`

	// HostFrom says what a network input (syslog, tcp, udp) puts in host
	// when the event itself does not name one: "ip" (default) keeps the
	// sender's address, "dns" looks the address up and keeps it when the
	// lookup fails. A syslog header's hostname still wins.
	HostFrom string `json:"host_from,omitempty"`
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Validate checks one input in isolation.
// connectorRefRe is an installed connector: the app and the connector.
var connectorRefRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}/[a-z0-9][a-z0-9_-]{0,62}$`)

func (in *Input) Validate() error {
	if !slugRe.MatchString(in.ID) {
		return fmt.Errorf("input id %q must be lower-case letters, digits, '-' or '_' and start with a letter or digit", in.ID)
	}
	switch in.Type {
	case InputSyslog, InputTCP, InputUDP, InputHEC, InputHTTP:
		if in.Port < 1 || in.Port > 65535 {
			return fmt.Errorf("input %s: port must be between 1 and 65535", in.ID)
		}
	case InputFile:
		if in.Path == "" {
			return fmt.Errorf("input %s: file inputs need a path", in.ID)
		}
		if in.Multiline != "" {
			if _, err := regexp.Compile(in.Multiline); err != nil {
				return fmt.Errorf("input %s: bad multiline pattern: %v", in.ID, err)
			}
		}
	case InputJournald:
		for _, u := range in.Units {
			if !unitRe.MatchString(u) {
				return fmt.Errorf("input %s: bad unit name %q", in.ID, u)
			}
		}
	case InputConnector:
		// The connector's own settings are checked against its spec by
		// the server, which knows the installed apps.
		if !connectorRefRe.MatchString(in.Connector) {
			return fmt.Errorf("input %s: connector %q is app/name", in.ID, in.Connector)
		}
		if in.Port != 0 || in.Path != "" || in.HTTPPath != "" || len(in.Tokens) > 0 || in.Token != "" {
			return fmt.Errorf("input %s: a connector input has no port, path or tokens", in.ID)
		}
	default:
		return fmt.Errorf("input %s: unknown type %q", in.ID, in.Type)
	}
	if in.Type != InputJournald && len(in.Units) > 0 {
		return fmt.Errorf("input %s: units only apply to journald inputs", in.ID)
	}
	if in.Type == InputSyslog {
		switch in.Protocol {
		case "", "udp", "tcp":
		default:
			return fmt.Errorf("input %s: syslog protocol must be udp or tcp", in.ID)
		}
	} else if in.Protocol != "" {
		return fmt.Errorf("input %s: protocol only applies to syslog inputs", in.ID)
	}
	if in.TLS && !in.TLSCapable() {
		return fmt.Errorf("input %s: TLS needs a TCP listener (syslog over tcp, tcp, hec or http)", in.ID)
	}
	if in.Type == InputHEC {
		if in.Token == "" && len(in.Tokens) == 0 {
			return fmt.Errorf("input %s: HEC inputs need a token", in.ID)
		}
		seen := map[string]bool{}
		for i := range in.Tokens {
			if err := in.Tokens[i].Validate(); err != nil {
				return fmt.Errorf("input %s: %w", in.ID, err)
			}
			if seen[in.Tokens[i].Name] {
				return fmt.Errorf("input %s: two tokens named %s", in.ID, in.Tokens[i].Name)
			}
			seen[in.Tokens[i].Name] = true
		}
	} else if len(in.Tokens) > 0 {
		return fmt.Errorf("input %s: tokens only apply to HEC inputs", in.ID)
	}
	switch in.HostFrom {
	case "", "ip", "dns":
	default:
		return fmt.Errorf("input %s: host-from must be ip or dns", in.ID)
	}
	if in.HostFrom != "" && !in.IsSocket() {
		return fmt.Errorf("input %s: host-from only applies to syslog, tcp and udp inputs", in.ID)
	}
	switch in.Decoding {
	case "", "text", "json", "ndjson":
	default:
		return fmt.Errorf("input %s: decoding must be text, json or ndjson", in.ID)
	}
	if in.Index != "" && !indexRe.MatchString(in.Index) {
		return fmt.Errorf("input %s: index %q must be lower-case letters, digits, '-' or '_'", in.ID, in.Index)
	}
	return nil
}

var indexRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]{0,62}$`)

// unitRe accepts systemd unit names, with or without the .service suffix.
var unitRe = regexp.MustCompile(`^[A-Za-z0-9:_.@\\-]{1,255}$`)

// IsSocket reports whether the input is one of Vector's socket sources
// (syslog, tcp, udp), which name events after the peer that sent them.
func (in *Input) IsSocket() bool {
	switch in.Type {
	case InputSyslog, InputTCP, InputUDP:
		return true
	}
	return false
}

// TLSCapable says whether the input's listener can speak TLS: a TCP one.
func (in *Input) TLSCapable() bool {
	switch in.Type {
	case InputTCP, InputHEC, InputHTTP:
		return true
	case InputSyslog:
		return in.Protocol == "tcp"
	}
	return false
}

// HECInternalPort is the loopback port Vector's splunk_hec source takes
// for a HEC input whose public port is port: the engine listens on the
// public one (the HEC front, internal/hec) and forwards to this one.
// Deterministic, so the two sides agree without talking.
func HECInternalPort(port int) int {
	if port+20000 <= 65535 {
		return port + 20000
	}
	return port - 20000
}

// HECUpstream is where Vector's source for a HEC input listens, the
// address the engine's front forwards to.
func (in *Input) HECUpstream() string {
	return fmt.Sprintf("127.0.0.1:%d", HECInternalPort(in.Port))
}

// Listener describes the socket an input binds, for conflict checks and
// for printing.
func (in *Input) Listener() string {
	bind := in.Bind
	if bind == "" {
		bind = "0.0.0.0"
	}
	switch in.Type {
	case InputSyslog:
		proto := in.Protocol
		if proto == "" {
			proto = "udp"
		}
		return fmt.Sprintf("%s:%d/%s", bind, in.Port, proto)
	case InputUDP:
		return fmt.Sprintf("%s:%d/udp", bind, in.Port)
	case InputTCP, InputHEC, InputHTTP:
		return fmt.Sprintf("%s:%d/tcp", bind, in.Port)
	case InputFile:
		return in.Path
	case InputJournald:
		if len(in.Units) > 0 {
			return "journald:" + strings.Join(in.Units, ",")
		}
		return "journald"
	}
	return ""
}

// SetDefaults fills in what an input left empty and has a natural answer
// for: a syslog input's sourcetype is syslog and a journald input's is
// journald, so their lines are parsed without anyone naming the
// sourcetype. The CLI and the API both call it before saving, so an
// input means the same whichever way it was added.
func (in *Input) SetDefaults() {
	if in.Sourcetype == "" {
		switch in.Type {
		case InputSyslog:
			in.Sourcetype = "syslog"
		case InputJournald:
			in.Sourcetype = "journald"
		}
	}
}

// DefaultSource is the source value used when an event carries none.
func (in *Input) DefaultSource() string {
	if in.Source != "" {
		return in.Source
	}
	switch in.Type {
	case InputFile:
		return "" // Vector fills it with the file path
	case InputJournald:
		return "journald"
	}
	return fmt.Sprintf("%s:%d", in.Type, in.Port)
}

// ValidateAll checks a set of inputs for duplicate ids and listener clashes
// among enabled inputs.
func ValidateAll(inputs []Input) error {
	ids := map[string]bool{}
	listeners := map[string]string{}
	for i := range inputs {
		in := &inputs[i]
		if err := in.Validate(); err != nil {
			return err
		}
		if ids[in.ID] {
			return fmt.Errorf("duplicate input id %q", in.ID)
		}
		ids[in.ID] = true
		if !in.Enabled || in.Type == InputFile || in.Type == InputJournald {
			continue
		}
		keys := []string{in.Listener()}
		if in.Type == InputHEC {
			// Vector's side of the front binds too.
			keys = append(keys, in.HECUpstream()+"/tcp")
		}
		for _, l := range keys {
			if other, clash := listeners[l]; clash {
				return fmt.Errorf("inputs %s and %s both listen on %s", other, in.ID, l)
			}
			listeners[l] = in.ID
		}
	}
	return nil
}

// NewToken returns a random HEC token.
func NewToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	h := hex.EncodeToString(b)
	// Splunk tokens look like UUIDs; keep the familiar shape.
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// Sourcetype is a parsing recipe. The index-time half is compiled to VRL
// and runs inside Vector; the search-time half (regex extractions, lookups)
// will live in the engine.
type Sourcetype struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`

	// Decoder is applied to _raw first: none, json, syslog, kv, cef,
	// csv, xml or regex.
	Decoder string `json:"decoder,omitempty"`
	// Regex with named groups, for the regex decoder.
	Regex string `json:"regex,omitempty"`
	// Columns names the csv decoder's values in order; a value past the
	// last name, or every value without names, is column1, column2, ...
	// by its place.
	Columns []string `json:"columns,omitempty"`

	// Extract adds regex extractions run against _raw after the decoder.
	// Every named group becomes a field.
	Extract []string `json:"extract,omitempty"`

	// Numeric lists fields converted to numbers after extraction.
	Numeric []string `json:"numeric,omitempty"`

	// Multiline is the regex that starts a new event in a file of this
	// sourcetype: a line matching it begins an event and every other
	// line continues the one before it, so a stack trace stays with the
	// line that logged it. A file input with no multiline of its own
	// takes it (the input's wins when both are set); the other input
	// types deliver one event per line or per message and ignore it.
	// The library's tests split an entry's samples by it the same way.
	Multiline string `json:"multiline,omitempty"`

	// Timestamp tells how to find the event time. Without it the time
	// from the transport (syslog header, HEC time, receive time) is kept.
	Timestamp *TimestampSpec `json:"timestamp,omitempty"`

	// CIM maps extracted fields onto Common Information Model names.
	CIM *CIMSpec `json:"cim,omitempty"`

	// VRL is appended verbatim for anything the declarative parts cannot do.
	VRL string `json:"vrl,omitempty"`

	// SearchTime is the half applied when the events are searched:
	// regex extractions, aliases and calculated fields the planner turns
	// into SQL over this sourcetype's events (searchtime.go).
	SearchTime *SearchTime `json:"search_time,omitempty"`

	// Library says the sourcetype is a copy of a library entry
	// (internal/ingest/library) and which version; nil for one written by
	// hand. The copy is the tenant's to change.
	Library *LibraryRef `json:"library,omitempty"`

	Builtin bool `json:"-"`
}

// LibraryRef ties an imported sourcetype to the library entry it was
// copied from, so a newer version of the entry can be offered.
type LibraryRef struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
	// Kept is a newer library version the tenant chose not to take; it
	// is not offered again, a later one is.
	Kept int `json:"kept,omitempty"`
}

// TimestampSpec locates the event timestamp in an extracted field.
type TimestampSpec struct {
	Field    string `json:"field"`
	Format   string `json:"format,omitempty"`   // strftime; empty means best-effort parsing
	Timezone string `json:"timezone,omitempty"` // IANA name used when the format has no zone
}

// CIMSpec maps a sourcetype onto CIM data models.
type CIMSpec struct {
	Models []string          `json:"models"`           // Authentication, Web, ...
	Map    map[string]string `json:"map,omitempty"`    // CIM field -> extracted field
	Static map[string]string `json:"static,omitempty"` // CIM field -> constant
}

var sourcetypeRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.-]{0,62}$`)

// Validate checks a sourcetype definition.
func (s *Sourcetype) Validate() error {
	if !sourcetypeRe.MatchString(s.Name) {
		return fmt.Errorf("sourcetype name %q must be letters, digits, ':', '_', '.' or '-'", s.Name)
	}
	if len(s.Columns) > 0 && s.Decoder != "csv" {
		return fmt.Errorf("sourcetype %s: columns only apply to the csv decoder", s.Name)
	}
	seenColumn := map[string]bool{}
	for _, c := range s.Columns {
		if !fieldRe.MatchString(c) {
			return fmt.Errorf("sourcetype %s: bad column name %q", s.Name, c)
		}
		if seenColumn[c] {
			return fmt.Errorf("sourcetype %s: column %s is named twice", s.Name, c)
		}
		seenColumn[c] = true
	}
	switch s.Decoder {
	case "", "none", "json", "syslog", "kv", "cef", "csv", "xml":
		if s.Regex != "" {
			return fmt.Errorf("sourcetype %s: regex only applies to the regex decoder", s.Name)
		}
	case "regex":
		if s.Regex == "" {
			return fmt.Errorf("sourcetype %s: the regex decoder needs a regex", s.Name)
		}
		if err := checkRegex(s.Regex); err != nil {
			return fmt.Errorf("sourcetype %s: %v", s.Name, err)
		}
	default:
		return fmt.Errorf("sourcetype %s: unknown decoder %q", s.Name, s.Decoder)
	}
	for _, re := range s.Extract {
		if err := checkRegex(re); err != nil {
			return fmt.Errorf("sourcetype %s: extraction %v", s.Name, err)
		}
	}
	for _, f := range s.Numeric {
		if !fieldRe.MatchString(f) {
			return fmt.Errorf("sourcetype %s: bad numeric field name %q", s.Name, f)
		}
	}
	if s.Multiline != "" {
		if _, err := regexp.Compile(s.Multiline); err != nil {
			return fmt.Errorf("sourcetype %s: bad multiline pattern: %v", s.Name, err)
		}
	}
	if s.Timestamp != nil && !fieldRe.MatchString(s.Timestamp.Field) {
		return fmt.Errorf("sourcetype %s: bad timestamp field name %q", s.Name, s.Timestamp.Field)
	}
	if err := s.SearchTime.Validate(s.Name); err != nil {
		return err
	}
	if s.CIM != nil {
		for _, m := range s.CIM.Models {
			if _, ok := CIMModels[m]; !ok {
				return fmt.Errorf("sourcetype %s: unknown CIM model %q (known: %s)", s.Name, m, strings.Join(cimModelNames(), ", "))
			}
		}
		for cim, src := range s.CIM.Map {
			if !fieldRe.MatchString(cim) || !fieldRe.MatchString(src) {
				return fmt.Errorf("sourcetype %s: bad CIM mapping %q -> %q", s.Name, cim, src)
			}
		}
		for cim := range s.CIM.Static {
			if !fieldRe.MatchString(cim) {
				return fmt.Errorf("sourcetype %s: bad CIM field name %q", s.Name, cim)
			}
		}
	}
	return nil
}

var fieldRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// checkRegex compiles with Go's RE2 engine, which matches what Vector's
// VRL uses, and requires at least one named group.
func checkRegex(re string) error {
	c, err := regexp.Compile(re)
	if err != nil {
		return fmt.Errorf("bad regex: %v", err)
	}
	for _, n := range c.SubexpNames() {
		if n != "" {
			return nil
		}
	}
	return fmt.Errorf("regex %q has no named groups", re)
}

// CIMModel describes the fields a data model expects.
type CIMModel struct {
	Required    []string
	Recommended []string
}

// CIMModels is the built-in vocabulary. Field names follow the Splunk
// Common Information Model; the add-on itself is not vendored.
var CIMModels = map[string]CIMModel{
	"Authentication": {
		Required:    []string{"action", "app", "dest", "src", "user"},
		Recommended: []string{"src_user", "signature", "reason", "src_port", "dest_port", "authentication_method"},
	},
	"Web": {
		Required:    []string{"dest", "src", "http_method", "status", "uri_path"},
		Recommended: []string{"bytes", "bytes_in", "bytes_out", "http_user_agent", "http_referrer", "url", "user", "action", "duration", "site", "http_content_type"},
	},
	"Network_Traffic": {
		Required:    []string{"action", "dest", "dest_port", "src", "src_port", "transport"},
		Recommended: []string{"bytes", "bytes_in", "bytes_out", "packets", "protocol", "app", "rule", "direction", "dvc"},
	},
	"Change": {
		Required:    []string{"action", "dest", "object", "object_category", "status", "user"},
		Recommended: []string{"command", "object_attrs", "object_id", "object_path", "result", "src", "vendor_product"},
	},
	"Endpoint": {
		Required:    []string{"action", "dest", "process", "user"},
		Recommended: []string{"process_id", "parent_process", "process_path", "process_hash", "status"},
	},
	"Malware": {
		Required:    []string{"action", "dest", "signature", "file_name"},
		Recommended: []string{"file_path", "file_hash", "category", "severity", "vendor_product", "user"},
	},
	"Email": {
		Required:    []string{"action", "recipient", "src_user"},
		Recommended: []string{"subject", "message_id", "size", "dest", "src", "file_name", "status_code"},
	},
	"Alerts": {
		Required:    []string{"app", "body", "dest", "severity", "type"},
		Recommended: []string{"id", "src", "user", "description", "signature"},
	},
	"Vulnerabilities": {
		Required:    []string{"dest", "severity", "signature"},
		Recommended: []string{"category", "cve", "cvss", "dvc", "os", "url", "user", "vendor_product"},
	},
	"Performance": {
		Required:    []string{"dest"},
		Recommended: []string{"cpu_load_percent", "mem", "mem_free", "mem_used", "storage", "storage_free", "storage_used", "mount", "process", "thruput"},
	},
	"Inventory": {
		Required:    []string{"dest"},
		Recommended: []string{"ip", "mac", "os", "vendor_product", "version", "user", "cpu_cores", "mem"},
	},
}

func cimModelNames() []string {
	names := make([]string, 0, len(CIMModels))
	for n := range CIMModels {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// CIMFields returns the fields a sourcetype claims to produce for its
// models, so compliance can be reported.
func (s *Sourcetype) CIMFields() []string {
	if s.CIM == nil {
		return nil
	}
	set := map[string]bool{}
	for f := range s.CIM.Map {
		set[f] = true
	}
	for f := range s.CIM.Static {
		set[f] = true
	}
	out := make([]string, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}
