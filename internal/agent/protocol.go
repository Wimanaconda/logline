// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package agent is what the collection agent (cmd/logline-agent) and the
// engine's deployment server agree on: the requests and answers under
// /api/agent/v1/, the configuration an agent runs, its status, and the
// events it sends (docs/AGENT.md, docs/decisions/AGENT.md). It uses the
// standard library alone, so the agent that imports it stays small.
package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// PathPrefix is where the engine serves the agent API.
const PathPrefix = "/api/agent/v1"

// ALPN is the application protocol an agent offers in its TLS handshake
// beside HTTP's own. It carries no traffic: it tells the engine that the
// connection is an agent's, so the engine asks for a client certificate
// (docs/AGENT.md, "Encryption"). A browser never offers it and is never
// asked for one.
const ALPN = "logline-agent"

// Limits on what an agent sends of its own log with a check-in.
const (
	MaxLogTailLines = 50  // lines since the last check-in
	MaxLogTailLine  = 500 // bytes of one line
)

// Commands an engine sends in a check-in's answer.
const (
	CommandResetBackoff = "reset_backoff"
	// CommandRollback asks the agent to go back to the build it ran
	// before its last upgrade (a group upgrade whose health check
	// failed); the agent records the version it leaves as failed.
	CommandRollback = "rollback_upgrade"
)

// The input types an agent runs.
const (
	InputFile        = "file"        // lines of files matched by globs
	InputJournald    = "journald"    // the systemd journal (Linux)
	InputWinEventLog = "wineventlog" // Windows event log channels
)

// Facts are what an agent says about its host when it enrolls and at each
// check-in.
type Facts struct {
	Hostname  string   `json:"hostname"`
	OS        string   `json:"os"`   // linux, windows, darwin
	Arch      string   `json:"arch"` // amd64, arm64
	OSVersion string   `json:"os_version,omitempty"`
	Kernel    string   `json:"kernel,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Version   string   `json:"version"` // the agent's
	Tags      []string `json:"tags,omitempty"`
	CPUs      int      `json:"cpus,omitempty"`
	MemoryMB  int      `json:"memory_mb,omitempty"`
	// Capabilities are what the agent can do beyond what every agent
	// does (actions.go); an agent before 1.3 reports none.
	Capabilities []string `json:"capabilities,omitempty"`
	// Proxy is how the agent reaches the engine (proxy.go); an agent
	// before 1.6 reports none.
	Proxy ProxyReport `json:"proxy,omitzero"`
}

// EnrollRequest is an agent's first request: its enrollment key and
// facts, and the name it asks for (its host name by default).
type EnrollRequest struct {
	Key   string `json:"key"`
	Name  string `json:"name,omitempty"`
	Facts Facts  `json:"facts"`
	// PublicKey is the PEM of the agent's own key pair's public key, for
	// the client certificate the engine issues it; an agent of an older
	// version sends none.
	PublicKey string `json:"public_key,omitempty"`
}

// EnrollResponse gives the agent its identity. The secret is shown here
// once; the engine keeps only its hash.
type EnrollResponse struct {
	ID     string `json:"id"`
	Secret string `json:"secret"`
	Name   string `json:"name"`
	// Certificate is the agent's client certificate, PEM, signed by the
	// engine's agents CA, when the request carried a public key.
	Certificate string `json:"certificate,omitempty"`
}

// CheckinRequest is sent every check-in interval: the agent's facts and
// status, and the hash of the configuration it runs.
type CheckinRequest struct {
	Facts      Facts  `json:"facts"`
	Status     Status `json:"status"`
	ConfigHash string `json:"config_hash"`
	// PublicKey is the agent's, every time, so the engine can issue a
	// certificate to an agent that has none and rotate one near expiry.
	PublicKey string `json:"public_key,omitempty"`
	// LogTail is the agent's own log since its last check-in, the last
	// MaxLogTailLines at most, for the live tail on the Agents page.
	LogTail []string `json:"log_tail,omitempty"`
	// Results are what the agent did with the actions of earlier
	// answers, sent until a check-in has taken them (actions.go).
	Results []ActionResult `json:"results,omitempty"`
}

// CheckinResponse answers a check-in. Config is set only when the hash
// the agent sent is not the current one.
type CheckinResponse struct {
	Name       string   `json:"name"`
	ConfigHash string   `json:"config_hash"`
	Config     *Config  `json:"config,omitempty"`
	Servers    []string `json:"servers,omitempty"` // the engine URLs to send to, in order of preference
	Upgrade    *Upgrade `json:"upgrade,omitempty"`
	// Commands are one-off requests: CommandResetBackoff,
	// CommandRollback.
	Commands []string `json:"commands,omitempty"`
	// Certificate is a new client certificate, PEM, when the engine
	// issued one at this check-in: the agent's first, or a rotation
	// before the one it presented expires. The agent uses it from its
	// next connection.
	Certificate string `json:"certificate,omitempty"`
	// TailSeconds, when set, is how often the agent checks in while an
	// operator watches its live tail on the Agents page (a few seconds);
	// it goes back to its interval when the answers stop carrying it.
	TailSeconds int `json:"tail_s,omitempty"`
	// Actions are requests of the operator's for an agent that reports
	// CapActions: a restart, stopping collection, a new key, ...
	Actions []Action `json:"actions,omitempty"`
	// ConfigTrialS, with Config, is how long an agent that reports
	// CapConfigTrial watches the new configuration's changed inputs; one
	// that fails in that time sends it back to the configuration it ran
	// before, which it reports in Status.ConfigRolledBack.
	ConfigTrialS int `json:"config_trial_s,omitempty"`
	// Pause, when set, asks the agent to stop sending until a check-in
	// no longer carries it: the engine's resource protection holds new
	// events back (docs/RESOURCE-PROTECTION.md). The agent keeps what it
	// read and its file positions, and checks in every RetryS seconds
	// to learn when to go on. An agent from before this field ignores it and is
	// answered 503 with Retry-After instead, which it waits out too.
	Pause *Pause `json:"pause,omitempty"`
}

// Pause is why and for how long an agent waits to send.
type Pause struct {
	Reason string `json:"reason"`
	RetryS int    `json:"retry_s"`
}

// Upgrade tells an agent to fetch and run another build.
type Upgrade struct {
	Version string `json:"version"`
	Path    string `json:"path"` // under PathPrefix, on the server the agent checked in to
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	// Signature is the release key's signature over the build's system,
	// architecture, version and SHA-256 (releasekey.AgentBuildText); ""
	// for a build made without the key. An agent that carries the key
	// takes no build without it unless installed with
	// --trust-unsigned-builds (D-SEC-5); an agent before 1.6 ignores it.
	Signature string `json:"signature,omitempty"`
}

// The ways an agent takes builds, its Status.UpgradeTrust.
const (
	// TrustReleaseKey: a build must carry the release key's signature.
	TrustReleaseKey = "release-key"
	// TrustUnsigned: installed with --trust-unsigned-builds, it takes a
	// build by the engine's SHA-256 when the signature is missing or
	// does not verify.
	TrustUnsigned = "unsigned-allowed"
	// TrustSHA256: the agent carries no release key, and takes a build by
	// the engine's SHA-256 alone, as agents before 1.6 do.
	TrustSHA256 = "sha256"
)

// Config is what an agent runs: its inputs and its settings.
type Config struct {
	Inputs   []Input  `json:"inputs"`
	Settings Settings `json:"settings"`
}

// Input is one thing an agent reads.
type Input struct {
	ID         string `json:"id"` // unique in the configuration; a group's inputs are "<group>/<input>"
	Type       string `json:"type"`
	Index      string `json:"index,omitempty"`
	Sourcetype string `json:"sourcetype,omitempty"`
	Source     string `json:"source,omitempty"` // file: the file's path when empty

	// file
	Paths       []string `json:"paths,omitempty"`   // globs; ** matches any depth
	Exclude     []string `json:"exclude,omitempty"` // globs matched against the full path
	Multiline   string   `json:"multiline,omitempty"`
	StartAt     string   `json:"start_at,omitempty"`       // end (default) or beginning, for files and journals seen for the first time
	IgnoreOlder int      `json:"ignore_older_h,omitempty"` // hours; files not written for longer are not opened
	// Encoding is the files' text encoding (Encodings); empty reads
	// UTF-8, or UTF-16 after a byte-order mark. An agent before 1.3
	// ignores it.
	Encoding string `json:"encoding,omitempty"`

	// journald
	Units    []string `json:"units,omitempty"`
	Priority string   `json:"priority,omitempty"` // journalctl -p, emerg..debug or 0..7

	// wineventlog
	Channels      []string `json:"channels,omitempty"`
	Query         string   `json:"query,omitempty"` // an XPath filter applied to every channel
	RenderMessage bool     `json:"render_message,omitempty"`
}

// Settings are an agent's budgets and behaviour (docs/decisions/AGENT.md,
// D118-6). Zero takes the default.
type Settings struct {
	CheckinSeconds int      `json:"checkin_s,omitempty"`
	CPUPercent     float64  `json:"cpu_percent,omitempty"` // of one core, averaged
	MemoryMB       int      `json:"memory_mb,omitempty"`   // the soft ceiling; the hard one is 2.5 times it
	EventsPerSec   int      `json:"events_per_s,omitempty"`
	BytesPerSec    int      `json:"bytes_per_s,omitempty"`
	MaxOpenFiles   int      `json:"max_open_files,omitempty"`
	MaxLineBytes   int      `json:"max_line_bytes,omitempty"`
	Upgrade        string   `json:"upgrade,omitempty"` // auto or manual (default)
	Indexes        []string `json:"indexes,omitempty"` // the indexes the agent may write; empty is any but the platform's own (_*)
	DefaultIndex   string   `json:"default_index,omitempty"`
	// RequireCert refuses the agent unless it presents its client
	// certificate (docs/AGENT.md, "Encryption"). Unlike the settings
	// above, which come from the first group that matches, it holds
	// when any group that matches the agent sets it.
	RequireCert bool `json:"require_cert,omitempty"`
	// Proxy is how the group's agents reach the engine (proxy.go); nil,
	// or the mode inherit, leaves each agent's own setting. It never
	// carries credentials (D-PX-17). An agent that cannot reach the
	// engine through a new one goes back to the last that did (D-PX-19).
	Proxy *Proxy `json:"proxy,omitempty"`
}

// Defaults of Settings.
const (
	DefaultCheckinSeconds = 60
	DefaultCPUPercent     = 5
	DefaultMemoryMB       = 64
	DefaultEventsPerSec   = 2000
	DefaultBytesPerSec    = 2 << 20
	DefaultMaxOpenFiles   = 128
	DefaultMaxLineBytes   = 64 << 10
	MaxEventBytes         = 256 << 10
)

// WithDefaults fills the zero settings.
func (s Settings) WithDefaults() Settings {
	if s.CheckinSeconds <= 0 {
		s.CheckinSeconds = DefaultCheckinSeconds
	}
	if s.CPUPercent <= 0 {
		s.CPUPercent = DefaultCPUPercent
	}
	if s.MemoryMB <= 0 {
		s.MemoryMB = DefaultMemoryMB
	}
	if s.EventsPerSec <= 0 {
		s.EventsPerSec = DefaultEventsPerSec
	}
	if s.BytesPerSec <= 0 {
		s.BytesPerSec = DefaultBytesPerSec
	}
	if s.MaxOpenFiles <= 0 {
		s.MaxOpenFiles = DefaultMaxOpenFiles
	}
	if s.MaxLineBytes <= 0 {
		s.MaxLineBytes = DefaultMaxLineBytes
	}
	if s.Upgrade == "" {
		s.Upgrade = "manual"
	}
	return s
}

var (
	idRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}(/[a-z0-9][a-z0-9_.-]{0,62})?$`)
	unitRe  = regexp.MustCompile(`^[A-Za-z0-9@:._\\-]{1,255}$`)
	prioRe  = regexp.MustCompile(`^([0-7]|emerg|alert|crit|err|warning|notice|info|debug)$`)
	indexRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]{0,63}$`)
)

// Validate checks a configuration as the agent and the engine both
// require it, so the engine refuses what an agent would.
func (c *Config) Validate() error {
	seen := map[string]bool{}
	for i := range c.Inputs {
		in := &c.Inputs[i]
		if ps := in.Problems(); len(ps) > 0 {
			if ps[0].Field == "id" {
				return fmt.Errorf("input %d: %s", i+1, ps[0].Msg)
			}
			return fmt.Errorf("input %s: %s", in.ID, ps[0].Msg)
		}
		if seen[in.ID] {
			return fmt.Errorf("input %s is there twice", in.ID)
		}
		seen[in.ID] = true
	}
	return c.Settings.Validate()
}

// Problem is one thing wrong with an input, with the field it is about
// (the input's JSON name), for a form that shows it beside the field.
type Problem struct {
	Field string `json:"field"`
	Msg   string `json:"message"`
}

// Problems are what is wrong with one input, every one of them, in the
// order of its fields. Config.Validate reports the first.
func (in *Input) Problems() []Problem {
	var out []Problem
	add := func(field, format string, args ...any) {
		out = append(out, Problem{Field: field, Msg: fmt.Sprintf(format, args...)})
	}
	if !idRe.MatchString(in.ID) {
		add("id", "id %q: lower-case letters, digits, '.', '_' and '-'", in.ID)
	}
	if in.Index != "" && !indexRe.MatchString(in.Index) {
		add("index", "%q is not an index name", in.Index)
	}
	if strings.ContainsAny(in.Sourcetype, "\n\r\x00") {
		add("sourcetype", "sourcetype and source are one line")
	}
	if strings.ContainsAny(in.Source, "\n\r\x00") {
		add("source", "sourcetype and source are one line")
	}
	switch in.StartAt {
	case "", "end", "beginning":
	default:
		add("start_at", "start_at is end or beginning")
	}
	switch in.Type {
	case InputFile:
		if len(in.Paths) == 0 {
			add("paths", "a file input needs at least one path")
		}
		for _, p := range in.Paths {
			if err := checkGlob(p); err != nil {
				add("paths", "%v", err)
			}
		}
		for _, p := range in.Exclude {
			if err := checkGlob(p); err != nil {
				add("exclude", "%v", err)
			}
		}
		if in.Multiline != "" {
			if _, err := regexp.Compile(in.Multiline); err != nil {
				add("multiline", "multiline: %v", err)
			}
		}
		if in.IgnoreOlder < 0 {
			add("ignore_older_h", "ignore_older_h is 0 or more")
		}
		if !slices.Contains(Encodings, in.Encoding) {
			add("encoding", "encoding is utf-8, utf-16le, utf-16be or latin-1, not %q", in.Encoding)
		}
	case InputJournald:
		for _, u := range in.Units {
			if !unitRe.MatchString(u) {
				add("units", "%q is not a unit name", u)
			}
		}
		if in.Priority != "" && !prioRe.MatchString(in.Priority) {
			add("priority", "priority is 0 to 7 or emerg..debug")
		}
	case InputWinEventLog:
		if len(in.Channels) == 0 {
			add("channels", "a wineventlog input needs at least one channel")
		}
		for _, ch := range in.Channels {
			if strings.TrimSpace(ch) == "" || len(ch) > 255 || strings.ContainsAny(ch, "\n\r\x00") {
				add("channels", "%q is not a channel name", ch)
			}
		}
		if len(in.Query) > 4096 {
			add("query", "the query is at most 4096 characters")
		}
	default:
		add("type", "type is file, journald or wineventlog, not %q", in.Type)
	}
	if in.Type != InputFile && in.Encoding != "" {
		add("encoding", "encoding is for file inputs")
	}
	return out
}

// Validate checks the settings as Config.Validate does.
func (s Settings) Validate() error {
	switch {
	case s.CheckinSeconds != 0 && (s.CheckinSeconds < 10 || s.CheckinSeconds > 3600):
		return fmt.Errorf("checkin_s is 10 to 3600")
	case s.CPUPercent < 0 || s.CPUPercent > 400:
		return fmt.Errorf("cpu_percent is 0 to 400")
	case s.MemoryMB != 0 && (s.MemoryMB < 16 || s.MemoryMB > 4096):
		return fmt.Errorf("memory_mb is 16 to 4096")
	case s.EventsPerSec < 0 || s.BytesPerSec < 0 || s.MaxOpenFiles < 0 || s.MaxLineBytes < 0:
		return fmt.Errorf("the budgets are 0 (the default) or more")
	case s.MaxLineBytes > MaxEventBytes:
		return fmt.Errorf("max_line_bytes is at most %d", MaxEventBytes)
	case s.Upgrade != "" && s.Upgrade != "auto" && s.Upgrade != "manual":
		return fmt.Errorf("upgrade is auto or manual")
	}
	for _, ix := range append(append([]string(nil), s.Indexes...), s.DefaultIndex) {
		if ix != "" && !indexRe.MatchString(ix) {
			return fmt.Errorf("%q is not an index name", ix)
		}
	}
	if s.Proxy != nil {
		if err := s.Proxy.Check(true); err != nil {
			return fmt.Errorf("proxy: %v", err)
		}
	}
	return nil
}

func checkGlob(p string) error {
	if strings.TrimSpace(p) == "" || strings.ContainsAny(p, "\n\r\x00") {
		return fmt.Errorf("an empty path")
	}
	// path.Match reports a bad pattern only when it is used; try it.
	if _, err := path.Match(strings.ReplaceAll(strings.ReplaceAll(p, "\\", "/"), "**", "*"), "x"); err != nil {
		return fmt.Errorf("%q is not a glob: %v", p, err)
	}
	return nil
}

// Hash is the configuration's identity: a SHA-256 of its JSON with the
// inputs in id order.
func (c *Config) Hash() string {
	cp := *c
	cp.Inputs = append([]Input(nil), c.Inputs...)
	sort.Slice(cp.Inputs, func(i, j int) bool { return cp.Inputs[i].ID < cp.Inputs[j].ID })
	b, _ := json.Marshal(cp) // cannot fail: plain data
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Status is how an agent is doing, sent at each check-in.
type Status struct {
	Started      time.Time     `json:"started"`
	UptimeS      int64         `json:"uptime_s"`
	Inputs       []InputStatus `json:"inputs"`
	EventsSent   int64         `json:"events_sent"` // since the agent started
	BytesSent    int64         `json:"bytes_sent"`
	Batches      int64         `json:"batches"`
	SendErrors   int64         `json:"send_errors"`
	LastSendErr  string        `json:"last_send_error,omitempty"`
	CPUPercent   float64       `json:"cpu_percent"`
	MemoryMB     float64       `json:"memory_mb"`
	Throttled    bool          `json:"throttled,omitempty"` // a budget is slowing the agent now
	Paused       string        `json:"paused,omitempty"`    // why reading is stopped, when it is
	ConfigError  string        `json:"config_error,omitempty"`
	Dropped      int64         `json:"dropped"`  // events given up, with the reasons in the inputs
	Restarts     int64         `json:"restarts"` // input restarts after a failure
	UpgradeState string        `json:"upgrade_state,omitempty"`
	// UpgradeTrust is how the agent takes builds: TrustReleaseKey,
	// TrustUnsigned or TrustSHA256; empty from agents before 1.6.
	UpgradeTrust string `json:"upgrade_trust,omitempty"`
	// Collection is "stopped" while an operator has stopped the agent's
	// reading (ActionStopCollection); empty while it reads.
	Collection string `json:"collection,omitempty"`
	// ConfigRolledBack is the hash of a configuration the agent tried and
	// went back from, with ConfigError saying why; it does not try that
	// configuration again until the engine sends another.
	ConfigRolledBack string `json:"config_rolled_back,omitempty"`
}

// InputStatus is one input's state.
type InputStatus struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	State   string `json:"state"` // starting, reading, waiting, failed, stopped
	Error   string `json:"error,omitempty"`
	Sources int    `json:"sources"` // open files, channels or 1 for the journal
	Events  int64  `json:"events"`
	Bytes   int64  `json:"bytes"`
	// LagBytes is how much is written and not yet acknowledged, for files.
	LagBytes int64  `json:"lag_bytes,omitempty"`
	Dropped  int64  `json:"dropped,omitempty"`
	Note     string `json:"note,omitempty"` // the last thing given up or worth knowing
}

// Event is one event as an agent sends it: one JSON object per line of
// the body of POST /events, gzip-compressed.
type Event struct {
	Time       float64           `json:"t"` // seconds since the epoch, with fractions
	Raw        string            `json:"r"`
	Input      string            `json:"i"`
	Source     string            `json:"s,omitempty"`
	Sourcetype string            `json:"st,omitempty"`
	Index      string            `json:"x,omitempty"`
	Fields     map[string]string `json:"f,omitempty"`
}

// EventsResponse answers POST /events once the events are durable.
type EventsResponse struct {
	Accepted int `json:"accepted"`
}

// Error is the body of an answer that is not 2xx.
type Error struct {
	Error string `json:"error"`
	// Kind tells the agent what to do: "revoked" (stop, check in rarely),
	// "busy" (back off), "invalid" (the request is wrong; drop it),
	// "certificate" (the client certificate is missing, expired or not
	// this agent's current one: check in, which renews an expired one,
	// and stop reading when the check-in is refused too).
	Kind string `json:"kind,omitempty"`
}
