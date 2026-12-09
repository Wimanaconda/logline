// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"encoding/json"
	"fmt"
	"net"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/firewall"
)

// isLoopback says whether addr is host:port on this host only:
// localhost or a loopback IP.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// RenderOptions describe the environment the generated Vector config runs in.
type RenderOptions struct {
	ClickHouseEndpoint string // http://127.0.0.1:8123
	ClickHouseDatabase string // logline
	// ClickHouseTable is the table the sink writes: events, or on a
	// cluster node the Distributed table over the shards
	// (schema.DistributedTable), which routes each event to its shard.
	// Empty is events.
	ClickHouseTable string
	ClickHouseUser  string // default
	DataDir         string // Vector's data_dir for disk buffers
	ConfigDir       string // where Vector sees vector.yaml and secrets.json (default /etc/vector)
	APIAddress      string // Vector API bind, used for health; empty disables
	// MetricsAddress is where Vector's own metrics (events in and out of
	// each component, discarded events, buffer depth) are exposed in the
	// Prometheus format, for `logline bench measure`: a loopback
	// address, DefaultMetricsAddress when empty. Render refuses any
	// other address; the metrics are for this host only.
	MetricsAddress string
	BufferBytes    int64 // disk buffer size for the ClickHouse sink
	// TLSCert and TLSKey are the certificate and key a listener with TLS
	// uses, as paths Vector sees (Apply copies the host's next to
	// vector.yaml, TLSFileNames). Empty refuses an input that asks for TLS.
	TLSCert, TLSKey string
	// Firewall are the firewall's scopes as Vector's inputs take them
	// (Store.FirewallScopes: firewall.json with its trial settled for
	// Vector): their allow and deny lists and connection limits go into
	// the syslog, tcp, udp and http inputs' sources (docs/FIREWALL.md).
	// nil renders no rules.
	Firewall map[string]firewall.Scope
	// Halted renders the configuration resource protection runs while
	// it holds ingestion back (internal/guard, docs/RESOURCE-PROTECTION.md):
	// the file and journald inputs are left out, so they stop and resume
	// from their checkpoints; the TCP and HTTP listeners are left out, so
	// senders that queue keep their events; a UDP input keeps listening
	// into HaltedUDPSink, which drops and counts what arrives. HEC inputs
	// stay: the engine's front answers their senders 503. The ClickHouse
	// sink stays too, so its buffer drains.
	Halted bool
}

// HaltedUDPSink is the sink the UDP inputs feed while ingestion is
// halted: Vector counts what it receives (the events dropped).
const HaltedUDPSink = "halted_udp"

// HaltedHeader marks a configuration rendered while resource protection
// halts ingestion, so the Inputs page and a reader of the file know.
const HaltedHeader = "# halted: resource protection holds the inputs back until there is room (docs/RESOURCE-PROTECTION.md)"

// IsHalted says a written configuration is the halted one.
func IsHalted(yaml string) bool { return strings.Contains(yaml, "\n"+HaltedHeader+"\n") }

// heldByHalt says Vector leaves an input out (or drops what it takes)
// while ingestion is halted: every type but HEC, whose front holds it.
func heldByHalt(in *Input) bool { return in.Type != InputHEC }

// datagrams says an input takes UDP: what arrives while halted cannot
// be asked to wait, so it is counted.
func datagrams(in *Input) bool {
	return in.Type == InputUDP || in.Type == InputSyslog && (in.Protocol == "" || in.Protocol == "udp")
}

// hasEnabled says some input would run when ingestion is not halted.
func hasEnabled(inputs []Input) bool {
	for i := range inputs {
		if inputs[i].Enabled && inputs[i].Type != InputConnector {
			return true
		}
	}
	return false
}

// TLSFileNames are the copies of the host's certificate and key that
// Apply writes next to vector.yaml for Vector's listeners, which run as
// another user and cannot read the engine's own.
const (
	TLSCertFileName = "tls.crt"
	TLSKeyFileName  = "tls.key"
)

// DefaultMetricsPort is where Vector's own metrics are exposed, on
// loopback, unless RenderOptions.MetricsAddress (LOGLINE_VECTOR_METRICS)
// names another loopback address.
const DefaultMetricsPort = 9598

// DefaultMetricsAddress is 127.0.0.1 at DefaultMetricsPort.
var DefaultMetricsAddress = "127.0.0.1:" + strconv.Itoa(DefaultMetricsPort)

func (o *RenderOptions) defaults() {
	if o.MetricsAddress == "" {
		o.MetricsAddress = DefaultMetricsAddress
	}
	if o.ClickHouseEndpoint == "" {
		o.ClickHouseEndpoint = "http://127.0.0.1:8123"
	}
	if o.ClickHouseDatabase == "" {
		o.ClickHouseDatabase = "logline"
	}
	if o.ClickHouseUser == "" {
		o.ClickHouseUser = "default"
	}
	if o.DataDir == "" {
		o.DataDir = "/var/lib/vector"
	}
	if o.ConfigDir == "" {
		o.ConfigDir = "/etc/vector"
	}
	if o.BufferBytes == 0 {
		o.BufferBytes = 1 << 30
	}
}

// Rendered is a generated Vector configuration plus the secrets it refers
// to. Vector no longer interpolates environment variables into its config
// by default (0.61 needs --dangerously-allow-env-var-interpolation), so the
// secrets go into a separate JSON file read by Vector's `file` secret
// backend and the YAML only carries SECRET[logline.<key>] references.
type Rendered struct {
	YAML    string
	Secrets map[string]string // ch_password, hec_<id>
	// Firewall names the rules of each input that has some (a digest,
	// also on the configuration's "# firewall:" line), for the pending
	// state and the record of an apply.
	Firewall map[string]string
}

// SecretsFileName is the secrets file written next to vector.yaml.
const SecretsFileName = "secrets.json"

// SecretsFile renders the secrets as the JSON object Vector's file backend
// reads. Callers write it with mode 0600.
func (r *Rendered) SecretsFile() string {
	keys := make([]string, 0, len(r.Secrets))
	for k := range r.Secrets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("{\n")
	for i, k := range keys {
		kb, _ := json.Marshal(k)            // cannot fail: a string marshals
		vb, _ := json.Marshal(r.Secrets[k]) // cannot fail: a string marshals
		fmt.Fprintf(&b, "  %s: %s", kb, vb)
		if i < len(keys)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func secretRef(key string) string { return "SECRET[logline." + key + "]" }

var componentRe = regexp.MustCompile(`[^a-z0-9_]+`)

func componentName(prefix, name string) string {
	return prefix + componentRe.ReplaceAllString(strings.ToLower(name), "_")
}

// InputComponent is the id of an input's source component in the
// generated configuration, as Vector's metrics name it.
func InputComponent(id string) string { return componentName("in_", id) }

// Render produces the complete Vector configuration for a set of inputs and
// sourcetypes. Disabled inputs are left out. The ClickHouse password and HEC
// tokens are never written into the YAML; they are referenced as
// SECRET[logline.<key>] and resolved from secrets.json.
func Render(inputs []Input, sourcetypes []Sourcetype, chPassword string, opts RenderOptions) (*Rendered, error) {
	return render(inputs, sourcetypes, chPassword, opts, SecretsFileName)
}

// render names the secrets file the configuration reads, in
// opts.ConfigDir. Apply renders a second copy that names the staged
// secrets file, so Vector validates against the secrets about to be
// written rather than the ones it runs with.
func render(inputs []Input, sourcetypes []Sourcetype, chPassword string, opts RenderOptions, secretsName string) (*Rendered, error) {
	// Inputs from before tokens were named carry one Token; render them as
	// the store would read them, on a copy so the caller's are untouched.
	inputs = append([]Input(nil), inputs...)
	for i := range inputs {
		inputs[i].Tokens = append([]HECToken(nil), inputs[i].Tokens...)
		inputs[i].normalizeTokens()
	}
	opts.defaults()
	if !isLoopback(opts.MetricsAddress) {
		return nil, fmt.Errorf("metrics address %q is not loopback: Vector's metrics are for this host only (127.0.0.1, [::1] or localhost, with a port)", opts.MetricsAddress)
	}
	if err := ValidateAll(inputs); err != nil {
		return nil, err
	}
	for i := range sourcetypes {
		if err := sourcetypes[i].Validate(); err != nil {
			return nil, err
		}
	}
	secrets := map[string]string{"ch_password": chPassword}

	root := omap{}
	root.set("data_dir", opts.DataDir)
	root.set("secret", omap{{"logline", omap{{"type", "file"}, {"path", path.Join(opts.ConfigDir, secretsName)}}}})
	if opts.APIAddress != "" {
		root.set("api", omap{{"enabled", true}, {"address", opts.APIAddress}})
	}

	byName := map[string]*Sourcetype{}
	for i := range sourcetypes {
		byName[sourcetypes[i].Name] = &sourcetypes[i]
	}

	sources := omap{}
	transforms := omap{}
	fwRules := map[string]string{}
	var tagged, dropped []string
	for i := range inputs {
		in := &inputs[i]
		// A connector input is the engine's: its events reach Vector
		// through the loopback HEC input the engine forwards to.
		if !in.Enabled || in.Type == InputConnector {
			continue
		}
		srcName := componentName("in_", in.ID)
		src, err := sourceConfig(in, secrets, fileMultiline(in, byName), &opts)
		if err != nil {
			return nil, err
		}
		rules, err := inputFirewall(in, opts.Firewall)
		if err != nil {
			return nil, err
		}
		src, fw, err := applyFirewall(in, src, rules)
		if err != nil {
			return nil, err
		}
		// The rules' digest whether the input runs or is held, so a halt
		// leaves the firewall's record of what Vector runs alone.
		if !rules.Empty() {
			fwRules[in.ID] = rulesDigest(rules)
		}
		if opts.Halted && heldByHalt(in) {
			if datagrams(in) {
				sources.set(srcName, src)
				dropped = append(dropped, srcName)
			}
			continue
		}
		sources.set(srcName, src)
		tagFrom := srcName
		if fw != nil {
			tagFrom = FirewallComponent(in.ID)
			transforms.set(tagFrom, fw)
		}
		tagName := componentName("tag_", in.ID)
		transforms.set(tagName, omap{
			{"type", "remap"},
			{"inputs", []string{tagFrom}},
			{"source", block(TagVRL(in))},
		})
		tagged = append(tagged, tagName)
	}
	if len(tagged) == 0 && !(opts.Halted && hasEnabled(inputs)) {
		return nil, fmt.Errorf("no enabled inputs; add one with `logline inputs add`")
	}
	// Halted with nothing left that takes events (no HEC input): the
	// pipeline and its sink wait out the halt, and the sink's buffer
	// stays on disk for the sink when it comes back.
	pipeline := len(tagged) > 0

	routes := omap{}
	var parsed []string
	for i := range sourcetypes {
		st := &sourcetypes[i]
		routeName := componentName("st_", st.Name)
		routes.set(routeName, fmt.Sprintf(".sourcetype == %s", vrlString(st.Name)))
		parseName := componentName("parse_", st.Name)
		transforms.set(parseName, omap{
			{"type", "remap"},
			{"inputs", []string{"route." + routeName}},
			{"source", block(SourcetypeVRL(st))},
		})
		parsed = append(parsed, parseName)
	}
	if !pipeline {
		transforms = omap{}
	} else {
		transforms.set("route", omap{
			{"type", "route"},
			{"inputs", tagged},
			{"route", routes},
		})
		finalInputs := append(parsed, "route._unmatched")
		transforms.set("finalize", omap{
			{"type", "remap"},
			{"inputs", finalInputs},
			{"source", block(FinalizeVRL)},
		})
	}

	// Reorder transforms so the route comes before its consumers; Vector
	// does not care, but humans reading the file do. A UDP input's
	// firewall stage comes right before its tagging.
	ordered := omap{}
	for _, kv := range transforms {
		if strings.HasPrefix(kv.key, "fw_") || strings.HasPrefix(kv.key, "tag_") {
			ordered = append(ordered, kv)
		}
	}
	if pipeline {
		ordered.set("route", transforms.get("route"))
		for _, kv := range transforms {
			if strings.HasPrefix(kv.key, "parse_") {
				ordered = append(ordered, kv)
			}
		}
		ordered.set("finalize", transforms.get("finalize"))
	}

	sinkTable := opts.ClickHouseTable
	if sinkTable == "" {
		sinkTable = "events"
	}
	sinks := omap{}
	sink := omap{
		{"type", "clickhouse"},
		{"inputs", []string{"finalize"}},
		{"endpoint", opts.ClickHouseEndpoint},
		{"database", opts.ClickHouseDatabase},
		{"table", sinkTable},
		{"skip_unknown_fields", true},
		{"date_time_best_effort", true},
		{"auth", omap{{"strategy", "basic"}, {"user", opts.ClickHouseUser}, {"password", secretRef("ch_password")}}},
		{"batch", omap{{"timeout_secs", 1}, {"max_events", 10000}}},
		{"buffer", omap{{"type", "disk"}, {"max_size", opts.BufferBytes}, {"when_full", "block"}}},
		// End-to-end acknowledgements: a HEC client's ack id answers true
		// once its events are in this sink's buffer (the HEC front relays
		// the ids; Vector itself keeps the channels).
		{"acknowledgements", omap{{"enabled", true}}},
		// The sink's traffic is loopback or the cluster's private network:
		// a proxy in Vector's environment (HTTPS_PROXY set for every unit
		// systemd starts) must never carry it (D-PX-4).
		{"proxy", omap{{"enabled", false}}},
	}
	if sinkTable != "events" {
		// The Distributed table takes synchronous inserts only. ClickHouse
		// turns async_insert on by default, and an async insert's flush
		// reaches the other shards without the sender's address: the
		// shards' login through the cluster's secret checks the account's
		// networks against that address (0.0.0.0) and refuses every batch.
		sink.set("query_settings", omap{{"async_insert_settings", omap{{"enabled", false}}}})
	}
	if pipeline {
		sinks.set("clickhouse", sink)
	}
	if len(dropped) > 0 {
		sinks.set(HaltedUDPSink, omap{{"type", "blackhole"}, {"inputs", dropped}, {"print_interval_secs", 0}})
	}

	// Vector's own metrics, on loopback, for `logline bench measure`.
	sources.set("vector_metrics", omap{{"type", "internal_metrics"}, {"scrape_interval_secs", 10}})
	sinks.set("vector_metrics_out", omap{{"type", "prometheus_exporter"}, {"inputs", []string{"vector_metrics"}}, {"address", opts.MetricsAddress}})

	root.set("sources", sources)
	if len(ordered) > 0 {
		root.set("transforms", ordered)
	}
	root.set("sinks", sinks)

	var b strings.Builder
	b.WriteString("# Generated by logline. Do not edit: changes are overwritten.\n")
	b.WriteString("# Manage inputs with `logline inputs` and sourcetypes with `logline sourcetypes`.\n")
	if opts.Halted {
		b.WriteString(HaltedHeader + "\n")
	}
	if len(fwRules) > 0 {
		// Each input's rules as a digest, so the rules Vector runs are
		// known without parsing the rest of the file.
		ids := make([]string, 0, len(fwRules))
		for id := range fwRules {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		b.WriteString(firewallHeader)
		for i, id := range ids {
			if i > 0 {
				b.WriteString(" ")
			}
			b.WriteString(id + "=" + fwRules[id])
		}
		b.WriteString("\n")
	}
	writeYAML(&b, root, 0)
	return &Rendered{YAML: b.String(), Secrets: secrets, Firewall: fwRules}, nil
}

// fileMultiline is the pattern that starts an event in the files a file
// input reads: the input's own, else the one of its sourcetype. Only
// Vector's file source breaks lines into events this way, so the other
// input types get "".
func fileMultiline(in *Input, sourcetypes map[string]*Sourcetype) string {
	if in.Type != InputFile {
		return ""
	}
	if in.Multiline != "" {
		return in.Multiline
	}
	if st, ok := sourcetypes[in.Sourcetype]; ok {
		return st.Multiline
	}
	return ""
}

// sourceConfig is the Vector source for one input; multiline is the
// pattern that starts an event in a file input's files (fileMultiline),
// "" for one event per line.
func sourceConfig(in *Input, secrets map[string]string, multiline string, opts *RenderOptions) (omap, error) {
	cfg, err := listenerConfig(in, secrets, multiline)
	if err != nil {
		return nil, err
	}
	// A HEC input's TLS is the engine's: the front terminates it and
	// forwards to Vector on loopback.
	if in.TLS && in.Type != InputHEC {
		if opts.TLSCert == "" || opts.TLSKey == "" {
			return nil, fmt.Errorf("input %s: TLS asked for, but the engine has no certificate (LOGLINE_TLS_CERT and LOGLINE_TLS_KEY)", in.ID)
		}
		cfg.set("tls", omap{{"enabled", true}, {"crt_file", opts.TLSCert}, {"key_file", opts.TLSKey}})
	}
	return cfg, nil
}

func listenerConfig(in *Input, secrets map[string]string, multiline string) (omap, error) {
	bind := in.Bind
	if bind == "" {
		bind = "0.0.0.0"
	}
	addr := fmt.Sprintf("%s:%d", bind, in.Port)
	// A socket source puts the peer's address in host and its port in
	// port. The port is noise that would otherwise end up in every
	// decoded JSON event, so it is switched off; the address stays and
	// TagVRL decides what becomes of it.
	socket := func(mode string) omap {
		return omap{{"type", "socket"}, {"mode", mode}, {"address", addr}, {"port_key", ""}}
	}
	switch in.Type {
	case InputSyslog:
		mode := in.Protocol
		if mode == "" {
			mode = "udp"
		}
		// A socket source keeps the full line as _raw; the syslog sourcetype
		// parses the header, which is closer to how Splunk treats syslog.
		return socket(mode), nil
	case InputTCP:
		cfg := socket("tcp")
		setDecoding(&cfg, in.Decoding)
		return cfg, nil
	case InputUDP:
		cfg := socket("udp")
		setDecoding(&cfg, in.Decoding)
		return cfg, nil
	case InputHEC:
		// Every enabled, unexpired token is valid; each goes into
		// secrets.json under its own key. Vector keeps the token on the
		// event (store_hec_token) so the tagging stage can tell them apart.
		now := time.Now()
		var refs []string
		for i := range in.Tokens {
			t := &in.Tokens[i]
			if !t.Live(now) {
				continue
			}
			key := t.SecretKey(in.ID)
			secrets[key] = t.Secret
			refs = append(refs, secretRef(key))
		}
		if len(refs) == 0 {
			return nil, fmt.Errorf("input %s: none of its tokens is enabled and unexpired; enable one, or disable the input", in.ID)
		}
		// The source listens on loopback; the engine's HEC front owns
		// the public port (internal/hec) and forwards to it.
		return omap{
			{"type", "splunk_hec"},
			{"address", in.HECUpstream()},
			{"valid_tokens", refs},
			{"store_hec_token", true},
		}, nil
	case InputHTTP:
		path := in.HTTPPath
		if path == "" {
			path = "/"
		}
		cfg := omap{{"type", "http_server"}, {"address", addr}, {"path", path}, {"strict_path", true}}
		if in.Decoding == "" || in.Decoding == "text" {
			cfg.set("decoding", omap{{"codec", "bytes"}})
		}
		setDecoding(&cfg, in.Decoding)
		return cfg, nil
	case InputFile:
		cfg := omap{{"type", "file"}, {"include", []string{in.Path}}, {"read_from", "beginning"}}
		if multiline != "" {
			// halt_before with the same pattern as the condition: a line
			// that matches starts an event, and every line up to the
			// next match is appended to it.
			cfg.set("multiline", omap{
				{"start_pattern", multiline},
				{"mode", "halt_before"},
				{"condition_pattern", multiline},
				{"timeout_ms", 1000},
			})
		}
		return cfg, nil
	case InputJournald:
		cfg := omap{{"type", "journald"}}
		if len(in.Units) > 0 {
			cfg.set("include_units", in.Units)
		}
		return cfg, nil
	}
	return nil, fmt.Errorf("input %s: unknown type %q", in.ID, in.Type)
}

// setDecoding adds the decoder for an input's --decoding. Framing is a
// top-level source option in Vector, not part of decoding; a TCP stream is
// newline-delimited by default, so ndjson only changes UDP and HTTP, where
// a datagram or a body is otherwise one event.
func setDecoding(cfg *omap, mode string) {
	switch mode {
	case "json":
		cfg.set("decoding", omap{{"codec", "json"}})
	case "ndjson":
		cfg.set("decoding", omap{{"codec", "json"}})
		cfg.set("framing", omap{{"method", "newline_delimited"}})
	}
}

// ---- a tiny ordered YAML emitter ----------------------------------------

type kv struct {
	key string
	val any
}

type omap []kv

type block string // multi-line literal scalar

func (m *omap) set(key string, val any) {
	for i := range *m {
		if (*m)[i].key == key {
			(*m)[i].val = val
			return
		}
	}
	*m = append(*m, kv{key, val})
}

func (m omap) get(key string) any {
	for _, e := range m {
		if e.key == key {
			return e.val
		}
	}
	return nil
}

func yamlKey(k string) string {
	if regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`).MatchString(k) {
		return k
	}
	return yamlString(k)
}

func yamlString(s string) string {
	// JSON string syntax is valid YAML and avoids every quoting pitfall.
	b, _ := json.Marshal(s) // cannot fail: a string marshals
	return string(b)
}

func writeYAML(b *strings.Builder, v any, indent int) {
	pad := strings.Repeat("  ", indent)
	switch x := v.(type) {
	case omap:
		if len(x) == 0 {
			b.WriteString(" {}\n")
			return
		}
		for _, e := range x {
			b.WriteString(pad)
			b.WriteString(yamlKey(e.key))
			b.WriteString(":")
			writeYAMLValue(b, e.val, indent)
		}
	default:
		writeYAMLValue(b, v, indent)
	}
}

func writeYAMLValue(b *strings.Builder, v any, indent int) {
	pad := strings.Repeat("  ", indent)
	switch x := v.(type) {
	case omap:
		if len(x) == 0 {
			b.WriteString(" {}\n")
			return
		}
		b.WriteString("\n")
		writeYAML(b, x, indent+1)
	case []string:
		if len(x) == 0 {
			b.WriteString(" []\n")
			return
		}
		b.WriteString("\n")
		for _, s := range x {
			b.WriteString(pad + "  - " + yamlString(s) + "\n")
		}
	case block:
		b.WriteString(" |\n")
		text := strings.TrimRight(string(x), "\n")
		for _, line := range strings.Split(text, "\n") {
			if line == "" {
				b.WriteString("\n")
				continue
			}
			b.WriteString(pad + "  " + line + "\n")
		}
	case string:
		b.WriteString(" " + yamlString(x) + "\n")
	case bool:
		if x {
			b.WriteString(" true\n")
		} else {
			b.WriteString(" false\n")
		}
	case int, int64:
		b.WriteString(fmt.Sprintf(" %d\n", x))
	default:
		b.WriteString(fmt.Sprintf(" %v\n", x))
	}
}
