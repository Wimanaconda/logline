// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

// Builtins returns the starter sourcetypes that ship with the engine. Each
// carries CIM mappings where a model applies. Custom definitions with the
// same name override them.
func Builtins() []Sourcetype {
	sts := []Sourcetype{
		{
			Name:        "syslog",
			Description: "RFC 3164 or RFC 5424 syslog; hostname and timestamp come from the header",
			Decoder:     "syslog",
		},
		{
			Name:        "linux_secure",
			Description: "Linux auth.log and secure: sshd, sudo, su; mapped to the Authentication model",
			Decoder:     "syslog",
			Extract: []string{
				`(?P<action_word>Accepted|Failed) (?P<authentication_method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<src>\S+) port (?P<src_port>\d+)`,
				`sudo:\s+(?P<sudo_user>\S+) : .*COMMAND=(?P<command>.+)$`,
				// su, in the three wordings in use: the BSD one RFC 3164
				// quotes ('su root' failed for lonvick on /dev/pts/8),
				// util-linux's ((to root) lonvick on pts/8, FAILED SU
				// before it on a failure) and shadow's (Successful su
				// for root by lonvick). A VRL raw regex cannot hold a
				// single quote, so it is written \x27.
				`\x27su (?P<su_target>[^\x27\s]+)\x27 (?P<su_failed>failed) for (?P<su_by>\S+) on (?P<tty>\S+)`,
				`(?P<su_failed>FAILED SU )?\(to (?P<su_target>[^)\s]+)\) (?P<su_by>\S+) on (?P<tty>\S+)`,
				`(?:Successful su|(?P<su_failed>FAILED su)) for (?P<su_target>\S+) by (?P<su_by>\S+)`,
			},
			Numeric: []string{"src_port"},
			CIM: &CIMSpec{
				Models: []string{"Authentication"},
			},
			VRL: `if exists(.fields.action_word) {
  .fields.action = if .fields.action_word == "Accepted" { "success" } else { "failure" }
  del(.fields.action_word)
  .fields.dest = .host
  if .fields.app == null { .fields.app = "sshd" }
}
if exists(.fields.sudo_user) {
  .fields.user = .fields.sudo_user
  .fields.action = "success"
  .fields.dest = .host
  .fields.app = "sudo"
  del(.fields.sudo_user)
}
# su: user is the account switched to and src_user the one who ran su,
# as the Authentication model has it for a change of privilege.
if exists(.fields.su_by) {
  .fields.src_user = del(.fields.su_by)
  .fields.user = del(.fields.su_target)
  .fields.action = if exists(.fields.su_failed) { "failure" } else { "success" }
  del(.fields.su_failed)
  .fields.dest = .host
  .fields.app = "su"
}`,
		},
		{
			Name:        "nginx:access",
			Description: "nginx combined access log; mapped to the Web model",
			Decoder:     "regex",
			Regex:       `^(?P<clientip>\S+) - (?P<ident>\S+) \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+) (?P<protocol>[^"]+)" (?P<status>\d+) (?P<bytes>\d+|-)(?: "(?P<referer>[^"]*)" "(?P<useragent>[^"]*)")?`,
			Numeric:     []string{"status", "bytes"},
			Timestamp:   &TimestampSpec{Field: "timestamp", Format: "%d/%b/%Y:%H:%M:%S %z"},
			CIM: &CIMSpec{
				Models: []string{"Web"},
				Map: map[string]string{
					"src":             "clientip",
					"http_method":     "method",
					"uri_path":        "uri",
					"http_user_agent": "useragent",
					"http_referrer":   "referer",
				},
			},
			VRL: `.fields.dest = .host
if exists(.fields.uri) { .fields.url = .fields.uri }`,
		},
		{
			Name:        "apache:access",
			Description: "Apache combined access log; mapped to the Web model",
			Decoder:     "regex",
			Regex:       `^(?P<clientip>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+) (?P<protocol>[^"]+)" (?P<status>\d+) (?P<bytes>\d+|-)(?: "(?P<referer>[^"]*)" "(?P<useragent>[^"]*)")?`,
			Numeric:     []string{"status", "bytes"},
			Timestamp:   &TimestampSpec{Field: "timestamp", Format: "%d/%b/%Y:%H:%M:%S %z"},
			CIM: &CIMSpec{
				Models: []string{"Web"},
				Map: map[string]string{
					"src":             "clientip",
					"http_method":     "method",
					"uri_path":        "uri",
					"http_user_agent": "useragent",
					"http_referrer":   "referer",
				},
			},
			VRL: `.fields.dest = .host
if .fields.user == "-" { del(.fields.user) }`,
		},
		{
			Name:        "json",
			Description: "One JSON object per event; common timestamp keys are honored",
			Decoder:     "json",
			VRL: `ts = .fields.ts
if ts == null { ts = .fields.timestamp }
if ts == null { ts = .fields.time }
if ts == null { ts = .fields."@timestamp" }
if ts != null {
` + BestEffortTimestampVRL("  ", "ts", "") + `}`,
		},
		{
			Name:        "kv",
			Description: "key=value pairs separated by whitespace",
			Decoder:     "kv",
		},
		{
			Name:        "cef",
			Description: "ArcSight Common Event Format",
			Decoder:     "cef",
		},
		{
			Name:        "csv",
			Description: "One comma-separated record per line; the values are column1, column2, ... by their place (a copy can name the columns)",
			Decoder:     "csv",
		},
		{
			Name:        "xml",
			Description: "One XML document per event; its elements become nested fields and their attributes @name",
			Decoder:     "xml",
		},
		{
			Name:        "journald",
			Description: "systemd journal lines as they are; unit, process, pid and priority come from the journal",
		},
		// The platform's own logs. The installer creates journald and file
		// inputs that use these and index into _internal and _audit.
		{
			Name:        "logline:agent",
			Description: "a collection agent's check-in, written by the engine: one JSON object with the agent's id, name, version, inputs and budgets (docs/AGENT.md)",
			Decoder:     "json",
			Numeric:     []string{"uptime_s", "events_sent", "bytes_sent", "send_errors", "cpu_percent", "memory_mb", "dropped", "restarts", "inputs_failed"},
			Timestamp:   &TimestampSpec{Field: "time"},
		},
		{
			Name:        "logline:engine",
			Description: "the engine's and the helper's own log: one JSON object per line with level, msg and a request_id on request lines",
			Decoder:     "json",
			Numeric:     []string{"status", "duration_ms", "bytes"},
			Timestamp:   &TimestampSpec{Field: "time"},
		},
		{
			Name:        "logline:audit",
			Description: "the engine's audit log: who did what, from where, and whether it worked; login lines map to the Authentication model",
			Decoder:     "json",
			Timestamp:   &TimestampSpec{Field: "time"},
			CIM: &CIMSpec{
				Models: []string{"Authentication"},
				Map: map[string]string{
					"user": "actor",
					"src":  "ip",
				},
				Static: map[string]string{"app": "logline"},
			},
			VRL: `if .fields.event == "login" {
  .fields.action = if .fields.ok == true { "success" } else { "failure" }
  .fields.dest = .host
}`,
		},
		{
			Name:        "vector",
			Description: "Vector's own log in its JSON format (VECTOR_LOG_FORMAT=json): level, message, target and the event's fields",
			Decoder:     "json",
			Timestamp:   &TimestampSpec{Field: "timestamp"},
			// Vector renders field values in Rust's debug form, so strings
			// arrive wrapped in quotes.
			VRL: `.fields = map_values(.fields) -> |v| {
  if is_string(v) {
    s = string!(v)
    if length(s) >= 2 && starts_with(s, "\"") && ends_with(s, "\"") { slice!(s, 1, -1) } else { v }
  } else { v }
}`,
		},
		{
			Name:        "clickhouse:server",
			Description: "ClickHouse server log and error log: thread, query_id, level, component and the first line of the message; stack traces stay in _raw",
			Decoder:     "regex",
			Regex:       `^(?P<timestamp>\d{4}\.\d{2}\.\d{2} \d{2}:\d{2}:\d{2}\.\d+) \[ (?P<thread>\d+) \] \{(?P<query_id>[^}]*)\} <(?P<level>\w+)> (?P<component>[^:]*): (?P<message>.*)`,
			Numeric:     []string{"thread"},
			Timestamp:   &TimestampSpec{Field: "timestamp", Format: "%Y.%m.%d %H:%M:%S%.f"},
		},
	}
	for i := range sts {
		sts[i].Builtin = true
	}
	return sts
}
