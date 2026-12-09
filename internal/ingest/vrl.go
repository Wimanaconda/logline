// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// metadataKeys are the event keys that describe an event rather than belong
// to its payload. When an input delivers a structured object with no message
// (an HEC JSON event, a decoded HTTP body), everything else becomes _raw.
var metadataKeys = []string{"timestamp", "host", "source", "sourcetype", "index", "source_type", "splunk_channel", "splunk_index", "splunk_source", "splunk_sourcetype", "_raw", "fields", "file", "path", InputKey}

// InputKey is the event key the input stage writes its input's id to,
// beside the event rather than in its fields, so that no sourcetype's
// parsing (which may replace the fields) can lose it; finalize moves it
// into fields.input_id (D34-2).
const InputKey = "logline_input"

// HECUnset is the value the engine's HEC front gives an event's host,
// index, source or sourcetype that the event did not give (internal/hec,
// carry.go); the HEC inputs' program removes it so the defaults apply.
const HECUnset = "__logline_unset__"

func vrlString(s string) string {
	// VRL double-quoted strings use the same escapes as JSON.
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}

// vrlRegex renders a regex literal. VRL raw regex literals cannot contain a
// single quote, which Validate rejects beforehand.
func vrlRegex(re string) string { return "r'" + re + "'" }

var vrlSafeField = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func fieldPath(name string) string {
	if vrlSafeField.MatchString(name) {
		return ".fields." + name
	}
	return ".fields." + vrlString(name)
}

// TagVRL returns the per-input program that applies the input's defaults
// and guarantees _raw exists.
func TagVRL(in *Input) string {
	var b strings.Builder
	b.WriteString("# input " + in.ID + "\n")
	index := in.Index
	if index == "" {
		index = "main"
	}
	if in.Type == InputHEC {
		// The token the event arrived under sets its defaults and limits
		// first (hectokens.go), then the sender's own metadata, which
		// Vector's splunk_hec source delivers as splunk_* keys, is honored
		// like Splunk does.
		// A field the engine's HEC front marked as not given (hec.Unset)
		// is removed first, so the defaults below apply to it.
		b.WriteString(`if .host == "` + HECUnset + `" { del(.host) }
if .splunk_index == "` + HECUnset + `" { del(.splunk_index) }
if .splunk_source == "` + HECUnset + `" { del(.splunk_source) }
if .splunk_sourcetype == "` + HECUnset + `" { del(.splunk_sourcetype) }
`)
		b.WriteString(tokenVRL(in))
		b.WriteString(`if .splunk_index != null { .index = del(.splunk_index) }
if .splunk_sourcetype != null { .sourcetype = del(.splunk_sourcetype) }
if .splunk_source != null { .source = del(.splunk_source) }
`)
		// The sender's indexed fields (an event's "fields" object), which
		// the source puts at the top of the event, are kept as fields; the
		// agents send their id and the journal's fields this way. The
		// token's own (hec_input, hec_token, index_denied) win over a
		// sender's of the same name.
		b.WriteString(`hf = filter(.) -> |key, _value| { !includes(` + vrlStringList(append(append([]string(nil), metadataKeys...), "message")) + `, key) }
if length(hf) > 0 { .fields = merge(hf, .fields) }
`)
	}
	if in.Type != InputHEC {
		// A sender whose JSON names its event's index (a TCP, UDP or
		// HTTP input that decodes JSON) may not name a platform index
		// (#416, D-SEC-4): the event lands in the input's index with the
		// name it asked for in index_denied.
		fmt.Fprintf(&b, "if .index != null && %s {\n  .fields.index_denied = .index\n  .index = %s\n}\n", reservedVRL(".index"), vrlString(index))
	}
	// VRL's ?? only handles errors, so defaults use explicit null checks,
	// which also cover missing paths.
	fmt.Fprintf(&b, "if .index == null { .index = %s }\n", vrlString(index))
	if in.Sourcetype != "" {
		fmt.Fprintf(&b, "if .sourcetype == null { .sourcetype = %s }\n", vrlString(in.Sourcetype))
	}
	switch in.Type {
	case InputSyslog, InputTCP, InputUDP:
		// The socket source names the event after the peer's address.
		// With --host-from dns the address is looked up; a failed lookup
		// keeps the address rather than losing the host.
		if in.HostFrom == "dns" {
			b.WriteString(".host = reverse_dns(to_string(.host) ?? \"\") ?? .host\n")
		}
	case InputFile:
		b.WriteString("if .source == null { .source = .file }\n")
	case InputJournald:
		// Keep the journal fields that identify the writer; the rest of
		// the journal metadata is dropped at finalize.
		b.WriteString(`if exists(._SYSTEMD_UNIT) {
  .fields.unit = ._SYSTEMD_UNIT
  if .source == null { .source = ._SYSTEMD_UNIT }
}
if exists(.SYSLOG_IDENTIFIER) { .fields.process = .SYSLOG_IDENTIFIER }
if exists(._PID) { .fields.pid = to_int(._PID) ?? ._PID }
if exists(.PRIORITY) { .fields.priority = to_int(.PRIORITY) ?? .PRIORITY }
`)
	}
	if in.Host != "" {
		fmt.Fprintf(&b, ".host = %s\n", vrlString(in.Host))
	}
	if src := in.DefaultSource(); src != "" {
		fmt.Fprintf(&b, "if .source == null { .source = %s }\n", vrlString(src))
	}
	b.WriteString(`if !exists(._raw) {
  if exists(.message) {
    ._raw = del(.message)
  } else {
    ev = filter(.) -> |key, _value| { !includes(` + vrlStringList(metadataKeys) + `, key) }
    ._raw = encode_json(ev)
    .fields = ev
  }
}
`)
	// Last, so that neither filter above takes it for a sender's field.
	fmt.Fprintf(&b, ".%s = %s\n", InputKey, vrlString(in.ID))
	return b.String()
}

func vrlStringList(items []string) string {
	parts := make([]string, len(items))
	for i, s := range items {
		parts[i] = vrlString(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// ParseErrorKey is the event key the parsing stage writes when the
// sourcetype's decoder cannot read the line ({"decoder", "error"}): the
// line is kept with no decoded fields, as before, and finalize drops the
// key, so it never reaches the events table; the workbench's trial reads
// it from the stage's output to say why the fields are missing.
const ParseErrorKey = "logline_parse_error"

// SourcetypeVRL compiles a sourcetype's index-time parsing into VRL.
func SourcetypeVRL(st *Sourcetype) string {
	var b strings.Builder
	b.WriteString("# sourcetype " + st.Name + "\n")
	if (st.Decoder != "" && st.Decoder != "none") || len(st.Extract) > 0 {
		// Only when something reads it: Vector warns about unused variables.
		b.WriteString("raw = to_string(._raw) ?? \"\"\n")
	}
	b.WriteString(".fields = object(.fields) ?? {}\n")

	switch st.Decoder {
	case "json":
		b.WriteString(`parsed, err = parse_json(raw)
if err == null && is_object(parsed) {
  .fields = merge(.fields, object!(parsed))
} else {
  if err == null { err = "the line is JSON but not an object" }
  .` + ParseErrorKey + ` = {"decoder": "json", "error": err}
}
`)
	case "syslog":
		b.WriteString(`p, err = parse_syslog(raw)
if err != null {
  .` + ParseErrorKey + ` = {"decoder": "syslog", "error": err}
} else {
  if p.hostname != null { .host = p.hostname }
  if p.timestamp != null { ._time = p.timestamp }
  .fields = merge(.fields, compact({"app": p.appname, "pid": p.procid, "severity": p.severity, "facility": p.facility, "msgid": p.msgid, "message": p.message}))
  # RFC 5424 structured data: parse_syslog returns each element as an
  # object under its SD-ID, beside the header's keys, which are not
  # objects.
  sd = filter(p) -> |_key, value| { is_object(value) }
  if length(sd) > 0 { .fields.structured_data = sd }
}
`)
	case "kv":
		b.WriteString(".fields = merge(.fields, parse_key_value(raw) ?? {})\n")
	case "cef":
		b.WriteString(`cef, err = parse_cef(raw)
if err != null {
  .` + ParseErrorKey + ` = {"decoder": "cef", "error": err}
} else {
  .fields = merge(.fields, cef)
}
`)
	case "csv":
		// One record a line: the values by their column's name, or by
		// their place (column1, ...) past the names given.
		b.WriteString(`row, err = parse_csv(raw)
if err != null {
  .` + ParseErrorKey + ` = {"decoder": "csv", "error": err}
} else {
`)
		if len(st.Columns) > 0 {
			fmt.Fprintf(&b, "  columns = %s\n", vrlStringList(st.Columns))
		}
		b.WriteString("  for_each(row) -> |i, v| {\n    name = \"column\" + to_string(i + 1)\n")
		if len(st.Columns) > 0 {
			b.WriteString("    if i < length(columns) { name = string(get(columns, [i]) ?? name) ?? name }\n")
		}
		b.WriteString("    .fields = set!(.fields, [name], v)\n  }\n}\n")
	case "xml":
		// The document as parse_xml reads it: the root element and its
		// children as nested fields, attributes under @name, an
		// element's text beside its attributes under text.
		b.WriteString(`doc, err = parse_xml(raw)
if err != null {
  .` + ParseErrorKey + ` = {"decoder": "xml", "error": err}
} else {
  .fields = merge(.fields, object(doc) ?? {})
}
`)
	case "regex":
		// compact drops the groups that took no part in the match, which
		// parse_regex returns as null: an optional group that did not
		// match is no field, not a null one. A group that matched the
		// empty string is a field with an empty value, so compact is
		// told to leave empty strings alone (its default drops them).
		fmt.Fprintf(&b, `groups, err = parse_regex(raw, %s)
if err != null {
  .%s = {"decoder": "regex", "error": err}
} else {
  .fields = merge(.fields, compact(groups, string: false))
}
`, vrlRegex(st.Regex), ParseErrorKey)
	}
	for _, re := range st.Extract {
		fmt.Fprintf(&b, ".fields = merge(.fields, compact(parse_regex(raw, %s) ?? {}, string: false))\n", vrlRegex(re))
	}
	for _, f := range st.Numeric {
		// to_float(null) is 0, so a field without a value is left alone.
		p := fieldPath(f)
		fmt.Fprintf(&b, "if %s != null { %s = to_float(%s) ?? %s }\n", p, p, p, p)
	}
	if st.Timestamp != nil {
		b.WriteString(timestampVRL(st.Timestamp))
	}
	if st.CIM != nil {
		keys := make([]string, 0, len(st.CIM.Map))
		for k := range st.CIM.Map {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, cim := range keys {
			src := fieldPath(st.CIM.Map[cim])
			fmt.Fprintf(&b, "if exists(%s) { %s = %s }\n", src, fieldPath(cim), src)
		}
		keys = keys[:0]
		for k := range st.CIM.Static {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, cim := range keys {
			fmt.Fprintf(&b, "%s = %s\n", fieldPath(cim), vrlString(st.CIM.Static[cim]))
		}
	}
	if strings.TrimSpace(st.VRL) != "" {
		b.WriteString("# custom\n")
		b.WriteString(strings.TrimSpace(st.VRL))
		b.WriteString("\n")
	}
	return b.String()
}

func timestampVRL(ts *TimestampSpec) string {
	p := fieldPath(ts.Field)
	var b strings.Builder
	// The field is passed to the parsers directly rather than through
	// to_string(): VRL knows regex captures are strings and rejects an
	// error-handled conversion that cannot fail, while fields of unknown
	// type still make the parse calls fallible.
	fmt.Fprintf(&b, "if %s != null {\n", p)
	if ts.Format != "" {
		args := vrlString(ts.Format)
		if ts.Timezone != "" {
			args += ", timezone: " + vrlString(ts.Timezone)
		}
		fmt.Fprintf(&b, "  t, err = parse_timestamp(%s, %s)\n", p, args)
		b.WriteString("  if err == null { ._time = t }\n")
	} else {
		b.WriteString(BestEffortTimestampVRL("  ", p, ts.Timezone))
	}
	b.WriteString("}\n")
	return b.String()
}

// BestEffortTimestampVRL tries ISO 8601, two common plain formats, then
// epoch seconds or milliseconds. It is shared by the json sourcetype.
func BestEffortTimestampVRL(indent, expr, timezone string) string {
	tz := ""
	if timezone != "" {
		tz = ", timezone: " + vrlString(timezone)
	}
	lines := []string{
		fmt.Sprintf(`t, err = parse_timestamp(%s, "%%+"%s)`, expr, tz),
		fmt.Sprintf(`if err != null { t, err = parse_timestamp(%s, "%%Y-%%m-%%d %%H:%%M:%%S%%.f"%s) }`, expr, tz),
		fmt.Sprintf(`if err != null { t, err = parse_timestamp(%s, "%%Y-%%m-%%d %%H:%%M:%%S"%s) }`, expr, tz),
		`if err == null {`,
		`  ._time = t`,
		`} else {`,
		fmt.Sprintf(`  n = to_int(%s) ?? 0`, expr),
		`  if n > 100000000000 {`,
		`    ._time = from_unix_timestamp!(n, unit: "milliseconds")`,
		`  } else if n > 0 {`,
		`    ._time = from_unix_timestamp!(n, unit: "seconds")`,
		`  }`,
		`}`,
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(indent + l + "\n")
	}
	return b.String()
}

// FinalizeVRL builds the row the ClickHouse sink inserts. Anything not in
// the events schema is dropped here. The input stage's id becomes
// fields.input_id, over a sender's field of that name, as the token's
// hec_input does.
const FinalizeVRL = `if ._time == null { ._time = .timestamp }
if ._time == null { ._time = now() }
if .index == null { .index = "main" }
if .host == null { .host = "unknown" }
if .source == null { .source = "unknown" }
if .sourcetype == null { .sourcetype = "unknown" }
if ._raw == null { ._raw = "" }
fields = object(.fields) ?? {}
if is_string(.logline_input) { fields.input_id = .logline_input }
. = {
  "_time": ._time,
  "_indextime": now(),
  "index": .index,
  "host": .host,
  "source": .source,
  "sourcetype": .sourcetype,
  "_raw": ._raw,
  "fields": fields
}
`
