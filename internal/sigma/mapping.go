// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sigma

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/spl"
)

// Mapping is one row of the logsource table: the rules whose logsource
// has these values (an empty one matches anything) search the events
// Search selects, with their field names renamed through Fields.
type Mapping struct {
	Product  string `json:"product,omitempty"`
	Category string `json:"category,omitempty"`
	Service  string `json:"service,omitempty"`
	// Search is search terms that select the events: sourcetypes and
	// perhaps a channel or an event id, never an index (the rule's index
	// scope says that) and never a pipe.
	Search string `json:"search"`
	// Fields renames a rule's field names to the fields these events
	// carry (CommandLine stays CommandLine on Windows events; c-uri
	// becomes url on web server logs). A name not listed is used as is.
	Fields map[string]string `json:"fields,omitempty"`
	Note   string            `json:"note,omitempty"`
}

// Key is the row's logsource as one string, its identity in the table.
func (m Mapping) Key() string {
	return strings.Join([]string{m.Product, m.Category, m.Service}, "/")
}

// Describe says the row's logsource in words.
func (m Mapping) Describe() string {
	return Logsource{Product: m.Product, Category: m.Category, Service: m.Service}.String()
}

func (m Mapping) specificity() int {
	n := 0
	for _, s := range []string{m.Product, m.Category, m.Service} {
		if s != "" {
			n++
		}
	}
	return n
}

// matches says the row applies to a rule's logsource.
func (m Mapping) matches(l Logsource) bool {
	if m.specificity() == 0 {
		return false
	}
	return (m.Product == "" || m.Product == l.Product) && (m.Category == "" || m.Category == l.Category) && (m.Service == "" || m.Service == l.Service)
}

var (
	lsWordRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	// FieldNameRe is what a field name may be on either side of a
	// mapping: letters, digits and _ . - @ :, as Sigma rules and the
	// events' JSON paths write them.
	FieldNameRe = regexp.MustCompile(`^[A-Za-z0-9_@][A-Za-z0-9_.:@-]{0,127}$`)
)

// Check validates a row and normalizes its words.
func (m *Mapping) Check() error {
	m.Product = strings.ToLower(strings.TrimSpace(m.Product))
	m.Category = strings.ToLower(strings.TrimSpace(m.Category))
	m.Service = strings.ToLower(strings.TrimSpace(m.Service))
	m.Search = strings.TrimSpace(m.Search)
	m.Note = strings.TrimSpace(m.Note)
	if m.specificity() == 0 {
		return fmt.Errorf("a row names a product, a category or a service")
	}
	for _, w := range []string{m.Product, m.Category, m.Service} {
		if w != "" && !lsWordRe.MatchString(w) {
			return fmt.Errorf("%q: lower-case letters, digits and _ . -", w)
		}
	}
	if m.Search == "" {
		return fmt.Errorf("%s: the search that selects the events is empty", m.Describe())
	}
	if len(m.Search) > 2000 {
		return fmt.Errorf("%s: the search is longer than 2000 characters", m.Describe())
	}
	p, err := spl.Parse(m.Search)
	if err != nil {
		return fmt.Errorf("%s: the search does not parse: %v", m.Describe(), err)
	}
	if len(p.Commands) != 1 {
		return fmt.Errorf("%s: the search is search terms only, without a pipe", m.Describe())
	}
	if sc, ok := p.Commands[0].(*spl.SearchCmd); !ok || sc == nil {
		return fmt.Errorf("%s: the search is search terms only", m.Describe())
	}
	if mentionsIndex(m.Search) {
		return fmt.Errorf("%s: leave the index out; each rule has its own index scope", m.Describe())
	}
	if len(m.Fields) > 200 {
		return fmt.Errorf("%s: at most 200 field names", m.Describe())
	}
	for k, v := range m.Fields {
		if !FieldNameRe.MatchString(k) || !FieldNameRe.MatchString(v) {
			return fmt.Errorf("%s: field %q to %q: a field name is letters, digits and _ . : @ -", m.Describe(), k, v)
		}
	}
	if len(m.Note) > 500 {
		return fmt.Errorf("%s: the note is longer than 500 characters", m.Describe())
	}
	return nil
}

var indexTermRe = regexp.MustCompile(`(?i)(^|[\s(])index\s*(=|!=|\s+in\s*\()`)

func mentionsIndex(s string) bool { return indexTermRe.MatchString(s) }

// Table is the logsource table: the operator's rows, then the built-in
// ones. An operator's row with a built-in row's logsource replaces it.
type Table struct {
	Rows []Mapping
}

// NewTable is the table of the operator's rows over the built-ins.
func NewTable(own []Mapping) Table {
	seen := map[string]bool{}
	var rows []Mapping
	for _, r := range own {
		seen[r.Key()] = true
		rows = append(rows, r)
	}
	for _, r := range Builtin() {
		if !seen[r.Key()] {
			rows = append(rows, r)
		}
	}
	return Table{Rows: rows}
}

// Find is the row for a logsource: the most specific that matches,
// the first of equals.
func (t Table) Find(l Logsource) (Mapping, bool) {
	best, n := Mapping{}, -1
	for _, r := range t.Rows {
		if r.matches(l) && r.specificity() > n {
			best, n = r, r.specificity()
		}
	}
	return best, n >= 0
}

// Sorted is the rows in the order the page lists them.
func (t Table) Sorted() []Mapping {
	out := append([]Mapping(nil), t.Rows...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// The Windows channels the built-in rows name.
const (
	chSysmon     = `Channel="Microsoft-Windows-Sysmon/Operational"`
	chPowerShell = `Channel="Microsoft-Windows-PowerShell/Operational"`
	stWindows    = `sourcetype="windows:event:json"`
)

// windowsFields are the names Sigma's Windows rules use for what the
// windows:event:json sourcetype keeps under another name: the provider
// is SourceName there (both the collection agent and NXLog write it so).
var windowsFields = map[string]string{"Provider_Name": "SourceName"}

func sysmon(category string, ids string) Mapping {
	return Mapping{Product: "windows", Category: category, Search: stWindows + " " + chSysmon + " " + ids, Fields: windowsFields,
		Note: "Sysmon's events from its Operational channel, collected by the Logline agent or forwarded as flat JSON"}
}

// webFields map the W3C names Sigma's web server and proxy rules use
// to the CIM fields the web sourcetypes produce. cs-uri-query reads url
// (the path and the query), since not every web sourcetype keeps the
// query apart.
var webFields = map[string]string{
	"c-ip": "src", "s-ip": "dest", "cs-method": "http_method", "cs-uri-stem": "uri_path", "cs-uri-query": "url", "c-uri": "url",
	"c-uri-query": "url", "c-uri-stem": "uri_path", "cs-uri": "url", "sc-status": "status", "cs-user-agent": "http_user_agent",
	"c-useragent": "http_user_agent", "cs-referrer": "http_referrer", "cs-referer": "http_referrer", "cs-host": "site",
	"cs-username": "user", "sc-bytes": "bytes_out", "cs-bytes": "bytes_in", "r-dns": "site", "dst_ip": "dest", "src_ip": "src",
}

var netFields = map[string]string{"src_ip": "src", "dst_ip": "dest", "dst_port": "dest_port", "src_port": "src_port", "SourceIp": "src",
	"DestinationIp": "dest", "DestinationPort": "dest_port", "SourcePort": "src_port"}

// Builtin is the built-in rows: the Sigma logsources the engine ships
// sourcetypes for (internal/ingest/library), mapped to them.
func Builtin() []Mapping {
	rows := []Mapping{
		{Product: "windows", Search: stWindows, Fields: windowsFields, Note: "every Windows event log the windows:event:json sourcetype holds"},
		{Product: "windows", Service: "security", Search: stWindows + ` Channel="Security"`, Fields: windowsFields},
		{Product: "windows", Service: "system", Search: stWindows + ` Channel="System"`, Fields: windowsFields},
		{Product: "windows", Service: "application", Search: stWindows + ` Channel="Application"`, Fields: windowsFields},
		{Product: "windows", Service: "sysmon", Search: stWindows + " " + chSysmon, Fields: windowsFields},
		{Product: "windows", Service: "powershell", Search: stWindows + " " + chPowerShell, Fields: windowsFields},
		{Product: "windows", Service: "powershell-classic", Search: stWindows + ` Channel="Windows PowerShell"`, Fields: windowsFields},
		{Product: "windows", Service: "windefend", Search: stWindows + ` Channel="Microsoft-Windows-Windows Defender/Operational"`, Fields: windowsFields},
		{Product: "windows", Service: "taskscheduler", Search: stWindows + ` Channel="Microsoft-Windows-TaskScheduler/Operational"`, Fields: windowsFields},
		{Product: "windows", Service: "bits-client", Search: stWindows + ` Channel="Microsoft-Windows-Bits-Client/Operational"`, Fields: windowsFields},
		{Product: "windows", Category: "ps_script", Search: stWindows + " " + chPowerShell + " EventID=4104", Fields: windowsFields},
		{Product: "windows", Category: "ps_module", Search: stWindows + " " + chPowerShell + " EventID=4103", Fields: windowsFields},
		sysmon("process_creation", "EventID=1"),
		sysmon("network_connection", "EventID=3"),
		sysmon("process_termination", "EventID=5"),
		sysmon("driver_load", "EventID=6"),
		sysmon("image_load", "EventID=7"),
		sysmon("create_remote_thread", "EventID=8"),
		sysmon("raw_access_thread", "EventID=9"),
		sysmon("process_access", "EventID=10"),
		sysmon("file_event", "EventID=11"),
		sysmon("registry_add", "EventID=12"),
		sysmon("registry_delete", "EventID=12"),
		sysmon("registry_set", "EventID=13"),
		sysmon("registry_rename", "EventID=14"),
		sysmon("registry_event", "EventID IN (12, 13, 14)"),
		sysmon("create_stream_hash", "EventID=15"),
		sysmon("pipe_created", "EventID IN (17, 18)"),
		sysmon("wmi_event", "EventID IN (19, 20, 21)"),
		sysmon("dns_query", "EventID=22"),
		sysmon("file_delete", "EventID IN (23, 26)"),
		sysmon("clipboard_capture", "EventID=24"),
		sysmon("process_tampering", "EventID=25"),
		sysmon("file_block", "EventID IN (27, 28)"),
		{Product: "linux", Search: `sourcetype IN ("syslog", "linux_secure")`, Note: "syslog lines from Linux hosts"},
		{Product: "linux", Service: "syslog", Search: `sourcetype="syslog"`},
		{Product: "linux", Service: "auth", Search: `sourcetype="linux_secure"`},
		{Product: "linux", Service: "sshd", Search: `sourcetype="linux_secure" app="sshd"`},
		{Product: "linux", Service: "sudo", Search: `sourcetype="linux_secure" app="sudo"`},
		{Product: "linux", Service: "cron", Search: `sourcetype="cron"`},
		{Product: "linux", Service: "auditd", Search: `sourcetype="auditd"`, Note: "auditd records; Sigma's field names (type, exe, key, syscall, a0...) are auditd's own"},
		{Category: "proxy", Search: `(sourcetype="zeek:json" zeek_log="http") OR (sourcetype="suricata:eve" event_type="http")`, Fields: webFields,
			Note: "HTTP seen on the wire by Zeek or Suricata; the engine ships no forward-proxy sourcetype"},
		{Category: "webserver", Search: `sourcetype IN ("nginx:access", "apache:access", "iis:w3c", "haproxy:http", "caddy:json", "traefik:json", "envoy:access", "node:json")`, Fields: webFields},
		{Category: "firewall", Search: `sourcetype IN ("cisco:asa", "paloalto:firewall", "fortinet:fortigate", "pfsense:filterlog", "unifi")`, Fields: netFields},
		{Category: "dns", Search: `(sourcetype="zeek:json" zeek_log="dns") OR (sourcetype="suricata:eve" event_type="dns") OR sourcetype="bind:named"`,
			Fields: map[string]string{"record_type": "query_type", "src_ip": "src", "dst_ip": "dest"}},
		{Product: "zeek", Search: `sourcetype="zeek:json"`, Fields: map[string]string{"id.orig_h": "src", "id.resp_h": "dest", "id.orig_p": "src_port", "id.resp_p": "dest_port"}},
		{Product: "zeek", Service: "conn", Search: `sourcetype="zeek:json" zeek_log="conn"`, Fields: map[string]string{"id.orig_h": "src", "id.resp_h": "dest", "id.orig_p": "src_port", "id.resp_p": "dest_port"}},
		{Product: "zeek", Service: "dns", Search: `sourcetype="zeek:json" zeek_log="dns"`, Fields: map[string]string{"id.orig_h": "src", "id.resp_h": "dest", "id.orig_p": "src_port", "id.resp_p": "dest_port"}},
		{Product: "zeek", Service: "http", Search: `sourcetype="zeek:json" zeek_log="http"`, Fields: map[string]string{"id.orig_h": "src", "id.resp_h": "dest", "id.orig_p": "src_port", "id.resp_p": "dest_port"}},
		{Product: "aws", Service: "cloudtrail", Search: `sourcetype="aws:cloudtrail"`, Note: "CloudTrail records as the aws-cloudtrail app reads them; field paths as in the record (userIdentity.type)"},
		{Product: "okta", Service: "okta", Search: `sourcetype="okta:system"`, Fields: map[string]string{"eventtype": "eventType", "displaymessage": "displayMessage"}},
		{Product: "github", Service: "audit", Search: `sourcetype="github:audit"`, Fields: map[string]string{"action": "signature"},
			Note: "GitHub's own action name (repo.destroy) is signature; action is the CIM outcome"},
		{Product: "azure", Service: "activitylogs", Search: `sourcetype="azure:activity"`, Fields: map[string]string{"OperationNameValue": "operationName", "ResourceProviderValue": "resourceId"}},
		{Product: "gcp", Service: "gcp.audit", Search: `sourcetype="gcp:audit"`, Fields: map[string]string{"gcp.audit.method_name": "protoPayload.methodName",
			"gcp.audit.service_name": "protoPayload.serviceName", "gcp.audit.resource_name": "protoPayload.resourceName"}},
		{Product: "m365", Search: `sourcetype="m365:audit"`, Fields: m365Fields},
		{Product: "m365", Service: "audit", Search: `sourcetype="m365:audit"`, Fields: m365Fields},
		{Product: "m365", Service: "threat_management", Search: `sourcetype="m365:audit"`, Fields: m365Fields},
		{Product: "m365", Service: "exchange", Search: `sourcetype="m365:audit" Workload="Exchange"`, Fields: m365Fields},
		{Product: "google_workspace", Service: "admin", Search: `sourcetype="google:workspace" application="admin"`,
			Fields: map[string]string{"eventService": "application", "eventName": "signature"}},
		{Product: "duo", Search: `sourcetype="duo:admin"`},
		{Product: "cloudflare", Search: `sourcetype IN ("cloudflare:audit", "cloudflare:http")`},
	}
	return rows
}

var m365Fields = map[string]string{"eventSource": "Workload", "eventName": "Operation", "status": "ResultStatus"}
