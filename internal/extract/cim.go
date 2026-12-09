// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/ingest"
)

// Suggestion is a CIM name a field could also take, with the data models
// that use it and why it is suggested.
type Suggestion struct {
	Field  string   `json:"field"`
	Models []string `json:"models"`
	Why    string   `json:"why"`
}

// cimSynonyms are field names written in logs, by the CIM name they mean.
var cimSynonyms = map[string][]string{
	"user":                  {"user", "username", "user_name", "usr", "account", "account_name", "accountname", "login", "uid", "targetusername", "subjectusername", "principal"},
	"src":                   {"src", "src_ip", "srcip", "source_ip", "sourceip", "client", "client_ip", "clientip", "remote_addr", "remote_ip", "remoteip", "src_addr", "ipaddress", "source_address", "from_ip", "c_ip"},
	"dest":                  {"dest", "dst", "dst_ip", "dstip", "dest_ip", "destination", "destination_ip", "server", "server_ip", "target", "computer", "computername", "workstation", "hostname", "s_ip"},
	"src_port":              {"src_port", "sport", "srcport", "source_port", "client_port", "remote_port"},
	"dest_port":             {"dest_port", "dport", "dstport", "dst_port", "destination_port", "server_port", "port"},
	"http_method":           {"http_method", "method", "verb", "request_method", "cs_method"},
	"status":                {"status", "status_code", "http_status", "statuscode", "response_code", "sc_status", "code"},
	"uri_path":              {"uri_path", "uri", "path", "url_path", "request_path", "cs_uri_stem", "request_uri"},
	"url":                   {"url", "full_url", "request_url"},
	"http_user_agent":       {"http_user_agent", "user_agent", "useragent", "agent", "ua", "cs_user_agent"},
	"http_referrer":         {"http_referrer", "referer", "referrer", "http_referer"},
	"bytes":                 {"bytes", "size", "length", "body_bytes_sent", "bytes_sent", "sc_bytes", "response_size"},
	"bytes_in":              {"bytes_in", "bytesin", "rcvd_bytes", "received_bytes", "cs_bytes"},
	"bytes_out":             {"bytes_out", "bytesout", "sent_bytes"},
	"transport":             {"transport", "proto", "protocol", "ip_proto"},
	"action":                {"action", "result", "outcome", "disposition", "verdict", "decision"},
	"app":                   {"app", "application", "service", "program", "appname"},
	"process":               {"process", "proc", "image", "exe", "process_name", "processname", "newprocessname"},
	"process_id":            {"process_id", "pid", "processid", "newprocessid"},
	"command":               {"command", "cmd", "commandline", "command_line", "cmdline"},
	"severity":              {"severity", "level", "loglevel", "log_level", "priority", "sev"},
	"signature":             {"signature", "rule", "rule_name", "alert", "event_name", "eventname"},
	"signature_id":          {"signature_id", "eventid", "event_id", "eventcode", "event_code", "rule_id", "sid"},
	"file_name":             {"file_name", "filename", "file"},
	"file_path":             {"file_path", "filepath", "path_name", "object_path"},
	"file_hash":             {"file_hash", "hash", "sha256", "sha1", "md5"},
	"src_user":              {"src_user", "sender", "from", "mail_from", "from_address"},
	"recipient":             {"recipient", "to", "rcpt", "rcpt_to", "mail_to"},
	"subject":               {"subject", "mail_subject"},
	"duration":              {"duration", "elapsed", "took", "time_taken", "latency", "response_time"},
	"mac":                   {"mac", "mac_address", "macaddr", "src_mac"},
	"os":                    {"os", "operating_system", "platform"},
	"reason":                {"reason", "failure_reason", "failurereason", "error", "message"},
	"authentication_method": {"authentication_method", "auth_method", "authmethod", "logon_type", "logontype"},
	"direction":             {"direction", "dir"},
	"rule":                  {"rule", "policy", "acl", "policy_name"},
	"dvc":                   {"dvc", "device", "device_name", "observer"},
}

var (
	httpMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "DELETE": true, "HEAD": true, "OPTIONS": true, "PATCH": true, "CONNECT": true}
	actionWords = map[string]bool{"success": true, "failure": true, "allowed": true, "blocked": true, "denied": true, "deny": true, "allow": true, "accept": true, "accepted": true, "failed": true, "dropped": true, "drop": true, "reject": true, "rejected": true, "teardown": true}
	levelWords  = map[string]bool{"debug": true, "info": true, "notice": true, "warn": true, "warning": true, "error": true, "err": true, "crit": true, "critical": true, "alert": true, "emerg": true, "fatal": true}
	macShape    = regexp.MustCompile(`^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$`)
	urlShape    = regexp.MustCompile(`^https?://`)
	hashShape   = regexp.MustCompile(`^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)
)

// cimModelsOf are the data models a CIM field is in.
func cimModelsOf(field string) []string {
	var out []string
	for name, m := range ingest.CIMModels {
		for _, list := range [][]string{m.Required, m.Recommended} {
			for _, f := range list {
				if f == field {
					out = append(out, name)
				}
			}
		}
	}
	sort.Strings(out)
	return compact(out)
}

func compact(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// IsCIMField says the name is a field of one of the data models.
func IsCIMField(name string) bool { return len(cimModelsOf(name)) > 0 }

// SuggestCIM suggests CIM names for a field from its name and values,
// the likeliest first, at most three. A field already named as the CIM
// names it gets none.
func SuggestCIM(name string, values []string) []Suggestion {
	if IsCIMField(name) {
		return nil
	}
	var out []Suggestion
	seen := map[string]bool{}
	add := func(field, why string) {
		if seen[field] || field == name || len(out) >= 3 {
			return
		}
		seen[field] = true
		out = append(out, Suggestion{Field: field, Models: cimModelsOf(field), Why: why})
	}
	lname := strings.ToLower(strings.ReplaceAll(name, "-", "_"))
	compactName := strings.ReplaceAll(lname, "_", "")
	keys := make([]string, 0, len(cimSynonyms))
	for k := range cimSynonyms {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, cim := range keys {
		for _, syn := range cimSynonyms[cim] {
			if lname == syn || compactName == strings.ReplaceAll(syn, "_", "") {
				add(cim, "the name "+name+" usually means "+cim)
			}
		}
	}
	// The values' shape.
	all := func(pred func(string) bool) bool {
		n := 0
		for _, v := range values {
			if v == "" {
				continue
			}
			if !pred(v) {
				return false
			}
			n++
		}
		return n > 0
	}
	switch {
	case all(func(v string) bool { return macShape.MatchString(v) }):
		add("mac", "the values are MAC addresses")
	case all(func(v string) bool {
		return ipv4Re.MatchString(v) || ipv6Re.MatchString(v) && strings.Count(v, ":") >= 2
	}):
		if strings.Contains(lname, "dst") || strings.Contains(lname, "dest") || strings.Contains(lname, "server") {
			add("dest", "the values are IP addresses")
		}
		add("src", "the values are IP addresses")
		add("dest", "the values are IP addresses")
	case all(func(v string) bool { return httpMethods[strings.ToUpper(v)] }):
		add("http_method", "the values are HTTP methods")
	case all(func(v string) bool {
		n, err := strconv.Atoi(v)
		return err == nil && n >= 100 && n <= 599 && len(v) == 3
	}) && !strings.Contains(lname, "port"):
		add("status", "the values look like HTTP status codes")
	case all(func(v string) bool { n, err := strconv.Atoi(v); return err == nil && n > 0 && n <= 65535 }) && strings.Contains(lname, "port"):
		if strings.Contains(lname, "s") && (strings.HasPrefix(lname, "s") || strings.Contains(lname, "src") || strings.Contains(lname, "source")) {
			add("src_port", "the values are port numbers")
		}
		add("dest_port", "the values are port numbers")
		add("src_port", "the values are port numbers")
	case all(func(v string) bool { return urlShape.MatchString(v) }):
		add("url", "the values are URLs")
	case all(func(v string) bool { return strings.HasPrefix(v, "/") && !strings.Contains(v, " ") }):
		add("uri_path", "the values are paths")
		add("file_path", "the values are paths")
	case all(func(v string) bool { return strings.Contains(v, "Mozilla/") || strings.Contains(v, "curl/") }):
		add("http_user_agent", "the values are user agents")
	case all(func(v string) bool { return hashShape.MatchString(v) }):
		add("file_hash", "the values are hashes")
	case all(func(v string) bool { return actionWords[strings.ToLower(v)] }):
		add("action", "the values say what happened")
	case all(func(v string) bool { return levelWords[strings.ToLower(v)] }):
		add("severity", "the values are severity levels")
	}
	return out
}
