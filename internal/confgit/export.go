// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"

	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/state"
)

// Tree is the exported configuration: repository path to file content.
type Tree map[string][]byte

// readme is written at the root of every commit.
const readme = `# Logline configuration

This repository is written by Logline after every configuration change
(docs/CONFIG-HISTORY.md). It mirrors the engine's JSON stores; the stores
stay the source of truth, so edit the configuration through the UI, the
API or the ` + "`logline`" + ` command, not here.

    inputs/<id>.json          data inputs (without their HEC tokens or a
                              connector's secrets)
    sourcetypes/<name>.json   custom, imported and changed library sourcetypes
    dashboards/<id>.json      dashboards
    users/<name>.json         accounts (without password hashes or activity)
    roles/<name>.json         custom roles and changed built-in ones
    sso.json                  the SSO group mapping, the providers (without
                              their secrets) and the public URL
    retention.json            how long each index keeps its events
    searches/<id>.json        saved searches, schedules and alerts (without
                              their webhook URLs)
    mail.json                 the SMTP settings alerts email with (without
                              the password); absent when none are set
    egress.json               the outbound proxy (mode, URL, user name,
                              no_proxy) and the trusted CA bundle, without
                              the proxy's password; absent when never set
    agent-groups/<name>.json  the collection agents' groups, each with its
                              place in the order and the version of each
                              configuration it runs
    agent-configs/<name>.json the agents' configurations, every version kept
    agents/<id>.json          what operators set on each agent (its name,
                              tags, the group it was moved to, a pinned
                              version, stopped reading, a revocation) and
                              the last action asked of it: a record,
                              restoring does not bring it back (the agents'
                              facts, secrets and enrollment keys are not
                              configuration)
    lookups/<name>.json       lookups: the description, the fields, the
                              definition and a URL lookup's source (without
                              its header value)
    lookups/<name>.csv        a file lookup's rows, when it is 1 MiB or less
    apps.json                 the installed apps, a record: restoring does
                              not reinstall them
    macros/<id>.json          search macros, named name or name(n) for n
                              arguments
    field-extractions/<id>.json  the field extractions made with the
                              field extractor: sourcetype, method, regex
                              or columns, keys or paths, fields, CIM
                              names, roles, on or off
    detections/<id>.json      the Sigma rules of the Detections page: the
                              rule's text, its settings, notes and state;
                              a record, restoring does not bring it back
                              (an enabled rule's saved search is under
                              searches/ and is restored)
    baselines/<id>.json       the Unusual activity alerts: what each
                              watches, its entity, shape, sensitivity,
                              suppressed and reset entities; a record
                              without the builds, restoring does not
                              bring it back (its saved search is under
                              searches/ and is restored)
    detections-mapping.json   the operator's rows of the Detections
                              page's logsource table, a record
    inbox-settings.json       the alert inbox's settings (retention,
                              the open items' ceiling, email), a record
    inbox-views/<id>.json     the alert inbox's shared views, a record
    intel-feeds/<id>.json     the Threat Intel page's feeds: the source, its
                              form and mapping, the schedule, confidence,
                              expiry and whether it is on (without the key
                              or token, the state or the history); a record
    intel-lists/<id>.json     a list feed's indicators, when the list is
                              1 MiB or less; a record
    intel-allowlist.json      the values that never match; a record
    intel-settings.json       the match fields, the enrichment and what
                              the built-in detection alerts on; a record
    destinations/<id>.json    the chat and paging destinations (Slack,
                              Teams, PagerDuty, chat webhooks) without
                              their webhook URLs, tokens and keys; a
                              record, restoring does not bring them back
    vuln-decisions/<key>.json the Vulnerabilities page's decisions: an
                              accepted risk (why, the owner, the expiry)
                              or a mitigation (what was done, the owner,
                              the re-check date), per advisory and
                              component; a record
    vuln-settings.json        when the platform is checked, against what,
                              and who hears of new findings; a record
    cluster.json              on a cluster, its nodes: names, roles,
                              addresses, shards, Keeper ids, drained or
                              moving; a record, restoring does not bring
                              it back (without the interserver credential)
    firewall.json             who may connect to Logline's own listeners:
                              each scope's mode, allow and deny entries,
                              TLS minimum and connection limit, and who
                              turned one off from the host (without the
                              trial, which is the rules' state); absent
                              when there are none
    resource-guard.json       resource protection: the thresholds of the
                              disks and the memory, what is done at
                              critical, the days a roll-off keeps and the
                              protected indexes; a record, absent until
                              first saved

File names percent-encode every character outside a-z, 0-9, '.', '_'
and '-' (nginx%3Aaccess.json is the sourcetype nginx:access). Each
commit's author is the account that made the change, its subject is the
audit event and its target, and its body carries the audit line's
request id, so index=_audit request_id=... finds the same change.
`

// Export reads the stores' documents in st and returns the files of one
// commit: one normalized JSON file per object, minus secrets and the
// fields that change without anyone changing the configuration
// (D29-3, D29-4). A store that does not exist exports nothing.
func Export(st state.Store) (Tree, error) {
	t := Tree{"README.md": []byte(readme)}
	inputs, err := readArray(st, "inputs.json")
	if err != nil {
		return nil, err
	}
	if err := t.objects("inputs", "id", inputs, []string{"token", "secrets"}, map[string][]string{"tokens": {"secret"}}); err != nil {
		return nil, err
	}
	sourcetypes, err := readArray(st, "sourcetypes.json")
	if err != nil {
		return nil, err
	}
	if err := t.objects("sourcetypes", "name", sourcetypes, nil, nil); err != nil {
		return nil, err
	}
	dashboards, err := readArray(st, "dashboards.json")
	if err != nil {
		return nil, err
	}
	if err := t.objects("dashboards", "id", dashboards, []string{"updated_at", "updated_by"}, nil); err != nil {
		return nil, err
	}
	users, err := readArray(st, "users.json")
	if err != nil {
		return nil, err
	}
	if err := t.objects("users", "name", users, []string{"password_hash", "must_change_password", "last_login"}, nil); err != nil {
		return nil, err
	}
	roles, err := readObject(st, "roles.json")
	if err != nil {
		return nil, err
	}
	ssoFile, err := readObject(st, "sso.json")
	if err != nil {
		return nil, err
	}
	if roles != nil {
		list, _ := roles["roles"].([]any)
		var defs []map[string]any
		for _, v := range list {
			if m, ok := v.(map[string]any); ok {
				defs = append(defs, m)
			}
		}
		if err := t.objects("roles", "name", defs, []string{"updated_at", "updated_by"}, nil); err != nil {
			return nil, err
		}
	}
	if roles != nil || ssoFile != nil {
		sso := map[string]any{}
		if m, ok := roles["sso"].(map[string]any); ok {
			delete(m, "updated_at")
			delete(m, "updated_by")
			sso["mapping"] = m
		}
		if ssoFile != nil {
			providers := []any{}
			if list, ok := ssoFile["providers"].([]any); ok {
				for _, v := range list {
					if m, ok := v.(map[string]any); ok {
						delete(m, "client_secret")
						delete(m, "bind_password")
						delete(m, "sp_key")
						delete(m, "sp_prev_key")
						delete(m, "updated_at")
						delete(m, "updated_by")
					}
					providers = append(providers, v)
				}
			}
			sso["providers"] = providers
			if u, ok := ssoFile["public_url"]; ok {
				sso["public_url"] = u
			}
			if tp, ok := ssoFile["trusted_proxies"]; ok {
				sso["trusted_proxies"] = tp
			}
		}
		b, err := Normalize(sso)
		if err != nil {
			return nil, err
		}
		t["sso.json"] = b
	}
	if policy, exists, err := retention.Read(st); err != nil {
		return nil, err
	} else if exists {
		b, err := Normalize(policy)
		if err != nil {
			return nil, err
		}
		t["retention.json"] = b
	}
	searches, err := readArray(st, saved.FileName)
	if err != nil {
		return nil, err
	}
	for _, sv := range searches {
		if alert, ok := sv["alert"].(map[string]any); ok {
			if actions, ok := alert["actions"].([]any); ok {
				for _, a := range actions {
					if m, ok := a.(map[string]any); ok {
						delete(m, "url")
					}
				}
			}
		}
	}
	if err := t.objects("searches", "id", searches, []string{"updated_at", "updated_by"}, nil); err != nil {
		return nil, err
	}
	// The agents' groups: their order decides which group's settings an
	// agent takes, so each file says its place.
	groups, err := readArray(st, "agent-groups.json")
	if err != nil {
		return nil, err
	}
	for i, g := range groups {
		g["order"] = i + 1
	}
	if err := t.objects("agent-groups", "name", groups, []string{"updated", "updated_by"}, nil); err != nil {
		return nil, err
	}
	configs, err := readArray(st, "agent-configs.json")
	if err != nil {
		return nil, err
	}
	if err := t.objects("agent-configs", "name", configs, []string{"updated", "updated_by"}, nil); err != nil {
		return nil, err
	}
	// The agents, as operators set them: a record of every action on
	// them (D310-5), never their facts, secrets or certificates.
	agents, err := readArray(st, "agents.json")
	if err != nil {
		return nil, err
	}
	kept := make([]map[string]any, 0, len(agents))
	for _, a := range agents {
		o := map[string]any{}
		for _, f := range agentFields {
			if v, ok := a[f]; ok {
				o[f] = v
			}
		}
		kept = append(kept, o)
	}
	if err := t.objects("agents", "id", kept, nil, nil); err != nil {
		return nil, err
	}
	if err := t.lookups(st); err != nil {
		return nil, err
	}
	if err := t.macros(st); err != nil {
		return nil, err
	}
	// The field extractions, one file each; who changed one last and
	// when is the commit's.
	xs, err := readArray(st, extract.File)
	if err != nil {
		return nil, err
	}
	if err := t.objects("field-extractions", "id", xs, []string{"updated_at", "updated_by"}, nil); err != nil {
		return nil, err
	}
	if err := t.detections(st); err != nil {
		return nil, err
	}
	if err := t.baselines(st); err != nil {
		return nil, err
	}
	if data, _, err := st.Read(appsDoc); err == nil {
		var v any
		if err := decode(data, &v); err != nil {
			return nil, fmt.Errorf("%s: %w", appsDoc, err)
		}
		b, err := Normalize(v)
		if err != nil {
			return nil, err
		}
		t[appsDoc] = b
	} else if !errors.Is(err, state.ErrNotFound) {
		return nil, err
	}
	// The cluster's nodes, a record (D318-6): who is in it, with what
	// roles and addresses, drained or moving; never the interserver
	// credential or the joins' token hashes, and never restored (the
	// Keepers and every node's files would not follow a restored list).
	if data, _, err := st.Read(clusterDoc); err == nil {
		var m map[string]any
		if err := decode(data, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", clusterDoc, err)
		}
		out := map[string]any{"id": m["id"], "name": m["name"], "nodes": m["nodes"]}
		// The bundles waiting to be used (#328: made, used and
		// cancelled show as commits) without their tokens' hashes, and
		// a shard being removed (#327).
		if joins, ok := m["joins"].([]any); ok && len(joins) > 0 {
			var list []any
			for _, j := range joins {
				if jm, ok := j.(map[string]any); ok {
					delete(jm, "hash")
					list = append(list, jm)
				}
			}
			out["joins"] = list
		}
		if r, ok := m["retiring"]; ok {
			out["retiring"] = r
		}
		b, err := Normalize(out)
		if err != nil {
			return nil, err
		}
		t["cluster.json"] = b
	} else if !errors.Is(err, state.ErrNotFound) {
		return nil, err
	}
	if err := t.inbox(st); err != nil {
		return nil, err
	}
	if err := t.intel(st); err != nil {
		return nil, err
	}
	if err := t.vulns(st); err != nil {
		return nil, err
	}
	// Resource protection's settings, a record (docs/RESOURCE-PROTECTION.md).
	if set, err := readObject(st, "resource-guard.json"); err != nil {
		return nil, err
	} else if set != nil {
		delete(set, "updated_at")
		delete(set, "updated_by")
		b, err := Normalize(set)
		if err != nil {
			return nil, err
		}
		t["resource-guard.json"] = b
	}
	// The chat and paging destinations, a record (D333-1): without the
	// secrets they could not send, so a restore leaves them alone.
	dests, err := readArray(st, "destinations.json")
	if err != nil {
		return nil, err
	}
	if err := t.objects("destinations", "id", dests, []string{"url", "token", "routing_key", "updated_at", "updated_by"}, nil); err != nil {
		return nil, err
	}
	// The firewall's rules (docs/FIREWALL.md): the scopes as configured.
	// The version, the trial and who wrote last change without the rules
	// changing, and the peers and the cache are activity, not
	// configuration.
	if data, _, err := st.Read(firewallDoc); err == nil {
		var m map[string]any
		if err := decode(data, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", firewallDoc, err)
		}
		if scopes, ok := m["scopes"].(map[string]any); ok && len(scopes) > 0 {
			b, err := Normalize(map[string]any{"scopes": scopes})
			if err != nil {
				return nil, err
			}
			t[firewallDoc] = b
		}
	} else if !errors.Is(err, state.ErrNotFound) {
		return nil, err
	}
	mail, err := readObject(st, "mail.json")
	if err != nil {
		return nil, err
	}
	if host, _ := mail["host"].(string); host != "" {
		delete(mail, "password")
		delete(mail, "updated_at")
		delete(mail, "updated_by")
		b, err := Normalize(mail)
		if err != nil {
			return nil, err
		}
		t["mail.json"] = b
	}
	eg, err := readObject(st, egress.File)
	if err != nil {
		return nil, err
	}
	if len(eg) > 0 {
		if p, ok := eg["proxy"].(map[string]any); ok {
			delete(p, "password")
		}
		delete(eg, "updated")
		delete(eg, "updated_by")
		b, err := Normalize(eg)
		if err != nil {
			return nil, err
		}
		t[egress.File] = b
	}
	return t, nil
}

// intel writes the Threat Intel page's configuration as records: each
// feed without its secret, state and history, a list feed's indicators
// when small, the allowlist and the settings. The indicators fetched
// are data, and stay out (D334-10).
func (t Tree) intel(st state.Store) error {
	names, err := st.List("intel/feeds/")
	if err != nil {
		return err
	}
	for _, n := range names {
		o, err := readObject(st, n)
		if err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		id, _ := o["id"].(string)
		if id == "" {
			continue
		}
		for _, k := range []string{"status", "history", "last_batch", "updated_at", "updated_by"} {
			delete(o, k)
		}
		if a, ok := o["auth"].(map[string]any); ok {
			delete(a, "secret")
		}
		b, err := Normalize(o)
		if err != nil {
			return err
		}
		t["intel-feeds/"+EncodeName(id)+".json"] = b
		data, _, err := st.Read("intel/lists/" + id + ".json")
		if err == nil && len(data) <= 1<<20 {
			list, err := readArray(st, "intel/lists/"+id+".json")
			if err != nil {
				return err
			}
			b, err := Normalize(list)
			if err != nil {
				return err
			}
			t["intel-lists/"+EncodeName(id)+".json"] = b
		} else if err != nil && !errors.Is(err, state.ErrNotFound) {
			return err
		}
	}
	allow, err := readArray(st, "intel/allowlist.json")
	if err != nil {
		return err
	}
	if len(allow) > 0 {
		b, err := Normalize(allow)
		if err != nil {
			return err
		}
		t["intel-allowlist.json"] = b
	}
	set, err := readObject(st, "intel/settings.json")
	if err != nil {
		return err
	}
	if set != nil {
		delete(set, "updated_at")
		delete(set, "updated_by")
		b, err := Normalize(set)
		if err != nil {
			return err
		}
		t["intel-settings.json"] = b
	}
	return nil
}

// vulns writes the Vulnerabilities page's decisions, one file per
// finding, and its settings, as records (D316-5): the findings are what
// a check found, not configuration, and stay out.
func (t Tree) vulns(st state.Store) error {
	list, err := readArray(st, "vulns/decisions.json")
	if err != nil {
		return err
	}
	for _, d := range list {
		key, _ := d["key"].(string)
		if key == "" {
			continue
		}
		delete(d, "noted")
		b, err := Normalize(d)
		if err != nil {
			return err
		}
		t["vuln-decisions/"+EncodeName(key)+".json"] = b
	}
	set, err := readObject(st, "vulns/settings.json")
	if err != nil {
		return err
	}
	if set != nil {
		delete(set, "updated_at")
		delete(set, "updated_by")
		b, err := Normalize(set)
		if err != nil {
			return err
		}
		t["vuln-settings.json"] = b
	}
	return nil
}

// inbox writes the alert inbox's settings and its shared views, as
// records (D332-1): the items and cases are work, not configuration,
// and stay out of the history; a view one keeps for oneself stays out
// too.
func (t Tree) inbox(st state.Store) error {
	set, err := readObject(st, "inbox/settings.json")
	if err != nil {
		return err
	}
	if set != nil {
		delete(set, "updated_at")
		delete(set, "updated_by")
		b, err := Normalize(set)
		if err != nil {
			return err
		}
		t["inbox-settings.json"] = b
	}
	views, err := readArray(st, "inbox/views.json")
	if err != nil {
		return err
	}
	for _, v := range views {
		id, _ := v["id"].(string)
		if shared, _ := v["shared"].(bool); !shared || id == "" {
			continue
		}
		delete(v, "updated_at")
		b, err := Normalize(v)
		if err != nil {
			return err
		}
		t["inbox-views/"+EncodeName(id)+".json"] = b
	}
	return nil
}

// agentFields are what agents/<id>.json keeps of an agent's record.
var agentFields = []string{"id", "name", "tags", "key", "enrolled", "group", "pin", "collection", "revoked", "decommissioned", "cert_revoked", "upgrade", "last_action"}

// appsDoc is the installed apps' record (internal/apps), committed as
// it is and never restored (D130-6).
const appsDoc = "apps.json"

// firewallDoc is the firewall's rules, in the store and in the history.
const firewallDoc = "firewall.json"

// clusterDoc is the cluster's membership (internal/cluster.Document).
const clusterDoc = "cluster/membership.json"

// MaxLookupTable is the largest file lookup whose rows the history
// holds; a larger one, a KV store and a URL lookup are described only.
const MaxLookupTable = 1 << 20

// lookups writes each lookup's description and, for a file lookup of
// MaxLookupTable or less, its rows (D130-6). What changes without anyone
// changing the lookup (its size, hash and times, a source's fetch
// status) is left out, so a KV store's row writes commit nothing.
func (t Tree) lookups(st state.Store) error {
	metas, err := readArray(st, lookup.MetaFile)
	if err != nil {
		return err
	}
	for _, m := range metas {
		name, _ := m["name"].(string)
		kind, _ := m["kind"].(string)
		var size int64
		if n, ok := m["bytes"].(json.Number); ok {
			size, _ = n.Int64() // best effort: a size that does not read as a number is 0, and the file is read
		}
		if src, ok := m["source"].(map[string]any); ok {
			for _, k := range []string{"value", "value_set", "last_fetch", "last_ok", "last_bytes", "last_rows", "last_error"} {
				delete(src, k)
			}
		}
		if kind != "" || size > MaxLookupTable || name == "" {
			continue
		}
		data, _, err := st.Read(lookup.Dir + "/" + name + ".csv")
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		t[lookup.Dir+"/"+EncodeName(name)+".csv"] = data
	}
	return t.objects("lookups", "name", metas, []string{"rows", "bytes", "hash", "created_at", "updated_at", "updated_by"}, nil)
}

// macros writes each macro as macros/<id>.json, its id being its name,
// or name(n) when it takes n arguments, as the store knows it.
func (t Tree) macros(st state.Store) error {
	all, err := readArray(st, macro.File)
	if err != nil {
		return err
	}
	for _, m := range all {
		name, _ := m["name"].(string)
		args, _ := m["args"].([]any)
		id := name
		if len(args) > 0 {
			id = fmt.Sprintf("%s(%d)", name, len(args))
		}
		delete(m, "updated_at")
		delete(m, "updated_by")
		b, err := Normalize(m)
		if err != nil {
			return err
		}
		t["macros/"+EncodeName(id)+".json"] = b
	}
	return nil
}

// baselines writes each Unusual activity alert as baselines/<id>.json:
// what it watches, its shape, sensitivity, suppressed and reset
// entities, a record without the engine's builds (D336-6); the alert's
// saved search is under searches/ and is restored.
func (t Tree) baselines(st state.Store) error {
	names, err := st.List("baselines/")
	if err != nil {
		return err
	}
	for _, n := range names {
		o, err := readObject(st, n)
		if err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		id, _ := o["id"].(string)
		if id == "" {
			continue
		}
		for _, k := range []string{"status", "updated_at", "updated_by"} {
			delete(o, k)
		}
		b, err := Normalize(o)
		if err != nil {
			return err
		}
		t["baselines/"+EncodeName(id)+".json"] = b
	}
	return nil
}

// detections writes each Sigma rule of the Detections page as
// detections/<id>.json (the rule's text, its settings, notes and state)
// and the operator's logsource rows as detections-mapping.json: a
// record, which a restore does not bring back; the enabled rules' saved
// searches are under searches/ and are restored.
func (t Tree) detections(st state.Store) error {
	names, err := st.List("detections/")
	if err != nil {
		return err
	}
	for _, n := range names {
		o, err := readObject(st, n)
		if err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		id, _ := o["id"].(string)
		if id == "" {
			continue
		}
		delete(o, "updated_at")
		delete(o, "updated_by")
		b, err := Normalize(o)
		if err != nil {
			return err
		}
		t["detections/"+EncodeName(id)+".json"] = b
	}
	rows, err := readArray(st, "detections-mapping.json")
	if err != nil {
		return err
	}
	if len(rows) > 0 {
		b, err := Normalize(rows)
		if err != nil {
			return err
		}
		t["detections-mapping.json"] = b
	}
	return nil
}

// objects writes one file per object under dir, named after the field
// key, without the strip fields and, inside the arrays named in nested,
// without those fields of each element.
func (t Tree) objects(dir, key string, objs []map[string]any, strip []string, nested map[string][]string) error {
	seen := map[string]bool{}
	for _, o := range objs {
		name, _ := o[key].(string)
		if name == "" {
			return fmt.Errorf("%s: an object without a %q", dir, key)
		}
		path := dir + "/" + EncodeName(name) + ".json"
		if seen[path] {
			return fmt.Errorf("%s: %q twice", dir, name)
		}
		seen[path] = true
		for _, f := range strip {
			delete(o, f)
		}
		for field, fields := range nested {
			arr, _ := o[field].([]any)
			for _, e := range arr {
				if m, ok := e.(map[string]any); ok {
					for _, f := range fields {
						delete(m, f)
					}
				}
			}
		}
		b, err := Normalize(o)
		if err != nil {
			return err
		}
		t[path] = b
	}
	return nil
}

// Paths lists the tree's files in order.
func (t Tree) Paths() []string {
	paths := make([]string, 0, len(t))
	for p := range t {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

// Normalize is the one JSON form files are written in: sorted keys,
// two-space indentation, LF line endings, a final newline, no HTML
// escaping, numbers as they were read.
func Normalize(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// EncodeName turns an object's id into a file name: every byte outside
// a-z, 0-9, '.', '_' and '-' is percent-encoded, so names differing in
// case or holding ':' are distinct on every file system and no name is
// '.' or '..'.
func EncodeName(s string) string {
	if s == "." || s == ".." {
		return "%2E" + s[1:]
	}
	var b bytes.Buffer
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// DecodeName is the inverse of EncodeName.
func DecodeName(s string) (string, error) { return url.PathUnescape(s) }

func readArray(st state.Store, name string) ([]map[string]any, error) {
	data, _, err := st.Read(name)
	if errors.Is(err, state.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var out []map[string]any
	if err := decode(data, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

func readObject(st state.Store, name string) (map[string]any, error) {
	data, _, err := st.Read(name)
	if errors.Is(err, state.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var out map[string]any
	if err := decode(data, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return out, nil
}

// decode keeps numbers as written, so 1700000000 does not come back as
// 1.7e+09.
func decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(v)
}
