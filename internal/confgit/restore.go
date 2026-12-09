// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package confgit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/dashboard"
	"github.com/Wimanaconda/logline/internal/deploy"
	"github.com/Wimanaconda/logline/internal/egress"
	"github.com/Wimanaconda/logline/internal/extract"
	"github.com/Wimanaconda/logline/internal/ingest"
	"github.com/Wimanaconda/logline/internal/lookup"
	"github.com/Wimanaconda/logline/internal/macro"
	"github.com/Wimanaconda/logline/internal/notify"
	"github.com/Wimanaconda/logline/internal/retention"
	"github.com/Wimanaconda/logline/internal/saved"
	"github.com/Wimanaconda/logline/internal/sso"
	"github.com/Wimanaconda/logline/internal/state"
)

// A restore (D29-9) puts the configuration back as it was at a commit,
// whole or by path. It goes through the stores, so everything is
// validated as a change from the UI would be, and it is all or nothing:
// the store files are kept aside and put back should a write fail.
// Secrets were never committed, so an input that exists keeps its HEC
// tokens, an input that comes back gets new ones, an account that comes
// back is disabled with a generated password, and an SSO provider that
// comes back is disabled until its secret is set again.

// Stores are the stores a restore writes through; a nil store cannot be
// restored into.
type Stores struct {
	Inputs     *ingest.Store
	Dashboards *dashboard.Store
	Auth       *auth.Store
	SSO        *sso.Store
	Retention  *retention.Store
	Saved      *saved.Store
	Mail       *notify.MailStore
	// Egress is the outbound proxy and trusted CA setting
	// (docs/OUTBOUND.md).
	Egress  *egress.Store
	Deploy  *deploy.Registry
	Lookups *lookup.Store
	Macros  *macro.Store
	// Extractions are the field extractions (docs/EXTRACTIONS.md).
	Extractions *extract.Store
	// Firewall writes the firewall's rules as the commit has them (data
	// nil when it has none: no rules). The server's goes through the
	// same self-check and trial as a change from the page; the host's
	// command writes them as they were. nil cannot restore them.
	Firewall func(data []byte) error
}

// RestoreOptions say what to restore.
type RestoreOptions struct {
	// Ref is the commit to go back to.
	Ref string
	// Paths limits the restore to kinds (dashboards/) or objects
	// (dashboards/ops.json, sso.json); empty is everything.
	Paths []string
	// Users includes the accounts in a whole restore, which leaves them
	// out otherwise because restoring accounts can lock people out. A
	// path under users/ always counts.
	Users bool
	// DryRun computes what would change and writes nothing.
	DryRun bool
	// Actor is recorded as the account that changed what is written.
	Actor string
}

// RestoreResult is what a restore did or would do.
type RestoreResult struct {
	Ref   string `json:"ref"`
	Short string `json:"short"`
	// Changes are the files the restore changes: A comes back, M changes,
	// D is removed.
	Changes []FileChange `json:"changes"`
	// Applied is false for a dry run, or when nothing differed.
	Applied bool `json:"applied"`
	// NewPasswords are the generated passwords of the accounts that came
	// back, shown once; NewTokens the secrets of HEC tokens that came
	// back, by input and token name, shown once.
	NewPasswords map[string]string            `json:"new_passwords,omitempty"`
	NewTokens    map[string]map[string]string `json:"new_tokens,omitempty"`
	// ApplyNeeded says inputs or sourcetypes changed, so Vector's
	// configuration must be applied for the restore to take effect there.
	ApplyNeeded bool     `json:"apply_needed"`
	Warnings    []string `json:"warnings,omitempty"`
	// Retention says the retention policy changed; the engine applies it
	// to the events table (the server does so at once, the command line
	// says to wait or run `logline retention apply`).
	Retention bool `json:"retention"`
	// Firewall says the firewall's rules changed.
	Firewall bool `json:"firewall,omitempty"`
}

// Note lists the changes for the restore's commit message.
func (res *RestoreResult) Note() string {
	lines := make([]string, 0, len(res.Changes))
	for _, c := range res.Changes {
		lines = append(lines, "Restored: "+c.Status+" "+c.Path)
	}
	return strings.Join(lines, "\n")
}

var kinds = []string{"inputs", "sourcetypes", "dashboards", "users", "roles", "searches", "agent-configs", "agent-groups", "lookups", "macros", "field-extractions"}

// scope is what a restore covers: per kind the object names, or nil for
// the whole kind; and sso.json.
type scope struct {
	kinds     map[string]map[string]bool
	sso       bool
	retention bool
	mail      bool
	firewall  bool
	egress    bool
}

func (sc scope) has(kind, name string) bool {
	names, ok := sc.kinds[kind]
	return ok && (names == nil || names[name])
}

func parseScope(paths []string, users bool) (scope, error) {
	sc := scope{kinds: map[string]map[string]bool{}}
	if len(paths) == 0 {
		for _, k := range kinds {
			if k != "users" || users {
				sc.kinds[k] = nil
			}
		}
		sc.sso = true
		sc.retention = true
		sc.mail = true
		sc.firewall = true
		sc.egress = true
		return sc, nil
	}
	for _, p := range paths {
		p = strings.TrimPrefix(strings.TrimSpace(p), "./")
		if p == "sso.json" {
			sc.sso = true
			continue
		}
		if p == "retention.json" {
			sc.retention = true
			continue
		}
		if p == "mail.json" {
			sc.mail = true
			continue
		}
		if p == firewallDoc {
			sc.firewall = true
			continue
		}
		if p == egress.File {
			sc.egress = true
			continue
		}
		kind, rest, _ := strings.Cut(p, "/")
		if !slices.Contains(kinds, kind) {
			return sc, fmt.Errorf("%q: a path is a kind (dashboards/), one object (dashboards/ops.json), sso.json, retention.json, mail.json, firewall.json or egress.json", p)
		}
		if rest == "" {
			sc.kinds[kind] = nil
			continue
		}
		if !strings.HasSuffix(rest, ".json") || strings.Contains(rest, "/") {
			return sc, fmt.Errorf("%q: an object is %s/<name>.json", p, kind)
		}
		name, err := DecodeName(strings.TrimSuffix(rest, ".json"))
		if err != nil || name == "" {
			return sc, fmt.Errorf("%q: not an object name", p)
		}
		if names, ok := sc.kinds[kind]; ok && names == nil {
			continue
		}
		if sc.kinds[kind] == nil {
			sc.kinds[kind] = map[string]bool{}
		}
		sc.kinds[kind][name] = true
	}
	return sc, nil
}

// objectName splits a repository path into its kind and object name.
// A lookup's rows (lookups/<name>.csv) belong to the lookup.
func objectName(p string) (kind, name string, ok bool) {
	kind, rest, found := strings.Cut(p, "/")
	if !found || !slices.Contains(kinds, kind) {
		return "", "", false
	}
	switch {
	case strings.HasSuffix(rest, ".json"):
		rest = strings.TrimSuffix(rest, ".json")
	case kind == "lookups" && strings.HasSuffix(rest, ".csv"):
		rest = strings.TrimSuffix(rest, ".csv")
	default:
		return "", "", false
	}
	name, err := DecodeName(rest)
	return kind, name, err == nil
}

// Restore puts the configuration back as it was at o.Ref.
func (r *Repo) Restore(ctx context.Context, st Stores, o RestoreOptions) (*RestoreResult, error) {
	if r.unavailable != nil {
		return nil, r.unavailable
	}
	sha, err := r.Resolve(ctx, o.Ref)
	if err != nil {
		return nil, err
	}
	sc, err := parseScope(o.Paths, o.Users)
	if err != nil {
		return nil, err
	}
	at, err := r.TreeAt(ctx, sha)
	if err != nil {
		return nil, err
	}
	cur, err := Export(r.st)
	if err != nil {
		return nil, fmt.Errorf("export: %w", err)
	}
	res := &RestoreResult{Ref: sha, Short: sha[:7], Changes: []FileChange{}}
	inScope := func(p string) bool {
		if p == "sso.json" {
			return sc.sso
		}
		if p == "retention.json" {
			return sc.retention
		}
		if p == "mail.json" {
			return sc.mail
		}
		if p == firewallDoc {
			return sc.firewall
		}
		if p == egress.File {
			return sc.egress
		}
		kind, name, ok := objectName(p)
		return ok && sc.has(kind, name)
	}
	seen := map[string]bool{}
	var paths []string
	for _, t := range []Tree{at, cur} {
		for p := range t {
			if !seen[p] && inScope(p) {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	sort.Strings(paths)
	changed := map[string]bool{}
	for _, p := range paths {
		a, inAt := at[p]
		c, inCur := cur[p]
		status := ""
		switch {
		case inAt && !inCur:
			status = "A"
		case !inAt && inCur:
			status = "D"
		case !bytes.Equal(a, c):
			status = "M"
		default:
			continue
		}
		res.Changes = append(res.Changes, FileChange{Status: status, Path: p})
		kind, _, _ := strings.Cut(p, "/")
		if p == "sso.json" {
			kind = "sso"
		}
		if p == "retention.json" {
			kind = "retention"
			res.Retention = true
		}
		if p == "mail.json" {
			kind = "mail"
		}
		if p == firewallDoc {
			kind = "firewall"
		}
		if p == egress.File {
			kind = "egress"
		}
		changed[kind] = true
		if kind == "inputs" || kind == "sourcetypes" {
			res.ApplyNeeded = true
		}
	}
	if len(res.Changes) == 0 || o.DryRun {
		return res, nil
	}
	var extra []string
	if changed["lookups"] {
		extra = append(extra, lookup.MetaFile)
		for _, p := range paths {
			if kind, name, ok := objectName(p); ok && kind == "lookups" && !slices.Contains(extra, lookup.Dir+"/"+name+".csv") {
				extra = append(extra, lookup.Dir+"/"+name+".csv")
			}
		}
	}
	snap, err := takeSnapshot(r.st, extra)
	if err != nil {
		return nil, err
	}
	if err := r.apply(st, sc, changed, at, o, res); err != nil {
		if rerr := snap.putBack(); rerr != nil {
			return nil, fmt.Errorf("%w; and putting the stores back failed: %v (restore the data directory from a backup)", err, rerr)
		}
		if st.SSO != nil && changed["sso"] {
			st.SSO.Reload() // best effort: the file is back; a reload failure shows on the next read
		}
		return nil, err
	}
	res.Applied = true
	return res, nil
}

// apply writes every kind that changed, roles before the accounts that
// hold them, Vector's inputs and sourcetypes, dashboards, and the SSO
// settings last.
func (r *Repo) apply(st Stores, sc scope, changed map[string]bool, at Tree, o RestoreOptions, res *RestoreResult) error {
	var users []auth.User
	if changed["users"] || changed["roles"] {
		if st.Auth == nil {
			return errors.New("the accounts store is not open; accounts and roles cannot be restored here")
		}
	}
	if changed["users"] {
		for _, u := range st.Auth.Users() {
			if !sc.has("users", u.Name) {
				users = append(users, u)
			}
		}
		for p, b := range at {
			if kind, name, ok := objectName(p); ok && kind == "users" && sc.has(kind, name) {
				var u auth.User
				if err := json.Unmarshal(b, &u); err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				users = append(users, u)
			}
		}
	}
	if changed["roles"] {
		var defs []auth.RoleDef
		for _, d := range st.Auth.Roles() {
			if d.Name != auth.RoleAdmin && !sc.has("roles", string(d.Name)) {
				defs = append(defs, d)
			}
		}
		for p, b := range at {
			if kind, name, ok := objectName(p); ok && kind == "roles" && sc.has(kind, name) {
				var d auth.RoleDef
				if err := json.Unmarshal(b, &d); err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				defs = append(defs, d)
			}
		}
		holders := users
		if !changed["users"] {
			holders = nil
		}
		if err := st.Auth.RestoreRoles(defs, holders, o.Actor); err != nil {
			return fmt.Errorf("roles: %w", err)
		}
	}
	if changed["users"] {
		passwords, err := st.Auth.RestoreUsers(users)
		if err != nil {
			return fmt.Errorf("accounts: %w", err)
		}
		if len(passwords) > 0 {
			res.NewPasswords = passwords
		}
	}
	if changed["sourcetypes"] {
		if st.Inputs == nil {
			return errors.New("the inputs store is not open; sourcetypes cannot be restored here")
		}
		var custom []ingest.Sourcetype
		cur, err := readArray(r.st, "sourcetypes.json")
		if err != nil {
			return err
		}
		for _, m := range cur {
			name, _ := m["name"].(string)
			if !sc.has("sourcetypes", name) {
				b, _ := json.Marshal(m) // cannot fail: it was decoded from JSON
				var s ingest.Sourcetype
				if err := json.Unmarshal(b, &s); err != nil {
					return fmt.Errorf("sourcetypes.json: %w", err)
				}
				custom = append(custom, s)
			}
		}
		for p, b := range at {
			if kind, name, ok := objectName(p); ok && kind == "sourcetypes" && sc.has(kind, name) {
				var s ingest.Sourcetype
				if err := json.Unmarshal(b, &s); err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				custom = append(custom, s)
			}
		}
		if err := st.Inputs.ReplaceSourcetypes(custom); err != nil {
			return fmt.Errorf("sourcetypes: %w", err)
		}
	}
	if changed["inputs"] {
		if st.Inputs == nil {
			return errors.New("the inputs store is not open; inputs cannot be restored here")
		}
		cur, err := st.Inputs.Inputs()
		if err != nil {
			return err
		}
		have := map[string]ingest.Input{}
		var inputs []ingest.Input
		for _, in := range cur {
			have[in.ID] = in
			if !sc.has("inputs", in.ID) {
				inputs = append(inputs, in)
			}
		}
		for p, b := range at {
			kind, name, ok := objectName(p)
			if !ok || kind != "inputs" || !sc.has(kind, name) {
				continue
			}
			var in ingest.Input
			if err := json.Unmarshal(b, &in); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			if in.Type == ingest.InputHEC {
				old := have[in.ID]
				if len(in.Tokens) == 0 {
					in.Tokens = []ingest.HECToken{{Name: ingest.DefaultTokenName, Enabled: true}}
				}
				for i := range in.Tokens {
					t := &in.Tokens[i]
					if prev := old.FindToken(t.Name); prev != nil && prev.Secret != "" {
						t.Secret = prev.Secret
						continue
					}
					t.Secret = ingest.NewToken()
					if res.NewTokens == nil {
						res.NewTokens = map[string]map[string]string{}
					}
					if res.NewTokens[in.ID] == nil {
						res.NewTokens[in.ID] = map[string]string{}
					}
					res.NewTokens[in.ID][t.Name] = t.Secret
				}
			}
			inputs = append(inputs, in)
		}
		if err := st.Inputs.ReplaceInputs(inputs); err != nil {
			return fmt.Errorf("inputs: %w", err)
		}
	}
	if changed["dashboards"] {
		if st.Dashboards == nil {
			return errors.New("the dashboard store is not open; dashboards cannot be restored here")
		}
		cur, err := st.Dashboards.List()
		if err != nil {
			return err
		}
		var all []dashboard.Dashboard
		for _, d := range cur {
			if !d.Builtin && !sc.has("dashboards", d.ID) {
				all = append(all, d)
			}
		}
		for p, b := range at {
			if kind, name, ok := objectName(p); ok && kind == "dashboards" && sc.has(kind, name) {
				var d dashboard.Dashboard
				if err := json.Unmarshal(b, &d); err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				all = append(all, d)
			}
		}
		if err := st.Dashboards.Replace(all, o.Actor); err != nil {
			return fmt.Errorf("dashboards: %w", err)
		}
	}
	if changed["sso"] {
		if st.Auth == nil || st.SSO == nil {
			return errors.New("the SSO store is not open; sso.json cannot be restored here")
		}
		var set struct {
			Mapping        *auth.SSOMapping `json:"mapping"`
			Providers      []sso.Provider   `json:"providers"`
			PublicURL      string           `json:"public_url"`
			TrustedProxies []string         `json:"trusted_proxies"`
		}
		if b, ok := at["sso.json"]; ok {
			if err := json.Unmarshal(b, &set); err != nil {
				return fmt.Errorf("sso.json: %w", err)
			}
		}
		if set.Mapping == nil {
			set.Mapping = &auth.SSOMapping{}
		}
		if _, err := st.Auth.SetSSO(*set.Mapping, o.Actor); err != nil {
			return fmt.Errorf("SSO mapping: %w", err)
		}
		without, err := st.SSO.Restore(set.Providers, set.PublicURL, set.TrustedProxies, o.Actor)
		if err != nil {
			return fmt.Errorf("SSO providers: %w", err)
		}
		for _, id := range without {
			res.Warnings = append(res.Warnings, "SSO provider "+id+" came back without its secret and is disabled until it is set again")
		}
	}
	if changed["retention"] {
		if st.Retention == nil {
			return errors.New("the retention store is not open; retention.json cannot be restored here")
		}
		var p retention.Policy
		if b, ok := at["retention.json"]; ok {
			if err := json.Unmarshal(b, &p); err != nil {
				return fmt.Errorf("retention.json: %w", err)
			}
		}
		if err := st.Retention.Replace(p); err != nil {
			return fmt.Errorf("retention: %w", err)
		}
	}
	if changed["searches"] {
		if st.Saved == nil {
			return errors.New("the saved-search store is not open; searches/ cannot be restored here")
		}
		cur, err := st.Saved.List()
		if err != nil {
			return err
		}
		var all []saved.Search
		for _, sv := range cur {
			if !sc.has("searches", sv.ID) {
				all = append(all, sv)
			}
		}
		for p, b := range at {
			if kind, name, ok := objectName(p); ok && kind == "searches" && sc.has(kind, name) {
				var sv saved.Search
				if err := json.Unmarshal(b, &sv); err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				all = append(all, sv)
			}
		}
		without, err := st.Saved.Replace(all, o.Actor)
		if err != nil {
			return fmt.Errorf("searches: %w", err)
		}
		for _, id := range without {
			res.Warnings = append(res.Warnings, "saved search "+id+" came back without its webhook URL, which the history never holds; the webhook action was dropped, add it again with the URL")
		}
	}
	if changed["agent-configs"] {
		if err := restoreConfigs(st, sc, at, o); err != nil {
			return err
		}
	}
	if changed["agent-groups"] {
		if err := restoreGroups(st, sc, at, o); err != nil {
			return err
		}
	}
	if changed["macros"] {
		if st.Macros == nil {
			return errors.New("the macro store is not open; macros/ cannot be restored here")
		}
		cur, err := st.Macros.List()
		if err != nil {
			return err
		}
		var all []macro.Macro
		for _, m := range cur {
			if !sc.has("macros", m.ID()) {
				all = append(all, m)
			}
		}
		for p, b := range at {
			if kind, name, ok := objectName(p); ok && kind == "macros" && sc.has(kind, name) {
				var m macro.Macro
				if err := json.Unmarshal(b, &m); err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				all = append(all, m)
			}
		}
		if err := st.Macros.Replace(all, o.Actor); err != nil {
			return fmt.Errorf("macros: %w", err)
		}
	}
	if changed["field-extractions"] {
		if st.Extractions == nil {
			return errors.New("the field extraction store is not open; field-extractions/ cannot be restored here")
		}
		cur, err := st.Extractions.List()
		if err != nil {
			return err
		}
		var all []extract.Extraction
		for _, x := range cur {
			if !sc.has("field-extractions", x.ID) {
				all = append(all, x)
			}
		}
		for p, b := range at {
			if kind, name, ok := objectName(p); ok && kind == "field-extractions" && sc.has(kind, name) {
				var x extract.Extraction
				if err := json.Unmarshal(b, &x); err != nil {
					return fmt.Errorf("%s: %w", p, err)
				}
				all = append(all, x)
			}
		}
		if err := st.Extractions.Replace(all, o.Actor); err != nil {
			return fmt.Errorf("field extractions: %w", err)
		}
	}
	if changed["lookups"] {
		warnings, err := restoreLookups(st, sc, at, o)
		if err != nil {
			return err
		}
		res.Warnings = append(res.Warnings, warnings...)
	}
	if changed["mail"] {
		if st.Mail == nil {
			return errors.New("the email settings store is not open; mail.json cannot be restored here")
		}
		var m notify.MailSettings
		if b, ok := at["mail.json"]; ok {
			if err := json.Unmarshal(b, &m); err != nil {
				return fmt.Errorf("mail.json: %w", err)
			}
		}
		without, err := st.Mail.Restore(m, o.Actor)
		if err != nil {
			return fmt.Errorf("mail: %w", err)
		}
		if without {
			res.Warnings = append(res.Warnings, "the email settings came back without the password, which the history never holds; set it again under Settings, Email")
		}
	}
	if changed["egress"] {
		if st.Egress == nil {
			return errors.New("the outbound setting's store is not open; egress.json cannot be restored here")
		}
		e := egress.Settings{Proxy: egress.Proxy{Mode: egress.ModeEnvironment}}
		if b, ok := at[egress.File]; ok {
			if err := json.Unmarshal(b, &e); err != nil {
				return fmt.Errorf("%s: %w", egress.File, err)
			}
		}
		without, err := st.Egress.Restore(e, o.Actor)
		if err != nil {
			return fmt.Errorf("outbound setting: %w", err)
		}
		if without {
			res.Warnings = append(res.Warnings, "the outbound proxy came back without its password, which the history never holds; set it again under Settings, Outbound and proxy")
		}
	}
	// The firewall last: the server's check of the caller's own address
	// can refuse it, and everything before is then put back.
	if changed["firewall"] {
		if st.Firewall == nil {
			return errors.New("the firewall is not set up here; firewall.json cannot be restored")
		}
		if err := st.Firewall(at[firewallDoc]); err != nil {
			return fmt.Errorf("firewall: %w", err)
		}
		res.Firewall = true
	}
	return nil
}

// TreeAt reads every file of a commit.
func (r *Repo) TreeAt(ctx context.Context, commit string) (Tree, error) {
	have, err := r.lsTree(ctx, commit)
	if err != nil {
		return nil, err
	}
	t := Tree{}
	if len(have) == 0 {
		return t, nil
	}
	byBlob := map[string][]string{}
	var in bytes.Buffer
	for p, sha := range have {
		if len(byBlob[sha]) == 0 {
			in.WriteString(sha + "\n")
		}
		byBlob[sha] = append(byBlob[sha], p)
	}
	out, err := r.run(ctx, &in, nil, "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	rest := []byte(out)
	for len(rest) > 0 {
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			break
		}
		f := strings.Fields(string(rest[:nl]))
		if len(f) < 3 {
			return nil, fmt.Errorf("git cat-file: object %s: %s", f[0], strings.Join(f[1:], " "))
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || nl+1+size > len(rest) {
			return nil, fmt.Errorf("git cat-file: a short read of %s", f[0])
		}
		data := bytes.Clone(rest[nl+1 : nl+1+size])
		for _, p := range byBlob[f[0]] {
			t[p] = data
		}
		rest = rest[nl+1+size:]
		if len(rest) > 0 && rest[0] == '\n' {
			rest = rest[1:]
		}
	}
	return t, nil
}

// storeDocs are the documents a restore may write, kept aside first.
var storeDocs = []string{"inputs.json", "sourcetypes.json", "dashboards.json", "dashboard-favorites.json", "users.json", "tokens.json", "roles.json", "sso.json", "retention.json", saved.FileName, notify.MailFile, "agent-groups.json", "agent-configs.json", macro.File, extract.File, firewallDoc, egress.File}

// restoreLookups puts the lookups in scope back as the commit had them
// (D130-6): a lookup with its rows in the commit is written whole; one
// without (a KV store, a URL lookup, a table over MaxLookupTable) gets
// its description and definition back when it still exists, and is
// named in the warnings when it does not; one the commit did not have is
// removed.
func restoreLookups(st Stores, sc scope, at Tree, o RestoreOptions) ([]string, error) {
	if st.Lookups == nil {
		return nil, errors.New("the lookup store is not open; lookups/ cannot be restored here")
	}
	cur, err := st.Lookups.List()
	if err != nil {
		return nil, err
	}
	var warnings []string
	have := map[string]bool{}
	for _, m := range cur {
		have[m.Name] = true
	}
	want := map[string]bool{}
	for p, b := range at {
		kind, name, ok := objectName(p)
		if !ok || kind != "lookups" || !sc.has(kind, name) || !strings.HasSuffix(p, ".json") {
			continue
		}
		want[name] = true
		var m lookup.Meta
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if rows, ok := at[lookup.Dir+"/"+EncodeName(name)+".csv"]; ok {
			t, err := lookup.Parse(name, bytes.NewReader(rows))
			if err != nil {
				return nil, fmt.Errorf("%s rows: %w", p, err)
			}
			if have[name] {
				// The definition must fit the rows written next.
				if _, err := st.Lookups.Define(name, nil, o.Actor); err != nil {
					return nil, fmt.Errorf("lookup %s: %w", name, err)
				}
			}
			if _, err := st.Lookups.PutAs(t, m.Description, o.Actor, m.Kind); err != nil {
				return nil, fmt.Errorf("lookup %s: %w", name, err)
			}
		} else if !have[name] {
			warnings = append(warnings, "lookup "+name+" was not restored: the history holds its description but not its rows (a KV store, a URL lookup or a table over 1 MiB); create it again")
			continue
		}
		if _, err := st.Lookups.Describe(name, m.Description, o.Actor); err != nil {
			return nil, fmt.Errorf("lookup %s: %w", name, err)
		}
		if _, err := st.Lookups.Define(name, m.Definition, o.Actor); err != nil {
			return nil, fmt.Errorf("lookup %s: %w", name, err)
		}
	}
	for _, m := range cur {
		if sc.has("lookups", m.Name) && !want[m.Name] {
			if err := st.Lookups.Delete(m.Name); err != nil && !errors.Is(err, lookup.ErrNotFound) {
				return nil, fmt.Errorf("lookup %s: %w", m.Name, err)
			}
		}
	}
	return warnings, nil
}

// restoreGroups puts the agents' groups back: the ones in scope as the
// commit had them, each at the place it had, the others as they are.
func restoreGroups(st Stores, sc scope, at Tree, o RestoreOptions) error {
	if st.Deploy == nil {
		return errors.New("the agents' registry is not open; agent-groups/ cannot be restored here")
	}
	cur, err := st.Deploy.Groups()
	if err != nil {
		return err
	}
	var all []deploy.Group
	for _, g := range cur {
		if !sc.has("agent-groups", g.Name) {
			all = append(all, g)
		}
	}
	type placed struct {
		deploy.Group
		Order int `json:"order"`
	}
	var back []placed
	for p, b := range at {
		if kind, name, ok := objectName(p); ok && kind == "agent-groups" && sc.has(kind, name) {
			var g placed
			if err := json.Unmarshal(b, &g); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			back = append(back, g)
		}
	}
	sort.Slice(back, func(i, j int) bool { return back[i].Order < back[j].Order })
	for _, g := range back {
		i := min(max(g.Order-1, 0), len(all))
		all = append(all[:i], append([]deploy.Group{g.Group}, all[i:]...)...)
	}
	if err := st.Deploy.ReplaceGroups(all, o.Actor); err != nil {
		return fmt.Errorf("agent groups: %w", err)
	}
	return nil
}

// restoreConfigs puts the agents' configurations back: the ones in scope
// as the commit had them, with every version it held; the others as they
// are.
func restoreConfigs(st Stores, sc scope, at Tree, o RestoreOptions) error {
	if st.Deploy == nil {
		return errors.New("the agents' registry is not open; agent-configs/ cannot be restored here")
	}
	cur, err := st.Deploy.Configs()
	if err != nil {
		return err
	}
	var all []deploy.Configuration
	for _, c := range cur {
		if !sc.has("agent-configs", c.Name) {
			all = append(all, c)
		}
	}
	for p, b := range at {
		if kind, name, ok := objectName(p); ok && kind == "agent-configs" && sc.has(kind, name) {
			var c deploy.Configuration
			if err := json.Unmarshal(b, &c); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			all = append(all, c)
		}
	}
	if err := st.Deploy.ReplaceConfigs(all, o.Actor); err != nil {
		return fmt.Errorf("agent configurations: %w", err)
	}
	return nil
}

type snapshot struct {
	st    state.Store
	names []string
	docs  map[string][]byte
}

// takeSnapshot keeps storeDocs and extra aside.
func takeSnapshot(st state.Store, extra []string) (*snapshot, error) {
	s := &snapshot{st: st, names: append(slices.Clone(storeDocs), extra...), docs: map[string][]byte{}}
	for _, name := range s.names {
		data, _, err := st.Read(name)
		if errors.Is(err, state.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		s.docs[name] = data
	}
	return s, nil
}

// putBack writes the documents as they were, removing the ones that did
// not exist.
func (s *snapshot) putBack() error {
	var first error
	for _, name := range s.names {
		data, had := s.docs[name]
		var err error
		if had {
			_, err = s.st.Write(name, data, state.Any)
		} else if err = s.st.Remove(name); errors.Is(err, state.ErrNotFound) {
			err = nil
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}
