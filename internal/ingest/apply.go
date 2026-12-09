// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Wimanaconda/logline/internal/fsutil"
)

// ApplyOptions say where the generated Vector configuration goes and how
// to validate it before it replaces the previous one.
type ApplyOptions struct {
	RenderOptions
	Password    string      // ClickHouse password for the sink
	OutDir      string      // directory for vector.yaml and secrets.json
	SecretsMode os.FileMode // 0600, or 0640 when Vector runs as another user in the file's group
	// Inside, when set, is a directory holding OutDir that the caller
	// trusts not to move (root's installer: the engine's data directory,
	// whose parent only root writes). OutDir is then made and opened
	// inside an os.Root of it and must be a real directory there, not a
	// link. Either way every file is written, renamed and removed inside
	// an os.Root of OutDir, never by a path that could follow a link the
	// engine's user put there (F-417-11, D417-27).
	Inside string
	// Validate checks a staged config file; nil skips validation.
	Validate func(ctx context.Context, stagedPath string) error
	// TLSCert and TLSKey are the host's certificate and key files (the
	// engine's own, LOGLINE_TLS_CERT and LOGLINE_TLS_KEY), copied into
	// OutDir as TLSCertFileName and TLSKeyFileName with SecretsMode when
	// an enabled input has TLS, so Vector can read them; the rendered
	// configuration names the copies (RenderOptions.TLSCert and TLSKey).
	TLSCert, TLSKey string
	// Node, when set (an engine on a cluster node), records the apply in
	// the store so the other nodes' engines apply the same documents to
	// their own Vector (docs/CLUSTER.md, "Ingest on every node").
	Node string
}

// The staged copies sit next to the files they replace, in the directory
// Vector's validation sees. Vector infers the format from the extension,
// so the staged config keeps .yaml.
const (
	stagedConfigName  = ".staged.vector.yaml"
	stagedSecretsName = ".staged." + SecretsFileName
)

// applyMu makes applies in one process take turns: they share the staged
// paths, and the first's cleanup would otherwise remove the staged files
// from under the second's validation.
var applyMu sync.Mutex

// Apply renders the store's inputs and sourcetypes, validates the result
// against staged copies and only then swaps them into place, so a bad
// input never takes ingestion down and a refused configuration leaves
// both vector.yaml and secrets.json as they were. It returns the rendered
// configuration and the path of the config file. One Apply runs at a
// time; a second waits for the first to finish.
func Apply(ctx context.Context, s *Store, o ApplyOptions) (*Rendered, string, error) {
	applyMu.Lock()
	defer applyMu.Unlock()
	// The versions before the read: a write landing between them makes
	// the record older than the documents, which the followers leave
	// alone until the next apply, rather than newer.
	var record Applied
	if o.Node != "" {
		inV, stV, err := s.Versions()
		if err != nil {
			return nil, "", err
		}
		record = Applied{Node: o.Node, Inputs: inV, Sourcetypes: stV}
	}
	// The firewall's rules for Vector's inputs go with the inputs: an
	// apply renders the current firewall.json, and nothing else does
	// (D-FW-16).
	scopes, fwV, err := s.FirewallScopes(time.Now())
	if err != nil {
		return nil, "", err
	}
	o.RenderOptions.Firewall = scopes
	record.Firewall = fwV
	inputs, err := s.Inputs()
	if err != nil {
		return nil, "", err
	}
	sts, err := s.Sourcetypes()
	if err != nil {
		return nil, "", err
	}
	rendered, err := Render(inputs, sts, o.Password, o.RenderOptions)
	if err != nil {
		return nil, "", err
	}
	// The copy Vector validates names the staged secrets file, so a secret
	// that is new in this apply (a HEC token) resolves; the live
	// secrets.json does not have it yet.
	staged, err := render(inputs, sts, o.Password, o.RenderOptions, stagedSecretsName)
	if err != nil {
		return nil, "", err
	}
	if o.SecretsMode == 0 {
		o.SecretsMode = 0o600
	}
	dir, err := openOutDir(o.OutDir, o.Inside)
	if err != nil {
		return nil, "", err
	}
	defer dir.Close()
	cfgPath := filepath.Join(o.OutDir, "vector.yaml")
	stagedCfg := filepath.Join(o.OutDir, stagedConfigName)
	// The staged secrets file gets the mode and owner of the real one, as
	// it becomes the real one by rename.
	if err := fsutil.WriteAtomicIn(dir, stagedSecretsName, []byte(rendered.SecretsFile()), o.SecretsMode); err != nil {
		return nil, "", err
	}
	defer dir.Remove(stagedSecretsName) // best effort: gone after the rename below
	if err := fsutil.WriteAtomicIn(dir, stagedConfigName, []byte(staged.YAML), 0o640); err != nil {
		return nil, "", err
	}
	defer dir.Remove(stagedConfigName) // best effort: the copy validation read
	// The certificate and key before validation, which may open them;
	// refreshed on every apply so a reissued certificate follows.
	if wantsTLS(inputs) && o.TLSCert != "" && o.TLSKey != "" {
		for _, f := range [][2]string{{o.TLSCert, TLSCertFileName}, {o.TLSKey, TLSKeyFileName}} {
			b, err := os.ReadFile(f[0]) // #nosec G304 -- the host's certificate and key, which engine.env or the installer names
			if err != nil {
				return nil, "", fmt.Errorf("the certificate for TLS listeners: %w", err)
			}
			if err := fsutil.WriteAtomicIn(dir, f[1], b, o.SecretsMode); err != nil {
				return nil, "", err
			}
		}
	} else if !wantsTLS(inputs) {
		// No listener needs them: a key copy does not stay behind.
		dir.Remove(TLSCertFileName) // best effort: absent already, mostly
		dir.Remove(TLSKeyFileName)  // best effort: likewise
	}
	if o.Validate != nil {
		if err := o.Validate(ctx, stagedCfg); err != nil {
			return nil, "", fmt.Errorf("the generated Vector config is invalid and was not applied: %w", err)
		}
	}
	// Secrets first: a config that names a new key must never run without it.
	if err := dir.Rename(stagedSecretsName, SecretsFileName); err != nil {
		return nil, "", err
	}
	dir.Remove("vector.env") // best effort: left by versions that used env-var interpolation
	if err := fsutil.WriteAtomicIn(dir, "vector.yaml", []byte(rendered.YAML), 0o640); err != nil {
		return nil, "", err
	}
	if o.Node != "" {
		record.At = time.Now().UTC()
		record.FirewallRules = FirewallDigest(rendered.Firewall)
		if err := s.recordApplied(record); err != nil {
			return rendered, cfgPath, fmt.Errorf("Vector's configuration was written, but the record the other nodes follow was not: %w", err)
		}
	}
	return rendered, cfgPath, nil
}

// openOutDir makes OutDir when it is missing and opens an os.Root of it:
// with inside set, made and opened inside an os.Root of inside, and
// refused when it is a link or not a directory there.
func openOutDir(out, inside string) (*os.Root, error) {
	if inside == "" {
		if err := os.MkdirAll(out, 0o750); err != nil {
			return nil, err
		}
		return os.OpenRoot(out)
	}
	rel, err := filepath.Rel(inside, out)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("%s is not inside %s", out, inside)
	}
	base, err := os.OpenRoot(inside)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	notDir := fmt.Errorf("%s is not a directory (a link there is not followed)", out)
	if st, err := base.Lstat(rel); err == nil && !st.IsDir() {
		return nil, notDir
	}
	if err := base.MkdirAll(rel, 0o750); err != nil {
		return nil, fmt.Errorf("making %s: %w", out, err)
	}
	st, err := base.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, notDir
	}
	return base.OpenRoot(rel)
}

// wantsTLS says whether an enabled input has a TLS listener of Vector's
// own (a HEC input's TLS is the engine's front).
func wantsTLS(inputs []Input) bool {
	for i := range inputs {
		if inputs[i].Enabled && inputs[i].TLS && inputs[i].Type != InputHEC {
			return true
		}
	}
	return false
}
