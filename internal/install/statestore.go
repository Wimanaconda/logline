// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/ch"
	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/state"
)

// StoreEnv is the engine.env variable that names the state backend:
// "files" (the data directory, the one-host default) or "clickhouse"
// (the logline_meta database, shared by every engine on that
// ClickHouse). docs/STORE.md.
const StoreEnv = "LOGLINE_STORE"

// StoreBackend is the backend engine.env names, files when it names
// none.
func StoreBackend(env map[string]string) string {
	if b := strings.TrimSpace(env[StoreEnv]); b != "" {
		return b
	}
	return state.BackendFiles
}

// ValidStoreBackend says whether b is a backend.
func ValidStoreBackend(b string) bool {
	return b == state.BackendFiles || b == state.BackendClickHouse
}

// OpenState opens the engine's state as engine.env says, with the
// installed engine's ClickHouse when the backend is clickhouse (client
// nil) or the one given (tests). It returns the store and the backend.
func OpenState(ctx context.Context, p Paths, client *ch.Client) (state.Store, string, error) {
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		return nil, "", fmt.Errorf("cannot read %s: %w (run as root)", p.Host(p.EngineEnv()), err)
	}
	backend := StoreBackend(env)
	st, err := openBackend(ctx, p, backend, client)
	return st, backend, err
}

// doctorState is OpenState for doctor's checks, which root runs (from
// the shell, in the support bundle and in operations steps whose output
// the engine reads): the files backend is opened for reading alone,
// each document inside an os.Root of the engine's data directory as a
// regular file of bounded size, so a link or a FIFO the engine's user
// put there is refused rather than followed or waited on (F-417-8,
// D417-26). The clickhouse backend reads no files.
func doctorState(ctx context.Context, p Paths, client *ch.Client) (state.Store, error) {
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w (run as root)", p.Host(p.EngineEnv()), err)
	}
	if StoreBackend(env) == state.BackendFiles {
		return state.OpenFilesReadOnly(p.EngineData()), nil
	}
	return openBackend(ctx, p, StoreBackend(env), client)
}

// openBackend opens one backend.
func openBackend(ctx context.Context, p Paths, backend string, client *ch.Client) (state.Store, error) {
	switch backend {
	case state.BackendFiles:
		return state.OpenFiles(p.EngineData())
	case state.BackendClickHouse:
		if client == nil {
			var err error
			if client, err = installedClient(p); err != nil {
				return nil, err
			}
		}
		return state.OpenClickHouse(ctx, client, state.MetaDatabase, 0)
	}
	return nil, fmt.Errorf("%s=%q in %s: the backends are files and clickhouse", StoreEnv, backend, p.Host(p.EngineEnv()))
}

// StoreMigrateOptions say how to move the state.
type StoreMigrateOptions struct {
	// Force migrates while the engine is running. Writes the engine makes
	// during the copy are lost, so it is refused otherwise.
	Force bool
	// DryRun opens both backends and says what would be copied.
	DryRun bool
	// Client is the ClickHouse to use; nil opens the installed engine's.
	Client *ch.Client
	// Actor is recorded in the audit log.
	Actor string
}

// StoreMigrateResult is what a migration did.
type StoreMigrateResult struct {
	From, To  string
	Documents int      // documents at the destination afterwards
	Written   []string // documents copied
	Removed   []string // documents at the destination the source did not have
	DryRun    bool
}

// StoreMigrate copies every document from the current backend to the
// other, makes the destination an exact copy (documents the source
// does not have are removed there), verifies the two hold the same
// bytes, and switches engine.env and install.json to the destination.
// The engine must be stopped: it serves from the old backend until it
// restarts, and a write it made during the copy would be lost.
func StoreMigrate(ctx context.Context, p Paths, sys *Sys, to string, opt StoreMigrateOptions) (res StoreMigrateResult, err error) {
	log := sys.Log
	if !ValidStoreBackend(to) {
		return res, fmt.Errorf("%q is not a backend; the backends are files and clickhouse", to)
	}
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		return res, fmt.Errorf("cannot read %s: %w (run as root)", p.Host(p.EngineEnv()), err)
	}
	from := StoreBackend(env)
	res.From, res.To, res.DryRun = from, to, opt.DryRun
	if from == to {
		return res, fmt.Errorf("the state is already on %s (%s in %s)", to, StoreEnv, p.Host(p.EngineEnv()))
	}
	if !opt.DryRun && !opt.Force && sys.UnitActive(ctx, EngineUnit) {
		return res, fmt.Errorf("the engine is running and would keep writing to %s; stop it first (systemctl stop %s), migrate, then start it", from, EngineUnit)
	}
	defer func() {
		if opt.DryRun {
			return
		}
		details := map[string]any{"from": from, "to": to, "documents": res.Documents, "written": len(res.Written), "removed": len(res.Removed)}
		auditRoot(p, sys, auth.AuditEvent{Event: "store.migrate", Actor: opt.Actor, Via: "cli", Target: to, OK: err == nil, Error: errString(err), Details: details})
	}()

	log.Step("Opening both backends")
	src, err := openBackend(ctx, p, from, opt.Client)
	if err != nil {
		return res, fmt.Errorf("%s: %w", from, err)
	}
	defer src.Close()
	dst, err := openBackend(ctx, p, to, opt.Client)
	if err != nil {
		return res, fmt.Errorf("%s: %w", to, err)
	}
	defer dst.Close()
	names, err := src.List("")
	if err != nil {
		return res, fmt.Errorf("%s: %w", from, err)
	}
	log.Infof("%d documents on %s", len(names), from)
	if opt.DryRun {
		have, err := dst.List("")
		if err != nil {
			return res, fmt.Errorf("%s: %w", to, err)
		}
		res.Written = names
		res.Removed = missing(have, names)
		res.Documents = len(names)
		log.Infof("dry run: %d documents would be copied to %s and %d removed there; nothing was changed", len(res.Written), to, len(res.Removed))
		return res, nil
	}

	log.Step("Copying the documents to " + to)
	res.Written, res.Removed, err = state.Sync(src, dst)
	if err != nil {
		return res, fmt.Errorf("copying to %s: %w", to, err)
	}
	if to == state.BackendFiles {
		// Written as root: the engine must be able to read them.
		if err := chownDocuments(p, sys, res.Written); err != nil {
			return res, err
		}
	}
	log.Infof("%d documents copied, %d removed at %s", len(res.Written), len(res.Removed), to)

	log.Step("Verifying the copy")
	diff, err := state.Differences(src, dst)
	if err != nil {
		return res, err
	}
	if len(diff) > 0 {
		return res, fmt.Errorf("the copy differs from the source, nothing was switched: %s", strings.Join(diff, "; "))
	}
	res.Documents = len(names)
	log.Infof("every document matches byte for byte")

	log.Step("Switching " + p.Host(p.EngineEnv()) + " to " + to)
	if err := SetStoreEnv(p, sys, to); err != nil {
		return res, err
	}
	if err := setStateStore(p, sys, to); err != nil {
		return res, err
	}
	log.Infof("%s=%s; the engine reads it at its next start", StoreEnv, to)
	return res, nil
}

// missing names what have holds and want does not, sorted.
func missing(have, want []string) []string {
	wanted := map[string]bool{}
	for _, n := range want {
		wanted[n] = true
	}
	var out []string
	for _, n := range have {
		if !wanted[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// chownDocuments gives the engine's user the documents (and the
// directories under the data directory they sit in) that root wrote
// into the files backend. The directories Vector opens keep Vector's
// group (dirGroup): the mirror once gave Vector's configuration
// directory the engine's group over vector/applied.json, and Vector,
// in no group but its own, could not reach its configuration at its
// next start (#262).
func chownDocuments(p Paths, sys *Sys, names []string) error {
	dirs := map[string]bool{}
	for _, n := range names {
		path := filepath.Join(p.EngineData(), filepath.FromSlash(n))
		if err := sys.OwnInside(p.EngineData(), path, 0, EngineUser, dirGroup(p, filepath.Dir(path))); err != nil {
			return err
		}
		for d := filepath.Dir(path); d != p.EngineData() && strings.HasPrefix(d, p.EngineData()); d = filepath.Dir(d) {
			dirs[d] = true
		}
	}
	for d := range dirs {
		if err := sys.OwnInside(p.EngineData(), d, 0, EngineUser, dirGroup(p, d)); err != nil {
			return err
		}
	}
	return nil
}

// dirGroup is the group a directory under the engine's data keeps, and
// the documents in it take, when the files backend is written as root:
// Vector's for the directories the installer gives Vector's group so it
// can open what is in them (its configuration, and the audit log it
// tails), the engine's everywhere else.
func dirGroup(p Paths, dir string) string {
	switch filepath.Clean(dir) {
	case filepath.Clean(p.VectorConfig()), filepath.Clean(p.AuditDir()):
		return VectorUser
	}
	return EngineUser
}

// SetStoreEnv writes LOGLINE_STORE=backend into engine.env, replacing
// the line when there is one and appending it otherwise; the rest of
// the file is left as it is.
func SetStoreEnv(p Paths, sys *Sys, backend string) error {
	data, err := os.ReadFile(p.EngineEnv())
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", p.Host(p.EngineEnv()), err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	found := false
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), StoreEnv+"=") {
			lines[i] = StoreEnv + "=" + backend
			found = true
		}
	}
	if !found {
		lines = append(lines, storeEnvComment(), StoreEnv+"="+backend)
	}
	st, err := os.Stat(p.EngineEnv())
	if err != nil {
		return err
	}
	return sys.WriteFile(p.EngineEnv(), []byte(strings.Join(lines, "\n")+"\n"), st.Mode().Perm(), "", EngineUser)
}

// storeEnvComment is the line above LOGLINE_STORE in engine.env.
func storeEnvComment() string {
	return "# Where the engine's state lives: files (this data directory) or clickhouse (shared by every engine on it). Change with `logline store migrate`, not by hand (docs/STORE.md)."
}

// setStateStore records the backend in install.json, so a re-run of
// the installer writes the same engine.env.
func setStateStore(p Paths, sys *Sys, backend string) error {
	if !exists(p.State()) {
		return nil
	}
	var st State
	if err := readJSON(p.State(), &st); err != nil {
		return fmt.Errorf("%s: %w", p.Host(p.State()), err)
	}
	st.Store = backend
	st.UpdatedAt = time.Now().UTC()
	data, err := marshalIndent(st)
	if err != nil {
		return err
	}
	return sys.WriteFile(p.State(), data, 0o600, "", "")
}

// mirrorState, before the files are archived, writes the documents of
// a ClickHouse-backed state into the data directory, so a backup holds
// the state whatever the backend and a restore onto files works. On the
// files backend there is nothing to do.
func mirrorState(ctx context.Context, p Paths, sys *Sys, client *ch.Client) error {
	if sys.Rehearsal {
		return nil
	}
	env, err := ReadEnv(p.EngineEnv())
	if errors.Is(err, os.ErrNotExist) {
		return nil // not an installed host
	}
	if err != nil {
		return err
	}
	if StoreBackend(env) != state.BackendClickHouse {
		return nil
	}
	src, err := openBackend(ctx, p, state.BackendClickHouse, client)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := state.OpenFiles(p.EngineData())
	if err != nil {
		return err
	}
	written, removed, err := state.Sync(src, dst)
	if err != nil {
		return err
	}
	if err := chownDocuments(p, sys, written); err != nil {
		return err
	}
	sys.Log.Infof("state: %d documents mirrored from ClickHouse into %s (%d stale files removed)", len(written), p.Host(p.EngineData()), len(removed))
	return nil
}

// pushState, after a restore put the files back, loads the documents
// of the data directory into ClickHouse when the restored engine.env
// names that backend, so the engine starts on what was restored.
func pushState(ctx context.Context, p Paths, sys *Sys, client *ch.Client) error {
	if sys.Rehearsal {
		return nil
	}
	env, err := ReadEnv(p.EngineEnv())
	if err != nil {
		return err
	}
	if StoreBackend(env) != state.BackendClickHouse {
		return nil
	}
	src, err := state.OpenFiles(p.EngineData())
	if err != nil {
		return err
	}
	dst, err := openBackend(ctx, p, state.BackendClickHouse, client)
	if err != nil {
		return err
	}
	defer dst.Close()
	written, removed, err := state.Sync(src, dst)
	if err != nil {
		return err
	}
	sys.Log.Infof("state: %d documents loaded into ClickHouse from the restored files (%d removed there)", len(written), len(removed))
	return nil
}

// stateStore is doctor's check of the state backend: which one, and
// that it answers, with how many documents it holds.
func (c *checker) stateStore(ctx context.Context, env map[string]string) {
	backend := StoreBackend(env)
	switch backend {
	case state.BackendFiles:
		st := state.OpenFilesReadOnly(c.p.EngineData())
		names, err := st.List("")
		if err != nil {
			c.r.Add("state store", health.Fail, "files: "+err.Error(), "check "+c.p.Host(c.p.EngineData()))
			return
		}
		c.r.Add("state store", health.OK, fmt.Sprintf("files: %d documents in %s (one engine)", len(names), c.p.Host(c.p.EngineData())), "")
	case state.BackendClickHouse:
		if c.client == nil {
			c.r.Add("state store", health.Fail, "clickhouse: ClickHouse is not reachable, so the engine serves its state from memory and cannot write it", "see the clickhouse check")
			return
		}
		qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		st, err := state.OpenClickHouse(qctx, c.client, state.MetaDatabase, 0)
		if err != nil {
			c.r.Add("state store", health.Fail, "clickhouse: the state table does not answer: "+err.Error(), "the engine serves from memory until it does; with the engine stopped, `logline store migrate files` moves the state back to this host")
			return
		}
		defer st.Close()
		names, err := st.List("")
		if err != nil {
			c.r.Add("state store", health.Fail, "clickhouse: "+err.Error(), "see the clickhouse check")
			return
		}
		c.r.Add("state store", health.OK, fmt.Sprintf("clickhouse: %d documents in %s.documents, shared with every engine on this ClickHouse", len(names), state.MetaDatabase), "")
	default:
		c.r.Add("state store", health.Fail, fmt.Sprintf("%s=%q is not a backend", StoreEnv, backend), "set it to files or clickhouse in "+c.p.Host(c.p.EngineEnv())+" and restart the engine")
	}
}
