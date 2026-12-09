// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/limits"
	"github.com/Wimanaconda/logline/internal/state"
)

// Every install, upgrade, tune and restore writes engine.env again from
// the installer's choices. Lines an operator added (LOGLINE_UPDATE_CHECK,
// LOGLINE_RELEASE_SERVER, LOGLINE_ACME_DIRECTORY and the like) used to
// go with the old file; the rewrite now carries them over (#366,
// docs/decisions/ENGINE-ENV.md).

// keptEnvHeader opens the part of engine.env that holds the operator's
// own lines; the rewrite writes it above them.
const keptEnvHeader = "# Settings of your own: every install, upgrade and tune keeps the lines below."

// retiredEnvNames are variables the installer wrote before and no
// longer does, which the release before still reads: LOGLINE_LICENSE
// (Logline needs no license since 1.9.0, but 1.8 finds its license file
// by it after a rollback). A rewrite keeps an existing line, under
// retiredEnvComment and not among the operator's own; the doctor
// neither reports it as drift nor lists it as the operator's.
var retiredEnvNames = map[string]bool{"LOGLINE_LICENSE": true}

// retiredEnvComment opens the retired lines a rewrite keeps.
const retiredEnvComment = "# Read only by Logline 1.8 and older, after a rollback; this version ignores it."

// retiredEnvComments are the installer's comments that went with a
// retired line in an earlier release: a rewrite drops them.
var retiredEnvComments = map[string]bool{
	"# The license file (docs/LICENSING.md); `logline license install <file>` writes it.": true,
}

// acmeEnvNames are the ACME variables the installer writes when ACME is
// on; they stay the installer's when it is off, so a rewrite drops them.
var acmeEnvNames = []string{"LOGLINE_ACME_DOMAINS", "LOGLINE_ACME_EMAIL", "LOGLINE_ACME_DIR", "LOGLINE_ACME_HTTP"}

// secretEnvNames are the installer's variables that change on every
// rewrite (the passwords are encrypted anew), so the doctor does not
// compare them.
var secretEnvNames = map[string]bool{"LOGLINE_CH_DSN": true, "LOGLINE_CH_PASSWORD": true, "LOGLINE_CH_SEARCH_PASSWORD": true}

// installerEnvNames are the variables the installer owns in engine.env:
// every one the rendered file sets, every search limit and the ACME
// ones. A rewrite replaces their lines; an operator changes them through
// the installer (a search limit through engine.local.env and a tune).
func installerEnvNames(rendered string) map[string]bool {
	owned := map[string]bool{}
	for _, line := range strings.Split(rendered, "\n") {
		if name, set := envLineName(line); set {
			owned[name] = true
		}
	}
	for _, kv := range limits.Defaults().Env() {
		owned[kv[0]] = true
	}
	for _, n := range acmeEnvNames {
		owned[n] = true
	}
	return owned
}

// envLineName is the variable a line of an environment file names and
// whether the line sets it: NAME=value sets it; #NAME=value names it but
// is turned off. Any other line names none.
func envLineName(line string) (name string, set bool) {
	s := strings.TrimSpace(line)
	set = !strings.HasPrefix(s, "#")
	s = strings.TrimSpace(strings.TrimLeft(s, "#"))
	s = strings.TrimPrefix(s, "export ")
	name, _, ok := strings.Cut(s, "=")
	name = strings.TrimSpace(name)
	if !ok || !validEnvName(name) {
		return "", false
	}
	return name, set
}

func validEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// keepOperatorEnv is engine.env as the installer renders it with the
// operator's own lines from the file it replaces (old) after it: each
// line that names a variable the installer does not own, set or
// commented out, with the comment lines right above it. The installer's
// own lines and comments are not carried over: the rendered file has
// them as this version writes them. kept lists the variables the
// operator's lines set, in their order.
func keepOperatorEnv(old, rendered string) (merged string, kept []string) {
	owned := installerEnvNames(rendered)
	ours := map[string]bool{keptEnvHeader: true, retiredEnvComment: true}
	for c := range retiredEnvComments {
		ours[c] = true
	}
	for _, line := range strings.Split(rendered, "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") {
			ours[t] = true
		}
	}
	var lines, comments, retired []string
	retiredAt := map[string]int{}
	for _, line := range strings.Split(old, "\n") {
		t := strings.TrimSpace(line)
		name, set := envLineName(t)
		switch {
		case name != "" && retiredEnvNames[name] && !owned[name]:
			// The last line that sets it wins, as systemd reads it; a
			// commented-out one is dropped.
			if set {
				if i, ok := retiredAt[name]; ok {
					retired[i] = t
				} else {
					retiredAt[name] = len(retired)
					retired = append(retired, t)
				}
			}
			comments = nil
		case name != "":
			if !owned[name] {
				lines = append(lines, comments...)
				lines = append(lines, t)
				if set {
					kept = append(kept, name)
				}
			}
			comments = nil
		case strings.HasPrefix(t, "#") && !ours[t]:
			comments = append(comments, t)
		default:
			// A blank line, the installer's comment or a line that sets
			// nothing ends the comments that belong to the next setting.
			comments = nil
		}
	}
	if len(retired) > 0 {
		if !strings.HasSuffix(rendered, "\n") {
			rendered += "\n"
		}
		rendered += retiredEnvComment + "\n" + strings.Join(retired, "\n") + "\n"
	}
	if len(lines) == 0 {
		return rendered, nil
	}
	if !strings.HasSuffix(rendered, "\n") {
		rendered += "\n"
	}
	return rendered + keptEnvHeader + "\n" + strings.Join(lines, "\n") + "\n", kept
}

// mergeEngineEnv carries the operator's lines of the engine.env at path
// over into rendered; a missing file has none.
func mergeEngineEnv(path, rendered string) (string, []string, error) {
	old, err := os.ReadFile(path) // #nosec G304 -- engine.env, the install's own file
	if errors.Is(err, os.ErrNotExist) {
		return rendered, nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	merged, kept := keepOperatorEnv(string(old), rendered)
	return merged, kept, nil
}

// rawEnv reads an environment file as it stands, nothing decrypted: the
// value each set variable has (the last line wins, as systemd reads it)
// and the variables in the order they first appear.
func rawEnv(text string) (map[string]string, []string) {
	env := map[string]string{}
	var order []string
	for _, line := range strings.Split(text, "\n") {
		name, set := envLineName(line)
		if name == "" || !set {
			continue
		}
		_, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		if _, seen := env[name]; !seen {
			order = append(order, name)
		}
		env[name] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return env, order
}

// expectedEngineEnv is engine.env as the next rewrite would write it for
// the install recorded in st, the passwords left out: the doctor compares
// the installer's lines with it.
func expectedEngineEnv(p Paths, st State) (string, error) {
	over, err := readLocalLimits(p)
	if err != nil {
		return "", err
	}
	store := st.Store
	if store == "" {
		store = state.BackendFiles
	}
	env := EngineEnvFile(p, "", st.Addr, st.Profile, "", "", over.WithDefaults(st.Profile.Search), store)
	if st.ACMEEmail != "" {
		env += ACMEEnv(p, acmeNames(st.Names), st.ACMEEmail)
	}
	return env, nil
}

// engineEnvDrift compares the installer's variables in engine.env (text)
// with what the next rewrite writes (expected): each one the file sets
// to another value, or sets when the rewrite would not, is replaced by
// that rewrite. kept are the operator's own variables, which it keeps.
func engineEnvDrift(text, expected string) (drift, kept []string) {
	have, order := rawEnv(text)
	want, _ := rawEnv(expected)
	owned := installerEnvNames(expected)
	for _, name := range order {
		if retiredEnvNames[name] && !owned[name] {
			continue
		}
		if !owned[name] {
			kept = append(kept, name)
			continue
		}
		if secretEnvNames[name] {
			continue
		}
		w, ok := want[name]
		switch {
		case !ok:
			drift = append(drift, fmt.Sprintf("%s=%s (the installer does not write it on this host)", name, have[name]))
		case w != have[name]:
			drift = append(drift, fmt.Sprintf("%s=%s (the installer writes %s)", name, have[name], w))
		}
	}
	return drift, kept
}

// engineEnv is the doctor's check of engine.env (#366): a line the next
// install, upgrade or tune would replace is a warning, since whatever it
// changes is lost then; the operator's own lines are kept and listed.
func (c *checker) engineEnv() {
	data, err := os.ReadFile(c.p.EngineEnv())
	if err != nil {
		return // the config check has said so
	}
	var st State
	if err := readJSON(c.p.State(), &st); err != nil {
		return // the install check has said so
	}
	expected, err := expectedEngineEnv(c.p, st)
	if err != nil {
		c.r.Add("engine.env", health.Warn, err.Error(), "fix "+c.p.Host(c.p.EngineLocalEnv())+", then sudo logline tune")
		return
	}
	drift, kept := engineEnvDrift(string(data), expected)
	own := "no settings of your own"
	if len(kept) > 0 {
		sort.Strings(kept)
		own = fmt.Sprintf("%d setting(s) of your own, kept by every rewrite: %s", len(kept), strings.Join(kept, ", "))
	}
	if len(drift) > 0 {
		c.r.Add("engine.env", health.Warn, fmt.Sprintf("the next install, upgrade or tune replaces %s; %s", strings.Join(drift, ", "), own),
			"a search limit goes in "+c.p.Host(c.p.EngineLocalEnv())+" (then sudo logline tune), the address in sudo logline install --addr; docs/INSTALL.md, \"Settings of your own\"")
		return
	}
	c.r.Add("engine.env", health.OK, "the installer's lines are as it writes them; "+own, "")
}
