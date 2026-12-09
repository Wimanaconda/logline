// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/backup"
)

// Every logline command reads engine.env into its own environment, so
// the CLI sees the installed engine's settings (loadInstalledEnv), and
// root runs logline too: the helper, the nightly backup, the steps of an
// operations job. Their children inherit that environment, so a line of
// engine.env that changes how a program is loaded or found (LD_PRELOAD,
// PATH, GCONV_PATH) would become code root runs. engine.env is root's
// and only the installer writes it, but a restore puts back the one an
// archive carries (#417, D417-15).

// ProcessEnvName says whether a variable of engine.env is taken into a
// command's own environment: Logline's own (LOGLINE_*), the outbound
// proxy's, the CA bundle Go's TLS reads, the time zone and Go's memory
// and thread knobs. Anything else stays in the file, for the engine's
// unit, which systemd starts as the engine's own account.
func ProcessEnvName(name string) bool {
	if strings.HasPrefix(name, "LOGLINE_") {
		return true
	}
	switch name {
	case "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "TZ", "GOMEMLIMIT", "GOGC", "GOMAXPROCS":
		return true
	}
	return false
}

// checkRestoredEnv reads the engine.env an archive would restore, on
// the open archive before anything changes, and refuses it when a line
// would change what root starts: a variable a command does not take
// from the file (ProcessEnvName), which only someone other than the
// installer writes, or LOGLINE_VECTOR_BINARY naming another program
// than this install's Vector (root runs it to read its version). With
// allowExec, which only root on the host can give, the refusal is a
// warning, as it is for ClickHouse configuration that runs programs.
func checkRestoredEnv(af *os.File, m *backup.Manifest, p Paths, log *Log, allowExec bool) error {
	if !contains(m.Trees, "etc") {
		return nil
	}
	rel, err := filepath.Rel(p.Etc(), p.EngineEnv())
	if err != nil {
		return err
	}
	entry := "etc/" + filepath.ToSlash(rel)
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return err
	}
	files, err := backup.ReadFiles(af, func(name string) bool { return name == entry }, maxConfigRead)
	if err != nil {
		return err
	}
	data, ok := files[entry]
	if !ok {
		return nil
	}
	found := restoredEnvProblems(string(data), p.Host(p.VectorBinary()))
	if len(found) == 0 {
		return nil
	}
	if !allowExec {
		return fmt.Errorf("the backup's engine.env sets what Logline never writes there, so someone else changed it: %s; nothing was changed. If you made those lines yourself, restore it as root on the host with --allow-executable-config", strings.Join(found, "; "))
	}
	log.Warnf("--allow-executable-config: restoring an engine.env that sets %s", strings.Join(found, "; "))
	return nil
}

// restoredEnvProblems lists the lines of an engine.env that a restore
// refuses (checkRestoredEnv); vector is this install's Vector program.
func restoredEnvProblems(env, vector string) []string {
	var found []string
	for _, line := range strings.Split(env, "\n") {
		name, set := envLineName(line)
		if name == "" || !set {
			continue
		}
		if !ProcessEnvName(name) {
			found = append(found, name)
			continue
		}
		if name == "LOGLINE_VECTOR_BINARY" {
			_, v, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export ")), "=")
			if v = strings.Trim(strings.TrimSpace(v), `"'`); v != vector {
				found = append(found, fmt.Sprintf("LOGLINE_VECTOR_BINARY=%s (this install's Vector is %s)", v, vector))
			}
		}
	}
	sort.Strings(found)
	return found
}
