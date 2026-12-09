// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Wimanaconda/logline/internal/backup"
)

// A restore puts /etc/logline back, ClickHouse's configuration with it,
// and ClickHouse's configuration can make it run programs: an executable
// user-defined function, a dictionary whose source is a program, a file
// of either loaded from elsewhere. Logline never writes any of these, so
// a backup that carries one was not made by Logline alone (D-SEC-7). The
// restore takes from the archive's ClickHouse directory only the files
// the installer writes, leaves anything else out, and refuses the backup
// when one of those files asks ClickHouse to run a program, unless root
// on the host restores it with --allow-executable-config.

// clickHouseKnown is what the installer writes under
// /etc/logline/clickhouse, as the archive names it (etc/clickhouse/...).
func clickHouseKnown(p Paths) map[string]bool {
	known := map[string]bool{}
	for _, path := range []string{
		p.ClickHouseEtc(), p.ClickHouseConfig(), p.ClickHouseUsers(),
		filepath.Dir(p.ClickHouseClusterConfig()), p.ClickHouseClusterConfig(), p.ClickHouseEgressConfig(), p.ClickHouseStorageConfig(),
		p.ClickHouseEgressCA(), p.ClickHouseTLS(), p.ClickHouseCert(), p.ClickHouseKey(), p.ClickHouseCA(),
	} {
		if rel, err := filepath.Rel(p.Etc(), path); err == nil {
			known["etc/"+filepath.ToSlash(rel)] = true
		}
	}
	return known
}

// clickHouseEntry says whether an archive entry is under the archive's
// ClickHouse configuration directory.
func clickHouseEntry(p Paths, name string) bool {
	rel, err := filepath.Rel(p.Etc(), p.ClickHouseEtc())
	if err != nil {
		return false
	}
	dir := "etc/" + filepath.ToSlash(rel)
	return name == dir || strings.HasPrefix(name, dir+"/")
}

// maxConfigRead bounds one configuration file read to check it.
const maxConfigRead = 16 << 20

// checkRestoredConfig looks at the ClickHouse configuration an archive
// would restore, on the open archive before anything changes: it returns
// the entries the restore leaves out (not the installer's), and an error
// when a file it would restore makes ClickHouse run a program, unless
// allowExec, which turns the refusal into a warning.
func checkRestoredConfig(af *os.File, m *backup.Manifest, p Paths, log *Log, allowExec bool) ([]string, error) {
	if !contains(m.Trees, "etc") {
		return nil, nil
	}
	known := clickHouseKnown(p)
	var drop []string
	for _, f := range m.Files {
		if clickHouseEntry(p, f.Path) && !known[f.Path] {
			drop = append(drop, f.Path)
		}
	}
	if _, err := af.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	files, err := backup.ReadFiles(af, func(name string) bool {
		return known[name] && strings.HasSuffix(name, ".xml")
	}, maxConfigRead)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var found []string
	for _, name := range names {
		for _, why := range executableConfig(files[name]) {
			found = append(found, name+": "+why)
		}
	}
	if len(found) > 0 {
		if !allowExec {
			return nil, fmt.Errorf("the backup's ClickHouse configuration would run programs, which Logline never sets up, so someone else changed it: %s; nothing was changed. If you made that configuration yourself, restore it as root on the host with --allow-executable-config", strings.Join(found, "; "))
		}
		log.Warnf("--allow-executable-config: restoring ClickHouse configuration that runs programs: %s", strings.Join(found, "; "))
	}
	if len(drop) > 0 {
		log.Infof("left out of the restore, as not the installer's ClickHouse configuration: %s", strings.Join(drop, ", "))
	}
	return drop, nil
}

// dropStaged removes the entries a restore leaves out from the staged
// etc tree (the archive names them etc/...): the staging directory is
// root's and new, so nothing in it is a link.
func dropStaged(staging string, entries []string) error {
	for _, e := range entries {
		rel, ok := strings.CutPrefix(e, "etc/")
		if !ok || rel == "" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(staging, filepath.FromSlash(rel))); err != nil {
			return err
		}
	}
	return nil
}

// executableConfig reads one ClickHouse configuration file and says what
// in it makes ClickHouse run a program or read configuration from
// elsewhere: an executable function or the file of them, a dictionary
// whose source is a program or the file of dictionaries, an include from
// another file or from Keeper. A file that does not read as XML is
// reported too: ClickHouse's reader and this one must not disagree on
// what it holds.
func executableConfig(data []byte) []string {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var (
		stack  []string
		out    []string
		inType bool
		seen   = map[string]bool{}
	)
	add := func(why string) {
		if !seen[why] {
			seen[why] = true
			out = append(out, why)
		}
	}
	has := func(name string) bool {
		for _, s := range stack {
			if s == name {
				return true
			}
		}
		return false
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			add("it does not read as XML (" + err.Error() + ")")
			return out
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			for _, a := range t.Attr {
				if a.Name.Local == "incl" || a.Name.Local == "from_zk" {
					add("<" + name + " " + a.Name.Local + "=...> takes its value from elsewhere")
				}
			}
			switch name {
			case "user_defined_executable_functions_config":
				add("<user_defined_executable_functions_config> loads executable functions")
			case "dictionaries_config":
				add("<dictionaries_config> loads dictionaries from other files")
			case "include_from":
				add("<include_from> takes values from another file")
			case "executable", "executable_pool":
				if has("source") {
					add("a <dictionary> whose <source> is <" + name + ">, a program")
				}
			}
			inType = name == "type" && len(stack) > 0 && stack[len(stack)-1] == "function"
			stack = append(stack, name)
		case xml.CharData:
			if inType {
				if v := strings.TrimSpace(string(t)); v == "executable" || v == "executable_pool" {
					add("a <function> of <type>" + v + "</type>, a program")
				}
			}
		case xml.EndElement:
			inType = false
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}
