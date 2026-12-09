// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

// Package install turns one host into a Logline server: system users,
// pinned and checksum-verified ClickHouse and Vector binaries, hardened
// systemd units, a local CA, the schema and the first admin. Every step is
// logged and idempotent, so a failed install is fixed by reading the
// message, correcting the host and running `logline install` again.
package install

import (
	"path/filepath"

	"github.com/Wimanaconda/logline/internal/auth"
	"github.com/Wimanaconda/logline/internal/secrets"
)

// Pinned component versions. `upgrade` moves them together.
const (
	ClickHouseVersion = "26.8.34.13"
	VectorVersion     = "0.61.0"
)

// Artifact is one downloadable release file and how to verify it.
type Artifact struct {
	Name   string // file name
	URL    string
	SHA256 string // hex, or ""
	SHA512 string // hex, or ""
	Member string // path suffix of the binary inside the tarball
	Dest   string // installed file name
}

// Artifacts lists the files to fetch for an architecture ("amd64" or
// "arm64"). Checksums are the projects' published sums.
func Artifacts(arch string) (clickhouse, vector Artifact, ok bool) {
	var vectorArch string
	switch arch {
	case "amd64":
		vectorArch = "x86_64"
		clickhouse.SHA512 = "e5c753b258679daa882747aaec10b351a85bcad1412af7957d4a4616dcf5b45663da219bd37fe0697fde2ae76dbed2ba5b414ce9a5c8044c6d1fa0142e03e4cc"
		vector.SHA256 = "e1609b8a55ef1c1fc4fd88633e2bc6366e9a4022f6f1ae846cadd27af5237621"
	case "arm64":
		vectorArch = "aarch64"
		clickhouse.SHA512 = "0c44b5da1aa6f4ab2fc634ce34c91198db7d975696cbb072b543a7a5b81253140404f2adaeaaff3746c05ffa23e45d67d6ed3b8790a4a4bf4ff567cbf56c8447"
		vector.SHA256 = "12d7e91db2e447003558c955c4f510b17ed1d77340757f3e591e5222e464675c"
	default:
		return clickhouse, vector, false
	}
	clickhouse.Name = "clickhouse-common-static-" + ClickHouseVersion + "-" + arch + ".tgz"
	clickhouse.URL = "https://github.com/ClickHouse/ClickHouse/releases/download/v" + ClickHouseVersion + "-lts/" + clickhouse.Name
	clickhouse.Member = "/usr/bin/clickhouse"
	clickhouse.Dest = "clickhouse"
	vector.Name = "vector-" + VectorVersion + "-" + vectorArch + "-unknown-linux-musl.tar.gz"
	vector.URL = "https://github.com/vectordotdev/vector/releases/download/v" + VectorVersion + "/" + vector.Name
	vector.Member = "/bin/vector"
	vector.Dest = "vector"
	return clickhouse, vector, true
}

// Service and user names. The units share a prefix so
// `systemctl status 'logline*'` shows the whole platform.
const (
	EngineUnit     = "logline.service"
	VectorUnit     = "logline-vector.service"
	ClickHouseUnit = "logline-clickhouse.service"
	HelperUnit     = "logline-helper.service"
	BackupUnit     = "logline-backup.service" // oneshot, run by the timer
	BackupTimer    = "logline-backup.timer"

	EngineUser     = "logline"
	VectorUser     = "logline-vector"
	ClickHouseUser = "logline-clickhouse"

	// ClickHouseDBUser is the database account the engine and Vector use
	// for everything but searches.
	ClickHouseDBUser = "logline"
	// ClickHouseSearchUser runs searches, under the ClickHouseSearchProfile
	// settings profile that bounds them; it may only read ClickHouseDatabase.
	ClickHouseSearchUser    = "logline_search"
	ClickHouseSearchProfile = "logline_search"
	ClickHouseDatabase      = "logline"

	ClickHouseHTTPPort = 8123
	ClickHouseTCPPort  = 9000
	VectorAPIPort      = 8686

	// ClickHouseBackupDisk is the disk declared in config.xml that
	// `BACKUP TABLE ... TO Disk(...)` writes to.
	ClickHouseBackupDisk = "backups"
)

// Units in start order.
var Units = []string{ClickHouseUnit, HelperUnit, VectorUnit, EngineUnit}

// Paths is the on-host layout, all under Root: "/" on a real install, a
// scratch directory for a rehearsal.
type Paths struct {
	Root string
}

func (p Paths) j(parts ...string) string {
	return filepath.Join(append([]string{p.Root}, parts...)...)
}

func (p Paths) Bin() string              { return p.j("usr", "local", "bin") }
func (p Paths) Engine() string           { return filepath.Join(p.Bin(), "logline") }
func (p Paths) OptBin() string           { return p.j("opt", "logline", "bin") }
func (p Paths) ClickHouseBinary() string { return filepath.Join(p.OptBin(), "clickhouse") }
func (p Paths) VectorBinary() string     { return filepath.Join(p.OptBin(), "vector") }
func (p Paths) Versions() string         { return filepath.Join(p.OptBin(), "versions.json") }

func (p Paths) Etc() string              { return p.j("etc", "logline") }
func (p Paths) EngineEnv() string        { return filepath.Join(p.Etc(), "engine.env") }
func (p Paths) EngineLocalEnv() string   { return filepath.Join(p.Etc(), "engine.local.env") }
func (p Paths) State() string            { return filepath.Join(p.Etc(), "install.json") }
func (p Paths) MasterKey() string        { return filepath.Join(p.Etc(), secrets.FileName) }
func (p Paths) License() string          { return filepath.Join(p.Etc(), "logline.license") }
func (p Paths) ClickHouseEtc() string    { return filepath.Join(p.Etc(), "clickhouse") }
func (p Paths) ClickHouseConfig() string { return filepath.Join(p.ClickHouseEtc(), "config.xml") }
func (p Paths) ClickHouseUsers() string  { return filepath.Join(p.ClickHouseEtc(), "users.xml") }
func (p Paths) TLS() string              { return filepath.Join(p.Etc(), "tls") }
func (p Paths) CACert() string           { return filepath.Join(p.TLS(), "ca.crt") }
func (p Paths) CAKey() string            { return filepath.Join(p.TLS(), "ca.key") }
func (p Paths) ServerCert() string       { return filepath.Join(p.TLS(), "server.crt") }
func (p Paths) ServerKey() string        { return filepath.Join(p.TLS(), "server.key") }

func (p Paths) Data() string           { return p.j("var", "lib", "logline") }
func (p Paths) EngineData() string     { return filepath.Join(p.Data(), "engine") }
func (p Paths) VectorConfig() string   { return filepath.Join(p.EngineData(), "vector") }
func (p Paths) ACME() string           { return filepath.Join(p.EngineData(), "acme") }
func (p Paths) AuditFile() string      { return auth.AuditPath(p.EngineData()) }
func (p Paths) AuditDir() string       { return filepath.Dir(p.AuditFile()) }
func (p Paths) VectorData() string     { return filepath.Join(p.Data(), "vector") }
func (p Paths) ClickHouseData() string { return filepath.Join(p.Data(), "clickhouse") }
func (p Paths) Backups() string        { return filepath.Join(p.Data(), "backups") }
func (p Paths) BackupLock() string     { return filepath.Join(p.Backups(), ".lock") }
func (p Paths) BackupStatus() string   { return filepath.Join(p.Data(), "backup-status.json") }

// ClickHouseBackups is the ClickHouse backups disk. It is separate from
// Backups because ClickHouse, running as its own user, writes there, while
// Backups is root-only.
func (p Paths) ClickHouseBackups() string { return filepath.Join(p.Data(), "clickhouse-backups") }
func (p Paths) Cache() string             { return p.j("var", "cache", "logline") }

func (p Paths) Logs() string           { return p.j("var", "log", "logline") }
func (p Paths) InstallLog() string     { return filepath.Join(p.Logs(), "install.log") }
func (p Paths) ClickHouseLogs() string { return filepath.Join(p.Logs(), "clickhouse") }

func (p Paths) Run() string          { return p.j("run", "logline") }
func (p Paths) HelperSocket() string { return filepath.Join(p.Run(), "helper.sock") }

func (p Paths) Units() string           { return p.j("etc", "systemd", "system") }
func (p Paths) Unit(name string) string { return filepath.Join(p.Units(), name) }

// Host returns a path as the host sees it, with forward slashes, for
// config and unit files. A rehearsal keeps its root so what is written is
// at least consistent with where it was written.
func (p Paths) Host(path string) string {
	return filepath.ToSlash(path)
}

// Installed reports whether this root carries an install.
func (p Paths) Installed() bool {
	return exists(p.State())
}
