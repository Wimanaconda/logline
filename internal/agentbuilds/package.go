// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentbuilds

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"strings"
	"time"
)

// PackageName is a download's file name: a tar.gz, or a zip for Windows.
func PackageName(b Build) string {
	base := fmt.Sprintf("logline-agent-%s-%s-%s", b.Version, b.OS, b.Arch)
	if b.OS == "windows" {
		return base + ".zip"
	}
	return base + ".tar.gz"
}

// WritePackage writes a download: a folder with the program, agent.json
// (which holds an enrollment key, so it is the owner's alone), an install
// script and a README. program is read to its end and must check
// (Set.Open); a failure there leaves w incomplete, and the caller says so.
func WritePackage(w io.Writer, b Build, program io.Reader, agentJSON []byte, engine string) error {
	dir := strings.TrimSuffix(strings.TrimSuffix(PackageName(b), ".zip"), ".tar.gz") + "/"
	now := time.Now()
	files := []pkgFile{
		{name: FileName(b.OS), mode: 0o755, r: program, size: b.RawSize},
		{name: "agent.json", mode: 0o600, data: agentJSON},
		{name: "README.txt", mode: 0o644, data: []byte(readme(b, engine))},
	}
	if b.OS == "windows" {
		files = append(files, pkgFile{name: "install.cmd", mode: 0o755, data: []byte(crlf(installCmd))})
		files[2].data = []byte(crlf(string(files[2].data)))
		return writeZip(w, dir, files, now)
	}
	files = append(files, pkgFile{name: "install.sh", mode: 0o755, data: []byte(installSh)})
	return writeTarGz(w, dir, files, now)
}

type pkgFile struct {
	name string
	mode int64
	data []byte
	r    io.Reader
	size int64
}

func (f pkgFile) reader() (io.Reader, int64) {
	if f.r != nil {
		return f.r, f.size
	}
	return strings.NewReader(string(f.data)), int64(len(f.data))
}

func writeTarGz(w io.Writer, dir string, files []pkgFile, now time.Time) error {
	zw := gzip.NewWriter(w)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: dir, Mode: 0o755, ModTime: now}); err != nil {
		return err
	}
	for _, f := range files {
		r, size := f.reader()
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: dir + f.name, Mode: f.mode, Size: size, ModTime: now}); err != nil {
			return err
		}
		if n, err := io.Copy(tw, r); err != nil {
			return err
		} else if n != size {
			return fmt.Errorf("%s: %d bytes of %d", f.name, n, size)
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

func writeZip(w io.Writer, dir string, files []pkgFile, now time.Time) error {
	zw := zip.NewWriter(w)
	for _, f := range files {
		r, size := f.reader()
		h := &zip.FileHeader{Name: dir + f.name, Method: zip.Deflate, Modified: now}
		h.SetMode(0o644)
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		if n, err := io.Copy(fw, r); err != nil {
			return err
		} else if n != size {
			return fmt.Errorf("%s: %d bytes of %d", f.name, n, size)
		}
	}
	return zw.Close()
}

func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

const installSh = `#!/bin/sh
# Installs the Logline collection agent from this folder as a service
# (systemd, OpenRC or launchd), enrolls it with the engine in agent.json,
# and starts it. Run as root: sudo ./install.sh
#
# Through a proxy: sudo ./install.sh --proxy http://proxy:8080 (sudo
# drops the proxy variables of your shell, so the agent needs it said),
# or --proxy system for the system's proxy, --proxy none to go direct.
# It goes into agent.json; "logline-agent proxy set" changes it later.
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" != 0 ]; then
	echo "install.sh: run it as root: sudo ./install.sh" >&2
	exit 1
fi
exec ./logline-agent install --config ./agent.json "$@"
`

const installCmd = `@echo off
rem Installs the Logline collection agent from this folder as the
rem LoglineAgent service, enrolls it with the engine in agent.json, and
rem starts it. Run from an elevated prompt (Run as administrator).
rem Through a proxy: install.cmd --proxy http://proxy:8080, or
rem --proxy system for the machine's WinHTTP proxy.
net session >nul 2>&1
if errorlevel 1 (
	echo install.cmd: run it from an elevated prompt: right-click, Run as administrator.
	exit /b 1
)
"%~dp0logline-agent.exe" install --config "%~dp0agent.json" %*
exit /b %errorlevel%
`

func readme(b Build, engine string) string {
	var how, where, remove string
	switch b.OS {
	case "windows":
		how = "From an elevated prompt (Run as administrator), in this folder:\n\n    install.cmd\n\n" +
			"Windows may ask before running a program downloaded from the web;\nthe program is the one this engine carries for Windows."
		where = "The service is LoglineAgent, running as NT SERVICE\\LoglineAgent; its\nfiles are in %ProgramData%\\Logline Agent."
		remove = "    \"%ProgramData%\\Logline Agent\\bin\\logline-agent.exe\" uninstall"
	case "darwin":
		how = "As root, in this folder:\n\n    sudo ./install.sh"
		where = "The service is the launchd daemon cloud.logline.agent; its files are in\n/Library/Application Support/Logline Agent."
		remove = "    sudo \"/Library/Application Support/Logline Agent/bin/logline-agent\" uninstall"
	default:
		how = "As root, in this folder:\n\n    sudo ./install.sh"
		where = "The service is logline-agent (systemd or OpenRC), running as the\nlogline-agent account; the program is in /opt/logline-agent, its file in\n/etc/logline-agent and its state in /var/lib/logline-agent."
		remove = "    sudo /opt/logline-agent/current/logline-agent uninstall"
	}
	return fmt.Sprintf(`Logline collection agent %s for %s on %s

This folder installs the agent on this host. It enrolls with the engine
at %s, which then tells it what to read: the groups on the
engine's Agents page.

agent.json holds an enrollment key. Keep the folder to people who may
add hosts to the engine, and delete it once the agents are installed;
the key can be revoked on the Agents page.

Install

%s

The installer waits for the agent to enroll and says what happened.

Through a proxy, add --proxy http://proxy:8080 (or --proxy system for
the system's proxy) to the install line; it goes into agent.json.

%s

Status: logline-agent status. Remove:

%s

(add --purge to remove its state and agent.json too).
`, b.Version, b.OS, b.Arch, engine, how, where, remove)
}
