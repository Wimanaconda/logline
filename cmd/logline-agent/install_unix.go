// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/agentd"
)

// Where an installed agent lives on Linux (D118-9, D118-10): the builds
// under /opt (current is a link to the one that runs, so an upgrade
// switches it), the file under /etc, the state under /var/lib.
const (
	linuxHome    = "/opt/logline-agent"
	linuxEtc     = "/etc/logline-agent"
	linuxState   = "/var/lib/logline-agent"
	linuxUser    = "logline-agent"
	systemdUnit  = "/etc/systemd/system/logline-agent.service"
	openrcScript = "/etc/init.d/logline-agent"
	darwinHome   = "/Library/Application Support/Logline Agent"
	darwinPlist  = "/Library/LaunchDaemons/cloud.logline.agent.plist"
)

func installCommand(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	config := fs.String("config", "agent.json", "the agent.json the download carries")
	proxy := fs.String("proxy", "", "how the agent reaches the engine, written into agent.json: a proxy's URL (http://proxy:8080), system, none or environment")
	trust := fs.Bool("trust-unsigned-builds", false, "take upgrades the release key did not sign (builds an operator makes with mkagents and no key), by the engine's SHA-256 alone; written into agent.json")
	runAsUser := fs.Bool("run-as-user", false, "macOS: run the agent as the _logline user rather than root (not yet checked on a real Mac; files only root reads need Full Disk Access for the program, docs/AGENT.md)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("install needs root: sudo ./logline-agent install --config agent.json")
	}
	if *runAsUser && runtime.GOOS != "darwin" {
		return errors.New("--run-as-user is for macOS: on Linux the agent runs as the logline-agent user already")
	}
	px, err := proxyFlag(*proxy)
	if err != nil {
		return err
	}
	l, err := agentd.LoadLocal(*config)
	if err != nil {
		return err
	}
	if px != nil {
		l.Proxy = px
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	opt := installOpts{px: px, trust: *trust, runAsUser: *runAsUser}
	if runtime.GOOS == "darwin" {
		return installDarwin(self, *config, l, opt)
	}
	return installLinux(self, *config, l, opt)
}

// installOpts are the install's flags that change what it writes.
type installOpts struct {
	px        *agent.Proxy // --proxy, nil when not given
	trust     bool         // --trust-unsigned-builds
	runAsUser bool         // --run-as-user (macOS)
}

// proxyFlag reads install's --proxy; nil when it is not given.
func proxyFlag(s string) (*agent.Proxy, error) {
	if s == "" {
		return nil, nil
	}
	return agentd.ParseProxyArg(s)
}

// installConfig puts the download's agent.json at dst, with the proxy
// setting of --proxy when there is one and --trust-unsigned-builds.
func installConfig(config, dst string, mode os.FileMode, opt installOpts) error {
	if opt.px != nil || opt.trust {
		return agentd.CopyLocalForInstall(config, dst, opt.px, opt.trust, mode)
	}
	return copyFile(config, dst, mode)
}

func isAdmin() bool { return os.Geteuid() == 0 }

// restartAgentService restarts the installed service, so it reads
// agent.json again.
func restartAgentService() error {
	switch {
	case fileExists(systemdUnit):
		return run1("systemctl", "restart", "logline-agent.service")
	case fileExists(openrcScript):
		return run1("rc-service", "logline-agent", "restart")
	case fileExists(darwinPlist):
		return run1("launchctl", "kickstart", "-k", "system/cloud.logline.agent")
	}
	return errNoService
}

func run1(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- the installer's own commands (systemctl, useradd, dscl, launchctl) with the arguments it builds, without a shell
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// copyFile copies src to dst through a new file beside it, inside an
// os.Root of dst's directory.
func copyFile(src, dst string, mode os.FileMode) error {
	r, err := os.OpenRoot(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer r.Close()
	return copyFileIn(r, src, filepath.Base(dst), mode)
}

// copyFileIn copies src to name inside r, as root: the agent's account
// owns the folders the program goes into (it swaps its own builds
// there), so a link it left in place of the temporary file or of a
// folder on the way is refused, never followed. The temporary file is
// removed and made new (a link is removed, not followed), and the copy
// replaces name by a rename, which replaces a link rather than writing
// where it leads.
func copyFileIn(r *os.Root, src, name string, mode os.FileMode) error {
	in, err := os.Open(src) // #nosec G304 -- the installer copies its own program and the agent.json the administrator names
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := name + ".new"
	if err := r.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("a leftover %s: %w", tmp, err)
	}
	out, err := r.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return r.Rename(tmp, name)
}

// chownTree gives dir and everything in it to uid and gid inside an
// os.Root of dir, changing a link itself (Lchown) and never walking
// through one: the account that owned the tree until now may have left
// links in it, and root must not hand their targets to anyone.
func chownTree(dir string, uid, gid int) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return fs.WalkDir(r.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return r.Lchown(name, uid, gid)
	})
}

// placeBuild puts this program at home/versions/ver/logline-agent and
// points home/current at it, inside an os.Root of home: the agent's
// account owns home and versions (an upgrade writes there), so a link it
// put in place of versions or of the version's folder is refused rather
// than followed. The agent then owns home, versions and the version's
// folder again.
func placeBuild(home, self, ver string, uid, gid int) error {
	if err := os.MkdirAll(home, 0o755); err != nil {
		return err
	}
	r, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer r.Close()
	vrel := filepath.Join("versions", ver)
	if err := r.MkdirAll(vrel, 0o755); err != nil {
		return err
	}
	if err := copyFileIn(r, self, filepath.Join(vrel, "logline-agent"), 0o755); err != nil {
		return err
	}
	if err := r.Remove("current.new"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := r.Symlink(filepath.Join("versions", ver), "current.new"); err != nil {
		return err
	}
	if err := r.Rename("current.new", "current"); err != nil {
		return err
	}
	// The agent may write its builds (for upgrades); nothing else. A home
	// or versions folder that was there already gets its mode again
	// (F-417-16): MkdirAll sets one only on what it makes.
	for _, d := range []string{".", "versions"} {
		if st, err := r.Lstat(d); err != nil {
			return err
		} else if !st.IsDir() {
			return fmt.Errorf("%s in %s is not a folder (a link there is not followed)", d, home)
		}
		if err := r.Chmod(d, 0o755); err != nil {
			return err
		}
		if err := r.Lchown(d, uid, gid); err != nil {
			return err
		}
	}
	r.Lchown(vrel, uid, gid) // best effort: an upgrade writes beside it, not into it
	return nil
}

func groupExists(name string) bool { _, err := user.LookupGroup(name); return err == nil }

func installLinux(self, config string, l *agentd.Local, opt installOpts) error {
	systemd := isDir("/run/systemd/system")
	openrc := fileExists("/sbin/openrc-run")
	if !systemd && !openrc {
		return errors.New("neither systemd nor OpenRC runs here: run `logline-agent run --config FILE` under the host's own supervisor")
	}
	// The account: a system user with no shell and no home of its own.
	if _, err := user.Lookup(linuxUser); err != nil {
		switch {
		case fileExists("/usr/sbin/useradd") || fileExists("/sbin/useradd"):
			if err := run1("useradd", "--system", "--no-create-home", "--home-dir", linuxState, "--shell", "/usr/sbin/nologin", "--user-group", linuxUser); err != nil {
				return err
			}
		case fileExists("/usr/sbin/adduser") || fileExists("/sbin/adduser") || fileExists("/bin/adduser"):
			// BusyBox (Alpine).
			if err := run1("addgroup", "-S", linuxUser); err != nil {
				return err
			}
			if err := run1("adduser", "-S", "-D", "-H", "-h", linuxState, "-s", "/sbin/nologin", "-G", linuxUser, linuxUser); err != nil {
				return err
			}
		default:
			return errors.New("no useradd or adduser to make the logline-agent user")
		}
	}
	u, err := user.Lookup(linuxUser)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid) // cannot fail: a Unix id
	gid, _ := strconv.Atoi(u.Gid) // cannot fail: likewise
	// The journal's readers, and the group that owns /var/log on Debian.
	var groups []string
	for _, g := range []string{"systemd-journal", "adm"} {
		if groupExists(g) {
			groups = append(groups, g)
		}
	}
	if !systemd && len(groups) > 0 {
		for _, g := range groups {
			if fileExists("/usr/sbin/usermod") {
				run1("usermod", "-aG", g, linuxUser) // best effort: OpenRC hosts read the groups from here
			} else {
				run1("addgroup", linuxUser, g) // best effort: likewise, on BusyBox
			}
		}
	}
	// The build, and its state for the agent to write; its file it only
	// reads.
	ver := version
	if err := placeBuild(linuxHome, self, ver, uid, gid); err != nil {
		return err
	}
	if err := os.MkdirAll(linuxState, 0o750); err != nil {
		return err
	}
	// Folders made before keep their mode otherwise (F-417-16).
	if err := resetFolders(linuxState, []folderMode{{".", 0o750, false}}); err != nil {
		return err
	}
	if err := os.Lchown(linuxState, uid, gid); err != nil {
		return err
	}
	if err := os.MkdirAll(linuxEtc, 0o755); err != nil {
		return err
	}
	if err := resetFolders(linuxEtc, []folderMode{{".", 0o755, false}}); err != nil {
		return err
	}
	if err := os.Lchown(linuxEtc, 0, 0); err != nil {
		return err
	}
	dst := filepath.Join(linuxEtc, "agent.json")
	if err := installConfig(config, dst, 0o640, opt); err != nil {
		return err
	}
	if err := os.Chown(dst, 0, gid); err != nil {
		return err
	}
	if systemd {
		if err := os.WriteFile(systemdUnit, []byte(systemdUnitText(groups)), 0o644); err != nil {
			return err
		}
		if err := run1("systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := run1("systemctl", "enable", "--now", "logline-agent.service"); err != nil {
			return err
		}
		if err := run1("systemctl", "restart", "logline-agent.service"); err != nil {
			return err
		}
	} else {
		if err := os.WriteFile(openrcScript, []byte(openrcText()), 0o755); err != nil {
			return err
		}
		if err := run1("rc-update", "add", "logline-agent", "default"); err != nil {
			return err
		}
		if err := run1("rc-service", "logline-agent", "restart"); err != nil {
			return err
		}
	}
	fmt.Printf("logline-agent %s installed and running as %s; it enrolls with %s.\n", ver, linuxUser, strings.Join(l.Servers, ", "))
	fmt.Printf("Status: logline-agent status   Log: %s/agent.log\n", linuxState)
	reportEnrollment(l)
	return nil
}

// systemdUnitText is the hardened unit (D118-6, D118-9): one capability
// to read logs, a read-only system but for its own directories, and
// limits behind the agent's own budgets.
func systemdUnitText(groups []string) string {
	sup := ""
	if len(groups) > 0 {
		sup = "SupplementaryGroups=" + strings.Join(groups, " ") + "\n"
	}
	return `# Written by logline-agent install. docs/AGENT.md says what each line is for.
[Unit]
Description=Logline collection agent
Documentation=https://logline.cloud/docs/agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=` + linuxUser + `
Group=` + linuxUser + `
` + sup + `ExecStart=` + linuxHome + `/current/logline-agent run --config ` + linuxEtc + `/agent.json
Restart=always
RestartSec=5
# Read any log, and nothing more than that, as a non-root user.
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=` + linuxState + ` ` + linuxHome + `
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
# Behind the agent's own budgets: the host's programs first, hard ceilings.
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
CPUQuota=50%
MemoryHigh=192M
MemoryMax=256M
TasksMax=64
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
`
}

// installedLayout is how this program was installed, for upgrades from
// the engine: Linux's versions directory, or macOS's one program file;
// nil when it runs from anywhere else.
func installedLayout() *agentd.Layout {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	switch runtime.GOOS {
	case "linux":
		// LOGLINE_AGENT_HOME moves the program's home from
		// /opt/logline-agent, for an install under another root (the
		// end-to-end test runs the real agent this way).
		home := linuxHome
		if h := os.Getenv("LOGLINE_AGENT_HOME"); h != "" {
			home = filepath.Clean(h)
		}
		if strings.HasPrefix(exe, home+"/versions/") {
			return &agentd.Layout{Versions: home + "/versions", Current: home + "/current"}
		}
	case "darwin":
		if exe == filepath.Join(darwinHome, "bin", "logline-agent") {
			return &agentd.Layout{Program: exe}
		}
	}
	return nil
}

func openrcText() string {
	return `#!/sbin/openrc-run
# Written by logline-agent install.
description="Logline collection agent"
command="` + linuxHome + `/current/logline-agent"
command_args="run --config ` + linuxEtc + `/agent.json"
command_user="` + linuxUser + `:` + linuxUser + `"
supervisor=supervise-daemon
respawn_delay=5
respawn_max=0
nicelevel=10
ionice=2:7
depend() {
	use net
	after firewall
}
`
}

func installDarwin(self, config string, l *agentd.Local, opt installOpts) error {
	bin := filepath.Join(darwinHome, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		return err
	}
	// The home is root's while the install writes in it, whoever it was
	// given to before: after an install with --run-as-user the _logline
	// user owns it, and a root agent must not run a program from a folder
	// another account may change, nor root write where that account may
	// have left links. With --run-as-user it is given back below.
	if err := chownTree(darwinHome, 0, 0); err != nil {
		return fmt.Errorf("making %s root's: %w", darwinHome, err)
	}
	// The folders that were there already keep whatever mode they had
	// (MkdirAll sets one only on a folder it makes): set them again, now
	// that root owns them (F-417-16, D417-28).
	if err := resetFolders(darwinHome, darwinFolders); err != nil {
		return err
	}
	if err := copyFile(self, filepath.Join(bin, "logline-agent"), 0o755); err != nil {
		return err
	}
	dst := filepath.Join(darwinHome, "agent.json")
	if err := installConfig(config, dst, 0o600, opt); err != nil {
		return err
	}
	runAs := ""
	if opt.runAsUser {
		// The dedicated user (#415): it owns the agent's home (its state,
		// its file, and bin, where an upgrade swaps the program) and
		// nothing else. Root stays the default until this is checked on
		// a real Mac.
		uid, gid, err := ensureDarwinUser()
		if err != nil {
			return fmt.Errorf("the %s user: %w", darwinUser, err)
		}
		if err := chownTree(darwinHome, uid, gid); err != nil {
			return err
		}
		runAs = darwinUser
	}
	if err := os.WriteFile(darwinPlist, []byte(darwinPlistText(filepath.Join(bin, "logline-agent"), dst, runAs)), 0o644); err != nil { // #nosec G306 -- launchd reads daemons' plists as any user
		return err
	}
	run1("launchctl", "unload", darwinPlist) // best effort: not loaded on a first install
	if err := run1("launchctl", "load", "-w", darwinPlist); err != nil {
		return err
	}
	as := "root"
	if runAs != "" {
		as = runAs
	}
	fmt.Printf("logline-agent %s installed under launchd, running as %s; it enrolls with %s.\n", version, as, strings.Join(l.Servers, ", "))
	if runAs != "" {
		fmt.Printf("Files only root may read need Full Disk Access for %s (System Settings, Privacy & Security, or a configuration profile; docs/AGENT.md).\n", filepath.Join(bin, "logline-agent"))
	}
	reportEnrollment(l)
	return nil
}

// folderMode is a folder of an agent's home and the mode it must have.
type folderMode struct {
	name string // relative to the home; "." is the home itself
	mode os.FileMode
	// ifPresent folders are set only when there (the agent makes its
	// state folder when it first runs).
	ifPresent bool
}

// darwinFolders are the macOS agent's: the home and bin readable by
// all (launchd runs the program from bin), the state the agent's alone.
var darwinFolders = []folderMode{{".", 0o755, false}, {"bin", 0o755, false}, {"state", 0o700, true}}

// resetFolders gives each folder of home its mode, inside an os.Root of
// home, whatever mode it had before: an install over folders made
// earlier, by an older version, by hand or by another account, leaves
// none writable by others. The home must be a real folder, not a link;
// a link or a file in place of one of the folders (the account that
// owned the home before may have left one) is removed, never followed,
// and a folder made in its place. The home itself is taken as its path
// leads: it sits in a folder only root writes (/Library/Application
// Support, /etc, /var/lib), so a link there is root's own choice, such
// as state moved to another disk. Owners are chownTree's.
func resetFolders(home string, folders []folderMode) error {
	r, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range folders {
		fi, err := r.Lstat(f.name)
		switch {
		case errors.Is(err, os.ErrNotExist) && f.ifPresent:
			continue
		case errors.Is(err, os.ErrNotExist):
			if err := r.Mkdir(f.name, f.mode); err != nil {
				return err
			}
		case err != nil:
			return err
		case !fi.IsDir():
			if f.name == "." {
				return fmt.Errorf("%s is not a folder", home)
			}
			// A link or a file where the folder goes: removed itself.
			if err := r.Remove(f.name); err != nil {
				return fmt.Errorf("%s in %s is not a folder and cannot be removed: %w", f.name, home, err)
			}
			if err := r.Mkdir(f.name, f.mode); err != nil {
				return err
			}
		}
		if err := r.Chmod(f.name, f.mode); err != nil {
			return err
		}
	}
	return nil
}

// ensureDarwinUser makes the _logline user and group when they are
// missing: hidden system accounts with no shell and no home, at the
// first free id from 300 up (below 500, where macOS's people start).
func ensureDarwinUser() (uid, gid int, err error) {
	if u, err := user.Lookup(darwinUser); err == nil {
		uid, _ = strconv.Atoi(u.Uid) // cannot fail: a Unix id
		gid, _ = strconv.Atoi(u.Gid) // cannot fail: likewise
		return uid, gid, nil
	}
	if g, err := user.LookupGroup(darwinUser); err == nil {
		gid, _ = strconv.Atoi(g.Gid) // cannot fail: a Unix id
	} else {
		out, err := exec.Command("dscl", ".", "-list", "/Groups", "PrimaryGroupID").Output()
		if err != nil {
			return 0, 0, err
		}
		id, ok := freeSystemID(string(out), 300, 499)
		if !ok {
			return 0, 0, errors.New("no free group id between 300 and 499")
		}
		gid = id
		for _, args := range [][]string{
			{".", "-create", "/Groups/" + darwinUser},
			{".", "-create", "/Groups/" + darwinUser, "PrimaryGroupID", strconv.Itoa(gid)},
			{".", "-create", "/Groups/" + darwinUser, "RealName", "Logline Agent"},
		} {
			if err := run1("dscl", args...); err != nil {
				return 0, 0, err
			}
		}
	}
	out, err := exec.Command("dscl", ".", "-list", "/Users", "UniqueID").Output()
	if err != nil {
		return 0, 0, err
	}
	uid, ok := freeSystemID(string(out), 300, 499)
	if !ok {
		return 0, 0, errors.New("no free user id between 300 and 499")
	}
	for _, args := range [][]string{
		{".", "-create", "/Users/" + darwinUser},
		{".", "-create", "/Users/" + darwinUser, "UniqueID", strconv.Itoa(uid)},
		{".", "-create", "/Users/" + darwinUser, "PrimaryGroupID", strconv.Itoa(gid)},
		{".", "-create", "/Users/" + darwinUser, "UserShell", "/usr/bin/false"},
		{".", "-create", "/Users/" + darwinUser, "NFSHomeDirectory", "/var/empty"},
		{".", "-create", "/Users/" + darwinUser, "RealName", "Logline Agent"},
		{".", "-create", "/Users/" + darwinUser, "IsHidden", "1"},
	} {
		if err := run1("dscl", args...); err != nil {
			return 0, 0, err
		}
	}
	return uid, gid, nil
}

func uninstallCommand(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "also remove the state (identity, positions, logs) and the file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return errors.New("uninstall needs root")
	}
	if runtime.GOOS == "darwin" {
		run1("launchctl", "unload", "-w", darwinPlist) // best effort: may not be loaded
		os.Remove(darwinPlist)                         // best effort
		if *purge {
			if _, err := user.Lookup(darwinUser); err == nil {
				run1("dscl", ".", "-delete", "/Users/"+darwinUser)  // best effort: --run-as-user made it
				run1("dscl", ".", "-delete", "/Groups/"+darwinUser) // best effort: likewise
			}
			return os.RemoveAll(darwinHome)
		}
		return os.RemoveAll(filepath.Join(darwinHome, "bin"))
	}
	if fileExists(systemdUnit) {
		run1("systemctl", "disable", "--now", "logline-agent.service") // best effort: may be stopped
		os.Remove(systemdUnit)                                         // best effort
		run1("systemctl", "daemon-reload")                             // best effort
	}
	if fileExists(openrcScript) {
		run1("rc-service", "logline-agent", "stop")          // best effort
		run1("rc-update", "del", "logline-agent", "default") // best effort
		os.Remove(openrcScript)                              // best effort
	}
	if err := os.RemoveAll(linuxHome); err != nil {
		return err
	}
	if *purge {
		os.RemoveAll(linuxState) // best effort: the rest is gone either way
		os.RemoveAll(linuxEtc)   // best effort
		if fileExists("/usr/sbin/userdel") {
			run1("userdel", linuxUser) // best effort
		} else {
			run1("deluser", linuxUser) // best effort: BusyBox
		}
	}
	fmt.Println("logline-agent removed" + map[bool]string{true: ", with its state and file", false: "; its state and file are kept (--purge removes them)"}[*purge])
	return nil
}

func isDir(p string) bool      { fi, err := os.Stat(p); return err == nil && fi.IsDir() }
func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
