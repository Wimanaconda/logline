// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/Wimanaconda/logline/internal/health"
	"github.com/Wimanaconda/logline/internal/ingest"
)

// Preflight checks the host before anything is changed. A failure stops
// the install; a warning is printed and the install goes on.
func (i *Installer) Preflight(ctx context.Context) health.Report {
	var r health.Report
	f := i.facts

	switch {
	case i.rehearsal:
		r.Add("privileges", health.OK, "rehearsal under "+i.p.Root+": no users, services or ownership changes", "")
	case f.Root:
		r.Add("privileges", health.OK, "running as root", "")
	default:
		r.Add("privileges", health.Fail, "not running as root", "sudo logline install")
	}

	switch {
	case runtime.GOOS != "linux" && !i.rehearsal:
		r.Add("os", health.Fail, "Logline installs on Linux only; this is "+runtime.GOOS, "run the installer on an Ubuntu host, or add --root DIR to rehearse here")
	case runtime.GOOS != "linux":
		r.Add("os", health.Warn, "rehearsing on "+runtime.GOOS+"; host checks are skipped", "")
	case f.OS == "ubuntu" && (f.OSVersion == "22.04" || f.OSVersion == "24.04"):
		r.Add("os", health.OK, f.OSPretty, "")
	case f.OS == "ubuntu":
		r.Add("os", health.Warn, f.OSPretty+" is not a tested release (22.04 and 24.04 are)", "")
	default:
		r.Add("os", health.Warn, f.OSPretty+" is not Ubuntu; the install may work but is untested", "")
	}

	switch f.Arch {
	case "amd64", "arm64":
		r.Add("arch", health.OK, f.Arch, "")
	default:
		r.Add("arch", health.Fail, "no ClickHouse and Vector builds are pinned for "+f.Arch, "use an amd64 or arm64 host")
	}

	// The configuration history is a git repository; the installer adds
	// git and ssh with apt when the host lacks them (D29-12).
	if _, err := exec.LookPath("git"); err == nil {
		r.Add("git", health.OK, "git is installed; the configuration history goes to config.git", "")
	} else if i.rehearsal {
		r.Add("git", health.Warn, "git is not installed; on a host the installer would add git and openssh-client with apt", "")
	} else {
		r.Add("git", health.Warn, "git is not installed; the installer adds git and openssh-client with apt", "")
	}

	if i.opt.ACMEEmail != "" && len(i.acmeDomains()) == 0 {
		r.Add("acme", health.Fail, "--acme-email needs the host's public DNS name", "add --name logs.example.com (a name the CA resolves to this host)")
	} else if i.opt.ACMEEmail != "" {
		r.Add("acme", health.OK, "a public certificate for "+strings.Join(i.acmeDomains(), ", ")+" from the CA; the UI port must be 443 or port 80 reachable", "")
	}
	if _, port, err := net.SplitHostPort(i.opt.Addr); err != nil {
		r.Add("address", health.Fail, "--addr "+i.opt.Addr+" is not host:port: "+err.Error(), "--addr 0.0.0.0:443, or another host:port")
	} else if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
		r.Add("address", health.Fail, "--addr "+i.opt.Addr+" has no usable port", "--addr 0.0.0.0:443, or another host:port")
	}

	switch {
	case i.rehearsal:
		r.Add("systemd", health.Skip, "not checked in a rehearsal", "")
	case f.Systemd:
		r.Add("systemd", health.OK, "systemd is running", "")
	case i.opt.NoStart:
		r.Add("systemd", health.Warn, "systemd is not running; files are written but services are not started (--no-start)", "")
	default:
		r.Add("systemd", health.Fail, "systemd is not running (container?)", "use a host or VM with systemd, or --no-start to write the files only")
	}

	if f.Container != "" {
		r.Add("container", health.Warn, "running inside a "+f.Container+" container; ports and capabilities depend on how it was started", "")
	}

	ram := f.RAM
	switch {
	case ram == 0:
		r.Add("memory", health.Warn, "RAM unknown; assuming 4 GiB for sizing", "")
	case ram < 2*gib:
		r.Add("memory", health.Fail, Human(ram)+" RAM; ClickHouse needs at least 2 GiB to stay up", "add memory (4 GiB is the practical minimum)")
	case ram < 4*gib:
		r.Add("memory", health.Warn, Human(ram)+" RAM is tight; 4 GiB is the practical minimum", "")
	default:
		r.Add("memory", health.OK, fmt.Sprintf("%s RAM, %d CPUs, profile %s", Human(ram), f.CPUs, i.profile.Name), "")
	}

	if free, total, err := DiskFree(nearestExisting(i.p.Data())); err != nil {
		r.Add("disk", health.Skip, "free space unknown: "+err.Error(), "")
	} else {
		msg := fmt.Sprintf("%s free of %s on the filesystem holding %s", Human(free), Human(total), i.p.Host(i.p.Data()))
		switch {
		case free < 5*gib:
			r.Add("disk", health.Fail, msg, "free space or mount a bigger volume at "+i.p.Host(i.p.Data())+" before installing")
		case free < 20*gib:
			r.Add("disk", health.Warn, msg+"; logs fill disks", "plan a bigger volume for "+i.p.Host(i.p.Data()))
		default:
			r.Add("disk", health.OK, msg, "")
		}
	}

	if i.rehearsal {
		r.Add("ports", health.Skip, "not checked in a rehearsal", "")
	} else {
		var busy []string
		for _, pt := range i.ports() {
			if portFree(pt.network, pt.port) {
				continue
			}
			if pt.unit != "" && i.sys.UnitActive(ctx, pt.unit) {
				continue // ours, from a previous run
			}
			busy = append(busy, fmt.Sprintf("%d/%s (%s)", pt.port, pt.network, pt.use))
		}
		if len(busy) == 0 {
			r.Add("ports", health.OK, "all ports are free", "")
		} else {
			r.Add("ports", health.Fail, "in use: "+strings.Join(busy, ", "), "stop what listens there (ss -lptnu) or pick other ports with --addr, --hec-port, --syslog-port")
		}
	}

	switch {
	case f.NTPSynced == nil:
		r.Add("time", health.Warn, "cannot tell whether the clock is synchronized", "timedatectl set-ntp true")
	case *f.NTPSynced:
		r.Add("time", health.OK, "clock is synchronized", "")
	default:
		r.Add("time", health.Warn, "clock is not synchronized; event times will drift", "timedatectl set-ntp true")
	}

	if i.p.Installed() {
		r.Add("existing", health.OK, fmt.Sprintf("existing install (engine %s) found; re-running repairs and updates it", i.state.EngineVersion), "")
	} else {
		r.Add("existing", health.OK, "fresh host", "")
	}
	return r
}

type portUse struct {
	network string
	port    int
	use     string
	unit    string
}

func (i *Installer) ports() []portUse {
	_, portStr, _ := net.SplitHostPort(i.opt.Addr) // best effort: a malformed --addr fails the address check and probes port 0 here, which is always free
	uiPort, _ := strconv.Atoi(portStr)             // best effort: as above
	return []portUse{
		{"tcp", uiPort, "web UI and API", EngineUnit},
		{"tcp", i.opt.HECPort, "HEC", EngineUnit},
		{"udp", i.opt.SyslogPort, "syslog", VectorUnit},
		{"tcp", i.opt.SyslogPort, "syslog", VectorUnit},
		{"tcp", ClickHouseHTTPPort, "ClickHouse HTTP, loopback", ClickHouseUnit},
		{"tcp", ClickHouseTCPPort, "ClickHouse native, loopback", ClickHouseUnit},
		{"tcp", VectorAPIPort, "Vector API, loopback", VectorUnit},
		{"tcp", ingest.DefaultMetricsPort, "Vector metrics, loopback", VectorUnit},
	}
}

// nearestExisting walks up until a directory exists, for disk checks
// before the data root is created.
func nearestExisting(path string) string {
	for {
		if exists(path) {
			return path
		}
		parent := filepath.Dir(path)
		if parent == path {
			return path
		}
		path = parent
	}
}
