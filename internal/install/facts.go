// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bufio"
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Facts are what the installer learned about the host.
type Facts struct {
	OS        string // ubuntu, debian, ...
	OSVersion string // 24.04
	OSPretty  string
	Arch      string // amd64, arm64
	RAM       int64  // bytes, 0 unknown
	CPUs      int
	Systemd   bool
	Root      bool
	Hostname  string
	FQDN      string
	IPs       []net.IP
	NTPSynced *bool  // nil unknown
	Container string // docker, lxc, "" (best effort)
}

// Gather collects the facts without changing anything.
func Gather(ctx context.Context, sys *Sys) Facts {
	f := Facts{Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}
	f.OS, f.OSVersion, f.OSPretty = osRelease()
	f.RAM = memTotal()
	f.Systemd = exists("/run/systemd/system")
	f.Root = os.Geteuid() == 0
	f.Hostname, _ = os.Hostname() // best effort: a host without a name is called localhost
	f.FQDN = fqdn(f.Hostname)
	f.IPs = hostIPs()
	if out, err := sys.Quiet(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value"); err == nil {
		v := out == "yes"
		f.NTPSynced = &v
	}
	if out, err := sys.Quiet(ctx, "systemd-detect-virt", "--container"); err == nil && out != "none" {
		f.Container = out
	} else if exists("/.dockerenv") {
		f.Container = "docker"
	}
	return f
}

func osRelease() (id, version, pretty string) {
	fh, err := os.Open("/etc/os-release")
	if err != nil {
		return runtime.GOOS, "", runtime.GOOS
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		case "PRETTY_NAME":
			pretty = v
		}
	}
	if pretty == "" {
		pretty = id + " " + version
	}
	return
}

func memTotal() int64 {
	fh, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "MemTotal:") {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 {
				kb, _ := strconv.ParseInt(fields[1], 10, 64) // best effort: a meminfo line that does not parse reads as 0
				return kb * 1024
			}
		}
	}
	return 0
}

// memAvailable returns MemAvailable in bytes, 0 if unknown.
func memAvailable() int64 {
	fh, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "MemAvailable:") {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 {
				kb, _ := strconv.ParseInt(fields[1], 10, 64) // best effort: a meminfo line that does not parse reads as 0
				return kb * 1024
			}
		}
	}
	return 0
}

func fqdn(host string) string {
	if host == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		return ""
	}
	ptrs, err := net.DefaultResolver.LookupAddr(ctx, addrs[0])
	if err != nil || len(ptrs) == 0 {
		return ""
	}
	name := strings.TrimSuffix(ptrs[0], ".")
	if name == host || name == "localhost" || strings.HasSuffix(name, ".localdomain") {
		return ""
	}
	return name
}

func hostIPs() []net.IP {
	var ips []net.IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs() // best effort: an interface whose addresses cannot be read adds none
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.IsGlobalUnicast() || ok && ipn.IP.IsPrivate() {
				ips = append(ips, ipn.IP)
			}
		}
	}
	return ips
}

// portFree tries to bind the port on all interfaces for the protocol.
func portFree(network string, port int) bool {
	addr := ":" + strconv.Itoa(port)
	switch network {
	case "udp":
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		c.Close()
	default:
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return false
		}
		l.Close()
	}
	return true
}
