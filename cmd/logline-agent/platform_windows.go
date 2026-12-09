// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/agentd"
)

// The service (D118-9): a virtual account in Event Log Readers, its
// files under ProgramData with permissions only it and administrators
// have, restarted by the service manager when it stops.
const (
	serviceName    = "LoglineAgent"
	serviceAccount = `NT SERVICE\` + serviceName
	eventLogReader = "S-1-5-32-573" // BUILTIN\Event Log Readers, by SID so it works in any language
)

func winHome() string { return filepath.Dir(agentd.DefaultConfigPath()) }

// platformDefault is what the agent does with no command: run as the
// service when the service manager started it, else say how to use it.
func platformDefault() error {
	if ok, _ := svc.IsWindowsService(); ok { // best effort: false on an error, which shows the usage
		return serviceCommand(nil)
	}
	return usage()
}

func platformCommand(cmd string, args []string, config, state string) error {
	switch cmd {
	case "install":
		return installCommand(args)
	case "uninstall":
		return uninstallCommand(args)
	case "service":
		return serviceCommand(args)
	}
	return fmt.Errorf("unknown command %q; %w", cmd, usage())
}

func elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func isAdmin() bool { return elevated() }

// restartAgentService restarts the LoglineAgent service, so it reads
// agent.json again.
func restartAgentService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return errNoService
	}
	defer s.Close()
	stopService(s)
	return s.Start()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- the installer copies its own program and the agent.json the administrator names
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp) // #nosec G304 -- beside the destination under the agent's ProgramData directory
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
	return os.Rename(tmp, dst)
}

// setACL replaces a directory's owner with Administrators and its
// permissions with an SDDL DACL, not inherited from its parent. The
// owner goes with the DACL: an owner may always rewrite the DACL,
// whatever it says, so a folder someone else owns is not the agent's
// however its permissions read.
func setACL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString("O:BA" + sddl)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, owner, nil, dacl, nil)
}

// ownerTrusted says whether path's owner is SYSTEM, Administrators,
// TrustedInstaller or the installing account (installer, nil for none).
// ProgramData lets every user make a folder in it, and the one who made
// it owns it: a folder made before the install keeps that owner, who may
// change its permissions and what is in it afterwards, whatever the
// installer sets.
func ownerTrusted(path string, installer *windows.SID) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true, nil
	}
	if ti, err := windows.StringToSid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"); err == nil && owner.Equals(ti) {
		return true, nil // TrustedInstaller
	}
	return installer != nil && owner.Equals(installer), nil
}

// checkExistingDirs refuses an agent folder that is there before the
// install and is not a plain folder (a link or a junction leads the
// install elsewhere) or not owned by an account the install trusts.
func checkExistingDirs(installer *windows.SID, dirs ...string) error {
	for _, d := range dirs {
		fi, err := os.Lstat(d)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if fi.Mode().Type() != os.ModeDir {
			return fmt.Errorf("%s is not a plain folder (a link or a junction): remove it as an administrator and install again", d)
		}
		ok, err := ownerTrusted(d, installer)
		if err != nil {
			return fmt.Errorf("the owner of %s: %w", d, err)
		}
		if !ok {
			return fmt.Errorf("%s exists and is owned by an account that is not SYSTEM or Administrators, which could change what the service runs: remove it as an administrator and install again", d)
		}
	}
	return nil
}

// installerSID is the account this process runs as.
func installerSID() *windows.SID {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil
	}
	return u.User.Sid
}

// sddlBase is the agent's folders' permissions before the service's own
// account is added: SYSTEM and Administrators only.
const sddlBase = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

var (
	netapi32                    = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupAddMembers = netapi32.NewProc("NetLocalGroupAddMembers")
	procNetLocalGroupDelMembers = netapi32.NewProc("NetLocalGroupDelMembers")
)

// localGroup adds (or removes) a SID to a local group named by its SID.
func localGroup(groupSID string, member *windows.SID, add bool) error {
	gsid, err := windows.StringToSid(groupSID)
	if err != nil {
		return err
	}
	name, _, _, err := gsid.LookupAccount("")
	if err != nil {
		return err
	}
	gname, _ := windows.UTF16PtrFromString(name) // cannot fail: a group name
	info := struct{ sid *windows.SID }{member}
	proc := procNetLocalGroupAddMembers
	if !add {
		proc = procNetLocalGroupDelMembers
	}
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(gname)), 0, uintptr(unsafe.Pointer(&info)), 1) // the result is the status
	const errMemberInAlias, errMemberNotInAlias = 1378, 1377
	if r != 0 && r != errMemberInAlias && r != errMemberNotInAlias {
		return fmt.Errorf("%s: %w", name, windows.Errno(r))
	}
	return nil
}

func installCommand(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	config := fs.String("config", "agent.json", "the agent.json the download carries")
	system := fs.Bool("localsystem", false, "run as LocalSystem, to read files only administrators can (the default is a virtual account)")
	proxy := fs.String("proxy", "", "how the agent reaches the engine, written into agent.json: a proxy's URL (http://proxy:8080), system (WinHTTP's) or none")
	trust := fs.Bool("trust-unsigned-builds", false, "take upgrades the release key did not sign (builds an operator makes with mkagents and no key), by the engine's SHA-256 alone; written into agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !elevated() {
		return errors.New("install needs an administrator: run it from an elevated PowerShell")
	}
	var px *agent.Proxy
	if *proxy != "" {
		p, err := agentd.ParseProxyArg(*proxy)
		if err != nil {
			return err
		}
		px = p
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
	home := winHome()
	bin, state := filepath.Join(home, "bin"), filepath.Join(home, "state")
	if err := checkExistingDirs(installerSID(), home, bin, state); err != nil {
		return err
	}
	// Each folder is SYSTEM's and Administrators' alone from the moment
	// it is made, before the program and agent.json go into it; the
	// service's account is added once the service exists.
	for _, d := range []string{home, bin, state} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		if err := setACL(d, sddlBase); err != nil {
			return fmt.Errorf("permissions of %s: %w", d, err)
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	// An existing service stops while its build is replaced.
	if s, err := m.OpenService(serviceName); err == nil {
		stopService(s)
		s.Close()
	}
	exe := filepath.Join(bin, "logline-agent.exe")
	if !strings.EqualFold(filepath.Clean(self), filepath.Clean(exe)) {
		if err := copyFile(self, exe); err != nil {
			return err
		}
	}
	cfgPath := filepath.Join(home, "agent.json")
	if px != nil || *trust {
		// The download's file with --proxy's and
		// --trust-unsigned-builds' settings in it.
		if err := agentd.CopyLocalForInstall(*config, cfgPath, px, *trust, 0o600); err != nil {
			return err
		}
	} else if !strings.EqualFold(filepath.Clean(*config), filepath.Clean(cfgPath)) {
		if err := copyFile(*config, cfgPath); err != nil {
			return err
		}
	}
	account := serviceAccount
	if *system {
		account = "LocalSystem"
	}
	cfg := mgr.Config{DisplayName: "Logline Agent", Description: "Collects this host's logs for Logline. docs/AGENT.md",
		StartType: mgr.StartAutomatic, DelayedAutoStart: true, ServiceStartName: account, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED}
	s, err := m.OpenService(serviceName)
	if err == nil {
		cur, err := s.Config()
		if err == nil {
			cur.DisplayName, cur.Description, cur.StartType, cur.DelayedAutoStart, cur.ServiceStartName, cur.SidType = cfg.DisplayName, cfg.Description, cfg.StartType, true, account, cfg.SidType
			cur.BinaryPathName = fmt.Sprintf(`"%s" service --config "%s"`, exe, cfgPath)
			err = s.UpdateConfig(cur)
		}
		if err != nil {
			s.Close()
			return fmt.Errorf("updating the service: %w", err)
		}
	} else {
		s, err = m.CreateService(serviceName, exe, cfg, "service", "--config", cfgPath)
		if err != nil {
			return fmt.Errorf("creating the service: %w", err)
		}
	}
	defer s.Close()
	// Restarted 5, 30 and 60 seconds after stopping without being asked
	// to, also on a clean exit with a code (a self-restart, an upgrade).
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 30 * time.Second}, {Type: mgr.ServiceRestart, Delay: time.Minute}}, 86400); err != nil {
		return err
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return err
	}
	// Permissions: SYSTEM and administrators own everything; the
	// service's own SID reads it all and writes only its state and its
	// builds.
	svcSID := ""
	if !*system {
		sid, _, _, err := windows.LookupSID("", serviceAccount)
		if err != nil {
			return fmt.Errorf("the service's account: %w", err)
		}
		svcSID = sid.String()
		if err := localGroup(eventLogReader, sid, true); err != nil {
			return fmt.Errorf("adding the service to Event Log Readers: %w", err)
		}
	}
	read, modify := "", ""
	if svcSID != "" {
		read = "(A;OICI;0x1200a9;;;" + svcSID + ")"
		modify = "(A;OICI;0x1301bf;;;" + svcSID + ")"
	}
	if err := setACL(home, sddlBase+read); err != nil {
		return fmt.Errorf("permissions of %s: %w", home, err)
	}
	for _, d := range []string{bin, state} {
		if err := setACL(d, sddlBase+modify); err != nil {
			return fmt.Errorf("permissions of %s: %w", d, err)
		}
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("starting the service: %w", err)
	}
	fmt.Printf("logline-agent %s installed as the %s service (%s); it enrolls with %s.\n", version, serviceName, account, strings.Join(l.Servers, ", "))
	fmt.Printf("Status: logline-agent status   Log: %s\n", filepath.Join(state, "agent.log"))
	reportEnrollment(l)
	return nil
}

func stopService(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return
	}
	deadline := time.Now().Add(30 * time.Second)
	for st.State != svc.Stopped && time.Now().Before(deadline) {
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return
		}
	}
}

func uninstallCommand(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, "also remove the state (identity, positions, logs) and agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !elevated() {
		return errors.New("uninstall needs an administrator")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if sid, _, _, err := windows.LookupSID("", serviceAccount); err == nil {
		localGroup(eventLogReader, sid, false) // best effort: the account goes with the service anyway
	}
	if s, err := m.OpenService(serviceName); err == nil {
		stopService(s)
		if err := s.Delete(); err != nil {
			s.Close()
			return err
		}
		s.Close()
	}
	home := winHome()
	// The running build cannot be removed while the service ends; give
	// it a moment.
	time.Sleep(time.Second)
	// Run from the installed program itself (as the README says), this
	// process is a file in the folder it removes, which Windows will not
	// delete while it runs: it moves itself out and is deleted at the
	// next restart.
	if self, err := os.Executable(); err == nil && strings.HasPrefix(strings.ToLower(self), strings.ToLower(home)+`\`) {
		aside := filepath.Join(os.TempDir(), fmt.Sprintf("logline-agent-removed-%d.exe", os.Getpid()))
		if err := os.Rename(self, aside); err == nil {
			deleteAtRestart(aside)
		}
	}
	if *purge {
		if err := os.RemoveAll(home); err != nil {
			return err
		}
	} else if err := os.RemoveAll(filepath.Join(home, "bin")); err != nil {
		return err
	}
	fmt.Println("logline-agent removed" + map[bool]string{true: ", with its state and file", false: "; its state and agent.json are kept (--purge removes them)"}[*purge])
	return nil
}

// installedLayout is the service's program file, for upgrades from the
// engine; nil when this program runs from anywhere else.
func installedLayout() *agentd.Layout {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	want := filepath.Join(winHome(), "bin", "logline-agent.exe")
	if !strings.EqualFold(filepath.Clean(exe), want) {
		return nil
	}
	return &agentd.Layout{Program: want}
}

// deleteAtRestart has Windows delete a file at the next restart.
func deleteAtRestart(path string) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT) // best effort: a file left in the temporary folder
}

// serviceCommand is the entry the service manager starts.
func serviceCommand(args []string) error {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	config := fs.String("config", agentd.DefaultConfigPath(), "agent.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return svc.Run(serviceName, &service{config: *config})
}

type service struct{ config string }

func (s *service) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	l, err := agentd.LoadLocal(s.config)
	if err != nil {
		return true, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, l, false) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case err := <-done:
			cancel()
			if err != nil {
				return true, 2 // the service manager restarts it
			}
			return false, 0
		}
	}
}
