// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A folder an account without administrator rights made before the
// install (anyone may make one under ProgramData) is not taken over: its
// owner could change its permissions and what the service runs from it.
func TestOwnerTrustedRefusesAUsersFolder(t *testing.T) {
	if elevated() {
		t.Skip("elevated: a folder this process makes is owned by Administrators")
	}
	d := t.TempDir()
	ok, err := ownerTrusted(d, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("%s, made by this account, counts as SYSTEM's or Administrators'", d)
	}
	if err := checkExistingDirs(nil, filepath.Join(d, "absent"), d); err == nil || !strings.Contains(err.Error(), "is owned by an account") {
		t.Fatalf("checkExistingDirs: %v", err)
	}
	// The account that runs the install is trusted, and a folder that is
	// not there yet is the install's to make.
	if err := checkExistingDirs(installerSID(), d, filepath.Join(d, "absent")); err != nil {
		t.Fatalf("the installer's own folder: %v", err)
	}
}

// A link where a folder of the agent's should be is refused whoever owns
// it, since the install would set permissions and write files where it
// leads.
func TestCheckExistingDirsRefusesALink(t *testing.T) {
	d := t.TempDir()
	link := filepath.Join(d, "home")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Skipf("no symbolic link here (it needs developer mode or the privilege): %v", err)
	}
	if err := checkExistingDirs(installerSID(), link); err == nil || !strings.Contains(err.Error(), "not a plain folder") {
		t.Fatalf("a link: %v", err)
	}
}

// setACL makes Administrators the owner along with the permissions.
func TestSetACLSetsTheOwner(t *testing.T) {
	if !elevated() {
		t.Skip("setting Administrators as the owner needs an elevated process")
	}
	d := t.TempDir()
	if err := setACL(d, sddlBase); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	if !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Fatalf("owner %s, want Administrators", owner)
	}
	if ok, err := ownerTrusted(d, nil); err != nil || !ok {
		t.Fatalf("ownerTrusted after setACL: %v %v", ok, err)
	}
}
