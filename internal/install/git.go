// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"context"
	"os/exec"
	"strings"
)

// gitTools makes sure git and ssh are on the host: the engine keeps the
// configuration history in a git repository under its data directory
// (docs/CONFIG-HISTORY.md) and will push it over SSH when a remote is
// set. Ubuntu Server usually has both; minimal and container images do
// not, so they are the one thing the installer adds with apt (D29-12).
func (i *Installer) gitTools(ctx context.Context) error {
	var missing []string
	for _, t := range []struct{ bin, pkg string }{{"git", "git"}, {"ssh", "openssh-client"}} {
		if _, err := exec.LookPath(t.bin); err != nil {
			missing = append(missing, t.pkg)
		}
	}
	if len(missing) == 0 {
		i.log.Infof("git and ssh are installed")
		return nil
	}
	i.log.Infof("installing %s with apt", strings.Join(missing, " and "))
	args := append([]string{"DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends"}, missing...)
	if _, err := i.sys.Run(ctx, "env", args...); err != nil {
		i.log.Infof("apt-get install failed (%v); refreshing the package lists and trying once more", err)
		if _, err := i.sys.Run(ctx, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "update"); err != nil {
			return err
		}
		if _, err := i.sys.Run(ctx, "env", args...); err != nil {
			return err
		}
	}
	return nil
}
