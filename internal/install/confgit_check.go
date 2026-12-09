// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/Wimanaconda/logline/internal/confgit"
	"github.com/Wimanaconda/logline/internal/health"
)

// configGit is the configuration history check, shared by doctor and
// the Health page: is git installed, and did the last commit to
// config.git work. It reads config-git-status.json, which the engine
// and the CLI write after every attempt (docs/CONFIG-HISTORY.md).
func (c *checker) configGit(dataDir string, now time.Time) {
	if _, err := exec.LookPath("git"); err != nil {
		c.r.Add("config history", health.Warn, "git is not installed; configuration changes are not versioned", "apt install git openssh-client, then restart the engine")
		return
	}
	st, err := confgit.ReadStatus(dataDir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		c.r.Add("config history", health.Warn, "no commit has been attempted yet; the engine commits when it starts", "journalctl -u "+EngineUnit+" -n 50")
	case err != nil:
		c.r.Add("config history", health.Warn, "cannot read "+confgit.StatusPath(dataDir)+": "+err.Error(), "")
	case !st.OK:
		msg := "the last commit attempt failed: " + st.Error
		if st.Pending > 0 {
			msg += fmt.Sprintf("; %d changes wait for the next", st.Pending)
		}
		c.r.Add("config history", health.Warn, msg, "journalctl -u "+EngineUnit+" | grep 'configuration not committed'")
	case st.Head == "":
		c.r.Add("config history", health.OK, "the repository is empty", "")
	default:
		c.r.Add("config history", health.OK, fmt.Sprintf("%d commits, the last %s ago (%s)", st.Commits, age(now.Sub(st.LastCommit)), st.Head[:12]), "")
	}
	c.configRemote(dataDir, now, st.Head)
}

// configRemote is the mirror's check, only when one is set: pushed and
// current, failing, or stopped because the remote diverged.
func (c *checker) configRemote(dataDir string, now time.Time, head string) {
	rs, err := confgit.ReadRemoteStatus(dataDir)
	if err != nil {
		c.r.Add("config mirror", health.Warn, "cannot read the mirror's status: "+err.Error(), "")
		return
	}
	if rs.URL == "" {
		return
	}
	switch {
	case rs.Diverged:
		c.r.Add("config mirror", health.Warn, rs.URL+": "+rs.Error, "logline config remote show")
	case rs.Error != "":
		c.r.Add("config mirror", health.Warn, rs.URL+": the last push failed: "+rs.Error, "add the deploy key to the git server (logline config remote show prints it); the engine retries on its own")
	case rs.LastPush.IsZero():
		c.r.Add("config mirror", health.Warn, rs.URL+": nothing pushed yet", "journalctl -u "+EngineUnit+" | grep mirror")
	case head != "" && rs.Pushed != head:
		c.r.Add("config mirror", health.OK, fmt.Sprintf("%s, last pushed %s ago; a newer commit waits for the next push", rs.URL, age(now.Sub(rs.LastPush))), "")
	default:
		c.r.Add("config mirror", health.OK, fmt.Sprintf("%s, pushed %s ago", rs.URL, age(now.Sub(rs.LastPush))), "")
	}
}
