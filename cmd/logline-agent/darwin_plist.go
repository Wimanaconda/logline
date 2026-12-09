// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strconv"
	"strings"
)

// darwinUser is the account --run-as-user runs the macOS agent as.
const darwinUser = "_logline"

// darwinPlistText is the LaunchDaemon's plist: the program, its file,
// and with user set the account it runs as (UserName and GroupName);
// without, launchd runs it as root. In a file of its own, without a
// build constraint, so its test runs on every system.
func darwinPlistText(program, config, user string) string {
	runAs := ""
	if user != "" {
		runAs = "\t<key>UserName</key><string>" + user + "</string>\n\t<key>GroupName</key><string>" + user + "</string>\n"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>cloud.logline.agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + program + `</string>
		<string>run</string>
		<string>--config</string>
		<string>` + config + `</string>
	</array>
` + runAs + `	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ProcessType</key><string>Background</string>
	<key>LowPriorityIO</key><true/>
	<key>Nice</key><integer>10</integer>
	<key>ThrottleInterval</key><integer>5</integer>
</dict>
</plist>
`
}

// freeSystemID is the lowest id from lo to hi that no line of a `dscl .
// -list /Users UniqueID` (or /Groups PrimaryGroupID) listing uses.
func freeSystemID(listing string, lo, hi int) (int, bool) {
	used := map[int]bool{}
	for _, line := range strings.Split(listing, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if n, err := strconv.Atoi(f[len(f)-1]); err == nil {
			used[n] = true
		}
	}
	for id := lo; id <= hi; id++ {
		if !used[id] {
			return id, true
		}
	}
	return 0, false
}
