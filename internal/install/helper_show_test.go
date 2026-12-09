// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package install

import "testing"

func TestParseShow(t *testing.T) {
	out := "Id=logline.service\nActiveState=active\nSubState=running\nMainPID=1234\nExecMainStartTimestamp=Sat 2026-11-08 17:30:01 UTC\nNRestarts=0\nResult=success\n\n" +
		"Id=logline-vector.service\nActiveState=failed\nSubState=failed\nMainPID=0\nExecMainStartTimestamp=Sat 2026-11-08 17:29:50 UTC\nNRestarts=3\nResult=exit-code\n\n" +
		"Id=other.service\nActiveState=inactive\nSubState=dead\nMainPID=0\nExecMainStartTimestamp=\nNRestarts=0\nResult=success\n"
	got := ParseShow(out)
	if len(got) != 3 {
		t.Fatalf("units: %+v", got)
	}
	if e := got[0]; e.Name != "engine" || e.Unit != EngineUnit || e.Active != "active" || e.Sub != "running" || e.PID != "1234" || e.Since != "Sat 2026-11-08 17:30:01 UTC" || e.Restarts != "0" {
		t.Errorf("engine: %+v", e)
	}
	// A unit that is not running has no start time worth showing, whatever
	// systemd remembers.
	if v := got[1]; v.Name != "vector" || v.Active != "failed" || v.Result != "exit-code" || v.Since != "" || v.Restarts != "3" {
		t.Errorf("vector: %+v", v)
	}
	// A unit outside the allowlist keeps its unit name as its name.
	if o := got[2]; o.Name != "other.service" || o.Active != "inactive" {
		t.Errorf("other: %+v", o)
	}
	if got := ParseShow(""); len(got) != 0 {
		t.Errorf("empty: %+v", got)
	}
}

func TestHelperAllowlist(t *testing.T) {
	for _, n := range ServiceNames {
		if ServiceUnits[n] == "" {
			t.Errorf("%s has no unit", n)
		}
	}
	if len(ServiceNames) != len(ServiceUnits) {
		t.Errorf("names %v, units %v", ServiceNames, ServiceUnits)
	}
	if _, err := runHelperAction(HelperRequest{Action: "status", Unit: "nope"}, nil); err == nil || err.Error() != `unknown service "nope"` {
		t.Errorf("status allowlist: %v", err)
	}
	if _, err := runHelperAction(HelperRequest{Action: "stop", Unit: "sshd"}, nil); err == nil || err.Error() != `unknown service "sshd"` {
		t.Errorf("stop allowlist: %v", err)
	}
	if _, err := runHelperAction(HelperRequest{Action: "enable", Unit: "engine"}, nil); err == nil || err.Error() != `unknown action "enable"` {
		t.Errorf("action allowlist: %v", err)
	}
}
