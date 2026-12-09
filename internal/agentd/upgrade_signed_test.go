// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/agent"
	"github.com/Wimanaconda/logline/internal/releasekey"
)

// withReleaseKey makes a release key and puts its public half in the
// agent's place for the test.
func withReleaseKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(releasekey.SetForTest(pub))
	return priv
}

func (r *upgradeRig) signedOffer(priv ed25519.PrivateKey, version, content string) *agent.Upgrade {
	u := r.offer(version, content)
	u.Signature = releasekey.SignAgentBuild(priv, runtime.GOOS, runtime.GOARCH, u.Version, u.SHA256)
	return u
}

// refused checks an offer is refused before anything is downloaded or
// switched, with the reason in the agent's status.
func refused(t *testing.T, r *upgradeRig, a *Agent, u *agent.Upgrade, what string) {
	t.Helper()
	before := len(r.exits)
	a.upgrade(context.Background(), u)
	st := a.Status()
	if a.upgrading.Load() || len(r.exits) != before || r.running() != "build 1.6.0" {
		t.Fatalf("%s: taken (%q, exits %v)", what, r.running(), r.exits)
	}
	if !strings.Contains(st.UpgradeState, "refused, the build is not signed by the release key; this version keeps running") {
		t.Fatalf("%s: the state says %q", what, st.UpgradeState)
	}
	if _, err := os.Stat(r.program + ".new"); !os.IsNotExist(err) {
		t.Fatalf("%s: a download was left: %v", what, err)
	}
}

// An agent that carries the release key takes a signed build and
// refuses one that is unsigned, signed by another key, or signed for
// another platform or version; it keeps running its own build.
func TestUpgradeNeedsTheReleaseKey(t *testing.T) {
	priv := withReleaseKey(t)
	r := newUpgradeRig(t)
	os.WriteFile(r.program, []byte("build 1.6.0"), 0o755)
	a := r.agentAt("1.6.0")
	if got := a.Status().UpgradeTrust; got != agent.TrustReleaseKey {
		t.Fatalf("trust: %q", got)
	}

	refused(t, r, a, r.offer("1.7.0", "build 1.7.0"), "unsigned")
	_, other, _ := ed25519.GenerateKey(rand.Reader) // cannot fail: crypto/rand
	refused(t, r, a, r.signedOffer(other, "1.7.0", "build 1.7.0"), "another key")
	wrongPlatform := r.offer("1.7.0", "build 1.7.0")
	wrongPlatform.Signature = releasekey.SignAgentBuild(priv, "plan9", runtime.GOARCH, "1.7.0", wrongPlatform.SHA256)
	refused(t, r, a, wrongPlatform, "another platform")
	// A signature lifted from one version to another.
	v171 := r.signedOffer(priv, "1.7.1", "build 1.7.1")
	lifted := r.offer("1.7.0", "build 1.7.0")
	lifted.Signature = v171.Signature
	refused(t, r, a, lifted, "another build's signature")
	if a.failedRecently("1.7.0") {
		t.Error("a refusal was recorded as a failed upgrade, which would hold the version back for a day")
	}

	// Signed: downloaded, checked and switched to.
	a.upgrade(context.Background(), r.signedOffer(priv, "1.7.0", "build 1.7.0"))
	waitFor(t, "the switch", func() bool { return r.running() == "build 1.7.0" && len(r.exits) == 1 })
}

// Installed with --trust-unsigned-builds, the agent takes an operator's
// own build and says so in its status.
func TestUpgradeTrustUnsignedBuilds(t *testing.T) {
	withReleaseKey(t)
	r := newUpgradeRig(t)
	r.local.TrustUnsignedBuilds = true
	os.WriteFile(r.program, []byte("build 1.6.0"), 0o755)
	a := r.agentAt("1.6.0")
	if got := a.Status().UpgradeTrust; got != agent.TrustUnsigned {
		t.Fatalf("trust: %q", got)
	}
	a.upgrade(context.Background(), r.offer("1.7.0", "build 1.7.0"))
	waitFor(t, "the switch", func() bool { return r.running() == "build 1.7.0" && len(r.exits) == 1 })
	if st := a.Status().UpgradeState; !strings.Contains(st, "--trust-unsigned-builds") {
		t.Errorf("the state says %q", st)
	}
	// The SHA-256 still holds: a build that is not the announced one is
	// not switched to.
	bad := r.offer("1.8.0", "build 1.8.0")
	bad.SHA256 = strings.Repeat("0", 64)
	if err := a.doUpgrade(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("a wrong sum: %v", err)
	}
}

// The transition: an agent without a release key (one built before the
// key existed, as every agent before 1.6 is) takes the engine's build by
// its SHA-256, signed or not, so it reaches the first signing version.
func TestUpgradeWithoutAReleaseKey(t *testing.T) {
	t.Cleanup(releasekey.SetForTest(nil))
	r := newUpgradeRig(t)
	os.WriteFile(r.program, []byte("build 1.6.0"), 0o755)
	a := r.agentAt("1.6.0")
	if got := a.Status().UpgradeTrust; got != agent.TrustSHA256 {
		t.Fatalf("trust: %q", got)
	}
	u := r.offer("1.7.0", "build 1.7.0")
	u.Signature = "bm90IGEgc2lnbmF0dXJl" // a signature it cannot check is no reason to refuse
	a.upgrade(context.Background(), u)
	waitFor(t, "the switch", func() bool { return r.running() == "build 1.7.0" && len(r.exits) == 1 })
}

// A rollback to a build before 1.6, which refuses agent.json's
// trust_unsigned_builds, is refused and says what to remove.
func TestRollbackKeepsTrustReadable(t *testing.T) {
	r := newUpgradeRig(t)
	r.local.TrustUnsignedBuilds = true
	r.local.Path = "/etc/logline-agent/agent.json"
	os.WriteFile(r.program+".old", []byte("the build before"), 0o755)
	old := buildVersion
	t.Cleanup(func() { buildVersion = old })
	buildVersion = func(string) string { return "1.5.1" }
	a := r.agentAt("1.6.1")
	if err := a.rollbackUpgrade(context.Background(), "a test"); err == nil || !strings.Contains(err.Error(), "remove that line from /etc/logline-agent/agent.json") {
		t.Fatalf("back to 1.5.1: %v", err)
	}
	// To a build that reads it, the rollback goes ahead (the switch
	// itself is TestRollbackKeepsProxyReadable's).
	buildVersion = func(string) string { return "1.6.0" }
	b2 := r.agentAt("1.6.1")
	if err := b2.rollbackUpgrade(context.Background(), "a test"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the rollback to end", func() bool { return !b2.upgrading.Load() })
}
