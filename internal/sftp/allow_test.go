// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sftp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Wimanaconda/logline/internal/egress"
)

type staticEgress struct{ s egress.Settings }

func (f staticEgress) Load() (egress.Settings, string, error) { return f.s, "1", nil }
func (f staticEgress) Version() string                        { return "1" }

// SFTP dials directly, so the outbound allow-list is asked first, for
// the host key scan and the session alike.
func TestDialMeetsTheAllowList(t *testing.T) {
	saved := egress.Default
	t.Cleanup(func() { egress.Default = saved })
	egress.Default = &egress.Manager{}
	egress.Default.Use(staticEgress{egress.Settings{Allow: egress.Allow{Mode: egress.AllowEnforce, Hosts: []egress.AllowEntry{{Match: "backup.corp.example"}}}}}) // best effort: a static source never fails
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	c := Config{Host: "sftp.not-listed.example", User: "backup", Password: "x", HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))}
	if _, err := ScanHostKey(context.Background(), c); !egress.IsBlocked(err) {
		t.Fatalf("scan: %v", err)
	}
	if _, err := Dial(context.Background(), c); !egress.IsBlocked(err) {
		t.Fatalf("dial: %v", err)
	}
}
