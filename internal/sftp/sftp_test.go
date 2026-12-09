// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package sftp_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Wimanaconda/logline/internal/sftp"
	"github.com/Wimanaconda/logline/internal/sftp/sftptest"
)

// TestRoundTrip: a file larger than the in-flight window is written and
// read back byte for byte through the pipelined paths, directories are
// made and listed, files are renamed and removed, and the errors are the
// named ones.
func TestRoundTrip(t *testing.T) {
	srv := sftptest.New(t, "backup", "pw", nil)
	ctx := context.Background()
	c, err := sftp.Dial(ctx, srv.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if err := c.MkdirAll(ctx, "/backups/hosts/one"); err != nil {
		t.Fatal(err)
	}
	if err := c.MkdirAll(ctx, "/backups/hosts/one"); err != nil {
		t.Fatalf("MkdirAll on an existing directory: %v", err)
	}
	data := make([]byte, 3<<20+12345)
	rand.Read(data)
	f, err := c.Create(ctx, "/backups/hosts/one/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(f, bytes.NewReader(data)); err != nil || n != int64(len(data)) {
		t.Fatalf("write: %d %v", n, err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	a, err := c.Stat(ctx, "/backups/hosts/one/big.bin")
	if err != nil || a.Size != uint64(len(data)) || !a.IsRegular() {
		t.Fatalf("stat: %+v %v", a, err)
	}
	rf, err := c.Open(ctx, "/backups/hosts/one/big.bin")
	if err != nil {
		t.Fatal(err)
	}
	back, err := io.ReadAll(rf)
	if err != nil || !bytes.Equal(back, data) {
		t.Fatalf("read back: %d bytes, equal %v, %v", len(back), bytes.Equal(back, data), err)
	}
	if err := rf.Close(); err != nil {
		t.Fatal(err)
	}

	// Small files written by several workers at once share the session.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			f, err := c.Create(ctx, "/backups/hosts/one/small-"+string(rune('a'+i)))
			if err != nil {
				t.Error(err)
				return
			}
			f.Write([]byte(strings.Repeat("x", i+1)))
			if err := f.Close(); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	entries, err := c.ReadDir(ctx, "/backups/hosts/one")
	if err != nil || len(entries) != 9 || entries[0].Name != "big.bin" || entries[8].Name != "small-h" || entries[8].Attrs.Size != 8 {
		t.Fatalf("readdir: %+v %v", entries, err)
	}
	if err := c.Rename(ctx, "/backups/hosts/one/small-a", "/backups/hosts/one/renamed"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rename(ctx, "/backups/hosts/one/small-b", "/backups/hosts/one/renamed"); err == nil {
		t.Error("a rename onto an existing file was accepted")
	}
	if err := c.Remove(ctx, "/backups/hosts/one/renamed"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Stat(ctx, "/backups/hosts/one/renamed"); !errors.Is(err, sftp.ErrNotFound) {
		t.Errorf("stat of a removed file: %v", err)
	}
	if _, err := c.Open(ctx, "/backups/nope"); !errors.Is(err, sftp.ErrNotFound) {
		t.Errorf("open of a missing file: %v", err)
	}
	if err := c.Rmdir(ctx, "/backups/hosts/one"); err == nil {
		t.Error("a non-empty directory was removed")
	}
	empty, err := c.Open(ctx, "/backups/hosts/one/small-c")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(empty); string(got) != "xxx" {
		t.Errorf("small file: %q", got)
	}
	empty.Close()
	if srv.Connections() != 1 {
		t.Errorf("%d connections were made, want 1", srv.Connections())
	}
}

// TestAuthAndHostKey: a wrong host key is refused before authentication,
// a wrong password after, a scan returns the host's key, and a private
// key signs in.
func TestAuthAndHostKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	srv := sftptest.New(t, "backup", "pw", sshPub)
	ctx := context.Background()

	other := sftptest.New(t, "x", "y", nil)
	cfg := srv.Config()
	cfg.HostKey = other.HostKey
	if _, err := sftp.Dial(ctx, cfg); err == nil || !strings.Contains(err.Error(), "host key") {
		t.Errorf("another host's key was accepted: %v", err)
	}
	cfg = srv.Config()
	cfg.HostKey = ""
	if _, err := sftp.Dial(ctx, cfg); err == nil || !strings.Contains(err.Error(), "no host key is pinned") {
		t.Errorf("a dial without a pinned key: %v", err)
	}
	key, err := sftp.ScanHostKey(ctx, cfg)
	if err != nil || sftp.FormatHostKey(key) != srv.HostKey {
		t.Fatalf("scan: %v %v", key, err)
	}
	if !strings.HasPrefix(sftp.Fingerprint(key), "SHA256:") {
		t.Errorf("fingerprint %q", sftp.Fingerprint(key))
	}
	cfg = srv.Config()
	cfg.Password = "wrong"
	if _, err := sftp.Dial(ctx, cfg); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("a wrong password: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg = srv.Config()
	cfg.Password = ""
	cfg.PrivateKey = string(pem.EncodeToMemory(block))
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	c, err := sftp.Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("key sign-in: %v", err)
	}
	c.Close()
	if (sftp.Config{Host: "h", User: "u"}).Validate() == nil || (sftp.Config{Host: "h", Password: "p"}).Validate() == nil || (sftp.Config{Host: "h", User: "u", Password: "p", HostKey: "junk"}).Validate() == nil {
		t.Error("an incomplete configuration validated")
	}
}
