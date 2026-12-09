// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Wimanaconda/logline/internal/secrets"
)

// With a master key inputs.json holds the HEC token secrets encrypted;
// Inputs answers them clear; a store without the key refuses the file;
// a file from before the key is encrypted by EncryptSecrets.
func TestStoreSealsTokenSecrets(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Key = secrets.Generate()
	tok := NewToken()
	if err := s.AddInput(Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Index: "main", Token: tok}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "inputs.json"))
	if strings.Contains(string(raw), tok) || !strings.Contains(string(raw), `"secret": "enc:v1:`) {
		t.Fatalf("inputs.json must hold the token encrypted:\n%s", raw)
	}
	inputs, err := s.Inputs()
	if err != nil {
		t.Fatal(err)
	}
	if got := inputs[0].FindToken(DefaultTokenName); got == nil || got.Secret != tok {
		t.Fatalf("Inputs must answer the clear token, got %+v", got)
	}
	// Saving again keeps it encrypted, and the caller's copy clear.
	if err := s.UpdateInput(inputs[0]); err != nil {
		t.Fatal(err)
	}
	if inputs[0].Tokens[0].Secret != tok {
		t.Fatal("saving must not alter the caller's inputs")
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "inputs.json"))
	if strings.Contains(string(raw), tok) {
		t.Fatal("the token leaked into the file on a second save")
	}
	if n, err := s.EncryptSecrets(); err != nil || n != 0 {
		t.Fatalf("nothing left to encrypt: %d, %v", n, err)
	}

	noKey := &Store{Dir: dir}
	if _, err := noKey.Inputs(); !errors.Is(err, secrets.ErrNoKey) {
		t.Fatalf("without the key: %v", err)
	}
	other := &Store{Dir: dir, Key: secrets.Generate()}
	if _, err := other.Inputs(); err == nil {
		t.Fatal("another key must not open the tokens")
	}
	// The key is lost: the input gets new tokens under the new key.
	fresh, err := other.ResetTokens("hec")
	if err != nil {
		t.Fatal(err)
	}
	inputs, err = other.Inputs()
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs[0].Tokens) != 1 || inputs[0].Tokens[0].Secret != fresh.Secret || fresh.Secret == tok {
		t.Fatalf("after a reset: %+v", inputs[0].Tokens)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "inputs.json"))
	if strings.Contains(string(raw), fresh.Secret) {
		t.Fatal("the new token must be stored encrypted")
	}
	if _, err := other.ResetTokens("nope"); err == nil {
		t.Fatal("resetting an unknown input must fail")
	}

	// A file written without a key.
	plain, _ := NewStore(t.TempDir())
	tok2 := NewToken()
	if err := plain.AddInput(Input{ID: "hec", Type: InputHEC, Enabled: true, Port: 8088, Index: "main", Token: tok2}); err != nil {
		t.Fatal(err)
	}
	if err := plain.AddInput(Input{ID: "syslog", Type: InputSyslog, Enabled: true, Port: 5514, Protocol: "udp", Index: "os", Sourcetype: "syslog"}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(plain.Dir, "inputs.json"))
	if !strings.Contains(string(raw), tok2) {
		t.Fatal("without a key the token is stored clear")
	}
	plain.Key = secrets.Generate()
	if n, err := plain.EncryptSecrets(); err != nil || n != 1 {
		t.Fatalf("EncryptSecrets: %d, %v", n, err)
	}
	raw, _ = os.ReadFile(filepath.Join(plain.Dir, "inputs.json"))
	if strings.Contains(string(raw), tok2) {
		t.Fatal("EncryptSecrets left the token clear")
	}
	inputs, err = plain.Inputs()
	if err != nil {
		t.Fatal(err)
	}
	if got := inputs[0].FindToken(DefaultTokenName); got == nil || got.Secret != tok2 {
		t.Fatalf("after encrypting, Inputs answers %+v", got)
	}
}
